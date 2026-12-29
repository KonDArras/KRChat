//! Pure-Rust kcore API. `lib.rs` is a thin wasm-bindgen wrapper over this.
//!
//! All MLS work is OpenMLS. The only construction here is the state blob:
//! XChaCha20-Poly1305 under a fresh random key per export, AAD bound to
//! the account and device. Account keys and the backup live in [`crate::account`].

use std::collections::HashMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openmls::prelude::tls_codec::{
    DeserializeBytes, Serialize as _, Size, VLByteSlice, VLBytes,
};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use openmls_rust_crypto::OpenMlsRustCrypto;
use zeroize::Zeroizing;

use crate::account::{self, Id, ID_LEN};
use crate::archive::{self, Ring};
use crate::bip39;

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
/// v3: a linked device has no identity private key, only its public key and its device certificate.
/// v2 states (acc ‖ dev ‖ identity_sk ‖ device_sk ‖ archive_key) still import.
/// v4 appends the archive epoch ring; v3 states import with an empty ring and no recovery key.
const STATE_VERSION: u8 = 4;
const STATE_V3: u8 = 3;
const STATE_V2: u8 = 2;
const STATE_LABEL: &[u8] = b"kara/state/v1";
/// acc ‖ dev ‖ has_identity ‖ identity_sk (zeros if none) ‖ identity_pk ‖ device_cert ‖ device_sk ‖ archive_key
const STATE_PREFIX: usize = 2 * ID_LEN + 1 + 32 + 32 + 64 + 32 + 32;
const NONCE_LEN: usize = 24;
/// One-time KeyPackages expire after 28 days; the server deletes unclaimed ones with the same TTL.
pub const KEY_PACKAGE_LIFETIME: u64 = 28 * 86_400;
/// Local chat history records.
const CACHE_LABEL: &[u8] = b"kara/cache/v1";
const CACHE_VERSION: u8 = 1;
/// A peer device as the server describes it: acc ‖ dev ‖ identity_pk ‖ device_pk ‖ mls_pk ‖ device_cert.
pub const DEVICE_LEN: usize = 2 * ID_LEN + 32 + 32 + 32 + 64;
/// MLS application-message padding bucket, so ciphertext length leaks only length / 256.
const PADDING: usize = 256;

/// Error codes. `Display` is the bare code and never carries input, keys or plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KcoreError {
    BadInput,
    BadCode,
    UnknownGroup,
    WrongEpoch,
    DecryptFailed,
    /// Identity or commit policy refused: a credential that no certified device vouches for, or a commit.
    Policy,
    StateCorrupt,
    Internal,
}

impl fmt::Display for KcoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadInput => "bad_input",
            Self::BadCode => "bad_code",
            Self::UnknownGroup => "unknown_group",
            Self::WrongEpoch => "wrong_epoch",
            Self::DecryptFailed => "decrypt_failed",
            Self::Policy => "policy",
            Self::StateCorrupt => "state_corrupt",
            Self::Internal => "internal",
        })
    }
}

impl std::error::Error for KcoreError {}

type R<T> = Result<T, KcoreError>;

pub(crate) fn internal<E>(_: E) -> KcoreError {
    KcoreError::Internal
}

/// Encrypted state export. `key` is secret; it is zeroed when this value drops.
pub struct StateExport {
    pub key: Zeroizing<Vec<u8>>,
    pub blob: Vec<u8>,
}

pub struct AddResult {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

/// An application message. Commits are refused in 1:1 chats, so this is the only kind.
pub struct Incoming {
    pub group_id: Vec<u8>,
    pub sender_acc: Id,
    pub sender_dev: Id,
    pub plaintext: Zeroizing<Vec<u8>>,
    pub epoch: u64,
}

/// A group member: who it is (from its certified credential), its leaf and a short fingerprint of its MLS key.
pub struct MemberInfo {
    pub acc: Id,
    pub dev: Id,
    pub leaf: u32,
    pub fingerprint: [u8; 8],
}

/// A peer device, parsed from the server's record and certified by its account's identity key.
struct Device {
    acc: Id,
    dev: Id,
    identity_pk: [u8; 32],
    mls_pk: [u8; 32],
}

/// Parses DEVICE_LEN-byte records and checks each certificate: identity_pk signed acc ‖ dev ‖ device_pk ‖ mls_pk.
/// Trust in identity_pk itself comes from the server (safety numbers are planned); this stops a server or a peer
/// from presenting a key that the account's identity never certified.
fn certified(devices: &[u8]) -> R<Vec<Device>> {
    let (records, rest) = devices.as_chunks::<DEVICE_LEN>();
    if records.is_empty() || !rest.is_empty() {
        return Err(KcoreError::BadInput);
    }
    let devices: Vec<Device> = records
        .iter()
        .map(|d| {
            let (acc, r) = d.split_at(ID_LEN);
            let (dev, r) = r.split_at(ID_LEN);
            let (identity_pk, r) = r.split_at(32);
            let (device_pk, r) = r.split_at(32);
            let (mls_pk, cert) = r.split_at(32);
            let (acc, dev): (Id, Id) = (acc.try_into().map_err(internal)?, dev.try_into().map_err(internal)?);
            let ipk = VerifyingKey::from_bytes(identity_pk.try_into().map_err(internal)?).map_err(|_| KcoreError::Policy)?;
            let sig = Signature::from_slice(cert).map_err(|_| KcoreError::Policy)?;
            ipk.verify_strict(&account::cert_message(&acc, &dev, device_pk, mls_pk), &sig)
                .map_err(|_| KcoreError::Policy)?;
            Ok(Device { acc, dev, identity_pk: identity_pk.try_into().map_err(internal)?, mls_pk: mls_pk.try_into().map_err(internal)? })
        })
        .collect::<R<_>>()?;
    // One account, one identity key: a list mixing keys for an account is refused. One record per device: two
    // certificates for one (acc, dev) (a reused device id) are refused too.
    let n = devices.len();
    if devices.iter().enumerate().any(|(i, a)| {
        devices[i + 1..n].iter().any(|b| a.acc == b.acc && a.dev == b.dev) || devices.iter().any(|b| a.acc == b.acc && a.identity_pk != b.identity_pk)
    }) {
        return Err(KcoreError::Policy);
    }
    Ok(devices)
}

/// acc ‖ dev from a credential, if it is a basic credential of exactly that shape.
fn who(credential: &Credential) -> Option<(Id, Id)> {
    let c = BasicCredential::try_from(credential.clone()).ok()?;
    let id = c.identity();
    if id.len() != 2 * ID_LEN {
        return None;
    }
    Some((id[..ID_LEN].try_into().ok()?, id[ID_LEN..].try_into().ok()?))
}

/// The certified device this credential and MLS signature key belong to, or `Policy`.
fn vouched<'a>(devices: &'a [Device], credential: &Credential, signature_key: &[u8]) -> R<&'a Device> {
    let (acc, dev) = who(credential).ok_or(KcoreError::Policy)?;
    devices
        .iter()
        .find(|d| d.acc == acc && d.dev == dev && d.mls_pk.as_slice() == signature_key)
        .ok_or(KcoreError::Policy)
}

fn fingerprint(signature_key: &[u8]) -> [u8; 8] {
    use sha2::Digest as _;
    let h = sha2::Sha256::digest(signature_key);
    let mut f = [0u8; 8];
    f.copy_from_slice(&h[..8]);
    f
}

/// A new account: the client, the 24 recovery words (shown once), and what the server stores.
pub struct NewAccount {
    pub client: Client,
    pub words: Zeroizing<String>,
    pub backup: Vec<u8>,
    pub backup_id: Vec<u8>,
    pub backup_auth: Vec<u8>,
}

pub struct PublicKeys {
    pub identity_pk: [u8; 32],
    pub device_pk: [u8; 32],
    pub mls_pk: Vec<u8>,
    pub device_cert: [u8; 64],
}

/// One device of one account, with its MLS groups. Holds secrets: deliberately no `Debug`.
pub struct Client {
    acc: Id,
    dev: Id,
    /// None on a linked second device: it can't certify devices, only use the certificate it was given.
    identity: Option<SigningKey>,
    identity_pk: [u8; 32],
    cert: [u8; 64],
    device: SigningKey,
    archive_key: Zeroizing<[u8; 32]>,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    groups: HashMap<GroupId, MlsGroup>,
    /// Archive epochs and the recovery public key.
    pub(crate) ring: Ring,
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .padding_size(PADDING)
        .use_ratchet_tree_extension(true)
        .build()
}

/// MLS credential identity = acc ‖ dev.
fn credential_for(acc: &Id, dev: &Id, public: &[u8]) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new([&acc[..], dev].concat()).into(),
        signature_key: public.into(),
    }
}

fn ids(acc: &[u8], dev: &[u8]) -> R<(Id, Id)> {
    Ok((acc.try_into().map_err(|_| KcoreError::BadInput)?, dev.try_into().map_err(|_| KcoreError::BadInput)?))
}

fn state_aad(version: u8, acc: &Id, dev: &Id) -> Vec<u8> {
    [&[version][..], STATE_LABEL, acc, dev].concat()
}

fn take_array<const N: usize>(rest: &mut &[u8]) -> R<Zeroizing<[u8; N]>> {
    let (a, r) = rest.split_first_chunk::<N>().ok_or(KcoreError::StateCorrupt)?;
    *rest = r;
    Ok(Zeroizing::new(*a))
}

fn serialize(msg: &MlsMessageOut) -> R<Vec<u8>> {
    msg.tls_serialize_detached().map_err(internal)
}

fn parse(bytes: &[u8]) -> R<MlsMessageBodyIn> {
    MlsMessageIn::tls_deserialize_exact_bytes(bytes)
        .map(MlsMessageIn::extract)
        .map_err(|_| KcoreError::BadInput)
}

fn corrupt<E>(_: E) -> KcoreError {
    KcoreError::StateCorrupt
}

fn take_vl(rest: &mut &[u8]) -> R<VLBytes> {
    let (v, r) = VLBytes::tls_deserialize_bytes(rest).map_err(corrupt)?;
    *rest = r;
    Ok(v)
}

fn take_count(rest: &mut &[u8]) -> R<u32> {
    let (n, r) = rest.split_first_chunk::<4>().ok_or(KcoreError::StateCorrupt)?;
    *rest = r;
    Ok(u32::from_be_bytes(*n))
}

pub(crate) fn random<const N: usize>() -> R<Zeroizing<[u8; N]>> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(buf.as_mut()).map_err(internal)?;
    Ok(buf)
}

/// A device's own keys before it belongs to an account: the device key and the MLS signature key.
pub(crate) struct DeviceKeys {
    pub(crate) device: SigningKey,
    pub(crate) signer: SignatureKeyPair,
}

impl DeviceKeys {
    pub(crate) fn new() -> R<Self> {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(internal)?;
        Ok(Self { device: SigningKey::from_bytes(&*random::<32>()?), signer })
    }
}

impl Client {
    /// A device with its keys, no groups. `cert` is the identity key's signature over this device's keys: made here
    /// when this device holds the identity key, given by the approving device when it was linked.
    pub(crate) fn assemble(acc: Id, dev: Id, identity: Option<SigningKey>, identity_pk: [u8; 32], cert: Option<[u8; 64]>, keys: DeviceKeys, archive_key: Zeroizing<[u8; 32]>) -> R<Self> {
        let DeviceKeys { device, signer } = keys;
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage()).map_err(internal)?;
        let msg = account::cert_message(&acc, &dev, &device.verifying_key().to_bytes(), signer.public());
        let cert = match (&identity, cert) {
            (Some(id), _) => id.sign(&msg).to_bytes(),
            (None, Some(c)) => c,
            (None, None) => return Err(KcoreError::Internal),
        };
        // The certificate must verify under the identity key we were told, or nobody would accept this device.
        let ipk = VerifyingKey::from_bytes(&identity_pk).map_err(|_| KcoreError::Policy)?;
        ipk.verify_strict(&msg, &Signature::from_bytes(&cert)).map_err(|_| KcoreError::Policy)?;
        let credential = credential_for(&acc, &dev, signer.public());
        Ok(Self { acc, dev, identity, identity_pk, cert, device, archive_key, provider, signer, credential, groups: HashMap::new(), ring: Ring::default() })
    }

    /// A fresh device (new device key and MLS signature key, no groups) for an account's identity key.
    fn new_device(acc: Id, dev: Id, identity: SigningKey, archive_key: Zeroizing<[u8; 32]>) -> R<Self> {
        let identity_pk = identity.verifying_key().to_bytes();
        Self::assemble(acc, dev, Some(identity), identity_pk, None, DeviceKeys::new()?, archive_key)
    }

    /// The identity key, if this device holds it (not a linked second device).
    pub(crate) fn identity(&self) -> R<&SigningKey> {
        self.identity.as_ref().ok_or(KcoreError::Policy)
    }

    pub fn can_link(&self) -> bool {
        self.identity.is_some()
    }

    pub(crate) fn archive_key(&self) -> &[u8; 32] {
        &self.archive_key
    }

    /// New identity key, archive key and recovery code; the backup holds identity and archive keys.
    pub fn create_account(acc: &[u8], dev: &[u8]) -> R<NewAccount> {
        let (acc, dev) = ids(acc, dev)?;
        let mut client = Self::new_device(acc, dev, SigningKey::from_bytes(&*random::<32>()?), random::<32>()?)?;
        let entropy = random::<32>()?;
        client.ring.rpk = Some(archive::recovery_keys(&entropy)?.1);
        let backup = account::seal_backup(&entropy, &acc, client.identity()?.as_bytes(), &client.archive_key)?;
        let proof = account::proof_from_entropy(&entropy)?;
        Ok(NewAccount {
            client,
            words: bip39::encode(&entropy),
            backup,
            backup_id: proof.backup_id,
            backup_auth: proof.backup_auth,
        })
    }

    /// Keeps the identity and archive keys from the backup; new device key, MLS key and certificate. `arks` are the
    /// server's sealed epoch keys (`epoch u32 ‖ HPKE ciphertext`); the words' recovery key opens them.
    pub fn restore_account(words: &str, backup: &[u8], arks: &[Vec<u8>], acc: &[u8], dev: &[u8]) -> R<Self> {
        let (acc, dev) = ids(acc, dev)?;
        let entropy = bip39::decode(words)?;
        let s = account::open_backup(&entropy, backup, &acc)?;
        let mut c = Self::new_device(acc, dev, SigningKey::from_bytes(&s.identity_sk), s.archive_key)?;
        let (sk, pk) = archive::recovery_keys(&entropy)?;
        c.ring.rpk = Some(pk);
        archive::open_arks(&mut c.ring, &acc, &sk, arks);
        Ok(c)
    }

    pub fn account_id(&self) -> &Id {
        &self.acc
    }

    pub fn device_id(&self) -> &Id {
        &self.dev
    }

    pub fn public_keys(&self) -> PublicKeys {
        PublicKeys {
            identity_pk: self.identity_pk,
            device_pk: self.device.verifying_key().to_bytes(),
            device_cert: self.cert,
            mls_pk: self.signer.public().to_vec(),
        }
    }

    /// Signs a 32-byte server nonce with the device key.
    pub fn sign_session(&self, nonce: &[u8]) -> R<[u8; 64]> {
        let nonce: &[u8; 32] = nonce.try_into().map_err(|_| KcoreError::BadInput)?;
        Ok(self.device.sign(&account::session_message(&self.acc, &self.dev, nonce)).to_bytes())
    }

    /// A KeyPackage with a 28-day lifetime, or the last-resort one. OpenMLS keeps the private keys in the
    /// state; one-time ones are deleted when their Welcome is processed.
    pub fn key_package(&mut self, last_resort: bool) -> R<Vec<u8>> {
        // The leaf must list the last-resort extension, or a peer's validate() refuses that package.
        let caps = Capabilities::new(None, None, Some(&[ExtensionType::LastResort]), None, None);
        let mut b = KeyPackage::builder()
            .key_package_lifetime(Lifetime::new(KEY_PACKAGE_LIFETIME))
            .leaf_node_capabilities(caps);
        if last_resort {
            b = b.mark_as_last_resort();
        }
        let bundle = b.build(CIPHERSUITE, &self.provider, &self.signer, self.credential.clone()).map_err(internal)?;
        bundle.key_package().tls_serialize_detached().map_err(internal)
    }

    /// A new group with the id the server chose (16 bytes), so the server never parses MLS.
    pub fn create_group(&mut self, group_id: &[u8]) -> R<()> {
        if group_id.len() != ID_LEN {
            return Err(KcoreError::BadInput);
        }
        let id = GroupId::from_slice(group_id);
        if self.groups.contains_key(&id) {
            return Err(KcoreError::BadInput);
        }
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .padding_size(PADDING)
            .use_ratchet_tree_extension(true)
            .with_group_id(id.clone())
            .build(&self.provider, &self.signer, self.credential.clone())
            .map_err(internal)?;
        self.groups.insert(id, group);
        Ok(())
    }

    /// Adds one KeyPackage per device in one commit. Each package's credential and MLS key must belong to a device in
    /// `devices` whose certificate verifies, and each device may be added once.
    pub fn add_members(&mut self, group_id: &[u8], key_packages: &[Vec<u8>], devices: &[u8]) -> R<AddResult> {
        let devices = certified(devices)?;
        if key_packages.is_empty() || key_packages.len() > devices.len() {
            return Err(KcoreError::BadInput);
        }
        let mut kps = Vec::with_capacity(key_packages.len());
        let mut used: Vec<(Id, Id)> = Vec::new();
        for raw in key_packages {
            let kp = KeyPackageIn::tls_deserialize_exact_bytes(raw)
                .map_err(|_| KcoreError::BadInput)?
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| KcoreError::BadInput)?;
            let leaf = kp.leaf_node();
            let d = vouched(&devices, leaf.credential(), leaf.signature_key().as_slice())?;
            if used.contains(&(d.acc, d.dev)) || (d.acc, d.dev) == (self.acc, self.dev) {
                return Err(KcoreError::Policy);
            }
            used.push((d.acc, d.dev));
            kps.push(kp);
        }
        // A chat has someone else in it: not only this account's other devices.
        if used.iter().all(|(a, _)| *a == self.acc) {
            return Err(KcoreError::Policy);
        }
        let Self { provider, signer, groups, .. } = self;
        let group = groups.get_mut(&GroupId::from_slice(group_id)).ok_or(KcoreError::UnknownGroup)?;
        // The key packages were validated above, so a failure here is ours.
        let (commit, welcome, _) = group.add_members(provider, signer, &kps).map_err(internal)?;
        // (A refused package returns above, before any change: the caller drops the empty group it created.)
        group.merge_pending_commit(provider).map_err(internal)?;
        Ok(AddResult { commit: serialize(&commit)?, welcome: serialize(&welcome)? })
    }

    /// Joins from a Welcome only for the group id the server's mailbox row named (never a group we already have), and
    /// only if every member other than this device is a device in `devices` with a valid certificate (I27, I28), and
    /// every account in `devices` is in the group (I34: a Welcome that leaves out a listed member is refused).
    pub fn process_welcome(&mut self, welcome: &[u8], expected_group: &[u8], devices: &[u8]) -> R<()> {
        let devices = certified(devices)?;
        if expected_group.len() != ID_LEN || self.groups.contains_key(&GroupId::from_slice(expected_group)) {
            return Err(KcoreError::Policy);
        }
        let MlsMessageBodyIn::Welcome(welcome) = parse(welcome)? else {
            return Err(KcoreError::BadInput);
        };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None)
            .map_err(|_| KcoreError::DecryptFailed)?;
        if staged.group_context().group_id().as_slice() != expected_group {
            return Err(KcoreError::Policy);
        }
        // Every listed device must be in the group, and nothing else (I34): the list is the room's live devices.
        let mut in_group: Vec<(Id, Id)> = vec![(self.acc, self.dev)];
        for m in staged.members() {
            if who(&m.credential) == Some((self.acc, self.dev)) && m.signature_key == self.signer.public() {
                continue;
            }
            let d = vouched(&devices, &m.credential, &m.signature_key)?;
            in_group.push((d.acc, d.dev));
        }
        if devices.iter().any(|d| !in_group.contains(&(d.acc, d.dev))) {
            return Err(KcoreError::Policy);
        }
        let group = staged.into_group(&self.provider).map_err(|_| KcoreError::DecryptFailed)?;
        self.groups.insert(group.group_id().clone(), group);
        Ok(())
    }

    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> R<Vec<u8>> {
        let Self { provider, signer, groups, .. } = self;
        let group = groups.get_mut(&GroupId::from_slice(group_id)).ok_or(KcoreError::UnknownGroup)?;
        let msg = group.create_message(provider, signer, plaintext).map_err(internal)?;
        serialize(&msg)
    }

    /// Decrypts an application message. Commits are refused (`Policy`): a 1:1 chat's membership is fixed at creation
    ///; groups check adds and removes instead.
    /// `expected_group` is the group the mailbox row names: a message filed under another chat is refused before it
    /// touches any ratchet.
    pub fn process_message(&mut self, message: &[u8], expected_group: &[u8]) -> R<Incoming> {
        let protocol: ProtocolMessage = match parse(message)? {
            MlsMessageBodyIn::PrivateMessage(m) => m.into(),
            MlsMessageBodyIn::PublicMessage(m) => m.into(),
            _ => return Err(KcoreError::BadInput),
        };
        let group_id = protocol.group_id().to_vec();
        if group_id != expected_group {
            return Err(KcoreError::Policy);
        }
        let Self { provider, groups, .. } = self;
        let group = groups.get_mut(&GroupId::from_slice(&group_id)).ok_or(KcoreError::UnknownGroup)?;
        // No past-epoch secrets are kept (OpenMLS default), so any other epoch is unreadable.
        // The epoch field is unauthenticated: this only picks the error code, OpenMLS still decides.
        if protocol.epoch() != group.epoch() {
            return Err(KcoreError::WrongEpoch);
        }
        if protocol.content_type() == ContentType::Commit {
            return Err(KcoreError::Policy);
        }
        let processed = group.process_message(provider, protocol).map_err(|e| match e {
            ProcessMessageError::ValidationError(
                ValidationError::WrongEpoch | ValidationError::NoPastEpochData,
            ) => KcoreError::WrongEpoch,
            ProcessMessageError::LibraryError(_) | ProcessMessageError::StorageError(_) => {
                KcoreError::Internal
            }
            _ => KcoreError::DecryptFailed,
        })?;
        let (sender_acc, sender_dev) = who(processed.credential()).ok_or(KcoreError::Policy)?;
        let epoch = processed.epoch().as_u64();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Incoming {
                group_id,
                sender_acc,
                sender_dev,
                plaintext: Zeroizing::new(app.into_bytes()),
                epoch,
            }),
            // Proposals (and anything but an application message) are not used in 1:1 chats.
            _ => Err(KcoreError::Policy),
        }
    }

    pub fn members(&self, group_id: &[u8]) -> R<Vec<MemberInfo>> {
        let group = self.groups.get(&GroupId::from_slice(group_id)).ok_or(KcoreError::UnknownGroup)?;
        group
            .members()
            .map(|m| {
                let (acc, dev) = who(&m.credential).ok_or(KcoreError::StateCorrupt)?;
                Ok(MemberInfo { acc, dev, leaf: m.index.u32(), fingerprint: fingerprint(&m.signature_key) })
            })
            .collect()
    }

    /// Forgets a group locally (a deleted or restarted chat).
    pub fn drop_group(&mut self, group_id: &[u8]) -> R<()> {
        let id = GroupId::from_slice(group_id);
        let mut group = self.groups.remove(&id).ok_or(KcoreError::UnknownGroup)?;
        group.delete(self.provider.storage()).map_err(internal)
    }

    fn cache_key(&self) -> R<Zeroizing<[u8; 32]>> {
        account::hkdf32(&*self.archive_key, CACHE_LABEL)
    }

    fn cache_aad(&self, group_id: &[u8]) -> R<Vec<u8>> {
        if group_id.len() != ID_LEN {
            return Err(KcoreError::BadInput);
        }
        Ok([&[CACHE_VERSION][..], CACHE_LABEL, &self.acc, group_id].concat())
    }

    /// Seals a chat's local history record: `0x01 ‖ nonce24 ‖ XChaCha20-Poly1305`, AAD version ‖ label ‖ acc ‖ group.
    pub fn seal_cache(&self, group_id: &[u8], plaintext: &[u8]) -> R<Vec<u8>> {
        let aad = self.cache_aad(group_id)?;
        let nonce = random::<NONCE_LEN>()?;
        let ct = XChaCha20Poly1305::new(self.cache_key()?.as_ref().into())
            .encrypt(XNonce::from_slice(nonce.as_ref()), Payload { msg: plaintext, aad: &aad })
            .map_err(internal)?;
        Ok([&[CACHE_VERSION][..], nonce.as_ref(), &ct].concat())
    }

    pub fn open_cache(&self, group_id: &[u8], blob: &[u8]) -> R<Zeroizing<Vec<u8>>> {
        let aad = self.cache_aad(group_id)?;
        if blob.len() < 1 + NONCE_LEN + 16 || blob[0] != CACHE_VERSION {
            return Err(KcoreError::BadInput);
        }
        let (nonce, ct) = blob[1..].split_at(NONCE_LEN);
        XChaCha20Poly1305::new(self.cache_key()?.as_ref().into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map(Zeroizing::new)
            .map_err(|_| KcoreError::DecryptFailed)
    }

    /// Plaintext layout: acc ‖ dev ‖ identity_sk ‖ device_sk ‖ archive_key, then tls VL-bytes signer
    /// public key, group id count + ids, storage entry count + (key, value) pairs.
    /// The signer private key travels inside the storage map (OpenMLS stores it there).
    pub fn export_state(&self) -> R<StateExport> {
        let values = self.provider.storage().values.read().map_err(internal)?;
        let ids: Vec<&[u8]> = self.groups.keys().map(|g| g.as_slice()).collect();

        let public = VLByteSlice(self.signer.public());
        let count = |n: usize| -> R<[u8; 4]> { Ok(u32::try_from(n).map_err(internal)?.to_be_bytes()) };

        let mut len = STATE_PREFIX + 8 + public.tls_serialized_len() + self.ring.encoded_len();
        len += ids.iter().map(|i| VLByteSlice(i).tls_serialized_len()).sum::<usize>();
        len += values
            .iter()
            .map(|(k, v)| VLByteSlice(k).tls_serialized_len() + VLByteSlice(v).tls_serialized_len())
            .sum::<usize>();
        // Exact capacity so the buffer never reallocates and leaves unzeroed copies.
        let mut plain = Zeroizing::new(Vec::with_capacity(len));
        let zero = [0u8; 32];
        let (flag, isk) = match &self.identity {
            Some(k) => (1u8, k.as_bytes()),
            None => (0u8, &zero),
        };
        for part in [&self.acc[..], &self.dev, &[flag], isk, &self.identity_pk, &self.cert, self.device.as_bytes(), &*self.archive_key] {
            plain.extend_from_slice(part);
        }
        public.tls_serialize(&mut *plain).map_err(internal)?;
        plain.extend_from_slice(&count(ids.len())?);
        for id in &ids {
            VLByteSlice(id).tls_serialize(&mut *plain).map_err(internal)?;
        }
        plain.extend_from_slice(&count(values.len())?);
        for (k, v) in values.iter() {
            VLByteSlice(k).tls_serialize(&mut *plain).map_err(internal)?;
            VLByteSlice(v).tls_serialize(&mut *plain).map_err(internal)?;
        }
        drop(values);
        self.ring.encode(&mut plain);

        let key = random::<32>()?;
        let nonce = random::<NONCE_LEN>()?;
        let ct = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(XNonce::from_slice(nonce.as_ref()), Payload { msg: &plain, aad: &state_aad(STATE_VERSION, &self.acc, &self.dev) })
            .map_err(internal)?;

        let mut blob = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        blob.push(STATE_VERSION);
        blob.extend_from_slice(nonce.as_ref());
        blob.extend_from_slice(&ct);
        Ok(StateExport { key: Zeroizing::new(key.to_vec()), blob })
    }

    /// `acc`/`dev` must be the ones the blob was exported under (AAD), else `StateCorrupt`.
    pub fn import_state(key: &[u8], blob: &[u8], acc: &[u8], dev: &[u8]) -> R<Self> {
        let (acc, dev) = ids(acc, dev)?;
        if key.len() != 32 || blob.len() < 1 + NONCE_LEN || ![STATE_VERSION, STATE_V3, STATE_V2].contains(&blob[0]) {
            return Err(KcoreError::StateCorrupt);
        }
        let version = blob[0];
        let (nonce, ct) = blob[1..].split_at(NONCE_LEN);
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(key.into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &state_aad(version, &acc, &dev) })
                .map_err(corrupt)?,
        );

        let mut rest: &[u8] = &plain;
        // The AAD binds acc and dev; the plaintext copies are what the client then uses.
        let acc = *take_array::<ID_LEN>(&mut rest)?;
        let dev = *take_array::<ID_LEN>(&mut rest)?;
        let (identity, identity_pk, cert) = if version == STATE_V2 {
            (Some(SigningKey::from_bytes(&*take_array::<32>(&mut rest)?)), None, None)
        } else {
            let flag = take_array::<1>(&mut rest)?[0];
            let isk = take_array::<32>(&mut rest)?;
            let ipk = *take_array::<32>(&mut rest)?;
            let cert = *take_array::<64>(&mut rest)?;
            match flag {
                1 => (Some(SigningKey::from_bytes(&isk)), Some(ipk), Some(cert)),
                0 => (None, Some(ipk), Some(cert)),
                _ => return Err(KcoreError::StateCorrupt),
            }
        };
        let device = SigningKey::from_bytes(&*take_array::<32>(&mut rest)?);
        let archive_key = take_array::<32>(&mut rest)?;
        let public: Vec<u8> = take_vl(&mut rest)?.into();
        let mut ids = Vec::new();
        for _ in 0..take_count(&mut rest)? {
            ids.push(GroupId::from_slice(take_vl(&mut rest)?.as_slice()));
        }
        let mut map = HashMap::new();
        for _ in 0..take_count(&mut rest)? {
            let k = take_vl(&mut rest)?;
            map.insert(k.into(), take_vl(&mut rest)?.into());
        }
        let ring = if version == STATE_VERSION { Ring::decode(&mut rest).map_err(|_| KcoreError::StateCorrupt)? } else { Ring::default() };
        if !rest.is_empty() {
            return Err(KcoreError::StateCorrupt);
        }

        let provider = OpenMlsRustCrypto::default();
        *provider.storage().values.write().map_err(internal)? = map;
        let signer = SignatureKeyPair::read(provider.storage(), &public, CIPHERSUITE.signature_algorithm())
            .ok_or(KcoreError::StateCorrupt)?;
        let mut groups = HashMap::new();
        for id in ids {
            let group = MlsGroup::load(provider.storage(), &id)
                .map_err(corrupt)?
                .ok_or(KcoreError::StateCorrupt)?;
            groups.insert(id, group);
        }
        let credential = credential_for(&acc, &dev, &public);
        // v2 kept no certificate: it is the identity key's signature over this device's keys, made again here.
        let identity_pk = match (identity_pk, &identity) {
            (Some(p), _) => p,
            (None, Some(k)) => k.verifying_key().to_bytes(),
            (None, None) => return Err(KcoreError::StateCorrupt),
        };
        let cert = match (cert, &identity) {
            (Some(c), _) => c,
            (None, Some(k)) => k.sign(&account::cert_message(&acc, &dev, &device.verifying_key().to_bytes(), &public)).to_bytes(),
            (None, None) => return Err(KcoreError::StateCorrupt),
        };
        Ok(Self { acc, dev, identity, identity_pk, cert, device, archive_key, provider, signer, credential, groups, ring })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A v2 state blob, as step 4 and 5 devices stored it: acc ‖ dev ‖ identity_sk ‖ device_sk ‖ archive_key, then
    /// the signer public key, groups and storage. The groups and storage parts are unchanged in v3.
    fn v2_blob(c: &Client) -> StateExport {
        let e = c.export_state().unwrap();
        let (nonce, ct) = e.blob[1..].split_at(NONCE_LEN);
        let plain = XChaCha20Poly1305::new(e.key.as_slice().into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &state_aad(STATE_VERSION, &c.acc, &c.dev) })
            .unwrap();
        let tail = &plain[STATE_PREFIX..plain.len() - c.ring.encoded_len()];
        let v2 = [&c.acc[..], &c.dev, c.identity.as_ref().unwrap().as_bytes(), c.device.as_bytes(), &*c.archive_key, tail].concat();
        let key = random::<32>().unwrap();
        let nonce = random::<NONCE_LEN>().unwrap();
        let ct = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(XNonce::from_slice(nonce.as_ref()), Payload { msg: &v2, aad: &state_aad(STATE_V2, &c.acc, &c.dev) })
            .unwrap();
        StateExport { key: Zeroizing::new(key.to_vec()), blob: [&[STATE_V2][..], nonce.as_ref(), &ct].concat() }
    }

    #[test]
    fn v2_states_still_import_with_the_same_keys_and_groups() {
        let mut c = Client::create_account(&[1; 16], &[101; 16]).unwrap().client;
        c.create_group(&[0x42; 16]).unwrap();
        let old = v2_blob(&c);
        let back = Client::import_state(&old.key, &old.blob, &[1; 16], &[101; 16]).unwrap();
        let (p, q) = (c.public_keys(), back.public_keys());
        assert_eq!((p.identity_pk, p.device_pk, p.mls_pk, p.device_cert), (q.identity_pk, q.device_pk, q.mls_pk, q.device_cert));
        assert!(back.can_link());
        assert_eq!(back.members(&[0x42; 16]).unwrap().len(), 1);
        // And it is written back as the current version.
        assert_eq!(back.export_state().unwrap().blob[0], STATE_VERSION);
    }
}

