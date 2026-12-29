# KaraChat

**Private chat for you and your friends, on a server you control.**

## Why KaraChat exists

Most of our private conversations run through a few very large companies. They decide the rules, they can change them at any time, and we have to take their word for what happens to our messages and to the record of who talks to whom.

We don't think big companies should have control over how friends talk to each other. So KaraChat works differently:

- **You own the server.** Any group of friends can run their own, at home or in the cloud. There is no central KaraChat company or account behind it.
- **The server can't read your chats.** Messages, files, group names and calls are encrypted on your device, and only the people in the chat can open them.
- **It's invite-only.** Nobody can join without a link from someone already inside. There are no ads and no phone numbers.
- **It forgets.** The server deletes messages and files within 30 days. Your devices keep their own history.
- **Anyone can check it.** The code is open under the [MIT license](LICENSE), and the rules it has to keep are written down in [invariants.md](docs/security/invariants.md), each with its test.

KaraChat isn't magic, though. Read [what it protects and what it doesn't](#security-and-privacy) before you rely on it.

## Contents

- [What it can do](#what-it-can-do)
- [Choose how to host it](#choose-how-to-host-it)
- [Install on your own server](#install-on-your-own-server) (home or rented, any common Linux)
- [Run and maintain your server](#run-and-maintain-your-server)
- [AWS in one click](#aws-in-one-click)
- [AWS serverless](#aws-serverless) (advanced)
- [Guide for admins](#guide-for-admins)
- [Guide for members](#guide-for-members)
- [Security and privacy](#security-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## What it can do

| Feature | Details |
|---|---|
| Chats | One-to-one, and groups of up to 100 people. Replies, reactions and delete for everyone |
| People | Everyone on the server is listed. Your first message goes through; the next ones wait until the other person accepts or replies |
| Calls | Voice and video, up to 4 people |
| Videos | YouTube, Instagram and TikTok links play inside the chat, after a tap |
| Files | Up to 25 MB through the server, or up to 2 GB directly between devices |
| Devices | iPhone, Android and desktop browsers. Up to 2 devices per person |
| Login | Passkeys (fingerprint, face or screen lock) instead of passwords |
| Recovery | A 24-word code that only you hold |

It's designed for a group of about 50 people, up to a few hundred.

## Choose how to host it

| | Home server | Rented server (VPS) | AWS, one click | AWS serverless |
|---|---|---|---|---|
| Good for | Full control at home | No open ports at home | No terminal at all | People who know Terraform |
| Setup | One guided script | The same script | A form in the AWS website | Many manual steps |
| You need | An always-on computer, a domain, open ports | A Linux server with a public address, a domain | An AWS account with a domain in Route 53 | An AWS account, a Route 53 domain, build tools |
| Cost | Electricity | Your provider's price | Around $20 a month (our estimate; check AWS's prices) | Built to stay between $1 and $3 a month for about 50 people |
| Shows your home address to members | Yes | No | No | No |
| Calls on mobile data | Built-in relay | Built-in relay | Built-in relay | Needs a free Cloudflare key |
| Android app file (APK) | Not yet, install from the browser | Not yet | Not yet | Yes, you build it |

**If you're not sure, use the script** on a home or rented server.

> **You always need a domain name.** An IP address alone doesn't work, because passkeys only work on a domain. **Choose it carefully: you can't change it later,** since everyone's login belongs to it.

---

## Install on your own server

These steps are for both a home server and a rented one. You don't need a screen on the server; a terminal is enough.

### Before you start

**1. A Linux computer that stays on.** This is what the setup script does on each kind of Linux:

| Linux | Docker and curl |
|---|---|
| Debian, Ubuntu, Raspberry Pi OS, Linux Mint | Installed for you |
| Fedora, Red Hat Enterprise Linux, CentOS, Rocky, AlmaLinux | Installed for you |
| Arch, Manjaro | Installed for you. This also updates the whole system |
| openSUSE | Installed for you |
| Alpine | Installed for you. Install `bash` first |
| Amazon Linux, Kali, NixOS and others | Install [Docker with Compose](https://docs.docker.com/engine/install/) and curl yourself, then run the script |

Docker must also support your version of Linux. If it doesn't, install Docker with Compose yourself first.

**2. A domain that points to the server.** Create an `A` record with the server's public address. At home, that's the address <https://ifconfig.me> shows on your home network. A free name from [DuckDNS](https://www.duckdns.org) works too.

If your home address changes from time to time, set up your DNS provider's updater (DuckDNS has instructions). The KaraChat script doesn't do this for you.

Don't add an `AAAA` (IPv6) record: visitors over IPv6 would all share one sign-in limit.

**3. These ports open to the internet.**

| Port | For |
|---|---|
| TCP 80 and 443 | The app. Required |
| UDP 443 | Faster connections. Optional |
| TCP and UDP 3478, UDP 49160 to 49199 | The call relay, so calls connect on mobile data. Without them, some calls fail |

- **At home:** forward them to the server in your router, and give the server a fixed local address so the rules keep working.
- **Rented server:** allow them in your provider's firewall or security group.

**4. A mailbox to send from.** KaraChat emails a 6-digit code when someone signs up or recovers an account. You need the mail server, port, username and password. Port 465 or 587 both work, and the connection must be encrypted.

For Gmail, use `smtp.gmail.com`, port `587`, and an [app password](https://myaccount.google.com/apppasswords), not your normal password.

### Step 1: Get the code

Install Git with the line for your Linux. If you're logged in as root, leave out `sudo`.

```bash
sudo apt-get update && sudo apt-get install -y git   # Debian, Ubuntu, Mint, Raspberry Pi OS
sudo dnf install -y git                              # Fedora, Red Hat, Rocky, AlmaLinux (older: yum)
sudo pacman -Syu git                                 # Arch, Manjaro
sudo zypper install git                              # openSUSE
sudo apk add git bash                                # Alpine
```

Then download KaraChat:

```bash
git clone https://github.com/KonDArras/KRChat.git karachat
cd karachat
```

### Step 2: Run the setup script

```bash
bash hosting/home/setup.sh
```

It's a guided setup with menus and progress bars. Use the arrow keys and Enter. It will:

1. Offer to install Docker and curl if they're missing.
2. Ask for your domain.
3. Build KaraChat. The first time often takes 10 to 30 minutes.
4. Ask for your mailbox and send you a test email.
5. Start KaraChat and get an HTTPS certificate, which renews by itself.
6. Show your admin link.

If your user isn't allowed to use Docker, it continues with `sudo`. If something goes wrong, fix it and run the same command again.

### Step 3: Become the admin

Open the printed link in a browser, on your phone or any computer. **Do it straight away and don't share it:** whoever signs up with it becomes the admin. It works once, for 24 hours.

If the link expired or you lost it, print a new one:

```bash
bash hosting/home/setup.sh invite
```

You're done. Continue with the [guide for admins](#guide-for-admins).

---

## Run and maintain your server

Run `bash hosting/home/setup.sh` from the `karachat` folder. On a server that's already set up, it opens a menu to update, get a new admin link, change the email settings, or check that it's running.

The same things as single commands (add `sudo` if your user can't use Docker):

| Task | Command |
|---|---|
| Update KaraChat | `git pull && bash hosting/home/setup.sh update` |
| Print a new admin link | `bash hosting/home/setup.sh invite` |
| Change the email settings | `bash hosting/home/setup.sh email` |
| Restore a backup on a new server | `bash hosting/home/setup.sh restore` |

For the next ones, first go to the hosting folder with `cd hosting/home`:

| Task | Command |
|---|---|
| See if it's running | `docker compose ps` |
| Read the app's log | `docker compose logs app` |
| Read the web server's log | `docker compose logs caddy` |
| Restart | `docker compose restart` |
| Stop | `docker compose stop` |
| Start again | `docker compose up -d` |

KaraChat starts by itself after a reboot, as long as Docker does.

Install your Linux updates regularly. The setup script doesn't do that.

### Back up

**If the server breaks and you have no backup, everyone has to sign up again.** Backups are off until you turn them on.

1. On the **Admin** page, turn on **Allow backups**.
2. Press **Save a backup**. Your browser downloads one locked file, and the page shows its **backup code**.
3. Write the code down. Keep it apart from the file, and keep the file somewhere other than the server.

Save a new one now and then, and after you disable an account or someone removes a lost device. Nothing is saved automatically.

The file holds accounts, devices, friendships, group members, the server's secret keys and your mailbox settings. It doesn't hold messages or files, so the 30-day limit still stands. **Anyone with both the file and the code can run a copy of your server,** so treat them like the server itself.

### Restore or move to another server

1. Stop the old server if it's still running: two copies must never run at once.
2. Copy the `.kcbackup` file to the new server, and [get the code](#step-1-get-the-code) there.
3. Run `bash hosting/home/setup.sh restore`. It asks for the file and its backup code, and sets everything up again.
4. Point the **same domain** at the new server.

People stay signed in and keep the history on their devices. Not everything comes back:

- Messages and files that were still waiting on the old server are lost.
- A chat may take a while to work again, until the other people have opened the app once.
- Accounts you disabled and devices removed after the backup are active again. Disable or remove them once more.
- Open invite links stop working. Send new ones.

### Remove KaraChat

> **This permanently deletes every account and message on the server.**

```bash
cd hosting/home
docker compose down --volumes
```

---

## AWS in one click

You fill in a form on the AWS website, and AWS builds a small server with KaraChat on it, in your own account. No terminal, and no access keys.

> **Not tried on a real AWS account yet.** You pay AWS for the server for as long as it runs.

1. Have your domain in **Route 53** in the same AWS account.
2. Sign in to AWS and open **CloudFormation**. Choose **Create stack**, then upload [`hosting/aws/karachat.yaml`](hosting/aws/karachat.yaml).
3. Choose your domain, type the address for KaraChat, and fill in the mailbox. For Gmail, use an [app password](https://myaccount.google.com/apppasswords).
4. Tick the box about IAM and create the stack. It usually needs 20 to 40 minutes.
5. Open the **Outputs** tab. **AdminLink** holds your admin link. Open it yourself, straight away.

To update KaraChat later, open the server from the **Server** link in Outputs and run:

```bash
cd /srv/karachat/app && sudo git pull && sudo bash hosting/home/setup.sh update
```

Don't change the stack itself to update KaraChat, because that can replace the server. Deleting the stack removes the server but keeps a snapshot of its data disk, which AWS charges for until you delete it.

---

## AWS serverless

This runs KaraChat without a server to look after, using CloudFront, Lambda, DynamoDB, S3, API Gateway and SES. It's the setup KaraChat was first built on.

> **This path is for people who know AWS and Terraform.** It has no simple installer yet, and these steps haven't been tried on a brand-new AWS account. Read every plan before you apply it. You pay for what your account uses.

### What you need

**In AWS** (everything runs in `eu-central-1`, Frankfurt, and the region is fixed in the code):

- **An AWS account**, and an AWS CLI profile that can create the resources.
- **A public Route 53 hosted zone** for your domain, in the same account.
- **SES production access** in `eu-central-1`. New accounts start in a sandbox that only sends to addresses you've verified, so your friends wouldn't get their codes.
- **Enough Lambda concurrency.** KaraChat reserves 12 and AWS keeps 100 unreserved, so your limit in `eu-central-1` must be at least 112. New accounts can have less; ask for more under Service Quotas.

**On your computer** (Linux, or WSL on Windows): Git, Node.js 24, Rust with `wasm-pack`, Terraform 1.10 or newer, AWS CLI v2, `cargo-audit`, `osv-scanner`, `gitleaks` and `trivy`. `scripts/install-trivy.sh` installs the last one. For the Android app you also need the tools listed at the top of `scripts/build-apk.sh`.

### Step 1: Put in your own values

This repository contains placeholders. Set your values and replace them, from the repository's main folder:

```bash
DOMAIN=chat.yourdomain.com        # where KaraChat will live
ZONE=yourdomain.com               # your Route 53 hosted zone
ACCOUNT=123456789012              # your AWS account number
APP_ID=com.yourdomain.chat        # a unique name for the Android app

git grep -lIF chat.example.org -- . ':!README.md' ':!hosting' | xargs sed -i "s/chat\.example\.org/$DOMAIN/g"
git grep -lIF org.example.chat -- . ':!README.md' | xargs sed -i "s/org\.example\.chat/$APP_ID/g"
git grep -lIF example.org -- infra | xargs sed -i "s/example\.org/$ZONE/g"
git grep -lIF 000000000000 -- infra scripts frontend/csp.ts frontend/csp.test.ts backend/lib/presign.test.ts | xargs sed -i "s/000000000000/$ACCOUNT/g"
git diff --stat
```

`scripts/deploy.sh` uses the AWS CLI profile named `default`. If yours has another name, change `AWS_PROFILE=default` in that file.

### Step 2: Create the Terraform state bucket (once)

In the same terminal:

```bash
export AWS_PROFILE=default AWS_REGION=eu-central-1 AWS_PAGER=""
aws sts get-caller-identity --query Account --output text   # must print your account number
B=karachat-tfstate-$ACCOUNT

aws s3api create-bucket --bucket "$B" --create-bucket-configuration LocationConstraint=eu-central-1
aws s3api put-public-access-block --bucket "$B" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$B" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws s3api put-bucket-versioning --bucket "$B" --versioning-configuration Status=Enabled
aws s3api put-bucket-policy --bucket "$B" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"TLSOnly\",\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":[\"arn:aws:s3:::$B\",\"arn:aws:s3:::$B/*\"],\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}}]}"
```

**Never delete this bucket or make it public.** It holds the only copy of your setup's state, including secret keys.

### Step 3: Set up cost alerts (recommended)

This emails you when KaraChat passes $1, or is heading past $3, in a month. It doesn't stop the spending.

```bash
cp infra/shared/terraform.tfvars.example infra/shared/terraform.tfvars   # put your email address in it
cd infra/shared
terraform init
terraform plan -out=tfplan
terraform apply tfplan
cd ../..
```

The alerts count resources tagged `customer=KaraChat`. AWS only recognises the tag up to a day after the first deployment, so if this step fails on the tag, run it again then.

### Step 4: Build the app

```bash
npm ci
npm run build:wasm
npx playwright install chromium
export KC_ANDROID_DIR=/path/to/a/private/folder   # outside this repo, with the tools listed at the top of scripts/build-apk.sh
scripts/build-apk.sh
```

The last command builds the Android app, which the deployment requires. The first run creates a signing key in the `keys` folder there. **Back up that folder.** Without it you can't update the app on people's phones.

### Step 5: Deploy

```bash
scripts/deploy.sh plan     # runs all checks, builds, and shows what will change
scripts/deploy.sh apply    # after you've read the plan
```

`apply` creates everything, uploads the app and tests that it's working. Certificates and CloudFront can take a while the first time.

### Step 6: Become the admin

```bash
scripts/bootstrap-admin.sh
```

Open the printed link yourself, straight away. It works once, for 24 hours.

### Step 7: Make calls work on mobile data (optional)

Calls connect directly when they can. When both people are on strict networks, they need a relay (TURN). Cloudflare offers one with a free allowance; check its current terms.

1. In your Cloudflare dashboard, create a TURN server under **Realtime**. Copy its token ID and API token.
2. Save them in AWS:

   ```bash
   read -rp "TURN token ID: " ID; read -rsp "TURN API token: " TOKEN; echo
   aws ssm put-parameter --name /karachat/turn --type SecureString --overwrite \
     --value "{\"id\":\"$ID\",\"token\":\"$TOKEN\"}"
   unset ID TOKEN
   ```

It takes effect within about 5 minutes. The relay only ever carries encrypted calls.

### Update on AWS

Get the new code, keep your own values from step 1, then run `scripts/deploy.sh plan` and `scripts/deploy.sh apply` again. Commit your values to a **private** copy of this repository, so updates can be merged.

**Never replace the "pepper" secrets or the DynamoDB table.** That would break every account.

---

## Guide for admins

- **Invite people:** in Settings, create an invite link and send it to one friend. Each link works once and expires after 7 days.
- **Members can invite too,** with up to 5 open invites each. You can change that number per person on the Admin page.
- **See who's there:** the Admin page lists every account, who invited it, and its status. It's a full table on a computer and a short list on a phone.
- **Call relay:** a switch at the top of the Admin page, on by default. It helps calls connect on mobile data. Relayed calls use the server's internet connection; turn it off to save bandwidth.
- **Backups:** turn them on and save one, or a broken server means everyone signs up again. See [Back up](#back-up). Not available on AWS serverless.
- **Remove someone:** disable their account. If they brought in others you don't trust, you can disable everyone they invited as well.
- **If someone loses everything:** without a device or the 24 words, nobody can recover the account, not even you. Disable it and send a new invite.

Admins can't read anyone's messages.

## Guide for members

### Sign up

1. Open your invite link in your phone's own browser. If you tapped it inside Messenger or Instagram, KaraChat shows you how to switch.
2. Choose a username and enter your email. Type the 6-digit code you receive.
3. **Save your recovery file,** or write down its 24 words. You'll see them once, and they're the only way back into your account if you lose your device.
4. Create a passkey when your device asks.

### Install the app

- **iPhone or iPad** (iOS 16.4 or newer for notifications): open the site in **Safari**, tap Share, then **Add to Home Screen**. The installed app keeps its own storage, so if you signed up in Safari, open the app, choose **Recover account**, and enter your 24 words.
- **Android:** open the site in Chrome, then choose **Install app** or **Add to Home screen** from the menu. If your server offers an Android app file, you'll see a download button instead.
- **Computer:** in Chrome or Edge, choose **Install app** from the menu.

Then turn on notifications in Settings. They only ever say "New message".

### Good to know

- **Second device:** on the new device, choose **Link to my account on another device**. Then type its code into your first device, under Settings. Old messages don't move over.
- **Lost device:** remove it in Settings from your other device. If you have no other device, use **Recover account** with your email and 24 words.
- **Check who you're talking to:** compare the 60-digit safety number with your friend, in person or on a call.
- **Files over 25 MB** go from device to device, so one device that has the file must be online.
- **Calls on iPhone** stop when the app goes to the background.

---

## Security and privacy

**What's protected:** messages, files, file names, group names and calls are encrypted on your device. KaraChat uses the open MLS standard through [OpenMLS](https://github.com/openmls/openmls), not home-made encryption.

**What the server can still see:** usernames, who chats with whom and when, message sizes, and network addresses while you're connected. Your email address is used to send codes and stored only in scrambled form.

**What you should know:**

- **You trust whoever runs your server.** They can't read stored messages, but they supply the app everyone uses, so a dishonest host could change it. Join servers run by people you trust.
- **The server keeps each group's member list.** A dishonest host could add someone, who would show up in the list. Look at it from time to time.
- **Notifications go through Apple, Google or your browser's maker.** They learn that a notification was sent, but not what it's about.
- **Calls ask Cloudflare for your public address,** so devices can find each other. Cloudflare sees that address, not the call's content. Calls that can't connect directly pass through the server's relay (or Cloudflare's, on AWS serverless), still encrypted.
- **Playing a YouTube, Instagram or TikTok video tells that company** your network address and type of device, and possibly who you are if you're signed in there. Nothing loads until you tap play.
- **Emailed codes pass through the host's email provider.**
- **People in a call can see each other's network address** when they connect directly.
- **On a home server, members can find your home's public address,** because the domain points to it.
- **There's been no independent security audit.** Don't rely on KaraChat where a leak could put someone in danger.

**If you're the host:** keep Linux updated, turn on disk encryption, and never share your admin link, `.env` file, backups or backup code.

More detail: [security rules](docs/security/invariants.md). To report a security problem, follow [SECURITY.md](SECURITY.md). Please don't open a public issue for it.

## Troubleshooting

| Problem | What to try |
|---|---|
| "The internet can't reach it" during setup | Check that the domain shows your public address, that ports 80 and 443 reach the server, and that no firewall blocks them. Then run the script again |
| It all looks right at home, but still nothing | Your provider may share one public address between customers (CGNAT). If your router's internet address starts with `10.`, `192.168.`, `172.16` to `172.31`, or `100.64` to `100.127`, ask for a public one, or use a rented server |
| It works on mobile data but not on your home Wi-Fi | Some routers can't reach their own public address from inside. Look for "NAT loopback" or "hairpin NAT" in the router |
| Port 80 or 443 is already in use | Another web server is running. Stop it, or use another machine |
| The test email fails | Check the server, port and password. Gmail needs an app password. Some hosting companies block outgoing mail, so ask them |
| Sign-up codes don't arrive | Check spam, then run `bash hosting/home/setup.sh email`. On AWS, check that SES has production access |
| The build stops or is "killed" | The server probably ran out of memory. Close other programs, add swap space, or use a bigger server |
| "Docker isn't running" | Run `sudo systemctl start docker`. On Alpine, run `sudo rc-service docker start` |
| The admin link doesn't work | It works once, for 24 hours. Print a new one with `bash hosting/home/setup.sh invite` |
| Calls don't connect on mobile data | Check that the call relay is on in the Admin page, and that ports 3478 and 49160 to 49199 reach the server |
| AWS: an error about unreserved concurrency | Raise the Lambda concurrency limit, as listed under [What you need](#what-you-need) |

Still stuck? Open an issue with your Linux version and the error message. Remove your domain, email address and any links first.

## Development

```bash
git config core.hooksPath .githooks   # once: scans for secrets before each commit
npm ci
npm run build:wasm      # the encryption module (needs Rust and wasm-pack)
npm run dev             # http://localhost:5173
npm test                # unit tests
npm run e2e             # browser tests
scripts/checks.sh       # everything, including the security scans
```

| Folder | What's in it |
|---|---|
| `frontend/` | The web app |
| `crates/kcore/` | The encryption, in Rust |
| `backend/` | The server's logic, the same wherever it's hosted |
| `hosting/home/` | The home server and its setup script |
| `hosting/aws/` | The one-click AWS template |
| `infra/` | The serverless AWS setup, in Terraform |
| `android/` | The Android apps. `android/general/` is one app for every server, not built yet |

Read [ARCHITECTURE.md](ARCHITECTURE.md) for how it fits together. Every security rule has a test, so a change that breaks one shouldn't be merged.

## License

[MIT](LICENSE)
