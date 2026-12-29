// The AWS platform: DynamoDB, S3, SSM, SES, API Gateway WebSocket and the unfurl Lambda. SDKs load lazily
// (the Lambda runtime ships them). Terraform for it is in infra/.
import { createHash, createHmac } from "node:crypto";
import type { ApiGatewayManagementApiClient } from "@aws-sdk/client-apigatewaymanagementapi";
import type { S3Client } from "@aws-sdk/client-s3";
import type { LambdaClient } from "@aws-sdk/client-lambda";
import { getParam } from "../lib/originSecret.ts";
import type { Blobs, Mail, Platform } from "../lib/platform.ts";
import type { Store } from "../lib/store.ts";

let store: Store | undefined;
let wsClient: ApiGatewayManagementApiClient | undefined;
let s3: S3Client | undefined;
let lambda: LambdaClient | undefined;

type Src = string | ArrayBuffer | ArrayBufferView;
const u8 = (d: Src) => (typeof d === "string" ? d : d instanceof ArrayBuffer ? new Uint8Array(d) : new Uint8Array(d.buffer, d.byteOffset, d.byteLength));
/** SigV4 needs a hash class (update/digest, HMAC when given a secret); node:crypto does the work. */
class Sha256 {
  private h;
  constructor(secret?: Src) {
    this.h = secret === undefined ? createHash("sha256") : createHmac("sha256", u8(secret));
  }
  update(d: Src) {
    this.h.update(u8(d));
  }
  async digest() {
    return new Uint8Array(this.h.digest());
  }
}

/**
 * A presigned S3 PUT in the blobs bucket (I12): valid 60 s (S3 checks the time when the upload starts), signed with the
 * Lambda role's credentials over `content-length` (S3 refuses any other size) and `if-none-match: *` (the URL can't
 * overwrite the object it made). Virtual-hosted regional host only: the one the CSP names.
 */
export async function presignPut(key: string, size: number): Promise<string> {
  const { SignatureV4 } = await import("@smithy/signature-v4");
  const region = process.env.AWS_REGION!;
  const host = `${process.env.BLOBS_BUCKET}.s3.${region}.amazonaws.com`;
  const signer = new SignatureV4({
    service: "s3",
    region,
    sha256: Sha256,
    uriEscapePath: false,
    credentials: { accessKeyId: process.env.AWS_ACCESS_KEY_ID!, secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY!, sessionToken: process.env.AWS_SESSION_TOKEN },
  });
  const path = "/" + key.split("/").map(encodeURIComponent).join("/");
  const headers = { host, "content-length": String(size), "if-none-match": "*", "x-amz-content-sha256": "UNSIGNED-PAYLOAD" };
  const r = await signer.presign({ method: "PUT", protocol: "https:", hostname: host, path, headers, query: {} }, { expiresIn: 60 });
  const q = Object.entries(r.query ?? {}).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  return `https://${host}${path}?${q.join("&")}`;
}

const s3Blobs: Blobs = {
  async put(key, body) {
    const { S3Client, PutObjectCommand } = await import("@aws-sdk/client-s3");
    await (s3 ??= new S3Client({})).send(new PutObjectCommand({ Bucket: process.env.BLOBS_BUCKET, Key: key, Body: body }));
  },
  async get(key) {
    const { S3Client, GetObjectCommand, NoSuchKey } = await import("@aws-sdk/client-s3");
    try {
      const r = await (s3 ??= new S3Client({})).send(new GetObjectCommand({ Bucket: process.env.BLOBS_BUCKET, Key: key }));
      return r.Body ? await r.Body.transformToByteArray() : undefined;
    } catch (e) {
      if (e instanceof NoSuchKey) return undefined;
      throw e;
    }
  },
  async range(key, start, len) {
    const { S3Client, GetObjectCommand, NoSuchKey } = await import("@aws-sdk/client-s3");
    try {
      const r = await (s3 ??= new S3Client({})).send(
        new GetObjectCommand({ Bucket: process.env.BLOBS_BUCKET, Key: key, Range: `bytes=${start}-${start + len - 1}` }),
      );
      return r.Body ? await r.Body.transformToByteArray() : undefined;
    } catch (e) {
      if (e instanceof NoSuchKey || (e as { name?: string }).name === "InvalidRange") return undefined;
      throw e;
    }
  },
  async list(prefix, max) {
    const { S3Client, ListObjectsV2Command } = await import("@aws-sdk/client-s3");
    const keys: string[] = [];
    let token: string | undefined;
    do {
      const r = await (s3 ??= new S3Client({})).send(new ListObjectsV2Command({ Bucket: process.env.BLOBS_BUCKET, Prefix: prefix, ContinuationToken: token }));
      for (const o of r.Contents ?? []) if (o.Key) keys.push(o.Key);
      token = r.IsTruncated ? r.NextContinuationToken : undefined;
    } while (token && keys.length < max);
    return keys.slice(0, max);
  },
  async del(keys) {
    const { S3Client, DeleteObjectsCommand } = await import("@aws-sdk/client-s3");
    for (let i = 0; i < keys.length; i += 1000)
      await (s3 ??= new S3Client({})).send(
        new DeleteObjectsCommand({ Bucket: process.env.BLOBS_BUCKET, Delete: { Objects: keys.slice(i, i + 1000).map((Key) => ({ Key })), Quiet: true } }),
      );
  },
};

export const awsPlatform: Platform = {
  async store(): Promise<Store> {
    if (!store) store = new (await import("../lib/dynamo.ts")).DynamoStore();
    return store;
  },
  param: (envName: string) => getParam(envName),
  blobs: s3Blobs,
  async sendEmail(m: Mail): Promise<void> {
    const { SESv2Client, SendEmailCommand } = await import("@aws-sdk/client-sesv2");
    await new SESv2Client({}).send(
      new SendEmailCommand({
        FromEmailAddress: process.env.MAIL_FROM,
        Destination: { ToAddresses: [m.to] },
        Content: { Simple: { Subject: { Data: m.subject }, Body: { Text: { Data: m.text }, Html: { Data: m.html } } } },
      }),
    );
  },
  /** Sends one frame to a WebSocket connection; false when it is gone (410). WS_MGMT_URL is the stage's https URL. */
  async wsPost(conn: string, data: string): Promise<boolean> {
    const { ApiGatewayManagementApiClient, PostToConnectionCommand, GoneException } = await import("@aws-sdk/client-apigatewaymanagementapi");
    wsClient ??= new ApiGatewayManagementApiClient({ endpoint: process.env.WS_MGMT_URL });
    try {
      await wsClient.send(new PostToConnectionCommand({ ConnectionId: conn, Data: new TextEncoder().encode(data) }));
      return true;
    } catch (e) {
      if (e instanceof GoneException) return false;
      throw e;
    }
  },
  /** Closes a WebSocket connection (failed auth). */
  async wsClose(conn: string): Promise<void> {
    const { ApiGatewayManagementApiClient, DeleteConnectionCommand } = await import("@aws-sdk/client-apigatewaymanagementapi");
    wsClient ??= new ApiGatewayManagementApiClient({ endpoint: process.env.WS_MGMT_URL });
    await wsClient.send(new DeleteConnectionCommand({ ConnectionId: conn })).catch(() => {});
  },
  presign: presignPut,
  /** Invokes the private unfurl Lambda (UNFURL_FN). Throws when it is busy; null when it failed. */
  async unfurl(url: string): Promise<unknown> {
    const { LambdaClient, InvokeCommand } = await import("@aws-sdk/client-lambda");
    const r = await (lambda ??= new LambdaClient({ maxAttempts: 1 })).send(
      new InvokeCommand({ FunctionName: process.env.UNFURL_FN, Payload: new TextEncoder().encode(JSON.stringify({ url })) }),
    );
    if (r.FunctionError || !r.Payload) return null;
    return JSON.parse(new TextDecoder().decode(r.Payload)) as unknown;
  },
};
