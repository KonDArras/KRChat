// I12: the real presigned PUT (the other tests replace deps.presign). Its signature must cover the exact size and
// If-None-Match, last 60 s, and go to the one bucket host the CSP names.
import { describe, expect, it } from "vitest";
import { presignPut } from "../platform/aws.ts";

Object.assign(process.env, {
  AWS_REGION: "eu-central-1",
  BLOBS_BUCKET: "karachat-blobs-000000000000",
  AWS_ACCESS_KEY_ID: "AKIDEXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
});

describe("presignPut (I12)", () => {
  it("signs content-length, host and if-none-match for 60 s on the exact bucket host", async () => {
    const u = new URL(await presignPut("f/rROOM/20261218.48.abcdefghijklmnopqrstuv", 48));
    expect(u.origin).toBe("https://karachat-blobs-000000000000.s3.eu-central-1.amazonaws.com");
    expect(u.pathname).toBe("/f/rROOM/20261218.48.abcdefghijklmnopqrstuv");
    const q = u.searchParams;
    expect(q.get("X-Amz-Expires")).toBe("60");
    expect(q.get("X-Amz-SignedHeaders")?.split(";")).toEqual(expect.arrayContaining(["content-length", "host", "if-none-match"]));
    expect(q.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(q.get("X-Amz-Credential")).toMatch(/^AKIDEXAMPLE\/\d{8}\/eu-central-1\/s3\/aws4_request$/);
    expect(q.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("a different size or key is a different signature", async () => {
    const sig = async (k: string, n: number) => new URL(await presignPut(k, n)).searchParams.get("X-Amz-Signature");
    const k = "f/rROOM/20261218.48.abcdefghijklmnopqrstuv";
    const a = await sig(k, 48);
    expect(await sig(k, 49)).not.toBe(a);
    expect(await sig(k.replace("ROOM", "ROOX"), 48)).not.toBe(a);
  });
});
