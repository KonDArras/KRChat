import { readFileSync } from "node:fs";
import { execSync } from "node:child_process";
import { beforeEach, describe, expect, it, vi } from "vitest";

const send = vi.fn();
vi.mock("@aws-sdk/client-ssm", () => ({
  SSMClient: class {
    send = send;
  },
  GetParameterCommand: class {
    constructor(public input: unknown) {}
  },
}));
const { getOriginSecret, resetOriginSecretCache } = await import("./originSecret.ts");

beforeEach(() => {
  send.mockReset();
  resetOriginSecretCache();
  process.env.ORIGIN_SECRET_PARAM = "/karachat/origin-secret";
});

describe("getOriginSecret", () => {
  it("fetches with decryption, caches 5 min, refetches after", async () => {
    send.mockResolvedValue({ Parameter: { Value: "v1" } });
    expect(await getOriginSecret(() => 1000)).toBe("v1");
    expect(send.mock.calls[0]![0].input).toEqual({ Name: "/karachat/origin-secret", WithDecryption: true });
    await getOriginSecret(() => 1000 + 299_000);
    expect(send).toHaveBeenCalledTimes(1);
    send.mockResolvedValue({ Parameter: { Value: "v2" } });
    expect(await getOriginSecret(() => 1000 + 301_000)).toBe("v2");
    expect(send).toHaveBeenCalledTimes(2);
  });
  it("does not cache failures", async () => {
    send.mockRejectedValueOnce(new Error("boom")).mockResolvedValue({ Parameter: { Value: "v" } });
    await expect(getOriginSecret(() => 1)).rejects.toThrow();
    expect(await getOriginSecret(() => 2)).toBe("v");
    expect(send).toHaveBeenCalledTimes(2);
  });
  it("throws when ORIGIN_SECRET_PARAM is unset", async () => {
    delete process.env.ORIGIN_SECRET_PARAM;
    await expect(getOriginSecret()).rejects.toThrow();
    expect(send).not.toHaveBeenCalled();
  });
});

describe("build", () => {
  it("hello.mjs imports the SSM client but does not bundle it", () => {
    execSync("npm run build:backend", { stdio: "ignore" });
    const src = readFileSync("backend/dist/hello.mjs", "utf8");
    expect(src).toMatch(/import\(["']@aws-sdk\/client-ssm["']\)/);
    expect(src).not.toContain("class SSMClient");
  }, 60_000); // esbuild of every Lambda; slower under a full checks.sh run
});
