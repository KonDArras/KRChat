// RFC 8291 section 5 example: the exact body for the RFC's keys, salt and plaintext.
import { describe, expect, it } from "vitest";
import { encryptPush } from "./webpush.ts";

const b = (s: string) => Buffer.from(s, "base64url");
describe("encryptPush (RFC 8291)", () => {
  it("matches the RFC's example byte for byte", () => {
    const body = encryptPush(
      Buffer.from("When I grow up, I want to be a watermelon"),
      b("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
      b("BTBZMqHH6r4Tts7J_aSIgg"),
      { asPrivate: b("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), salt: b("DGv6ra1nlYgDCS1FRnbzlw") },
    );
    expect(body.toString("base64url")).toBe(
      "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
    );
  });
  it("refuses bad keys and uses a fresh key and salt each time", () => {
    const ua = b("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
    const auth = b("BTBZMqHH6r4Tts7J_aSIgg");
    expect(() => encryptPush(Buffer.from("x"), ua.subarray(1), auth)).toThrow();
    expect(() => encryptPush(Buffer.from("x"), ua, auth.subarray(1))).toThrow();
    const [x, y] = [encryptPush(Buffer.from("x"), ua, auth), encryptPush(Buffer.from("x"), ua, auth)];
    expect(x.subarray(0, 16).equals(y.subarray(0, 16))).toBe(false);
    expect(x.subarray(21, 86).equals(y.subarray(21, 86))).toBe(false);
  });
});
