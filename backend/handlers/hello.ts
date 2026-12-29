import { HelloRes } from "../../shared/index.ts";
import { wrap } from "../lib/handler.ts";

export const handler = wrap("hello", async () => ({
  status: 200,
  body: HelloRes.parse({ ok: true, build: process.env.BUILD_ID ?? "dev" }),
}));
