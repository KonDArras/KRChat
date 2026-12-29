import { z } from "zod";

export const HelloRes = z.object({ ok: z.literal(true), build: z.string().max(64) }).strict();
