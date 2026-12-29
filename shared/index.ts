import type { ZodType } from "zod";
import { HelloRes } from "./hello.ts";
import { authSchemas } from "./auth.ts";
import { chatSchemas } from "./chat.ts";
import { arcSchemas } from "./arc.ts";
import { fileSchemas } from "./files.ts";
import { callSchemas } from "./calls.ts";
import { dirSchemas } from "./dir.ts";

export * from "./limits.ts";
export * from "./hello.ts";
export { findViolations } from "./schemaWalk.ts";

// Every schema in shared/. schemas.test.ts walks all of them (I6).
export const allSchemas: Record<string, ZodType> = { HelloRes, ...authSchemas, ...chatSchemas, ...arcSchemas, ...fileSchemas, ...callSchemas, ...dirSchemas };
