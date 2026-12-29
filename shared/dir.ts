// Names and the account directory: `account/name` and `account/dir/people`. Plaintext profile data (I1 exception).
import { z } from "zod";
import { Handle, Id } from "./auth.ts";
import { DisplayName } from "./name.ts";

export * from "./name.ts";
const obj = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();

export const NameReq = obj({ name: DisplayName });
/** One query page (1 MB) holds about 8,000 entries, so the list is never paged. */
export const MAX_DIR = 1000;
export const DirEntry = obj({ acc: Id, handle: Handle, name: DisplayName });

export const dirSchemas = { NameReq, DirEntry };
