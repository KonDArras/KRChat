// Step 9 wire contract: ICE servers for calls and P2P files. Call signaling itself travels inside MLS
// application messages through chat/send, so the server never sees an SDP, a fingerprint or a candidate.
import { z } from "zod";

const obj = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();

export const TurnReq = obj({});
/** stun:, turn: or turns: on a host name, optional port, optional transport: nothing a page could abuse. */
export const IceUrl = z.string().max(200).regex(/^(stun|turns?):[a-z0-9.-]+(:\d{1,5})?(\?transport=(udp|tcp))?$/);
export const IceServer = obj({ urls: z.array(IceUrl).min(1).max(8), username: z.string().max(256).optional(), credential: z.string().max(256).optional() });
export const TurnRes = obj({ ice: z.array(IceServer).min(1).max(4) });

export const callSchemas = { TurnReq, TurnRes };
