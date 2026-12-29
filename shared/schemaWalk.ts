import { z, type ZodType } from "zod";

type Node = Record<string, unknown>;

// I6: report objects that are not strict, strings with no maxLength, arrays with no maxItems.
export function findViolations(schema: ZodType): string[] {
  const out: string[] = [];
  const walk = (n: unknown, path: string): void => {
    if (Array.isArray(n)) return n.forEach((v, i) => walk(v, `${path}/${i}`));
    if (typeof n !== "object" || n === null) return;
    const o = n as Node;
    if ((o.type === "object" || o.properties) && o.additionalProperties !== false)
      out.push(`${path}: object is not strict`);
    if (o.type === "string" && o.maxLength === undefined && o.enum === undefined && o.const === undefined)
      out.push(`${path}: string has no maxLength`);
    if (o.type === "array" && o.maxItems === undefined) out.push(`${path}: array has no maxItems`);
    for (const [k, v] of Object.entries(o)) walk(v, `${path}/${k}`);
  };
  walk(z.toJSONSchema(schema, { io: "input", unrepresentable: "any" }), "");
  return out;
}
