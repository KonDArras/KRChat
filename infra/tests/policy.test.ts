// Offline policy checks over the Terraform source (invariants I4, I11, I22). No credentials needed.
// A small brace-matching parser reads the .tf files; each rule returns violations, and negative tests mutate
// the real source and expect the matching violation. Limits: no heredocs and no quotes inside ${...}.
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";

type Files = Record<string, string>;
interface Block {
  type: string;
  labels: string[];
  attrs: Record<string, string>;
  blocks: Block[];
  file: string;
}

const INFRA = new URL("..", import.meta.url);
const ACCOUNT = "000000000000";

// Blank out comments (keeping newlines) so they cannot hide or fake code.
function stripComments(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"') {
      const j = endOfString(s, i);
      out += s.slice(i, j);
      i = j - 1;
    } else if (c === "#" || (c === "/" && s[i + 1] === "/")) {
      while (i < s.length && s[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && s[i + 1] === "*") {
      const j = s.indexOf("*/", i + 2);
      const end = j < 0 ? s.length : j + 2;
      out += s.slice(i, end).replace(/[^\n]/g, " ");
      i = end - 1;
    } else out += c;
  }
  return out;
}

function endOfString(s: string, i: number): number {
  for (let j = i + 1; j < s.length; j++) {
    if (s[j] === "\\") j++;
    else if (s[j] === '"') return j + 1;
  }
  return s.length;
}

// Index just past the matching close of the bracket at s[i].
function endOfGroup(s: string, i: number): number {
  let depth = 0;
  for (let j = i; j < s.length; j++) {
    const c = s[j];
    if (c === '"') j = endOfString(s, j) - 1;
    else if (c === "{" || c === "[" || c === "(") depth++;
    else if (c === "}" || c === "]" || c === ")") {
      depth--;
      if (depth === 0) return j + 1;
    }
  }
  throw new Error("unbalanced brackets");
}

function parseLevel(s: string, file: string): { attrs: Record<string, string>; blocks: Block[] } {
  const attrs: Record<string, string> = {};
  const blocks: Block[] = [];
  let i = 0;
  const ws = () => {
    while (i < s.length && /\s/.test(s[i])) i++;
  };
  for (ws(); i < s.length; ws()) {
    const m = /^[A-Za-z_][\w-]*/.exec(s.slice(i));
    if (!m) throw new Error(`${file}: cannot parse near "${s.slice(i, i + 30)}"`);
    const name = m[0];
    i += name.length;
    ws();
    if (s[i] === "=") {
      i++;
      const start = i;
      while (i < s.length && s[i] !== "\n") {
        if (s[i] === '"') i = endOfString(s, i);
        else if ("{[(".includes(s[i])) i = endOfGroup(s, i);
        else i++;
      }
      attrs[name] = s.slice(start, i).trim();
    } else {
      const labels: string[] = [];
      while (s[i] === '"' || /[A-Za-z_]/.test(s[i] ?? "")) {
        if (s[i] === '"') {
          const j = endOfString(s, i);
          labels.push(s.slice(i + 1, j - 1));
          i = j;
        } else {
          const w = /^[\w-]+/.exec(s.slice(i))![0];
          labels.push(w);
          i += w.length;
        }
        ws();
      }
      if (s[i] !== "{") throw new Error(`${file}: expected { after ${name}`);
      const end = endOfGroup(s, i);
      const inner = parseLevel(s.slice(i + 1, end - 1), file);
      blocks.push({ type: name, labels, file, ...inner });
      i = end;
    }
  }
  return { attrs, blocks };
}

function parse(files: Files): Block[] {
  return Object.entries(files).flatMap(([file, src]) => parseLevel(stripComments(src), file).blocks);
}

const res = (bs: Block[], type: string) => bs.filter((b) => b.type === "resource" && b.labels[0] === type);
const sub = (b: Block, type: string) => b.blocks.filter((x) => x.type === type);
const isTrue = (v: string | undefined) => v === "true";
const unq = (v: string | undefined) => (v ?? "").replace(/^"|"$/g, "");

function checkAll(files: Files): string[] {
  const bs = parse(files);
  const v: string[] = [];

  // Providers: pinned account, customer tag.
  const providers = bs.filter((b) => b.type === "provider" && b.labels[0] === "aws");
  if (providers.length === 0) v.push("no aws provider");
  for (const p of providers) {
    if (!(p.attrs.allowed_account_ids ?? "").includes(`"${ACCOUNT}"`)) v.push(`provider ${p.file}: allowed_account_ids missing`);
    const tagText = sub(p, "default_tags")[0]?.attrs.tags ?? "";
    if (!/customer\s*=\s*"KaraChat"/.test(tagText)) v.push(`provider ${p.file}: default_tags customer = KaraChat missing`);
  }

  // DynamoDB: TTL on, no PITR, no replicas, prevent_destroy.
  const tables = res(bs, "aws_dynamodb_table");
  if (tables.length === 0) v.push("no dynamodb table");
  for (const t of tables) {
    const ttl = sub(t, "ttl")[0];
    if (!ttl || !isTrue(ttl.attrs.enabled) || unq(ttl.attrs.attribute_name) !== "expiresAt") v.push("dynamodb: ttl on expiresAt missing");
    if (sub(t, "point_in_time_recovery").some((p) => isTrue(p.attrs.enabled))) v.push("dynamodb: PITR enabled");
    if (sub(t, "replica").length) v.push("dynamodb: replica");
    if (!isTrue(sub(t, "lifecycle")[0]?.attrs.prevent_destroy)) v.push("dynamodb: prevent_destroy missing");
  }
  for (const b of bs.filter((x) => x.type === "resource" && /^aws_(backup_|dynamodb_table_replica|s3_bucket_replication|s3_bucket_logging|cloudfront_realtime_log|cloudfront_monitoring|sesv2_configuration_set|sesv2_email_identity_feedback|sns_)/.test(x.labels[0]))) {
    v.push(`forbidden resource ${b.labels[0]}`);
  }

  // Buckets: public-access block, TLS-only deny, no versioning; blobs: prevent_destroy and <= 30-day expiry.
  const policyDocs = new Map(bs.filter((b) => b.type === "data" && b.labels[0] === "aws_iam_policy_document").map((b) => [b.labels[1], b]));
  const docText = (name: string, seen = new Set<string>()): string => {
    const d = policyDocs.get(name);
    if (!d || seen.has(name)) return "";
    seen.add(name);
    const refs = [...JSON.stringify(d).matchAll(/data\.aws_iam_policy_document\.(\w+)/g)].map((m) => m[1]);
    return JSON.stringify(d) + refs.map((r) => docText(r, seen)).join("");
  };
  const buckets = res(bs, "aws_s3_bucket");
  if (buckets.length === 0) v.push("no buckets");
  for (const b of buckets) {
    const n = b.labels[1];
    const ref = new RegExp(`^aws_s3_bucket\\.${n}\\.`);
    const pab = res(bs, "aws_s3_bucket_public_access_block").find((p) => ref.test(p.attrs.bucket ?? ""));
    for (const k of ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]) {
      if (!isTrue(pab?.attrs[k])) v.push(`bucket ${n}: public access block ${k} not true`);
    }
    const pol = res(bs, "aws_s3_bucket_policy").find((p) => ref.test(p.attrs.bucket ?? ""));
    const refs = [...(pol?.attrs.policy ?? "").matchAll(/data\.aws_iam_policy_document\.(\w+)/g)].map((m) => m[1]);
    const text = refs.map((r) => docText(r)).join("");
    if (!(text.includes("aws:SecureTransport") && text.includes('\\"Deny\\"') && text.includes('\\"false\\"'))) v.push(`bucket ${n}: no TLS-only deny`);
    if (res(bs, "aws_s3_bucket_versioning").some((x) => ref.test(x.attrs.bucket ?? "") && JSON.stringify(x).includes("Enabled"))) v.push(`bucket ${n}: versioning enabled`);
    if (/blobs/.test(b.attrs.bucket ?? "")) {
      if (!isTrue(sub(b, "lifecycle")[0]?.attrs.prevent_destroy)) v.push(`bucket ${n}: prevent_destroy missing`);
      const lc = res(bs, "aws_s3_bucket_lifecycle_configuration").find((p) => ref.test(p.attrs.bucket ?? ""));
      const days = sub(lc ?? b, "rule").flatMap((r) => sub(r, "expiration")).map((e) => Number(e.attrs.days));
      if (days.length === 0 || days.some((d) => !(d > 0 && d <= 30))) v.push(`bucket ${n}: expiration days must be 1..30`);
      if (!sub(lc ?? b, "rule").some((r) => sub(r, "abort_incomplete_multipart_upload").length)) v.push(`bucket ${n}: abort_incomplete_multipart_upload missing`);
      // History bundles are written up to a day late, so arc/ expires two days early (I4).
      const arc = sub(lc ?? b, "rule").find((r) => sub(r, "filter").some((f) => unq(f.attrs.prefix ?? "") === "arc/"));
      const arcDays = arc ? sub(arc, "expiration").map((e) => Number(e.attrs.days)) : [];
      if (arcDays.length !== 1 || !(arcDays[0]! > 0 && arcDays[0]! <= 28)) v.push(`bucket ${n}: arc/ must expire within 28 days`);
      // Attachments: written on their own day, so 29 days (I43).
      const f = sub(lc ?? b, "rule").find((r) => sub(r, "filter").some((x) => unq(x.attrs.prefix ?? "") === "f/"));
      const fDays = f ? sub(f, "expiration").map((e) => Number(e.attrs.days)) : [];
      if (fDays.length !== 1 || !(fDays[0]! > 0 && fDays[0]! <= 29)) v.push(`bucket ${n}: f/ must expire within 29 days`);
    }
  }

  // CloudFront: no logging. Function URL auth NONE only with the origin-secret header.
  const dists = res(bs, "aws_cloudfront_distribution");
  for (const d of dists) if (sub(d, "logging_config").length) v.push("cloudfront: logging_config present");
  const hasSecret = (o: Block) => sub(o, "custom_header").some((h) => unq(h.attrs.name).toLowerCase() === "x-origin-secret");
  const secretHeader = dists.some((d) => sub(d, "origin").some(hasSecret));
  for (const d of dists) for (const o of sub(d, "origin")) if (unq(o.attrs.origin_id).startsWith("api") && !hasSecret(o)) v.push(`origin ${unq(o.attrs.origin_id)}: no x-origin-secret header`);
  for (const u of res(bs, "aws_lambda_function_url")) {
    if (unq(u.attrs.authorization_type) !== "AWS_IAM" && !secretHeader) v.push(`function url ${u.labels[1]}: auth ${u.attrs.authorization_type} without x-origin-secret on a CloudFront origin`);
  }

  // Lambda: reserved concurrency, log group retention 1..14, one log group per function.
  const groups = res(bs, "aws_cloudwatch_log_group");
  for (const g of groups) {
    const d = Number(g.attrs.retention_in_days);
    if (!(d >= 1 && d <= 14)) v.push(`log group ${g.labels[1]}: retention_in_days must be 1..14`);
  }
  for (const f of res(bs, "aws_lambda_function")) {
    const c = Number(f.attrs.reserved_concurrent_executions);
    if (!(c >= 1)) v.push(`lambda ${f.labels[1]}: reserved_concurrent_executions missing`);
    if (!groups.some((g) => unq(g.attrs.name).startsWith("/aws/lambda/") && unq(g.attrs.name).endsWith(unq(f.attrs.function_name)))) v.push(`lambda ${f.labels[1]}: no log group`);
  }

  // Each Lambda has its own role, the total reserved concurrency stays within KaraChat's 20 (I23).
  const fns = res(bs, "aws_lambda_function");
  const roles = fns.map((f) => f.attrs.role);
  if (new Set(roles).size !== roles.length) v.push("lambda: two functions share one role");
  const total = fns.reduce((n, f) => n + Number(f.attrs.reserved_concurrent_executions || 0), 0);
  if (total > 20) v.push(`lambda: reserved concurrency totals ${total}, more than 20`);

  // No service-wide grants for DynamoDB or SES, justified or not (I9).
  for (const [file, src] of Object.entries(files)) {
    for (const m of stripComments(src).matchAll(/"(dynamodb|ses):\*"/g)) v.push(`${file}: forbidden action ${m[0]}`);
  }


  // OAC: every statement that lets CloudFront read must be pinned to a distribution with AWS:SourceArn.
  const oac = [...policyDocs.values()].flatMap((d) => sub(d, "statement")).filter((st) => sub(st, "principals").some((pr) => (pr.attrs.identifiers ?? "").includes("cloudfront.amazonaws.com")));
  if (oac.length === 0) v.push("no CloudFront OAC statement");
  for (const st of oac) {
    const ok = sub(st, "condition").some((c) => unq(c.attrs.variable) === "AWS:SourceArn" && /aws_cloudfront_distribution\.\w+\.arn/.test(c.attrs.values ?? ""));
    if (!ok) v.push("OAC statement: no AWS:SourceArn condition on the distribution");
  }

  // Only auth hashes emails, phones and IPs: no other role may read the peppers (I11).
  for (const [name, d] of policyDocs) if (name !== "auth" && /aws_ssm_parameter\.(rl_)?pepper\b/.test(JSON.stringify(d))) v.push(`${name}: reads a pepper`);

  // WebSocket stage (I7): no access log, execution logging OFF, no data trace.
  for (const st of res(bs, "aws_apigatewayv2_stage")) {
    if (sub(st, "access_log_settings").length) v.push(`stage ${st.labels[1]}: access_log_settings`);
    const rs = sub(st, "default_route_settings")[0];
    if (unq(rs?.attrs.logging_level) !== "OFF" || unq(rs?.attrs.data_trace_enabled) !== "false") v.push(`stage ${st.labels[1]}: logging_level must be OFF and data_trace_enabled false`);
  }
  // ManageConnections only on this API's @connections (I11); only account reads the VAPID key.
  for (const [name, d] of policyDocs) {
    for (const st of sub(d, "statement"))
      if ((st.attrs.actions ?? "").includes("execute-api:") && (st.attrs.resources ?? "").replace(/\s/g, "") !== "[local.ws_connections_arn]") v.push(`${name}: execute-api not scoped to local.ws_connections_arn`);
    if (name !== "account" && /aws_ssm_parameter\.vapid\b/.test(JSON.stringify(d))) v.push(`${name}: reads the VAPID key`);
    if (name !== "account" && /aws_ssm_parameter\.turn\b/.test(JSON.stringify(d))) v.push(`${name}: reads the TURN token`);
  }
  // The TURN token is set by hand and never read back into Terraform state.
  const turn = res(bs, "aws_ssm_parameter").find((x) => x.labels[1] === "turn");
  if (!turn || !/^\[\s*value\s*\]$/.test(sub(turn, "lifecycle")[0]?.attrs.ignore_changes ?? "")) v.push("ssm turn: lifecycle ignore_changes = [value] missing");
  // Camera and microphone for this origin only; nothing else (I50).
  const pp = /header\s*=\s*"Permissions-Policy"\s*value\s*=\s*"([^"]*)"/.exec(files["frontend.tf"] ?? "")?.[1];
  if (pp !== "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()") v.push(`Permissions-Policy is not the call policy: ${pp}`);

  // SSM parameters are SecureString.
  for (const x of res(bs, "aws_ssm_parameter")) if (unq(x.attrs.type) !== "SecureString") v.push(`ssm ${x.labels[1]}: type must be SecureString`);

  // Every /api behaviour: no cookies, headers exactly the whitelist, one shared policy.
  const WHITELIST = ["content-type", "cloudfront-viewer-address", "x-kc-session"].sort().join(",");
  for (const d of dists) {
    const apis = sub(d, "ordered_cache_behavior").filter((b) => unq(b.attrs.path_pattern).startsWith("/api/"));
    if (apis.length === 0) v.push("no /api/* behaviour");
    for (const api of apis) {
      const name = /aws_cloudfront_origin_request_policy\.(\w+)\./.exec(api.attrs.origin_request_policy_id ?? "")?.[1];
      const orp = res(bs, "aws_cloudfront_origin_request_policy").find((r) => r.labels[1] === name);
      if (!orp) v.push(`${unq(api.attrs.path_pattern)} has no custom origin request policy`);
      else {
        const hc = sub(orp, "headers_config")[0];
        const items = [...(sub(hc, "headers")[0]?.attrs.items ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1].toLowerCase()).sort().join(",");
        if (unq(hc?.attrs.header_behavior) !== "whitelist" || items !== WHITELIST) v.push("/api origin request policy: header_behavior must be whitelist of exactly Content-Type, CloudFront-Viewer-Address, X-KC-Session");
        if (unq(sub(orp, "cookies_config")[0]?.attrs.cookie_behavior) !== "none") v.push("/api origin request policy: cookie_behavior must be none");
      }
    }
  }

  // Blobs CORS: the app origin only.
  const domain = unq(bs.find((b) => b.type === "variable" && b.labels[0] === "domain_name")?.attrs.default);
  for (const c of res(bs, "aws_s3_bucket_cors_configuration")) {
    for (const r of sub(c, "cors_rule")) {
      const o = (r.attrs.allowed_origins ?? "").replace("${var.domain_name}", domain).replace(/\s/g, "");
      if (o !== '["https://chat.example.org"]') v.push(`cors ${c.labels[1]}: allowed_origins must be exactly the app origin`);
    }
  }

  // The blobs bucket: Lambda roles reach objects under arc/ and f/ only, and list only arc/ (I11, I43).
  const api = files["api.tf"] ?? "";
  for (const m of api.matchAll(/aws_s3_bucket\.blobs\.arn\}?([^"\]\n]*)/g))
    if (m[1] !== "" && m[1] !== "/arc/*" && m[1] !== "/f/*") v.push(`api.tf: blobs access beyond arc/ and f/: ${m[1]}`);
  for (const st of api.split(/\n\s*statement \{/).slice(1))
    if (st.includes("/f/*") && !/actions\s*=\s*\["s3:PutObject", "s3:GetObject"\]/.test(st)) v.push("api.tf: f/ allows more than PutObject and GetObject");
  // Unfurl (I8): logs only, no Function URL, invoked by the account role alone and only that function.
  const unfurlDoc = policyDocs.get("unfurl");
  if (!unfurlDoc) v.push("no unfurl role policy");
  for (const st of unfurlDoc ? sub(unfurlDoc, "statement") : [])
    if (!/^\["logs:CreateLogStream", "logs:PutLogEvents"\]$/.test((st.attrs.actions ?? "").trim())) v.push("unfurl: role has permissions beyond logs");
  if (res(bs, "aws_lambda_function_url").some((u) => /aws_lambda_function\.unfurl\b/.test(u.attrs.function_name ?? ""))) v.push("unfurl: has a Function URL");
  if (unq(res(bs, "aws_lambda_function").find((f) => f.labels[1] === "unfurl")?.attrs.reserved_concurrent_executions) !== "1") v.push("unfurl: reserved concurrency must be 1");
  for (const [name, d] of policyDocs)
    for (const st of sub(d, "statement"))
      if ((st.attrs.actions ?? "").includes("lambda:") && (name !== "account" || (st.attrs.resources ?? "").replace(/\s/g, "") !== "[aws_lambda_function.unfurl.arn]"))
        v.push(`${name}: lambda actions beyond invoking unfurl from account`);
  for (const st of api.split(/\n\s*statement \{/).slice(1))
    if (st.includes("s3:ListBucket") && !/variable\s*=\s*"s3:prefix"\s*\n\s*values\s*=\s*\["arc\/\*"\]/.test(st)) v.push("api.tf: s3:ListBucket without the arc/ prefix condition");

  // IAM wildcards need a "# justified:" comment on the same line or the line above.
  for (const [file, src] of Object.entries(files)) {
    const lines = src.split("\n");
    lines.forEach((line, i) => {
      const code = line.replace(/\s#.*$/, "");
      if (!/"(\*|[\w-]+:\*)"/.test(code) || /^\s*#/.test(line)) return;
      if (!/#\s*justified:/.test(line) && !/^\s*#\s*justified:/.test(lines[i - 1] ?? "")) v.push(`${file}:${i + 1}: wildcard without "# justified:"`);
    });
  }
  return v;
}

function load(): Files {
  const files: Files = {};
  for (const dir of ["", "shared/"]) {
    for (const f of readdirSync(new URL(dir, INFRA)).filter((n) => n.endsWith(".tf"))) {
      files[`${dir}${f}`] = readFileSync(new URL(`${dir}${f}`, INFRA), "utf8");
    }
  }
  return files;
}

const real = load();

// Replace `from` with `to` in one file; fails the test if the fixture no longer contains it.
function mutate(file: string, from: string | RegExp, to: string): Files {
  const src = real[file];
  const next = src.replace(from, to);
  if (next === src) throw new Error(`mutation did not change ${file}: ${String(from)}`);
  return { ...real, [file]: next };
}

describe("infra policy", () => {
  it("the real source passes every rule", () => {
    expect(checkAll(real)).toEqual([]);
  });

  const cases: [string, Files, string][] = [
    ["wrong account id", mutate("main.tf", /allowed_account_ids = \["000000000000"\]/, 'allowed_account_ids = ["111111111111"]'), "allowed_account_ids"],
    ["missing customer tag", mutate("shared/main.tf", 'customer = "KaraChat"', 'owner = "KaraChat"'), "customer = KaraChat"],
    ["TTL off", mutate("data.tf", "enabled        = true", "enabled        = false"), "ttl"],
    ["PITR on", mutate("data.tf", /point_in_time_recovery \{\s*enabled = false/, "point_in_time_recovery {\n enabled = true"), "PITR"],
    ["table prevent_destroy off", mutate("data.tf", /prevent_destroy = true/, "prevent_destroy = false"), "dynamodb: prevent_destroy"],
    ["blobs prevent_destroy off", mutate("data.tf", /(aws_s3_bucket" "blobs" \{[^}]*?lifecycle \{\s*)prevent_destroy = true/, "$1prevent_destroy = false"), "prevent_destroy"],
    ["public access block off", mutate("frontend.tf", "restrict_public_buckets = true", "restrict_public_buckets = false"), "restrict_public_buckets"],
    ["TLS-only deny dropped", mutate("data.tf", "aws:SecureTransport", "aws:Other"), "no TLS-only deny"],
    ["blob expiry 31 days", mutate("data.tf", "days = 30", "days = 31"), "expiration days"],
    ["arc/ expiry 29 days", mutate("data.tf", "days = 28", "days = 29"), "arc/ must expire"],
    ["arc/ rule dropped", mutate("data.tf", 'prefix = "arc/"', 'prefix = "other/"'), "arc/ must expire"],
    ["blobs objects beyond arc/", mutate("api.tf", '"${aws_s3_bucket.blobs.arn}/arc/*"', '"${aws_s3_bucket.blobs.arn}/*"'), "blobs access beyond arc/"],
    ["f/ expiry 30 days", mutate("data.tf", "days = 29", "days = 30"), "f/ must expire"],
    ["f/ rule dropped", mutate("data.tf", 'prefix = "f/"', 'prefix = "g/"'), "f/ must expire"],
    ["f/ gets delete", mutate("api.tf", '["s3:PutObject", "s3:GetObject"]', '["s3:PutObject", "s3:GetObject", "s3:DeleteObject"]'), "f/ allows more"],
    ["unfurl reads a parameter", mutate("unfurl.tf", '"${aws_cloudwatch_log_group.unfurl.arn}:*"]\n  }', '"${aws_cloudwatch_log_group.unfurl.arn}:*"]\n  }\n\n  statement {\n    actions   = ["ssm:GetParameter"]\n    resources = [aws_ssm_parameter.session_key.arn]\n  }'), "beyond logs"],
    ["unfurl gets a Function URL", mutate("unfurl.tf", "  depends_on = [aws_cloudwatch_log_group.unfurl, aws_iam_role_policy.unfurl]\n}", '  depends_on = [aws_cloudwatch_log_group.unfurl, aws_iam_role_policy.unfurl]\n}\nresource "aws_lambda_function_url" "unfurl" {\n  function_name      = aws_lambda_function.unfurl.function_name\n  authorization_type = "AWS_IAM"\n}'), "has a Function URL"],
    ["unfurl concurrency 2", mutate("unfurl.tf", "reserved_concurrent_executions = 1", "reserved_concurrent_executions = 2"), "concurrency must be 1"],
    ["account invokes any Lambda", mutate("api.tf", "resources = [aws_lambda_function.unfurl.arn]", 'resources = ["*"] # justified: test'), "lambda actions beyond"],
    ["ListBucket without prefix", mutate("api.tf", 'variable = "s3:prefix"', 'variable = "s3:delimiter"'), "without the arc/ prefix"],
    ["CloudFront logging", mutate("frontend.tf", "  restrictions {", "  logging_config {\n bucket = \"x\"\n }\n  restrictions {"), "logging_config"],
    ["Function URL without origin secret", mutate("frontend.tf", 'name  = "x-origin-secret"', 'name  = "x-other"'), "x-origin-secret"],
    ["log retention 30", mutate("api.tf", "retention_in_days = 14", "retention_in_days = 30"), "retention_in_days"],
    ["log retention never expires", mutate("api.tf", "retention_in_days = 14", "retention_in_days = 0"), "retention_in_days"],
    ["no reserved concurrency", mutate("api.tf", /reserved_concurrent_executions = 1/, ""), "reserved_concurrent_executions"],
    ["IAM wildcard unjustified", mutate("api.tf", 'resources = [aws_ssm_parameter.origin_secret.arn]', 'resources = ["*"]'), 'wildcard'],
  ];
  const more: [string, Files, string][] = [
    ["OAC without SourceArn", mutate("frontend.tf", 'variable = "AWS:SourceArn"', 'variable = "AWS:Other"'), "AWS:SourceArn"],
    ["SSM parameter not SecureString", mutate("ssm.tf", 'type  = "SecureString"', 'type  = "String"'), "SecureString"],
    ["API forwards all viewer headers", mutate("frontend.tf", 'header_behavior = "whitelist"', 'header_behavior = "allViewer"'), "header_behavior"],
    ["API forwards an extra header", mutate("frontend.tf", '"X-KC-Session"]', '"X-KC-Session", "Authorization"]'), "header_behavior"],
    ["API drops a whitelisted header", mutate("frontend.tf", '"CloudFront-Viewer-Address", ', ""), "header_behavior"],
    ["an api origin without the secret", mutate("frontend.tf", /(origin_id {3}= "api-admin"[\s\S]*?)name {2}= "x-origin-secret"/, '$1name  = "x-other"'), "api-admin: no x-origin-secret"],
    ["concurrency over 20", mutate("api.tf", "reserved_concurrent_executions = 3", "reserved_concurrent_executions = 30"), "more than 20"],
    ["two Lambdas share a role", mutate("api.tf", "role          = aws_iam_role.admin.arn", "role          = aws_iam_role.account.arn"), "share one role"],
    ["dynamodb:* even if justified", mutate("api.tf", "actions   = local.table_actions", 'actions   = ["dynamodb:*"] # justified: test'), "forbidden action"],
    ["ses:* even if justified", mutate("api.tf", 'actions   = ["ses:SendEmail"]', 'actions   = ["ses:*"] # justified: test'), "forbidden action"],
    ["SES event destination", mutate("email.tf", 'resource "aws_route53_record" "dmarc"', 'resource "aws_sesv2_configuration_set_event_destination" "x" {\n}\nresource "aws_route53_record" "dmarc"'), "forbidden resource"],
    ["pepper parameter not SecureString", mutate("ssm.tf", /(name {2}= "\/karachat\/pepper"\s*type {2}= )"SecureString"/, '$1"String"'), "SecureString"],
    ["account role reads the pepper", mutate("api.tf", /(aws_iam_policy_document" "account"[\s\S]*?aws_ssm_parameter\.session_key\.arn,)/, "$1\n      aws_ssm_parameter.pepper.arn,"), "account: reads a pepper"],
    ["API forwards cookies", mutate("frontend.tf", 'cookie_behavior = "none"', 'cookie_behavior = "all"'), "cookie_behavior"],
    ["CORS extra origin", mutate("data.tf", 'allowed_origins = ["https://${var.domain_name}"]', 'allowed_origins = ["https://${var.domain_name}", "https://evil.example"]'), "allowed_origins"],
    ["CORS wildcard origin", mutate("data.tf", 'allowed_origins = ["https://${var.domain_name}"]', 'allowed_origins = ["*"] # justified: test'), "allowed_origins"],
    ["ws stage logging", mutate("ws.tf", 'logging_level          = "OFF"', 'logging_level          = "INFO"'), "logging_level must be OFF"],
    ["ws ManageConnections widened", mutate("ws.tf", /(actions {3}= \["execute-api:ManageConnections"\]\s*resources = )\[local.ws_connections_arn\]/, '$1["*"] # justified: test'), "execute-api not scoped"],
    ["auth role reads the TURN token", mutate("api.tf", /(aws_iam_policy_document" "auth"[\s\S]*?aws_ssm_parameter\.session_key\.arn,)/, "$1\n      aws_ssm_parameter.turn.arn,"), "auth: reads the TURN token"],
    ["TURN token read back into state", mutate("ws.tf", "ignore_changes = [value]", "ignore_changes = []"), "ignore_changes"],
    ["camera for any origin", mutate("frontend.tf", "camera=(self)", "camera=*"), "Permissions-Policy"],
    ["ws role reads the VAPID key", mutate("ws.tf", "resources = [aws_ssm_parameter.session_key.arn]", "resources = [aws_ssm_parameter.session_key.arn, aws_ssm_parameter.vapid.arn]"), "ws: reads the VAPID key"],
  ];
  it.each([...cases, ...more])("fails on: %s", (_label, files, expected) => {
    expect(checkAll(files).join("\n")).toContain(expected);
  });

  it("accepts a justified wildcard", () => {
    const files = mutate("api.tf", "resources = [aws_ssm_parameter.origin_secret.arn]", 'resources = ["*"] # justified: test');
    expect(checkAll(files)).toEqual([]);
  });
});
