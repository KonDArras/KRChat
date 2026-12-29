import js from "@eslint/js";
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

// Security rules (docs/security/invariants.md). All of them are set up front,
// including for files that do not exist yet. Shipped code gets every rule; tests and e2e are exempt
// only from the crypto-global and innerHTML-read bans.

const HTML_SYNTAX = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: "dangerouslySetInnerHTML is banned (XSS = total compromise).",
  },
  {
    selector: "Property[key.name='dangerouslySetInnerHTML']",
    message: "dangerouslySetInnerHTML is banned (XSS = total compromise).",
  },
  {
    selector: "MemberExpression[property.name=/^(innerHTML|outerHTML|insertAdjacentHTML)$/]",
    message: "innerHTML, outerHTML and insertAdjacentHTML are banned. Build DOM nodes with textContent.",
  },
  {
    selector: "MemberExpression[object.name='document'][property.name=/^(write|writeln)$/]",
    message: "document.write is banned.",
  },
];

const TIMER_SYNTAX = [
  {
    selector:
      "CallExpression[callee.name=/^(setTimeout|setInterval)$/][arguments.0.type=/^(Literal|TemplateLiteral)$/]",
    message: "A string argument to setTimeout/setInterval is eval.",
  },
  {
    selector:
      "CallExpression[callee.property.name=/^(setTimeout|setInterval)$/][arguments.0.type=/^(Literal|TemplateLiteral)$/]",
    message: "A string argument to setTimeout/setInterval is eval.",
  },
];

const CRYPTO_SYNTAX = [
  {
    selector:
      "MemberExpression[property.name=/^(subtle|getRandomValues)$/]:matches([object.name='crypto'], [object.property.name='crypto'])",
    message: "crypto.subtle and crypto.getRandomValues are allowed only in frontend/src/kcore/worker.ts.",
  },
  {
    selector: "VariableDeclarator[init.name='crypto'], VariableDeclarator[init.property.name='crypto']",
    message: "Destructuring crypto is allowed only in frontend/src/kcore/worker.ts.",
  },
];

// JS crypto packages are banned everywhere: all crypto is OpenMLS/RustCrypto in WASM.
const CRYPTO_LIB_PATHS = [
  "crypto-js",
  "tweetnacl",
  "tweetnacl-util",
  "node-forge",
  "jose",
  "sjcl",
  "elliptic",
  "bcryptjs",
  "openpgp",
].map((name) => ({ name, message: "No JS crypto libraries (I2). Crypto lives in crates/kcore." }));

const CRYPTO_LIB_PATTERNS = [
  { group: ["libsodium*", "@noble/*", "noble*", "argon2*", "crypto-js/*", "openpgp/*", "node-forge/*"], message: "No JS crypto libraries (I2). Crypto lives in crates/kcore." },
];

const WASM_PATTERN = {
  group: ["**/kcore/wasm/**", "**/wasm/kcore*", "**/kcore.js", "**/kcore_bg*", "**/kcore_bg.wasm"],
  message: "The kcore WASM bindings may be imported only by frontend/src/kcore/worker.ts.",
};

const NODE_CRYPTO_PATHS = ["node:crypto", "crypto"].map((name) => ({
  name,
  message: "node:crypto is banned in frontend code.",
}));

const importRule = ({ wasm, nodeCrypto }) => [
  "error",
  {
    paths: [...CRYPTO_LIB_PATHS, ...(nodeCrypto ? NODE_CRYPTO_PATHS : [])],
    patterns: [...CRYPTO_LIB_PATTERNS, ...(wasm ? [WASM_PATTERN] : [])],
  },
];

const syntaxRule = (...lists) => ["error", ...lists.flat()];

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/node_modules/**",
      "frontend/src/kcore/wasm/**",
      "crates/**",
      "spike/**",
      "playwright-report/**",
      "test-results/**",
    ],
  },
  js.configs.recommended,
  {
    extends: [...tseslint.configs.recommended],
    files: ["**/*.{ts,tsx}"],
  },
  // Everything shipped or built: the global bans.
  {
    files: ["**/*.{ts,tsx,js,mjs}"],
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-restricted-syntax": syntaxRule(HTML_SYNTAX, TIMER_SYNTAX, CRYPTO_SYNTAX),
      "no-restricted-properties": [
        "error",
        { object: "document", property: "write", message: "document.write is banned." },
        { object: "document", property: "writeln", message: "document.write is banned." },
      ],
      "no-restricted-imports": importRule({ wasm: true, nodeCrypto: false }),
    },
  },
  // Frontend app code: browser, React rules, no node:crypto.
  {
    files: ["frontend/src/**/*.{ts,tsx}"],
    languageOptions: { globals: globals.browser },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "no-restricted-imports": importRule({ wasm: true, nodeCrypto: true }),
    },
  },
  // The one file allowed to import the WASM bindings and touch crypto globals.
  {
    files: ["frontend/src/kcore/worker.ts"],
    languageOptions: { globals: { ...globals.worker } },
    rules: {
      "no-restricted-syntax": syntaxRule(HTML_SYNTAX, TIMER_SYNTAX),
      "no-restricted-imports": importRule({ wasm: false, nodeCrypto: true }),
    },
  },
  // Backend and shared: Node, and no console (logging goes through backend/lib/log.ts).
  {
    files: ["backend/**/*.ts", "shared/**/*.ts", "hosting/**/*.ts"],
    languageOptions: { globals: globals.node },
  },
  {
    files: ["backend/**/*.ts", "hosting/**/*.ts"],
    rules: { "no-console": "error" },
  },
  // Build-time TS and JS config on Node.
  {
    files: ["*.ts", "*.js", "*.mjs", "frontend/*.ts", "scripts/**/*.{ts,mjs,js}"],
    languageOptions: { globals: globals.node },
  },
  // Service worker: classic script with serviceworker globals.
  {
    files: ["frontend/public/sw.js"],
    languageOptions: { sourceType: "script", globals: globals.serviceworker },
  },
  // Tests: exempt from the crypto-global and innerHTML-read bans only. The eval, timer, JSX
  // dangerouslySetInnerHTML, crypto-library and WASM-import bans still apply.
  {
    files: ["**/*.test.ts", "e2e/**/*.ts"],
    languageOptions: { globals: { ...globals.node, ...globals.browser } },
    rules: {
      "no-restricted-syntax": syntaxRule(
        HTML_SYNTAX.filter((r) => !r.selector.includes("innerHTML|outerHTML")),
        TIMER_SYNTAX,
      ),
      "no-console": "off",
    },
  },
);
