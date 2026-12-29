import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["{frontend,backend,shared,scripts,infra,hosting}/**/*.test.ts"],
    environment: "node",
  },
});
