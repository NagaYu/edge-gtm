import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Pure functions + Web-standards fetch handler run fine in the Node
    // environment; Node 18+ provides Request/Response/Headers/fetch/crypto.
    environment: "node",
    include: ["test/**/*.test.ts"],
    globals: false,
  },
});
