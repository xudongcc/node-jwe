import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    tsconfigPaths: true,
  },
  test: {
    hookTimeout: 60_000,
    globals: true,
    root: "./",
    passWithNoTests: true,
    coverage: {
      include: ["src/**/*.ts"],
      exclude: ["**/*.spec.ts", "**/*.spec-d.ts", "test/**"],
      autoAttachSubprocess: true,
      reporter: ["text", "html", "json", "json-summary", "lcov"],
    },
    projects: [
      {
        test: {
          name: "unit",
          include: ["src/**/*.spec.ts", "test/unit/**/*.spec.ts"],
          testTimeout: 15_000,
        },
      },
      {
        test: {
          name: "integration",
          include: ["test/integration/**/*.spec.ts"],
          testTimeout: 30_000,
        },
      },
    ],
  },
});
