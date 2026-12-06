import { builtinModules } from "node:module";

import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import prettierConfig from "eslint-config-prettier";
import { createTypeScriptImportResolver } from "eslint-import-resolver-typescript";
import importX from "eslint-plugin-import-x";
import jsdoc from "eslint-plugin-jsdoc";
import simpleImportSort from "eslint-plugin-simple-import-sort";
import tsEslint from "typescript-eslint";

const typescriptFiles = ["**/*.{ts,mts,cts}"];

const typescriptTestFiles = [
  "**/test/**/*.{ts,mts,cts}",
  "**/*.{spec,spec-d,test,test-d}.{ts,mts,cts}",
];

const bareNodeBuiltinRestrictions = builtinModules
  .filter((mod) => !mod.startsWith("node:"))
  .map((mod) => ({
    name: mod,
    message: `Use 'node:${mod}' instead of bare '${mod}'.`,
  }));

export default defineConfig([
  globalIgnores(["dist/", "coverage/"]),

  js.configs.recommended,

  {
    files: typescriptFiles,
    extends: [
      ...tsEslint.configs.strictTypeChecked,
      ...tsEslint.configs.stylisticTypeChecked,
      jsdoc.configs["flat/recommended-typescript-error"],
    ],
  },

  prettierConfig,

  {
    plugins: {
      "import-x": importX,
      "simple-import-sort": simpleImportSort,
    },
    settings: {
      "import-x/resolver-next": [
        createTypeScriptImportResolver({
          alwaysTryTypes: true,
        }),
      ],
    },
    rules: {
      curly: ["error", "all"],
      "no-void": "off",
      "no-restricted-imports": [
        "error",
        {
          paths: bareNodeBuiltinRestrictions,
        },
      ],
      "import-x/no-cycle": "error",
      "import-x/no-duplicates": ["error", { "prefer-inline": false }],
      "import-x/no-self-import": "error",
      "import-x/no-extraneous-dependencies": [
        "error",
        {
          devDependencies: [
            "**/test/**",
            "**/*.{spec,spec-d,test,test-d}.{ts,mts,cts}",
            "*.config.{js,mjs,cjs,ts}",
          ],
          optionalDependencies: false,
          peerDependencies: false,
        },
      ],
      "simple-import-sort/imports": "error",
      "simple-import-sort/exports": "error",
    },
  },

  {
    files: typescriptFiles,
    languageOptions: {
      parserOptions: {
        projectService: true,
      },
    },
    rules: {
      "@typescript-eslint/consistent-type-exports": [
        "error",
        { fixMixedExportsWithInlineTypeSpecifier: false },
      ],
      "@typescript-eslint/consistent-type-imports": [
        "error",
        {
          prefer: "type-imports",
          fixStyle: "separate-type-imports",
        },
      ],
      "@typescript-eslint/no-unused-expressions": "off",
      "@typescript-eslint/no-empty-function": [
        "error",
        { allow: ["constructors"] },
      ],
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-extraneous-class": "off",
      "@typescript-eslint/no-misused-spread": "off",
      "@typescript-eslint/no-unnecessary-condition": "off",
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
      "@typescript-eslint/no-unsafe-call": "off",
      "@typescript-eslint/no-unsafe-class-instance-assignment": "off",
      "@typescript-eslint/no-unsafe-member-access": "off",
      "@typescript-eslint/no-unsafe-return": "off",
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_" },
      ],
      "@typescript-eslint/restrict-plus-operands": "error",
      "@typescript-eslint/restrict-template-expressions": [
        "error",
        {
          allowAny: false,
          allowArray: false,
          allowBoolean: false,
          allowNever: false,
          allowNullish: false,
          allowNumber: true,
          allowRegExp: false,
        },
      ],
      "@typescript-eslint/return-await": ["error", "always"],
    },
  },

  {
    files: typescriptTestFiles,
    rules: {
      "@typescript-eslint/require-await": "off",
      "@typescript-eslint/unbound-method": "off",
    },
  },
]);
