import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Ссылки консоли — через components/console/link: next/link напрямую
  // предзагружает каждую видимую ссылку и после router.refresh повторяет это.
  {
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/components/console/link.tsx"],
    rules: {
      "no-restricted-imports": ["error", { paths: [{ name: "next/link", importNames: ["default"], message: "Используйте @/components/console/link (предзагрузка по намерению)." }] }],
    },
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Тестовые хуки подмены server-only — CommonJS/ESM-загрузчики Node, не код приложения.
    "tests/_server-only-hook.cjs",
    "tests/_server-only-hook.mjs",
  ]),
]);

export default eslintConfig;
