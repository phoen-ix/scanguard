import { defineConfig } from 'eslint/config';
import eslintConfigPrettier from 'eslint-config-prettier';
import tseslint from 'typescript-eslint';

// Type-aware linting with typescript-eslint's strict and stylistic presets. The rule that matters most in Playwright
// code is no-floating-promises: an un-awaited promise (a forgotten `await` before an expect or an action) lets the
// test run on before the step has happened, and passes by accident. Violations that existed when the presets were
// switched on are recorded in eslint-suppressions.json: they don't fail `npm run lint`, but any new one does.
// Rewritten code sheds its entries; drop them with `npx eslint . --prune-suppressions`. Never add entries by hand.
export default defineConfig(
  { ignores: ['test-results/', 'playwright-report/'] },
  {
    files: ['**/*.ts'],
    extends: [tseslint.configs.strictTypeChecked, tseslint.configs.stylisticTypeChecked],
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: {
      // `addInitScript((t) => sessionStorage.setItem(...))` stays on one line: hygiene_test.go finds planted page
      // state by reading the call and its body together.
      '@typescript-eslint/no-confusing-void-expression': ['error', { ignoreArrowShorthand: true }],
    },
  },
  eslintConfigPrettier,
);
