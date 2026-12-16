// Lint config for the custom OSD plugins in this directory.
//
// Why this exists at all: OSD's own eslint.config.js excludes third-party
// plugins (`files: ['**/*.{js,mjs,ts,tsx}', '!plugins/**/*']`), and its rules
// require @osd/eslint plugins that only resolve inside the OSD source tree. So
// plugin code here is linted by nothing unless we bring our own.
//
// Scope is deliberately this directory, not the Malcolm repo: these files are
// part of the plugin, which arrives via the gitignored drop-in dir. A stock
// Malcolm checkout has no plugins and needs none of this.
//
// Formatting lives in .prettierrc, copied verbatim from OSD 3.9.0's own, so
// our style matches the platform we compile against.
//
// Run with:
//   npx eslint --config eslint.config.js .
//   npx prettier --check .

/* eslint-disable @typescript-eslint/no-require-imports */
const tseslint = require('typescript-eslint');
const reactHooks = require('eslint-plugin-react-hooks');

module.exports = [
  {
    ignores: ['**/node_modules/**', '**/target/**', '**/dist/**'],
  },
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{ts,tsx}'],
    languageOptions: {
      parserOptions: {
        ecmaFeatures: { jsx: true },
      },
    },
    // Registered because the components carry `eslint-disable-line
    // react-hooks/exhaustive-deps` comments from when this plugin lived inside
    // the OSD source tree, which lints with this plugin. Without it every one
    // of those comments is itself an error ("Definition for rule ... was not
    // found"), so the rule has to be available even where it is suppressed.
    plugins: { 'react-hooks': reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // The OSD server and client contracts are reached through inline stubs
      // rather than importing the OSD source tree at compile time, so `any`
      // appears at those boundaries on purpose. Warn rather than error: worth
      // seeing, not worth blocking on.
      '@typescript-eslint/no-explicit-any': 'warn',
      // Underscore prefix means "deliberately unused" throughout this codebase
      // (unused route handler params, destructured-and-discarded fields).
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrors: 'none' },
      ],
      // Browser code ships to users; a stray console statement is noise in
      // their devtools. Errors surface through the UI instead.
      'no-console': 'error',
      eqeqeq: ['error', 'smart'],
      'no-var': 'error',
      'prefer-const': 'error',
    },
  },
];
