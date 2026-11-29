# Vendored tree-sitter WASM

Grammar binaries plus a VS Code–compatible `tree-sitter.js` / `tree-sitter.wasm`
runtime (from `@vscode/tree-sitter-wasm`, patched for Node/Jest `require`
initialization). Loaded via `utils/web-tree-sitter-runtime.cjs` so analyzers do
not depend on pnpm-symlinked `node_modules` paths (Vercel packaging).

`web-tree-sitter@0.20.x` alone cannot parse Ruby (external scanner / missing C
exports). Keep the npm package for TypeScript types only.
