# jokalala-cli

Enterprise-oriented static security scanner (Rust binary via npm optional deps).

```bash
npx jokalala-cli@latest scan --help
npx jokalala-cli@latest scan src/ --no-llm --fail-on high
```

Docs: [Quickstart](https://github.com/jkalala/jokalala/blob/main/docs/cli/QUICKSTART.md)

Requires Node 18+. Set `JOKALALA_API_KEY` for cloud analyze, or let the CLI auto-start `@jokalala/analyzer-engine` / local service.
