# ZeroFlaw CLI

**Local-first, zero-code-retention SQL Injection security scanner for developers.**

ZeroFlaw analyzes your codebase locally using AST/Tree-sitter parsing—your source code never leaves your machine.

## Quick Start

Run directly via `npx` without adding dependencies or extra folders to your project:

```bash
# 1. Connect your local Git repository to your ZeroFlaw Dashboard
npx zeroflaw connect

# 2. Scan your entire project
npx zeroflaw scan

# 3. Scan a specific file or line range
npx zeroflaw scan --file src/controllers/UserController.java --lines 25-60

# 4. Export an executive Security Audit Report (PDF, HTML, or Markdown)
npx zeroflaw report --format pdf
```

## Key Features
- **100% Local Analysis:** Zero source code retention; only anonymized scan metadata syncs to your dashboard.
- **Multi-Language AST Detection:** Supports Java, JavaScript/TypeScript, Python, PHP, Go, and more.
- **Actionable Fixes:** Pinpoints exact line numbers with copy-pasteable parameterized query replacements.
- **CI/CD Ready:** Returns exit code `1` when vulnerabilities are detected and `0` when clean.

## Releases
Pre-compiled native binaries for Windows (`x64`), macOS (`arm64`/`x64`), and Linux (`x64`) are published automatically under the [Releases](../../releases) tab and fetched automatically by `npx zeroflaw`.
