# AI Docs and MCP

This guide covers consuming `dinkydb` documentation from scripts and coding agents via `docs/ai/llms.txt`, the built-in offline `dinky docs --ai` browser, and the read-only stdio `dinky mcp` server.

## Minimal Working Setup

Run offline documentation lookups directly from the `dinky` binary:

```sh
dinky docs list --ai
dinky docs topic toml-config --ai
dinky docs search "auto_tune" --ai --top 10
```

Configure your IDE or agent client with the read-only stdio MCP server entry:

```json
{
  "mcpServers": {
    "dinkydb": {
      "command": "dinky",
      "args": ["mcp"]
    }
  }
}
```

## How It Works

The repository organizes reference docs in four synchronized layers:

| Layer | Location / Interface | Purpose |
| :--- | :--- | :--- |
| Layer 1 (Front Door and Wiki) | `README.md`, `COMPATIBILITY.md`, `docs/wiki/*.md` | Operator workflows, examples, and pitfalls |
| Layer 2 (Reference) | `docs/reference/*.md` | Uniform 8-section specs for SQL, TOML, storage, wire, CLI, and APIs |
| Layer 3 (AI Index) | `docs/ai/llms.txt`, `topics.tsv`, `items.tsv`, `reference/*.txt` | Deterministically generated machine-readable indexes |
| Layer 4 (Offline CLI and MCP) | `dinky docs [--ai\|--json]`, `dinky mcp` | Embedded zero-network lookups and read-only JSON-RPC 2.0 tooling |

`dinky docs` embeds `docs/ai/topics.tsv` and `docs/ai/items.tsv` at compile time and supports `list`, `topic` (alias `module`), `item` (alias `directive`), and `search` with `--kind`, `--ai`, `--json`, and `--top`. On lookup misses, it returns up to 3 Levenshtein (`<= 3`) suggestions.

`dinky mcp` runs a pure-Rust `#![forbid(unsafe_code)]` read-only stdio JSON-RPC 2.0 MCP server exposing 8 tools: `docs_list_topics`, `docs_get_topic`, `docs_get_item`, `docs_search`, `config_validate`, `config_autotune_plan`, `sql_parse`, and `sql_explain` (in-memory only, blocking `ATTACH`, `DETACH`, and `VACUUM INTO`).

Every operational, inspection, maintenance, and data-movement command in `dinky` (`init`, `inspect`, `check`, `vacuum`, `analyze`, `kms`, `wal`, `diff`, `top`, `bench`, `exec`, `explain`, `schema`, `recover`, `backup`, `dump`, `restore`, `export`, `config`, `ready`, `admin`, `kb`, `convert`, `docs`), all 11 [[Companion Wrappers|Companion-Wrappers]] (`dinkydump`, `dinkyrestore`, `dinkybackup`, `dinkyexport`, `dinkyadmin`, `dinkycheck`, `dinkytop`, `dinkybench`, `dinkydiff`, `dinkykb`, `dinkyd`), and `dinky-client` support `--ai` compact TSV output with `--top <N>`.

On streaming commands (`dinkydump`, `dinkyexport`), pass `-o <path>` (or `--dry-run` on `dinkydump`) together with `--ai` so the command writes raw data to disk and emits only the compact `@dinky` summary receipt and BLAKE3 digest to stdout.

## Common Pitfalls

Never combine `--ai` with `--json` on `dinky` commands; the CLI rejects the conflicting flags with exit code `1` and `!err dinky:` on stderr.

`dinky mcp` writes JSON-RPC 2.0 responses exclusively to `stdout` and diagnostics to `stderr`. Never pass host database paths to `sql_explain`; it operates strictly on ephemeral in-memory schemas and rejects `ATTACH DATABASE` and `VACUUM INTO`.

## See Also

- [[dinky CLI|dinky-CLI]]
- [[dinky-client|dinky-client]]
- [AI Documentation Index (`docs/ai/llms.txt`)](https://github.com/gtfostudios/dinkydb/blob/main/docs/ai/llms.txt)
- [Reference Documentation Index](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/README.md)
