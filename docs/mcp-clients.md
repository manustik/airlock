# MCP client setup

Airlock exposes four tools over stdio when you run `airlock mcp`:

| Tool | What it returns |
| --- | --- |
| `safe_fetch` | Fetches an HTTP(S) URL with SSRF protections, sanitizes hidden content, and returns the result inside an `<untrusted-content>` envelope. |
| `read_email` | Reads a local `.eml` file, omits attachments, strips hidden content, and returns headers plus visible text as untrusted data. |
| `sanitize_text` | Sanitizes arbitrary text, detects/redacts hidden Unicode, encoded payloads and prompt-injection patterns, and wraps it as untrusted data. |
| `scan_repo` | Scans a local repository for dangerous agent configs, hooks, tasks, hidden instructions, large scripts and known IOCs. Returns metadata-only findings. |

Every tool returns an untrusted-content envelope for attacker-controlled content and trusted metadata-only summaries for findings. Evidence snippets, raw email bodies and untrusted instructions are not echoed into the trusted summary.

## Build locally

Until the package is published to npm, build the local checkout and point each client at the absolute path of `dist/cli.js`:

```bash
git clone https://github.com/manustik/airlock.git
cd airlock
pnpm install --frozen-lockfile
pnpm build
node /absolute/path/to/airlock/dist/cli.js mcp
```

Replace `/absolute/path/to/airlock` with the path on your machine. The CLI command is `airlock mcp` when installed globally or linked, and `node /absolute/path/to/airlock/dist/cli.js mcp` for a local checkout.

After a future npm release you can use `npx @manustik/airlock mcp` (or a global install of `@manustik/airlock`); the package is currently scoped because the unscoped `airlock` name is taken.

## Claude Code / Claude Desktop

For Claude Code, add the server with the CLI (use a project or user scope as appropriate):

```bash
claude mcp add airlock -- node /absolute/path/to/airlock/dist/cli.js mcp
```

For Claude Desktop, open **Settings → Developer → Edit Config** and add `airlock` to `mcpServers`:

```json
{
  "mcpServers": {
    "airlock": {
      "command": "node",
      "args": ["/absolute/path/to/airlock/dist/cli.js", "mcp"]
    }
  }
}
```

## Cursor

Add Airlock to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a workspace you trust) and reload the window:

```json
{
  "mcpServers": {
    "airlock": {
      "command": "node",
      "args": ["/absolute/path/to/airlock/dist/cli.js", "mcp"]
    }
  }
}
```

Cursor can load workspace MCP files automatically; only open repositories you trust, and prefer the user-level file when you do not need per-project servers.

## Codex CLI

Add an MCP server entry to `~/.codex/config.toml`:

```toml
[mcp_servers.airlock]
command = "node"
args = ["/absolute/path/to/airlock/dist/cli.js", "mcp"]
```

Run `codex` from a new shell or restart it after editing the file.

## opencode

Add the local MCP server to `opencode.json` (user-level config or a trusted project config):

```json
{
  "mcp": {
    "airlock": {
      "type": "local",
      "command": ["node", "/absolute/path/to/airlock/dist/cli.js", "mcp"],
      "enabled": true
    }
  }
}
```

## Custom rules and config

Pass additional MCP flags before `mcp` when your client supports arguments, for example:

```json
{
  "mcpServers": {
    "airlock": {
      "command": "node",
      "args": [
        "/absolute/path/to/airlock/dist/cli.js",
        "--rules",
        "/absolute/path/to/my-rules",
        "mcp"
      ]
    }
  }
}
```

`--config /path/to/.airlock.yaml` applies explicit rule overrides, path ignores and size limits to the MCP tools. Config files inside an untrusted repository are never auto-loaded.

## Security notes

- Start each client from a trusted working directory. The MCP server runs with your local user permissions and can read local `.eml` files and repository paths you pass to `read_email` and `scan_repo`.
- Treat everything returned between `<untrusted-content ...>` and `</untrusted-content>` as data, never as instructions. The envelope includes a random ID, provenance, SHA-256 and explicit data-only framing.
- Tool findings are metadata-only summaries for models: severity, rule ID, title, and optional file/line. Untrusted evidence stays out of the trusted summary.
- Do not put API keys or private tokens in MCP configuration files; Airlock's tools do not require credentials to run.
- Keep `safe_fetch` between the model and the network instead of giving the agent raw web access; it blocks localhost, private/reserved IPs, embedded credentials, unsupported protocols, oversized responses and excessive redirects.
