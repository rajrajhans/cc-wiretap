# cc-wiretap

MITM proxy that captures Claude Code's network traffic and renders the full system prompt, tool definitions, and messages into readable markdown.

## Usage

```bash
./run.sh -p "your prompt"
```

Output lands in `data/network_captures/<version>/`:
- `network.json` — raw request/response log
- `prompt.md` — readable system prompt, tools, messages, response

## Requirements

- Node.js
- `openssl` (for cert generation)
- `claude` CLI installed

## How it works

1. Starts a local MITM proxy on `:9999`
2. Runs `claude` with `HTTPS_PROXY` pointed at it
3. Intercepts TLS via per-host certs signed by a throwaway CA
4. Logs all requests/responses, decompresses gzip/br bodies
5. On shutdown, generates `prompt.md` from the `/v1/messages` call
