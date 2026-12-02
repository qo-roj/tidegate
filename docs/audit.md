# Audit Log

Every request through the gateway gets one row in a local SQLite log —
no message content, just who asked, for what, and how it was
classified. The log is the verifiable record that Tidegate did (or
refused to do) what it claims.

**Location:** `~/.local/share/tidegate/audit.db` (SQLite, WAL mode).
Writes are asynchronous — a row lands within about a second of the
request, not before the response returns.

## Reading it

```
tidegate audit                     # last 24h, newest first
tidegate audit --live              # tail -f style
tidegate audit --watch             # tail mode with full detail (redactions + notes)
tidegate audit --since 2h          # window filter
tidegate audit --agent claude      # one agent
tidegate audit --export > log.json # everything, for compliance
```

## Row shape

```
2026-12-02 13:35:46  claude-code  openai  read  /openai/v1/chat/completions  tier=redacted  ✗
```

- **timestamp** — when the request arrived
- **agent** — the `X-Tidegate-Agent` label, or a client-key identity
  when keys are configured (key identity wins; the header is spoofable,
  the key is not)
- **provider** — `anthropic`, `openai`, `xai`, `mistral`, `ollama` …
  or `(unknown)` for requests that never resolved to a provider
- **action** — what kind of event this row records (see below)
- **target** — the request path (or, for `read`, the classified target)
- **tier** — the classification outcome
- **✓/✗** — the approved flag. This is a manual-review hook: no
  production path sets it, so today every row prints ✗. Treat it as
  reserved.
- **redactions** (in `--watch` output) — JSON counts per pattern, e.g.
  `{"ips": 2, "emails": 1}`
- **notes** (in `--watch` output) — free text, used by `forward`/`error` rows

## Actions

### `read` — one per proxied request

The classification row. Its **tier** is the outcome:

| tier | meaning |
|---|---|
| `public` | nothing sensitive found; forwarded as-is |
| `redacted` | sensitive values replaced with `[TG:*]` tokens |
| `blocked` | content matched a block rule; refused |
| `local-only` | content restricted to local processing (e.g. logs under the `server` preset); only Ollama may see it |

### `reject` — request never left the machine

The path didn't match any known API prefix (`/anthropic`, `/openai`,
`/xai`, `/mistral`, …). Tidegate answered 502 and recorded the refusal:
tier `blocked`, provider `(unknown)`, notes
`rejected: unknown API path prefix`. A stream of these usually means a
client is pointed at the wrong base URL — or something is probing the
port.

### `forward` with tier `error` — upstream never answered *(new in v0.9.0)*

The request was redacted and forwarded, but the call to the provider
failed at the network layer: connection refused, timeout, DNS, TLS.
Exactly **one row per failed call** — no row when the provider answers
with an HTTP error status (that's an ordinary `read` + passed-through
status).

```
2026-12-02 13:41:02  claude-code  openai  forward  /openai/v1/chat/completions  tier=error  ✗
  notes: upstream error: dial tcp 64.x.x.x:443: connect: connection refused
```

Before v0.9.0 this event existed only as the `gateway_upstream_errors`
metrics counter; the audit row makes `tidegate audit`, `--live` and
`--export` agree with the metrics and with the dashboard, which shows
the same request with state `upstream-error`.

**Reading them:** `tier=error` means the provider never saw the
content — the request failed outbound. The content was still redacted
client-side, so nothing left the machine in the clear, but the agent
got no answer. A burst of `forward`/`error` rows is an upstream or
network outage, not a redaction event; investigate the provider URL
and connectivity, not your rules.

## What to alert on

- any `blocked` tier — an agent tried to send content you forbade
- `forward`/`error` spikes — upstream outage (see above)
- `reject` patterns — misconfigured clients or port probes
- `local-only` without Ollama available — those requests degrade to
  blocked; check `tidegate start`'s Ollama line
