# Tidegate Dashboard — Design Spec

> Status: APPROVED — D1–D5 decided by Earl 2026-12-02 (§8). Not
> implemented. Base: main `787b2b0`
> (rb bare + GitHub in sync, verified 2026-12-01). Product direction approved
> by Earl, handed over by Dr Zoidberg. Author: Sid.

## 1. Product

A local web interface shipped inside the Tidegate binary and opened in the
user's normal browser. No Node, Python, Go, or any other runtime on the user
side — the UI is embedded in the binary the user already has. Identical
behavior on macOS, Windows, and Linux. One UI for all agents (Claude Code,
Codex, OpenCode, Hermes, …): the gateway is agent-agnostic, so the dashboard
shows agent as a label and a filter, never as a mode.

First release = **visibility + redaction pad only**. No rule editing, no
config editing, no gateway controls, no authenticated remote access.

## 2. What the code already gives us (validated at `787b2b0`)

| Piece | State | Implication for the dashboard |
|---|---|---|
| `/health` (proxy mux, `internal/proxy/server.go:160`) | JSON `{status, port}` | Gateway liveness, already there |
| `/stats` + `/metrics` (metrics listener, default `127.0.0.1:9116`) | Full counter set: requests by agent/provider, redactions by pattern, tiers, blocked, fail-closed, upstream errors, cache hits, vault gauges | Overview numbers need **no new instrumentation**; in-process counters reset on restart |
| Audit DB (`internal/audit/log.go`) | Metadata-only: timestamp, agent, provider, action, target, tier, redaction counts, approved, notes. Async writer, WAL, export/rotate | Durable history view works today. **No request ID, no latency, no status, no bodies** — the inspector needs more (see §7) |
| Upstream errors (`server.go:322`) | Counter only, **never audited** | "Unanswered upstream requests" needs a new record |
| `tidegate text` (`cmd/tidegate/text.go`) | `config.Load → route.New(nil,nil) → NewRedactor → route.ApplyShapeRedactionWith` + tabular policy; zero network, fresh redactor per run | The pad reuses this exact path — extract it once, share (§5.4) |
| Batch/SSE handling (`server.go:367/387`) | Batch: read-all → restore → write. SSE: per-response StreamRedactor, 4 KiB chunk loop, flush | Four clean capture points already exist as code seams |
| CI assets | linux/darwin × amd64/arm64, CGO off, pure Go | **No Windows binaries exist today** — see D3 |

## 3. Architecture

- **Serving**: UI + API served by the running gateway on the **proxy port**
  (`8842`) at `/ui` and `/api/*`, before the `/` catch-all. No new port, no
  dependency on the optional metrics listener. `/anthropic|/openai|/xai|/mistral`
  prefixes are untouched — `/ui` and `/api` cannot collide.
- **Local-only by construction**: `/ui` and `/api` answer **only to loopback
  remote addresses** (`net.ParseIP(r.RemoteAddr).IsLoopback()`); anything else
  gets 403. In gateway mode this structurally defers remote access without a
  new auth surface. No CORS headers are ever emitted; `/api` rejects any
  request whose `Content-Type` is not `application/json` (cross-site browser
  POSTs then fail preflight); `Host` must be `127.0.0.1:…`/`localhost:…`
  (DNS-rebinding guard). No client key is required for `/ui` — the local
  operator may not have one.
- **Assets**: `go:embed` of `internal/web/static/*` — hand-written HTML/CSS/
  vanilla JS, no framework, no build step for users or developers, zero
  external/CDN assets, no telemetry. The same bytes ship on every OS.
- **Opening it**: `tidegate dashboard` prints `http://127.0.0.1:8842/ui`;
  `--open` additionally execs the OS browser (`xdg-open` / `open` /
  `cmd /c start` — stdlib `os/exec`, no cgo). `tidegate start` prints the
  dashboard URL in its banner.
- **Live updates**: 2 s polling of `/api/requests?since=<lastId>` — same
  pattern as the proven `tidegate audit --tail`. SSE later if polling ever
  shows up in profiles.

## 4. API surface (all loopback-only, all JSON)

| Endpoint | Purpose | Shape |
|---|---|---|
| `GET /api/overview` | One call for the landing screen | stats counters (direct from `metrics.Registry`), audit `GetSummary` since 1 h/24 h, health, version, preset, tabular mode, Ollama availability, config loaded-at, capture mode, vault gauges |
| `GET /api/requests?since=&agent=&provider=&state=&limit=` | Request-level list | Ring of request records (§5.2) |
| `GET /api/requests/{id}` | Inspector | The four stages + metadata; `stages: null` + `capture: "off"` when payloads weren't captured |
| `GET /api/audit?since=&agent=&limit=` | Durable fallback | Existing `audit.Log.Query` passthrough |
| `POST /api/redact` | Redaction Pad | `{text}` → `{redacted, summary:[{name,count,label}]}`; body capped at 1 MiB (`http.MaxBytesReader`); input never persisted, never audited |
| `POST /api/capture` | Enable capture | `{mode:"session"\|"off"}` — the first-run "Enable" button; persisted mode requires config/flag |

## 5. Screens

### 5.1 Overview — "is it running, is it protecting anything?"

Status banner: gateway up, port, preset, version, Ollama available/local-only
routing active, **capture mode**. Counters, headline first: requests
inspected, values redacted (the leak-prevented number), blocks, upstream
errors, unanswered requests. Breakdown tables: by agent × provider, redactions
by pattern, tiers. Recent activity strip (last ~20 request records). Data with
capture off still shows every one of these — only stage *payloads* wait for
capture (§5.2).

### 5.2 Requests + Inspector

**Two layers, deliberately separate:**

1. **Request metadata records — always on.** A new in-process registry keeps
   the last 1 000 requests: id, timestamps (received, completed), agent,
   provider, model (top-level `model` field if present), state
   (`ok | blocked | upstream-error | fail-closed | rejected`), tiers, redaction
   summary, latency. This is the same privacy class as the existing audit log
   — no new exposure, restart clears it, audit DB remains the durable view.
2. **Stage payloads — opt-in capture.** The four bodies need storing the very
   content Tidegate protects, so capture is a mode, not a default (§7).

Inspector view for one request, four panes:

| Stage | Content | Capture point |
|---|---|---|
| 1 Received | what the agent sent | `handleProxy` body read |
| 2 Forwarded | what Tidegate sent upstream | `modifiedBody` before upstream `Do` |
| 3 Model reply | what the provider returned | batch: response body; SSE: tee of chunk stream, reassembled |
| 4 Returned | what the agent received after token restoration | batch: post-`ProcessResponse`; SSE: tee of restored chunks |

- Differences highlighted: token spans (`[TG:…]`) marked in Forwarded;
  restored spans marked in Returned; per-request classification chips
  ("3 emails, 1 API key → tokens", tier badges) in plain language.
- Filter the list by agent, provider, state.
- **Bounded display**: 64 KiB per stage, truncation marker with full byte
  count shown; stages over cap keep metadata, not bytes.
- **Safe rendering**: `textContent`-only rendering (no HTML/markup
  interpretation), monospace, no external links rendered clickable from
  payload content.
- **Masked by default in stages 1 and 4** (the ones containing restored
  originals): sensitive spans blurred until an explicit per-stage "reveal"
  press, so screenshots and screen-shares stay clean. Stages 2 and 3 are
  already tokenized upstream content — shown as-is.

### 5.3 Redaction Pad

Type, paste, or drop text. Result pane shows redacted output with changes
marked (client-side line diff), summary in plain language
("2 email addresses, 1 IPv4 → replaced with tokens"), copy button, download
button (`.txt` blob). Statement on screen: no LLM request was made, nothing
left the machine, input is not stored.

**Zero-drift guarantee**: handler and CLI call the same extracted function
(§6, Task 1) — `tidegate text "x"` and the pad produce byte-identical output
for the same input + config. Tokens from the pad are inert placeholders (same
as CLI: no vault attached), so the output is safe in any chatbot.

### 5.4 Pad config layer (see D5)

The pad runs on the gateway's **live loaded config** — it answers "what would
*this* Tidegate do with this text", which is the operator-relevant truth and
matches what the proxy actually enforces. The CLI keeps its per-invocation
reload. A visible "config loaded at" timestamp in the UI covers the drift
window after config edits until restart.

## 6. Privacy & retention model

| Data | Default | Modes |
|---|---|---|
| Request metadata records | on, in-memory (1 000) | — |
| Stage payloads (inspector) | **off** | `session` (in-memory ring: 300 requests, 64 KiB/stage, 64 MiB total budget, evict oldest) · `persist` (SQLite `capture.db`, dir 0700 file 0600, 24 h TTL, integrated with the existing `audit --rotate` tooling class) — config `[dashboard]` + `--capture` flag |
| Pad input/output | never stored server-side | browser tab only; download is the persistence path |
| Telemetry | none | none, ever |

First run: Overview shows "Capture off — turn on session-only inspection?"
with a single Enable button. Persisted mode requires an explicit config/flag
choice; the UI never writes config.

The vault precedent (`vault.db` stores originals, 0600, 24 h TTL) makes a
captured-payload store defensible, but capture stays opt-in: a redaction
gateway should not silently start hoarding the bodies it exists to protect.

## 7. Cross-platform

Embedded assets are byte-identical everywhere; the browser does all rendering.
Go cross-compile covers windows/amd64+arm64 with `CGO_ENABLED=0` (pure Go,
modernc sqlite). Two real gaps: **no Windows CI assets or smoke tests exist
today** (D3), and `~/.local/share` layout is nonstandard-but-functional on
Windows (defer `os.UserConfigDir` migration; note in docs).

## 8. Decisions for Earl — LANDED 2026-12-02

Earl answered via inline form; all five took the recommendation:

- **D1 — (a)** capture off by default, one-click session ring; persisted
  `capture.db` stays opt-in (config/flag), TTL 24 h (vault precedent).
- **D2 — (a)** served on the proxy port with the hard loopback RemoteAddr
  guard.
- **D3 — (a)** windows/amd64+arm64 added to the CI matrix this release.
- **D4 — (a)** upstream failures get a metadata audit row (forward/error)
  so `tidegate audit` and the dashboard agree on unanswered requests.
- **D5 — (a)** pad runs on the gateway's live loaded config; the CLI keeps
  per-invocation reload; drift shown as a config-loaded-at timestamp.

Options as originally offered (kept for the record):

- **D1 — capture default & persisted history (the big one).** Options:
  (a) off by default, one-click session ring *(recommended — privacy posture
  of the tool stays "stores metadata only" until the user says otherwise)*;
  (b) session-ring on by default (best first-run inspector experience, at the
  cost of bodies in RAM without an explicit choice);
  (c) persisted `capture.db` on by default *(not recommended)*.
  Also confirm: 24 h TTL for persisted capture (vault precedent) or 7 d?
- **D2 — serving location.** Proxy port + hard loopback guard *(recommended,
  works even with `--no-metrics`, one port to document)* vs metrics listener
  (already loopback bind, but dies with `--no-metrics` and exposes when
  `--metrics-addr 0.0.0.0`).
- **D3 — Windows scope.** "Identical behavior on Windows" is a new product
  promise; Tidegate has never shipped Windows binaries. (a) add
  windows/amd64+arm64 to the CI matrix in this release *(recommended — pure
  Go makes it cheap; dashboard is the first UI making the promise)*;
  (b) best-effort: document "builds on Windows", no assets.
- **D4 — upstream errors in the audit log.** Today upstream failures are a
  counter, never an audit entry, so `tidegate audit` and the dashboard would
  disagree about "unanswered requests". (a) record a metadata audit entry
  (action `forward`, tier `error`, notes=upstream error) *(recommended — the
  CLI sees the same truth as the UI)*; (b) errors live only in the new
  request registry.
- **D5 — pad config layer.** Live gateway config *(recommended, §5.4)* vs
  reload-per-call for strict CLI parity.

Minor, already decided unless vetoed: masked-by-default display in
Received/Returned stages; 2 s polling; 64 KiB stage cap; 300-request ring;
no key required on `/ui`.

## 9. Non-goals (v1, restated)

Rule editing, config editing, gateway start/stop controls, authenticated
remote access, multi-user, pad history server-side, WebSocket push, anything
that writes to disk without an explicit capture choice.
