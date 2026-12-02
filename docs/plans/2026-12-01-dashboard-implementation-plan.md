# Tidegate Dashboard — Implementation Plan

> Status: APPROVED — D1–D5 settled by Earl 2026-12-02 (spec §8; all five
> took the recommendation, scope unchanged). Executable as written.
> For the implementer: follow the repo's standing conventions (skill
> `tidegate-maintenance`): TDD, probe every claim, `go vet` + `gofmt -l .`
> empty + `go test ./... -race` green before every push, run the privacy
> meter (`internal/route/meter_test.go`) before believing any engine-adjacent
> change, never build on rotten-berry, features reach users only at tag time.
> Code is written per-task at execution time; this plan fixes files,
> signatures, schemas, tests and gates so nothing has to be guessed.

**Goal:** ship visibility + redaction pad as a `go:embed`ded web UI served
loopback-only by the running gateway, per the spec.

**Architecture:** no new services or runtimes — one mux extension on the
proxy port, one new capture package (metadata ring + opt-in payload stages),
one extracted shared text-redaction function, vanilla JS frontend.

**Sequencing note:** Tasks 1–3 are backend truth (no UI), 4–5 are serving,
6–7 are reachability and knobs, 8–9 are platform + release. Each task ends
green (vet/gofmt/-race) and committed. Estimated 9 focused sessions.

---

### Task 0 — Land the reviewed docs

**Files:** commit `docs/plans/2026-12-01-dashboard-spec.md` (with D1–D5
answers folded in) and this plan. Adjust task list if decisions move scope.
**Gate:** `git push origin main` from a clean tree, both remotes re-verified.

### Task 1 — Extract the shared text-redaction path (drift gate)

**Objective:** one function behind both `tidegate text` and the pad endpoint.

**Files:**
- Create `internal/textflow/textflow.go`:

```go
// RunTextRedaction is the single text-redaction path shared by the CLI and
// the dashboard pad. Mirrors cmd/tidegate/text.go exactly:
// config → route.New(cfg.RuleSet, nil, nil) → NewRedactor → Clear deferred
// → tabularOptions → route.ApplyShapeRedactionWith. No Ollama, no vault,
// no audit, no persistence.
func RunTextRedaction(cfg *config.AppConfig, content string) (result string, s redact.Summary, err error)
```

  `cmdText` becomes a thin caller (flags/IO stay in the CLI).
- Modify `cmd/tidegate/text.go` (body of `cmdText`), `cmd/tidegate/main.go`
  only if imports shift.

**Tests:** create `internal/textflow/textflow_test.go`:
- `TestParityWithCLIPath` — fixture corpus (prose, JSON, log lines, a 2-col
  markdown table, the meter's wrapper formats): `RunTextRedaction` output
  must be byte-identical to the old inline sequence, run side-by-side.
- `TestTabularPolicyHonored` — `[tabular] apply/shadow/off` change output
  exactly as the CLI does today.
- `TestNoNetworkSideEffects` — no audit rows, no vault writes (open counts
  before/after).
**Gate:** suite green; `tidegate text` output on a fixture unchanged
byte-level (`od -c` compare before/after refactor — the CLI is the
behavioral freeze).

### Task 2 — Request registry + capture store

**Objective:** request-level truth: always-on metadata ring, opt-in payload
stages.

**Files:**
- Create `internal/capture/`:
  - `record.go` — `RequestRecord{ID int64, ReceivedAt, CompletedAt time.Time,
    Agent, Provider, Model, State string, Tiers map[string]int,
    Redactions redact.Summary, LatencyMs int64, Stages *[4]StageData,
    Truncated [4]bool}`; `StageData{Body string, Bytes int}` (Bytes = true
    total, Body = capped view). States: `ok|blocked|upstream-error|fail-closed|rejected`.
  - `registry.go` — `Registry` struct: metadata ring (1 000) always on;
    payload ring (300 requests / 64 KiB per stage / 64 MiB budget, evict
    oldest) when mode = session; `SetMode(off|session)`; IDs monotonic
    (`atomic.Int64`); mutex-guarded; `List(since, agent, provider, state,
    limit)`, `Get(id)`.
  - `persist.go` (in scope — D1(a): persist stays opt-in config mode, off by
    default, 24 h TTL) — SQLite `capture.db`
    (0700 dir, 0600 file): table `requests` (columns = RequestRecord fields,
    stages as 4 TEXT columns) + `stages` truncation flags; TTL delete on
    open; `Rotate` mirroring `audit.Rotate` semantics.
- Create `internal/capture/registry_test.go`, `persist_test.go`:
  ring eviction under both caps; concurrent Record/List (`-race`); truncation
  correctness at exactly cap and cap+1; persist round-trip; TTL purge.
**Gate:** `-race` green; memory ceiling probe: fill 300×4×64 KiB, assert
steady-state ≤ budget + record overhead.

### Task 3 — Proxy wiring: IDs, capture points, error records

**Objective:** every proxied request produces exactly one RequestRecord with
stages captured at the four seams.

**Files:**
- Modify `internal/proxy/server.go`:
  - `Server` gains `Registry *capture.Registry` (nil-safe, like Metrics).
  - In `handleProxy`: mint ID after body read → record Received
    (`string(body)`, capped); after `ProcessRequestSession` → set
    Tiers/Redactions, record Forwarded (`string(modifiedBody)`); on
    fail-closed/unknown-prefix reject paths → complete record with
    state `fail-closed`/`rejected`, Forwarded stage = marker
    "never sent upstream".
  - `handleBatchResponse`: capture Model reply (`respBody`) and Returned
    (`processed`); complete record (state `ok`/`blocked` per `blocked` flag,
    latency).
  - `handleStreamingResponse`: tee each `chunk`/`processed` into the Model
    reply / Returned stage buffers before writing to the client (append
    with cap; keep counting bytes past cap); complete on stream end.
  - Upstream error path (`upstreamClient.Do` failure): complete record
    state `upstream-error`; **and, per D4, add** `s.AuditLog.Record(audit.Entry{Action:"forward", Tier:"error", Notes:"upstream error: …"})`.
  - `sseRedactor` completion path: cover `sr.Flush()` tail in Returned.
- Modify `internal/proxy/server_test.go`, `gateway_test.go`: new cases —
  four stages captured for a batch request (httptest upstream), SSE request
  reassembles full Model reply across chunked writes, upstream 500 →
  `upstream-error` record, fail-closed → `fail-closed`, unknown prefix →
  `rejected`, registry nil (no panic).
**Gate:** proxy suite `-race` green; probe: manual `tidegate start` with a
fake upstream, curl through, assert records via a debug dump (temporary) or
via the Task-4 API once it exists.

### Task 4 — `/ui` + `/api` serving (loopback-guarded)

**Files:**
- Create `internal/web/`:
  - `web.go` — `go:embed static/*`; `Mount(mux, deps)` registering
    `/ui` (asset handler, `Cache-Control: no-store`) and the API routes
    from spec §4; guard middleware: loopback `RemoteAddr` (parse host from
    `r.RemoteAddr`), `Host` allowlist (`127.0.0.1:…`, `localhost:…`,
    `[::1]:…`), `Content-Type: application/json` required on POSTs, zero
    CORS headers; non-loopback → 403, bad host → 403, wrong content-type →
    415.
  - `api.go` — handlers: `GET /api/overview` (metrics snapshot struct
    extended with audit summary + runtime info: version, preset, tabular
    mode, ollama available, config-loaded-at, capture mode, vault gauges),
    `GET /api/requests`, `GET /api/requests/{id}`, `GET /api/audit`
    (passthrough to `audit.Log.Query`), `POST /api/redact`
    (`http.MaxBytesReader` 1 MiB; calls `textflow.RunTextRedaction` with the
    gateway's loaded config; response adds plain-language `label` per summary
    key — static label map + prettify fallback), `POST /api/capture`
    (`{mode}` session/off only; persist requires restart + config).
- Modify `internal/proxy/server.go` `Start()`: `Mount(mux, …)` before the
  `/` catch-all.
- Modify `cmd/tidegate/main.go` `cmdStart`: build `capture.Registry` from
  `[dashboard]` config/`--capture`, wire `srv.Registry`, print dashboard
  URL line in the banner.
- Modify `internal/config/`: parse `[dashboard]` (`capture`, `max_requests`,
  `max_stage_bytes`, `persist_ttl_hours`) following the `[gateway]` v0.6.0
  parsing precedent; CLI flag `--capture off|session|persist`.
- Tests `internal/web/web_test.go` (httptest):
  - non-loopback RemoteAddr → 403 (use `httptest.NewRequest` with
    `RemoteAddr` set to a LAN IP); `Host: evil.example` → 403;
    `text/plain` POST → 415.
  - `/api/redact` parity: same fixture as Task 1 → byte-identical
    `redacted`; canary fixture (email+IP+key) fully tokenized in response.
  - overview/requests JSON shape contract tests.
  - XSS probe: `<script>` payload in stages renders via the API as escaped
    text (assert API returns `application/json` and frontend renders with
    `textContent` — DOM test lands in Task 5's browser check).
  - `go:embed` present in `gofmt`/vet; binary size delta sanity (<1 MiB of
    assets).
**Gate:** full suite `-race`; `curl` loop through a live instance:
`/ui` 200, `/api/overview` valid JSON, `/api/redact` on a canary → tokens.

### Task 5 — Frontend (vanilla, no build step)

**Files:** create `internal/web/static/` — `index.html`, `app.js`, `style.css`.
Single page, hash routes: `#/overview`, `#/requests`, `#/request/<id>`,
`#/pad`.

- Overview: status banner, headline counters, agent×provider table,
  redactions-by-pattern list, tiers, recent strip, capture-mode banner with
  Enable button (`POST /api/capture`), config loaded-at + version in footer.
- Requests: filter row (agent/provider/state selects populated from data),
  2 s poll `since=<lastId>`, rows → inspector.
- Inspector: four panes in fixed order (Received → Forwarded → Model reply →
  Returned), token spans and restored spans marked, plain-language chips,
  64 KiB truncation notice, stage 1/4 masked-by-default with per-stage
  reveal, all payload rendering via `textContent` (no `innerHTML` on payload
  data anywhere — enforce in review), copy/download per stage.
- Pad: textarea + drop target, POST `/api/redact`, result pane with
  client-side line diff, summary chips with labels, copy + download, "no
  LLM request was made" statement.
- No external URLs in any asset (grep gate), no fonts/CDN, system font stack.

**Tests:** Go side asserts embed + content-type + no-store; behavioral
check happens as a scripted browser probe in Task 9's release verification
(open `/ui`, exercise the four screens against a live gateway with a fake
upstream, screenshot for the wiki round entry).
**Gate:** manual pass on Firefox + Chromium; keyboard-only pass (Earl's
accessibility bar for CLI tools extends to anything shipped in-binary).

### Task 6 — `tidegate dashboard` subcommand

**Files:**
- Create `cmd/tidegate/dashboard.go`: prints `http://127.0.0.1:<port>/ui`
  (reads `[gateway]` port from config); `--open` execs `xdg-open` (Linux),
  `open` (Darwin), `cmd /c start` (Windows) via a tiny per-GOOS switch;
  `--no-open` default when not a TTY. Exit-code only on launch failure;
  the subcommand never starts a server — it points at the running one.
- Modify usage text in `cmd/tidegate/main.go`.
**Tests:** `cmd/tidegate/dashboard_test.go` — URL composition from config
(port overrides), GOOS switch table (unit-test the command selection
function, not the exec).
**Gate:** suite green; live: `tidegate dashboard` prints correct port;
`--open` launches a browser on Mint (Earl's real environment).

### Task 7 — Upstream-error audit + docs for behavior

Depends on D4. If approved: the audit record addition from Task 3 plus:
- **Files:** `docs/audit.md` (or extend `docs/metrics.md`) — document the
  `forward`/`error` action rows so `tidegate audit` consumers aren't
  surprised.
- **Tests:** assert one audit row per failed upstream call in
  `server_test.go` (count before/after).
**Gate:** `tidegate audit --since 1h` shows the error row on a live probe.

### Task 8 — Windows platform (depends on D3)

**Files:** `.github/workflows/ci.yml` matrix + release asset list +=
`windows/amd64`, `windows/arm64` (CGO_ENABLED=0 unchanged); `Makefile`
platform list; `scripts/install.sh` GOOS detection note (Windows users use
the asset directly; installer stays Unix-first this release, documented).
**Tests:** CI is the test; plus a one-time manual Windows smoke (VM or
Earl's machine) recorded in the wiki round entry: `tidegate start`,
`tidegate dashboard --open`, one proxied request, pad round-trip.
**Gate:** 6 assets on the tag; windows binary runs the full suite locally
via `go test` on a Windows runner is *not* required — unit suite is
platform-neutral, CI runs it on Linux.

### Task 9 — Docs, README, release

**Files:**
- Create `docs/dashboard.md`: serving model, loopback-only rationale,
  capture modes + retention, security notes (CSRF/host/DNS-rebinding
  guards), screenshots-allowed warning about the reveal button.
- `README.md`: dashboard section under commands; metrics.md cross-link
  (`/stats` remains the scraping path, `/api/overview` is the UI's).
- Wiki `project/tidegate`: round entry per house format before the verdict
  leaves my mouth (A2A lesson).
- Tag **v0.9.0** per the release workflow skill: commit → push bare → tag →
  mirror push (pinned SHA) → poll 4+ assets (6 if D3) → **behavioral
  verification on `releases/latest`**: fresh `HOME=`, `tidegate start`,
  banner shows dashboard URL, `/ui` loads, canary through the proxy shows
  tokenized Forwarded + masked Received with capture=session, pad output
  byte-matches `tidegate text` on the same fixture, upstream-down fake shows
  an `upstream-error` row.
**Gate:** release-binary probes green; wiki updated; Earl's real-machine
one-liner expected within a day — reproduce anything he reports against the
release binary first.

---

## Verification gates (every task, repo standing rules)

```bash
export GOTOOLCHAIN=auto   # workplace Go 1.22 vs go.mod 1.25
go vet ./... && gofmt -l .   # empty
go test ./... -race           # background + notify if >600 s
go test ./internal/route/ -run TestPrivacyMeter -v   # before/after engine-adjacent tasks
```

Additional standing probes for this arc:
- Loopback guard: request with LAN `RemoteAddr` must 403 — no exceptions, no
  config bypass (the guard is not a "remote access toggle").
- No CORS headers on any `/api` response (grep the handler, assert in test).
- Canary discipline: any synthetic scanner-shaped test fixture is assembled
  at runtime, never a literal in source (push-protection lesson).
- Payload-display cap: fixture exactly 64 KiB+1 shows marker + full byte
  count, not silent loss.
- Pad/CLI parity: byte-identical outputs (Task 1 gate stays a permanent
  regression test).

## Risks / open watch-items

- **SSE tee adds a copy per chunk** — measure p50/p95 proxy latency before
  and after on a 1 MB stream; the tee is append-only into a capped buffer,
  but the cost must be shown to be noise-level, else gate it behind
  capture≠off at runtime (skip the copy entirely when off — record only
  metadata).
- **`gofmt -l` on embedded JS/CSS** doesn't apply, but CI's lint parity
  does — keep JS hand-formatted and small (<1 500 lines total is the
  budget; if it grows past that, the no-build-step principle gets
  renegotiated at review, not silently).
- **capture.db rotation** reuses audit's Rotate semantics but is a separate
  file — `tidegate audit --rotate` must NOT touch it; separate flag
  `--rotate-capture`, documented, so operators don't assume one knob.
- Registry writes are on the hot path — Record is O(1) append under mutex;
  if the `-race` suite plus a load probe (1 000 concurrent requests) shows
  contention, move stage assembly off the handler goroutine (channel to a
  single writer, same pattern as `audit.Log`).
