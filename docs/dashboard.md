# Dashboard

A local web UI for watching what the gateway does to requests —
built into the binary, no extra process, no build step.

```
tidegate start                 # the banner prints the dashboard URL
tidegate dashboard             # prints the URL again, says if the gateway is running
tidegate dashboard --open      # ...and opens it in your browser
```

The dashboard is served **by the gateway itself**, on the same port,
at `/ui` — there is no second listener and no separate config.

## Loopback-only, by construction

`/ui` and `/api/*` answer only when the connection comes from
`127.0.0.1` and the `Host` header is a loopback spelling. Anything
else — LAN address, a DNS-rebinding hostname that resolves elsewhere —
gets 403. There is **no flag to open it up**: remote access is not a
config mistake waiting to happen, it is out of scope by design. Point a
browser at the machine that runs the gateway.

Other guards, same principle: POSTs must be `application/json`, no
CORS headers are ever emitted, responses are `no-store`, and the UI
needs no client key (it can only be reached from the same machine).
Stage content is JSON-escaped at the API layer and the frontend
renders it via `textContent` only — markup injection is structurally
impossible, not filtered.

## Four screens

- **Overview** — running state, capture mode, headline counters
  (requests inspected, values redacted, blocked, unanswered upstream),
  redactions by pattern, and the recent-activity strip. Polls every
  2 s.
- **Requests** — the ring of proxied requests with agent / provider /
  state filters, newest first, 2 s live polling. Click a request for
  the inspector. When the upstream *answered* with an error status
  (a 4xx/5xx — an answered call is still a completed one, so the
  state stays `ok` and `tidegate audit` records nothing), the row
  and the inspector show it as a red `upstream 500`-style chip
  beside the state, so upstream breakage is never hidden behind a
  wall of green.
- **Inspector** — the four stages of one request in pipeline order:
  Received → Forwarded → Model reply → Returned. `[TG:*]` tokens are
  highlighted in Forwarded; lines the gateway restored on the way back
  are marked in Returned. Each stage has copy/download; views cap at
  64 KiB per stage with the true byte count shown — never a silent
  loss.
- **Redaction Pad** — paste (or drop) text, get it redacted with a
  per-pattern summary. Runs on the gateway's live config; no LLM
  request is made, nothing leaves the machine, the input is not
  stored. Output is byte-identical to `tidegate text` on the same
  input — one shared code path since v0.9.0.

### Screenshots

Received and Returned stages render **masked by default** — the panes
show blurred content so screenshots of the inspector stay clean. The
Reveal button unmasks them; a screenshot of a revealed pane contains
the sensitive content again. The mask is a display layer: the data was
captured, it is simply not painted until you ask.

## Capture modes and retention

Capture is **off by default**. The dashboard always records metadata
(agent, provider, state, latency, redaction counts — the last 1000
requests); it never records message content unless you enable a
capture mode:

- **off** — metadata only. Payload stages are never stored.
- **session** *(one click on Overview, or `--capture session`)* —
  payload ring in memory: the last 300 requests, 64 KiB per stage,
  64 MiB total, oldest evicted. Nothing is written to disk; a restart
  wipes it.
- **persist** *(config only: `[dashboard] capture = persist`)* —
  session ring plus a `capture.db` in the data dir, TTL-purged
  (default 24 h), opt-in because it writes content to disk.

`capture.db` rotation is its own knob: `tidegate audit --rotate-capture
<file.json>` (with `--since`, default 24 h) exports that window's
captured requests to JSON and deletes them from `capture.db` —
`tidegate audit --rotate` never touches it. Rows already past
`persist_ttl_hours` are gone by the TTL before any rotation. Config
keys and defaults live in the `[dashboard]` section: `capture`,
`max_requests` (1000),
`payload_requests` (300), `max_stage_bytes` (64 KiB), and
`persist_ttl_hours` (24).

## Relation to metrics

`/stats` on the metrics listener (see [Metrics](metrics.md)) remains
the machine-readable scraping path. `/api/overview` is the dashboard's
own endpoint — same numbers, shaped for the UI, loopback-only.
