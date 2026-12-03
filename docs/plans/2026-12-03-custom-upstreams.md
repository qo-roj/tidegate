# Custom Upstreams — spec + record

> Status: SHIPPED on main (`7837f6b`, 2026-12-03) and deployed on
> workplace. Earl's ruling on the four decision points timed out after
> 10 min; per fleet precedent (dashboard D1–D5: every recommendation
> taken) this proceeded on the recommendations below. **Zoidberg's and
> mr-krabs' client flips are deliberately NOT done** — they wait for
> his ruling. Formal dual-model review + tag/release also pending.

## Why

The dashboard on workplace showed only smoke-test rows: the fleet
agents' brains ride upstreams outside the hardcoded four
(opencode.ai for sid+mr-krabs via `opencode-go`, api.ollama.com for
dr-zoidberg via `ollama-cloud`). Routing agent traffic through the
gateway requires config-defined upstream routes.

## Decisions (recommendation taken; ruling timed out 2026-12-03)

- **D1 mechanism** — `[upstream:<name>] host = "…"` config sections
  merged at startup (vs hardcoding two providers). Generic: any
  OpenAI-compatible upstream, no code change per provider.
- **D2 identity** — per-agent prefix names (`opencode-sid`,
  `opencode-krabs`, `ollama-zoidberg`): the provider column tells Earl
  who is talking. Hermes cannot send arbitrary headers on built-in
  provider types, and `is_opencode_target` does not recognize a
  loopback proxy host, so `X-Tidegate-Agent` identity arrives via the
  provider entry's `extra_headers` instead.
- **D3 rollout** — sid first as canary (the "all three now" arm was
  recommended; since the ruling timed out, only the canary half was
  executed). Flip recipe for the other two is below.
- **D4 preset** — keep `server` on the workplace gateway (unchanged
  from the 2026-12-03 deployment).

## What shipped

`internal/config` — `[upstream:<name>]` sections parsed in
`applyGatewayBytes` (same layering as every other section: project
overrides user, empty values never override); `validateUpstreams` at
load: name charset `^[a-z0-9][a-z0-9-]{0,31}$`, reserved
`ui`/`api`/`health`, bare host[:port] only.

`internal/proxy` — `RegisterUpstreams(extra)`: two-phase
(check-all-then-apply-all) merge into `UpstreamRoutes`; a name
colliding with a built-in prefix refuses startup.

`cmd/tidegate` — register after config load, before the bind-refusal
check; banner lists active routes. Provider label in audit/dashboard/
metrics is the section name.

Gates: `gofmt -l` empty, `go vet` clean, `go test ./... -race` green
(includes the privacy meter).

## Verified client recipe (Hermes → opencode.ai, 2026-12-03)

```bash
hermes config set providers.opencode-go.base_url \
  http://127.0.0.1:8842/opencode-sid/zen/go/v1 --force
hermes config set providers.opencode-go.session_affinity_header \
  x-opencode-session --force
hermes config set providers.opencode-go.key_env OPENCODE_GO_API_KEY --force
hermes config set providers.opencode-go.extra_headers.X-Tidegate-Agent sid --force
```

Each knob answers a live 4xx: without `session_affinity_header` opencode.ai
answers 400 MissingSessionID (Hermes only sends `x-opencode-session`
natively when the target *looks* official — a loopback proxy host does
not); without `key_env` the credential resolves from the entry, not the
env → 401 Invalid credential. Fresh sessions pick the config up
immediately; a running gateway needs a restart. Rollback:
`hermes config set providers.opencode-go.base_url '' --force` and
restart.

Known noise: one `upstream 405` row (models-discovery probe, GET
`/models`) per session start — non-fatal, Hermes proceeds to the chat
call.

## Pending

1. Earl's ruling: flip dr-zoidberg (`providers.ollama-cloud.base_url →
   http://127.0.0.1:8842/ollama-zoidberg/v1` + equivalent
   session/key knobs as needed for api.ollama.com) and mr-krabs
   (`providers.opencode-go.base_url →
   http://127.0.0.1:8842/opencode-krabs/zen/go/v1`, same three extra
   knobs, key_env OPENCODE_GO_API_KEY).
2. Dual-model review of `7837f6b`, then tag v0.9.1 + release.
3. Optional: `X-Tidegate-Agent` for the other agents via
   `extra_headers` (same recipe as sid's).
