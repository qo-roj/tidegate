# Decision-model gate (Jev gate)

Tidegate's pattern classifier catches secrets with a regex shape — IPs,
API keys, hostnames in log shapes. It cannot catch prose-borne secrets:
`my password is hunter2` has no shape. The decision-model gate closes that
gap with a **local** model that judges, per content block, whether the
block should be redacted before it leaves the machine.

The gate ships in tidegate v0.9.1+ and is **off by default**.

## How it works

For every block the pattern pipeline classifies as `public`, the gateway
asks one local decision-model question before forwarding:

> Should this text be redacted before being sent to an external AI service?

The model answers with a probability (`noul`). At or above the threshold,
the block is **escalated to the local-only tier** — it rides the existing
local-model summarization path, so the cloud never sees the original
content. The gate can only escalate, never downgrade, and it only touches
would-be-public blocks; every other tier is decided by the rules and
patterns as before.

Fail-open is a design constraint: a nil gate, a transport error, a
timeout, a malformed answer, or a missing model all leave the block
exactly as the pattern pipeline shaped it. A gate outage degrades to
pre-gate behavior, nothing more.

## Configuration

```toml
[gate]
enabled = true
url = "http://localhost:11434"   # local model server
model = "tev1:4b"                 # the decision model
threshold = 0.35                 # P(redact) at/above escalates
timeout_seconds = 30             # per-probe wall clock
local_budget_seconds = 60        # per-request budget for ALL local-LLM work
```

The gate speaks ollama's `/v1/systemone` endpoint (one probability token
per answer — probabilities, not prose). Any model that serves that
endpoint works; small decision-tuned models are the intended class.

## The per-request local budget

The gateway makes two kinds of local-model calls while processing a
request: gate probes on public blocks, and summarization of local-only
blocks. Both are per-block, and a large agent conversation can carry
hundreds of blocks — serially, per-call timeouts multiply into a
request-killing wall (a 190-block request once spent 71 minutes inside
the gateway before the upstream dial).

`local_budget_seconds` (default 60) bounds the aggregate:

- **Probes get at most half the budget; summarization gets the rest.**
- Calls run concurrently (4 probes, 2 summaries at a time).
- In-flight calls are killed at the deadline; queued calls never start.
- A probe that is starved by the budget fails open (block stays public).
  A summarization that is starved fails closed (the block is replaced by
  a marker — content that must not leave the machine still does not).
- Results are cached by content hash, so a client retrying the same
  request never re-pays model latency.
- Blocks larger than 16 KiB skip the probe entirely: at CPU inference
  speed the prefill dominates, the probe would only time out, and the
  skip is fail-open — the same outcome, without the wait.

## Value-level pass (pad and `tidegate text`)

The redaction pad and the `tidegate text` CLI run a second, deeper pass
that the proxy path deliberately does not: label-adjacent candidate
values (`the password is X`, `card number …`) are extracted and judged by
the decision model in one batched call; confirmed values are tokenized
with the same `[TG:…]` machinery as shape patterns. An advisory probe on
the tokenized result flags residual sensitivity the value pass could not
localize. This exists because a pad string can carry P(redact)=0.94 and
still show a cleartext password — the proxy escalates the block, but the
pad's job is to show exactly what leaves and what it was replaced with.
