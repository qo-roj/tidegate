/* Tidegate dashboard — vanilla JS, no build step, no external assets.
 *
 * RENDERING RULE (spec §5.2): payload, stage and audit content is only
 * ever assigned via textContent. The builder below refuses an "html"
 * attribute, so markup injection is structurally impossible; token
 * highlighting builds <mark> nodes programmatically instead.
 */
(function () {
"use strict";

// ---------- tiny DOM builder (textContent-only) ----------
function el(tag, attrs) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const key of Object.keys(attrs)) {
      const val = attrs[key];
      if (key === "class") node.className = val;
      else if (key === "text") node.textContent = val;
      else if (key === "html") throw new Error("html attribute forbidden");
      else if (key.slice(0, 2) === "on") node.addEventListener(key.slice(2), val);
      else node.setAttribute(key, String(val));
    }
  }
  for (let i = 2; i < arguments.length; i++) {
    const child = arguments[i];
    if (child === null || child === undefined) continue;
    if (Array.isArray(child)) {
      // Flatten arrays so tables and grids built via .map() render.
      for (const c of child) {
        if (c === null || c === undefined) continue;
        node.append(c);
      }
      continue;
    }
    node.append(child);
  }
  return node;
}

const view = document.getElementById("view");
const footer = document.getElementById("footer");

// ---------- API ----------
async function api(path, opts) {
  const r = await fetch(path, opts);
  let body = null;
  try { body = await r.json(); } catch (_) { /* non-JSON error */ }
  if (!r.ok) throw new Error((body && body.error) || ("HTTP " + r.status));
  return body;
}

// ---------- formatting ----------
const KIB = 1024;
function fmtBytes(n) {
  if (n === null || n === undefined) return "";
  if (n < KIB) return n + " B";
  if (n < KIB * KIB) return (n / KIB).toFixed(1) + " KiB";
  return (n / (KIB * KIB)).toFixed(1) + " MiB";
}
function fmtWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return "—";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function fmtLoaded(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return "—";
  return d.toLocaleString();
}
function sum(map) {
  let n = 0;
  for (const k of Object.keys(map || {})) n += map[k];
  return n;
}

// ---------- plain-language labels (mirrors the server's map) ----------
const LABELS = {
  email: "email addresses",
  ipv4: "IPv4 addresses",
  ipv6: "IPv6 addresses",
  mac_address: "MAC addresses",
  phone: "phone numbers",
  ssn: "social security numbers",
  credit_card: "credit card numbers",
  api_key: "API keys",
  db_url: "database connection strings",
  host_denylist: "taught hostnames",
  custom_denylist: "taught values",
};
const LABELS_SINGULAR = {
  email: "email address",
  ipv4: "IPv4 address",
  ipv6: "IPv6 address",
  mac_address: "MAC address",
  phone: "phone number",
  ssn: "social security number",
  credit_card: "credit card number",
  api_key: "API key",
  db_url: "database connection string",
  url_hostname: "URL hostname",
  host_denylist: "taught hostname",
  custom_denylist: "taught value",
};
// Token categories as they appear inside "[TG:CAT:N:S]" (patterns.go).
const CATEGORY_LABELS = {
  CC: "credit card number",
  CUSTOM: "taught value",
  DBURL: "database connection string",
  EMAIL: "email address",
  HOST: "hostname",
  IBAN: "IBAN",
  IP: "IP address",
  JWT: "JWT",
  KEY: "private key",
  MAC: "MAC address",
  PASSPORT: "passport number",
  PHONE: "phone number",
  SECRET: "secret",
  SSN: "social security number",
  TOKEN: "API token",
  USER: "username",
};
function categoryLabel(cat) {
  return CATEGORY_LABELS[cat] || String(cat || "").toLowerCase();
}
function label(name, n) {
  if (n === 1 && LABELS_SINGULAR[name]) return LABELS_SINGULAR[name];
  if (LABELS[name]) return LABELS[name];
  const pretty = String(name).replace(/[_-]+/g, " ").trim();
  return pretty ? pretty + (n === 1 ? "" : "s") : "values";
}

// ---------- shared bits ----------
function chip(text, cls) {
  return el("span", { class: "chip" + (cls ? " " + cls : ""), text: text });
}
function stateChip(state) {
  const cls = { ok: "ok", blocked: "bad", "upstream-error": "bad", "fail-closed": "warn", rejected: "warn" }[state] || "";
  return chip(state, cls);
}
// State plus the upstream answer status when it was an error status —
// `ok` stays `ok` (an answered 5xx is a completed call, Earl's option
// 3), but the wall of green now says `ok · upstream 500`.
function upstreamChips(r) {
  if (r.upstream_status >= 400) {
    return [stateChip(r.state), chip("upstream " + r.upstream_status, "bad")];
  }
  return stateChip(r.state);
}
function showError(err) {
  view.textContent = "";
  view.append(el("div", { class: "error-banner", text: "Gateway unreachable or errored: " + err.message }));
}
function copyButton(text) {
  return el("button", {
    text: "Copy",
    onclick: async function (ev) {
      try {
        await navigator.clipboard.writeText(text);
        ev.target.textContent = "Copied";
        setTimeout(function () { ev.target.textContent = "Copy"; }, 1200);
      } catch (_) { ev.target.textContent = "Copy failed"; }
    },
  });
}
function downloadButton(text, name) {
  return el("button", {
    text: "Download",
    onclick: function () {
      const blob = new Blob([text], { type: "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = name;
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
    },
  });
}

// ---------- router ----------
let pollTimer = null;
let epoch = 0; // bumped on every route change
function stopPoll() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
}
function setPoll(fn, ms) {
  stopPoll();
  pollTimer = setInterval(fn, ms || 2000);
}

const ROUTES = [
  [/^#\/overview$/, function () { return screenOverview(); }],
  [/^#\/requests(?:\?(.*))?$/, function (m) { return screenRequests(m[1] || ""); }],
  [/^#\/request\/(\d+)$/, function (m) { return screenRequest(m[1]); }],
  [/^#\/pad$/, function () { return screenPad(); }],
  [/^#\/hostlists$/, function () { return screenHostLists(); }],
];

function route() {
  epoch++;
  const hash = location.hash || "#/overview";
  for (const pair of ROUTES) {
    const m = hash.match(pair[0]);
    if (m) {
      stopPoll();
      view.textContent = "";
      const active = hash.indexOf("#/request/") === 0 ? "#/requests" : hash;
      document.querySelectorAll(".topbar nav a").forEach(function (a) {
        a.classList.toggle("active", a.getAttribute("href") === active);
      });
      pair[1](m).catch(showError);
      return;
    }
  }
  location.hash = "#/overview";
}

// ---------- Overview ----------
async function screenOverview() {
  const my = epoch; // stale-screen guard: navigation during the first
  // load must not re-arm this screen's poll afterwards

  // The skeleton is built ONCE; the poll only updates values in
  // place. Rebuilding the whole view every 2 s collapsed the document
  // and clamped the scroll back to the top (Earl, 2026-12-07).
  let built = false;
  const stateLine = el("span", { class: "state-line" });
  const chipPort = chip("");
  const chipOllama = chip("");
  const chipPreset = chip("");
  const chipTabular = chip("");
  const chipCapture = chip("");
  const chipPersist = chip("capture.db on disk", "warn");
  chipPersist.style.display = "none";
  const offNote = el("span", { class: "muted", style: "display:none;", text: "payloads are not recorded until you enable it" });
  const captureCtl = el("span", { class: "chips" });
  const banner = el("div", { class: "banner" },
    stateLine, chipPort, chipOllama, chipPreset, chipTabular,
    el("span", { class: "grow" }),
    chipCapture, chipPersist, captureCtl, offNote);

  // Counter tiles — each drills into a filtered request list.
  const TILES = [
    { key: "requests", l: "requests inspected", cls: "", href: "#/requests?show=all" },
    { key: "redactions", l: "values redacted", cls: "ok", href: "#/requests?show=red" },
    { key: "blocked", l: "requests blocked", cls: "bad", href: "#/requests?state=blocked" },
    { key: "upstream", l: "unanswered upstream", cls: "bad", href: "#/requests?state=upstream-error" },
    { key: "failclosed", l: "failed closed", cls: "warn", href: "#/requests?state=fail-closed" },
    { key: "cachehits", l: "cache hits", cls: "", href: null },
  ];
  const tileEls = TILES.map(function (t) {
    const n = el("div", { class: "n", text: "0" });
    const inner = el("div", { class: "counter" + (t.cls ? " " + t.cls : "") }, n, el("div", { class: "l", text: t.l }));
    return { key: t.key, n: n, node: t.href ? el("a", { href: t.href, class: "counter-link" }, inner) : inner };
  });

  const agentsBox = el("div");
  const patBox = el("div");
  const tierBox = el("div");
  const recentBox = el("div");

  function setCapture(mode) {
    api("/api/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: mode }),
    }).then(render).catch(showError);
  }

  async function render() {
    const d = await api("/api/overview");
    const st = d.stats || {};
    const capture = d.capture_mode === "session" || d.capture_mode === "persist";

    if (!built) {
      view.append(banner,
        el("div", { class: "counters" }, tileEls.map(function (t) { return t.node; })),
        el("h2", { text: "Requests by agent × provider" }), agentsBox,
        el("h2", { text: "Redactions by pattern" }), patBox,
        el("h2", { text: "Content blocks by tier" }), tierBox,
        el("h2", { text: "Recent activity" }), recentBox);
      built = true;
    }

    // Banner values, in place.
    stateLine.textContent = d.health === "ok" ? "Gateway running" : "Gateway: " + d.health;
    chipPort.textContent = "port " + (d.port || "—");
    chipOllama.textContent = d.ollama_available ? "Ollama available" : "Ollama not available";
    chipOllama.className = "chip " + (d.ollama_available ? "ok" : "warn");
    chipPreset.textContent = "preset " + (d.preset || "—");
    chipTabular.textContent = "tabular " + (d.tabular_mode || "off");
    banner.className = "banner" + (capture ? "" : " warn");
    chipCapture.textContent = capture ? ("capture: " + d.capture_mode) : "capture: off";
    chipCapture.className = "chip " + (capture ? "ok" : "warn");
    chipPersist.style.display = d.capture_persisted ? "" : "none";
    offNote.style.display = d.capture_mode === "off" ? "" : "none";
    // The capture toggle is the only stateful control — it is small
    // and pinned to the top of the banner, so rebuilding it never
    // disturbs the scroll position of the page below.
    captureCtl.textContent = "";
    captureCtl.append(capture
      ? el("button", { text: "Stop capturing", onclick: function () { setCapture("off"); } })
      : el("button", {
          class: "primary",
          text: "Enable session-only inspection",
          onclick: function () { setCapture("session"); },
        }));

    // Counter tiles.
    const vals = {
      requests: sum(st.requests),
      redactions: sum(st.redactions),
      blocked: st.blocked_requests,
      upstream: st.upstream_errors,
      failclosed: st.fail_closed,
      cachehits: st.redaction_cache_hits,
    };
    for (const t of tileEls) t.n.textContent = String(vals[t.key] === undefined || vals[t.key] === null ? 0 : vals[t.key]);

    // Tables — section contents are swapped in place; the sections sit
    // below the counters so height changes never collapse the page.
    agentsBox.textContent = "";
    agentsBox.append(kvTable(st.requests, "agent / provider"));

    const patRows = Object.keys(st.redactions || {}).sort().map(function (name) {
      return { key: name + " — " + label(name), n: st.redactions[name] };
    });
    patBox.textContent = "";
    patBox.append(rowsTable(patRows));

    const tierRows = Object.keys(st.tiers || {}).sort().map(function (name) {
      return { key: name, n: st.tiers[name] };
    });
    tierBox.textContent = "";
    tierBox.append(rowsTable(tierRows.length ? tierRows : [{ key: "none yet", n: "" }]));

    // Recent activity strip.
    const recent = await api("/api/requests?limit=20");
    recentBox.textContent = "";
    recentBox.append(requestsTable(recent.slice().reverse(), false));

    footer.textContent = "";
    footer.append(el("span", { class: "chips" },
      chip("v " + (d.version || "?")),
      chip("config loaded " + fmtLoaded(d.config_loaded_at)),
      chip("records " + d.capture_stats.records + " · staged " + d.capture_stats.staged)));
  }
  await render();
  if (epoch !== my) return;
  setPoll(render, 2000);
}

function counter(n, l, cls) {
  return el("div", { class: "counter" + (cls ? " " + cls : "") },
    el("div", { class: "n", text: n === undefined || n === null ? "0" : String(n) }),
    el("div", { class: "l", text: l }));
}
function rowsTable(rows) {
  return el("table", null,
    el("thead", null, el("tr", null,
      el("th", { text: "what" }), el("th", { text: "count" }))),
    el("tbody", null, rows.map(function (r) {
      return el("tr", null, el("td", { text: r.key }), el("td", { class: "num", text: String(r.n) }));
    })));
}
function kvTable(map, firstCol) {
  const keys = Object.keys(map || {}).sort();
  return el("table", null,
    el("thead", null, el("tr", null, el("th", { text: firstCol }), el("th", { text: "requests" }))),
    el("tbody", null, keys.length ? keys.map(function (k) {
      return el("tr", null, el("td", { text: k }), el("td", { class: "num", text: String(map[k]) }));
    }) : [el("tr", null, el("td", { text: "none yet" }), el("td", { text: "" }))]));
}

// ---------- Requests ----------
async function screenRequests(qs) {
  const my = epoch; // stale-screen guard (see screenOverview)
  const params = new URLSearchParams(qs || "");
  // Hash params pre-set the filters — the overview counter tiles
  // link here (e.g. #/requests?show=red, #/requests?state=blocked).
  let show = params.get("show") || "interesting"; // interesting | red | all
  let lastId = 0;
  let agent = params.get("agent") || "", provider = params.get("provider") || "", state = params.get("state") || "";
  const seenAgents = new Set();
  const seenProviders = new Set();

  function refilter() {
    lastId = 0;
    list.textContent = "";
    reload();
  }
  const selShow = el("select", { onchange: function () { show = selShow.value; refilter(); } });
  for (const s of [["interesting", "redactions & blocks"], ["red", "redactions only"], ["all", "everything"]]) {
    selShow.append(el("option", { value: s[0], text: s[1] }));
  }
  selShow.value = show;
  const selAgent = el("select", { onchange: function () { agent = selAgent.value; refilter(); } });
  const selProvider = el("select", { onchange: function () { provider = selProvider.value; refilter(); } });
  const selState = el("select", { onchange: function () { state = selState.value; refilter(); } });
  for (const s of ["", "ok", "blocked", "upstream-error", "fail-closed", "rejected"]) {
    selState.append(el("option", { value: s, text: s || "any state" }));
  }
  selState.value = state;

  const list = el("div", { class: "req-list" });
  const countEl = el("span", { class: "muted", style: "display:block; margin:0.3rem 0;" });

  function learn(recs) {
    for (const r of recs) {
      seenAgents.add(r.agent); seenProviders.add(r.provider);
    }
    selAgent.textContent = ""; selProvider.textContent = "";
    selAgent.append(el("option", { value: "", text: "any agent" }));
    for (const a of Array.from(seenAgents).sort()) selAgent.append(el("option", { value: a, text: a }));
    selAgent.value = agent;
    selProvider.append(el("option", { value: "", text: "any provider" }));
    for (const p of Array.from(seenProviders).sort()) selProvider.append(el("option", { value: p, text: p }));
    selProvider.value = provider;
  }

  function passes(r) {
    if (show === "all") return true;
    if (show === "red") return sum(r.redactions) > 0;
    if (r.state !== "ok") return true;
    if (r.tiers && r.tiers.blocked) return true;
    if (sum(r.redactions)) return true;
    return false;
  }

  function verdictChip(r) {
    const nRed = sum(r.redactions);
    const nBlocked = (r.tiers && r.tiers.blocked) || 0;
    if (nBlocked) return chip(nBlocked + " blocked", "bad");
    if (nRed) return chip(nRed + " redacted", "warn");
    if (r.upstream_status >= 400) return chip("upstream " + r.upstream_status, "bad");
    return chip("ok", "ok");
  }

  function rows(recs) {
    return recs.filter(passes).map(function (r) {
      return el("div", {
        class: "req-row click",
        onclick: function () { location.hash = "#/request/" + r.id; },
      },
        el("div", { class: "req-left" },
          el("span", { class: "req-time", text: fmtWhen(r.completed_at || r.received_at) }),
          el("span", { class: "req-agent", text: "#" + r.id + "  " + r.agent + " \u2192 " + r.provider }),
          r.model ? el("span", { class: "req-model muted", text: r.model }) : null),
        el("div", { class: "req-right" },
          verdictChip(r),
          r.latency_ms ? el("span", { class: "chip", text: r.latency_ms >= 1000 ? Math.round(r.latency_ms / 1000) + "s" : r.latency_ms + "ms" }) : null));
    });
  }

  async function reload() {
    const q = new URLSearchParams({ since: String(lastId), limit: "100" });
    if (agent) q.set("agent", agent);
    if (provider) q.set("provider", provider);
    if (state) q.set("state", state);
    const recs = await api("/api/requests?" + q.toString());
    learn(recs);
    if (recs.length) {
      for (const r of recs) if (r.id > lastId) lastId = r.id;
      if (list.children.length === 0) {
        for (const row of rows(recs.slice().reverse())) list.append(row);
      } else {
        for (const row of rows(recs)) list.prepend(row);
      }
      while (list.children.length > 300) list.lastChild.remove();
    }
    const mode = show === "all" ? "everything" : show === "red" ? "redactions only" : "redactions & blocks only";
    countEl.textContent = list.children.length + " shown (" + mode + ")";
  }

  view.textContent = "";
  view.append(
    el("h2", { text: "Requests" }),
    el("div", { class: "filters" },
      el("label", { text: "show" }), selShow,
      el("span", { class: "filter-sep" }),
      el("label", { text: "agent" }), selAgent,
      el("label", { text: "provider" }), selProvider,
      el("label", { text: "state" }), selState),
    countEl,
    list);
  await reload();
  if (epoch !== my) return;
  setPoll(reload, 2000);
}

function requestsTable(recs, clickable) {
  if (!recs.length) {
    return el("p", { class: "muted", text: "no requests recorded yet — point an agent at the gateway" });
  }
  return el("div", { class: "req-list" }, recs.map(function (r) {
    return el("div", {
      class: "req-row" + (clickable === false ? "" : " click"),
      onclick: clickable === false ? null : function () { location.hash = "#/request/" + r.id; },
    },
      el("div", { class: "req-left" },
        el("span", { class: "req-time", text: fmtWhen(r.completed_at || r.received_at) }),
        el("span", { class: "req-agent", text: "#" + r.id + "  " + r.agent + " \u2192 " + r.provider })),
      el("div", { class: "req-right" },
        stateChip(r.state),
        r.latency_ms ? el("span", { class: "chip", text: r.latency_ms >= 1000 ? Math.round(r.latency_ms / 1000) + "s" : r.latency_ms + "ms" }) : null));
  }));
}

// ---------- Inspector ----------
const STAGES = [
  { title: "1 · Received", idx: 0, mask: true },
  { title: "2 · Forwarded", idx: 1, mask: false },
  { title: "3 · Model reply", idx: 2, mask: false },
  { title: "4 · Returned", idx: 3, mask: true },
];

async function screenRequest(id) {
  const r = await api("/api/requests/" + id);

  const head = el("div", { class: "banner" },
    el("span", { class: "state-line", text: "Request #" + r.id + " — " + r.agent + " → " + r.provider + (r.model ? " (" + r.model + ")" : "") }),
    stateChip(r.state),
    r.upstream_status >= 400 ? chip("upstream " + r.upstream_status, "bad") : null,
    chip(fmtWhen(r.received_at) + " → " + fmtWhen(r.completed_at)),
    r.latency_ms ? chip(r.latency_ms + " ms") : null);

  view.textContent = "";
  view.append(head, verdictSection(r));

  if (!r.captured) {
    view.append(el("p", { class: "muted mt", text: "Payload stages were not captured for this request (capture was off). Metadata above is complete; enable session capture on the Overview to record the four stages." }));
    return;
  }

  if (r.digest && r.digest.length) {
    view.append(digestDisclosure(r));
  }

  view.append(rawSection(r));

  footer.textContent = "";
  footer.append(chip("stage views capped at 64 KiB — true totals shown per pane"));
}

// verdictSection is the one-line answer before any payload: what, if
// anything, was redacted — "this IP got redacted and that phone
// number", in one calm sentence (Earl: quiet by default, detail on
// demand).
function verdictSection(r) {
  const nRed = sum(r.redactions);
  const nBlocked = (r.tiers && r.tiers.blocked) || 0;
  const nPublic = (r.tiers && r.tiers.public) || 0;
  let title, sub, cls;
  if (nBlocked) {
    title = nBlocked + " message" + (nBlocked === 1 ? "" : "s") + " blocked";
    sub = "never left this machine";
    cls = "bad";
  } else if (nRed) {
    const parts = Object.keys(r.redactions).sort().map(function (n) {
      return r.redactions[n] + " " + label(n, r.redactions[n]);
    });
    title = nRed + " value" + (nRed === 1 ? "" : "s") + " redacted";
    sub = parts.join(", ") + " — replaced with tokens before leaving this machine";
    cls = "warn";
  } else {
    title = "Nothing redacted";
    sub = nPublic
      ? nPublic + " message block" + (nPublic === 1 ? "" : "s") + " classified public — passed through unchanged"
      : "no sensitive values matched";
    cls = "ok";
  }
  return el("div", { class: "verdict " + cls },
    el("div", { class: "verdict-title", text: title }),
    el("div", { class: "verdict-sub", text: sub }));
}

// rawSection is the noise toggle: the four full stage panes stay
// behind one quiet disclosure, built lazily on first open, so the
// summary is the default view.
function rawSection(r) {
  let built = false;
  const replyLines = r.stages && r.stages[2] ? String(r.stages[2].body).split("\n") : null;
  const panes = el("div", { class: "panes", style: "display:none;" });
  let total = 0;
  if (r.stages) {
    for (const s of r.stages) total += s ? (s.bytes || 0) : 0;
  }
  const sizeNote = total ? " · " + fmtBytes(total) : "";
  const closed = "Show raw payloads · 4 stages" + sizeNote;
  const btn = el("button", {
    class: "disclose",
    "aria-expanded": "false",
    text: closed,
    onclick: function (ev) {
      if (!built) {
        for (const s of STAGES) panes.append(stagePane(r, s, replyLines));
        built = true;
      }
      const open = panes.style.display === "none";
      panes.style.display = open ? "" : "none";
      ev.currentTarget.setAttribute("aria-expanded", open ? "true" : "false");
      ev.currentTarget.textContent = open ? "Hide raw payloads · 4 stages" : closed;
    },
  });
  return el("div", { class: "raw-section" }, btn, panes);
}

// digestDisclosure is stage 2 of the progressive disclosure: the
// redacted values stay behind one click so the verdict (stage 1) is
// the default view, and the full payload (stage 3) is a further drill.
function digestDisclosure(r) {
  let built = false;
  const content = el("div", { class: "digest-wrap", style: "display:none;" });
  const nRed = sum(r.redactions);
  const nBlocked = (r.tiers && r.tiers.blocked) || 0;
  const total = nRed + nBlocked;
  const closed = "Show what was redacted \u00b7 " + total + " item" + (total === 1 ? "" : "s");
  const btn = el("button", {
    class: "disclose",
    "aria-expanded": "false",
    text: closed,
    onclick: function (ev) {
      if (!built) {
        content.append(digestSection(r.digest));
        built = true;
      }
      const open = content.style.display === "none";
      content.style.display = open ? "" : "none";
      ev.currentTarget.setAttribute("aria-expanded", open ? "true" : "false");
      ev.currentTarget.textContent = open ? "Hide redacted details" : closed;
    },
  });
  return el("div", { class: "raw-section" }, btn, content);
}

// ---------- Digest ----------
// What actually changed, readable without opening the raw panes:
// blocked messages, values sent to the model as tokens, and tokens the
// model echoed that were restored on the way back.
const DIGEST_KINDS = {
  blocked: { title: "Blocked — never sent upstream", cls: "d-blocked" },
  redacted: { title: "Sent to the model as tokens", cls: "d-redacted" },
  restored: { title: "Restored in the reply", cls: "d-restored" },
};

function digestSection(items) {
  const box = el("div", { class: "digest" });
  const groups = { blocked: [], redacted: [], restored: [] };
  for (const it of items) if (groups[it.kind]) groups[it.kind].push(it);
  for (const kind of ["blocked", "redacted", "restored"]) {
    const rows = groups[kind];
    if (!rows.length) continue;
    const g = DIGEST_KINDS[kind];
    const sec = el("div", { class: "digest-group " + g.cls });
    sec.append(el("div", { class: "digest-title", text: g.title + " · " + rows.length }));
    for (const it of rows) {
      const row = el("div", { class: "digest-row" });
      if (it.category) row.append(el("span", { class: "digest-cat", text: categoryLabel(it.category) }));
      row.append(el("span", { class: "digest-val", text: it.before }));
      row.append(el("span", { class: "digest-arrow", text: "→" }));
      row.append(el("span", { class: "digest-tok", text: it.after }));
      sec.append(row);
    }
    box.append(sec);
  }
  return box;
}

function stagePane(r, s, replyLines) {
  const stage = r.stages ? r.stages[s.idx] : null;
  const body = stage ? String(stage.body) : "";
  const bytes = stage ? stage.bytes : 0;
  const truncated = r.truncated ? r.truncated[s.idx] : false;
  const empty = !stage || body === "";

  const pane = el("div", { class: "pane" + (empty ? " empty" : "") });

  const head = el("div", { class: "pane-head" },
    el("span", { class: "title", text: s.title }),
    el("span", { class: "meta", text: empty ? "" : (bytes ? fmtBytes(bytes) + (truncated ? " (view capped)" : "") : "") }),
    empty ? null : copyButton(body),
    empty ? null : downloadButton(body, "tidegate-request-" + r.id + "-stage" + (s.idx + 1) + ".txt"));

  const stageBody = el("code", { class: "stage-body" });
  if (empty) {
    stageBody.textContent = stage ? "(empty stage)" : "(not captured)";
  } else {
    fillStage(stageBody, s, body, replyLines);
  }
  pane.append(head, stageBody);

  if (!empty && s.mask) {
    pane.classList.add("masked");
    const note = el("span", { class: "mask-note", text: "masked — screenshots stay clean" });
    pane.append(note);
    head.append(el("button", {
      "aria-pressed": "false",
      text: "Reveal",
      onclick: function (ev) {
        const on = pane.classList.toggle("masked");
        ev.currentTarget.setAttribute("aria-pressed", on ? "false" : "true");
        ev.currentTarget.textContent = on ? "Reveal" : "Hide";
        note.textContent = on ? "masked — screenshots stay clean" : "revealed — sensitive content visible";
      },
    }));
  }
  return pane;
}

// fillStage renders a stage body as line elements, textContent-only.
// Forwarded: [TG:…] tokens highlighted. Returned: lines that differ
// from the Model reply are marked as restored.
function fillStage(node, s, body, replyLines) {
  const lines = body.split("\n");
  if (s.idx === 1) {
    for (const line of lines) node.append(withTokens(line));
  } else if (s.idx === 3 && replyLines && replyLines.length === lines.length) {
    for (let i = 0; i < lines.length; i++) {
      node.append(el("span", { class: "ln" + (lines[i] !== replyLines[i] ? " changed" : ""), text: lines[i] }));
    }
  } else {
    for (const line of lines) node.append(el("span", { class: "ln", text: line }));
  }
}

// withTokens splits a line on Tidegate tokens, building text nodes and
// <mark> elements — never markup strings.
function withTokens(line) {
  const span = el("span", { class: "ln" });
  const re = /\[TG:[^\]\s]*\]/g;
  let last = 0, m;
  while ((m = re.exec(line)) !== null) {
    if (m.index > last) span.append(document.createTextNode(line.slice(last, m.index)));
    span.append(el("mark", { class: "tok", text: m[0] }));
    last = m.index + m[0].length;
  }
  if (last < line.length) span.append(document.createTextNode(line.slice(last)));
  return span;
}

// ---------- Redaction Pad ----------
async function screenPad() {
  const input = el("textarea", { id: "pad-in", spellcheck: "false", placeholder: "Paste or type text, or drop a file here…" });
  const out = el("code", { class: "stage-body", style: "display:none; min-height:6rem;" });
  const chipLine = el("div", { class: "chips", style: "display:none;" });
  const outWrap = el("div", { style: "display:none;" },
    el("div", { class: "spread" },
      el("h2", { text: "Result" }),
      el("span", null, copyButton(""), downloadButton("", "tidegate-redacted.txt"))),
    out, chipLine);
  const buttonRow = el("div", { class: "spread" },
    el("button", {
      class: "primary",
      text: "Redact",
      onclick: doRedact,
    }),
    el("span", { class: "muted", text: "runs locally on the gateway's live config" }));

  async function doRedact() {
    const text = input.value;
    if (!text.trim()) return;
    try {
      const resp = await api("/api/redact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: text }),
      });
      out.textContent = "";
      const inLines = text.split("\n");
      const outLines = resp.redacted.split("\n");
      // Simple line diff: mark output lines that differ from the input.
      if (inLines.length === outLines.length) {
        for (let i = 0; i < outLines.length; i++) {
          out.append(el("span", { class: "ln" + (inLines[i] !== outLines[i] ? " changed" : ""), text: outLines[i] }));
        }
      } else {
        for (const line of outLines) out.append(el("span", { class: "ln", text: line }));
      }
      chipLine.textContent = "";
      const gateHit = resp.summary.find(function (it) { return it.name === "jev_gate_flag"; });
      const shapeSum = resp.summary.filter(function (it) { return it.name !== "jev_gate_flag"; });
      if (shapeSum.length) {
        for (const item of shapeSum) chipLine.append(chip(item.count + " " + item.label, "warn"));
      }
      if (gateHit) {
        chipLine.append(chip("jev gate: unshaped sensitive content likely survived (P=" +
          (gateHit.count / 1000).toFixed(2) + ") — not safe to send", "bad"));
      } else if (!shapeSum.length) {
        chipLine.append(chip("nothing redacted", "ok"));
      }
      // Wire the copy/download buttons to this result.
      const buttons = outWrap.querySelectorAll("button");
      buttons[0].onclick = async function (ev) {
        try { await navigator.clipboard.writeText(resp.redacted); ev.target.textContent = "Copied"; setTimeout(function () { ev.target.textContent = "Copy"; }, 1200); } catch (_) {}
      };
      buttons[1].onclick = function () {
        const blob = new Blob([resp.redacted], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "tidegate-redacted.txt";
        a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
      };
      out.style.display = "";
      outWrap.style.display = "";
      chipLine.style.display = "";
    } catch (err) {
      view.textContent = "";
      view.append(el("div", { class: "error-banner", text: "Redaction failed: " + err.message }));
    }
  }

  view.textContent = "";
  view.append(
    el("h2", { text: "Redaction Pad" }),
    el("p", { class: "pad-note", text: "No LLM request is made. Nothing leaves this machine. The input is not stored." }),
    input, el("div", { class: "mt" }, buttonRow), el("div", { class: "mt" }, outWrap));

  input.addEventListener("dragover", function (ev) {
    ev.preventDefault();
    input.classList.add("drop-active");
  });
  input.addEventListener("dragleave", function () { input.classList.remove("drop-active"); });
  input.addEventListener("drop", function (ev) {
    ev.preventDefault();
    input.classList.remove("drop-active");
    const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = function () {
      input.value = String(reader.result).slice(0, 1024 * 1024);
      doRedact();
    };
    reader.readAsText(f);
  });
  input.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") doRedact();
  });
}

// ---------- Host lists (teachable domains) ----------
async function screenHostLists() {
  const d = await api("/api/hostlists");
  let deny = (d.deny || []).slice();
  let allow = (d.allow || []).slice();
  let dirty = false;

  const saveBtn = el("button", { class: "primary", text: "Save", onclick: save });
  const status = el("span", { class: "muted" });

  function updateStatus() {
    saveBtn.disabled = !dirty;
    status.textContent = dirty ? "unsaved changes" : "saved";
  }

  function entryRow(list, value, onRemove) {
    return el("span", { class: "hl-entry" },
      el("span", { text: value }),
      el("button", {
        class: "hl-remove", "aria-label": "remove " + value, text: "\u00d7",
        onclick: function () {
          const i = list.indexOf(value);
          if (i >= 0) list.splice(i, 1);
          dirty = true;
          onRemove();
          updateStatus();
        },
      }));
  }

  function box(title, desc, list, inputCls) {
    const input = el("input", { type: "text", class: inputCls, placeholder: "myhost.com / springtide / /srv/path", "aria-label": title });
    const entries = el("div", { class: "hl-entries" });
    function render() {
      entries.textContent = "";
      for (const v of list) entries.append(entryRow(list, v, render));
    }
    function add() {
      const v = input.value.trim().replace(/^\./, "").toLowerCase();
      if (!v) return;
      if (list.indexOf(v) < 0) {
        list.push(v);
        list.sort();
      }
      input.value = "";
      dirty = true;
      render();
      updateStatus();
    }
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") { ev.preventDefault(); add(); }
    });
    render();
    return el("div", { class: "hl-box" },
      el("div", { class: "hl-head" },
        el("strong", { text: title }),
        el("span", { class: "muted", text: desc })),
      entries,
      el("div", { class: "hl-add" }, input, el("button", { text: "Add", onclick: add })));
  }

  async function save() {
    try {
      const res = await api("/api/hostlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ deny: deny, allow: allow }),
      });
      deny = res.deny || [];
      allow = res.allow || [];
      dirty = false;
      view.textContent = "";
      build();
      status.textContent = "saved \u00b7 applies live to the pad and the proxy";
    } catch (err) {
      status.textContent = "save failed: " + err.message;
    }
  }

  function build() {
    view.append(
      el("h2", { text: "Taught lists" }),
      el("p", { class: "hl-note", text:
        "The patterns cannot guess what is yours \u2014 teach them. A deny entry always redacts: " +
        "a domain covers its subdomains (myhost.com covers www.myhost.com, but never notmyhost.com), " +
        "a plain word matches as a whole word (sid never eats \u201cconsidered\u201d), anything else " +
        "(paths, phrases) matches literally. An allow entry silences any pattern matching exactly " +
        "that value. Allow wins over deny. Applied live to the pad and the proxy \u2014 no restart." }),
      box("Always redact", "values that never leave the machine", deny, ""),
      box("Never redact", "harmless values stay readable, even where a pattern would fire", allow, ""),
      el("div", { class: "hl-save-row" }, saveBtn, status),
      d.file ? el("p", { class: "hl-note muted", text: "file: " + d.file }) : null);
    updateStatus();
  }

  view.textContent = "";
  build();
}

// ---------- boot ----------
window.addEventListener("hashchange", route);
route();
})();
