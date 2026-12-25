// AI Honeypot Lab dashboard.
// Read-only: it only calls GET endpoints with the admin token.
// Every value from the API is put on the page with textContent, never as
// HTML, because event text (user names, paths, URLs) is written by attackers.
"use strict";

const TOKEN_KEY = "honeypotLabAdminToken";
const REFRESH_MS = 5000;
const $ = (id) => document.getElementById(id);
let timer = null;

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v;
    else if (k === "title") node.title = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function ago(iso) {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s ago";
  return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m ago";
}

function bytes(n) {
  if (n === undefined || n === null) return "-";
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KiB";
  return (n / 1048576).toFixed(1) + " MiB";
}

function badge(kind, text) {
  return el("span", { class: "badge badge-" + kind }, text);
}

class Unauthorized extends Error {}

async function api(path) {
  const res = await fetch(path, {
    headers: { Authorization: "Bearer " + sessionStorage.getItem(TOKEN_KEY) },
    cache: "no-store",
  });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || "HTTP " + res.status);
  return body;
}

// --- rendering ---

function renderAgents(agents) {
  const rows = agents.map((a) => {
    const hb = a.heartbeat || {};
    const parts = Object.entries(hb.components || {}).sort(([x], [y]) => x.localeCompare(y))
      .map(([name, st]) => el("span", { class: "part " + (st === "ok" ? "part-ok" : "part-bad"), title: st }, name));
    return el("tr", {},
      el("td", {}, el("div", { class: "strong" }, a.id), el("div", { class: "muted small" }, a.kind + (hb.version ? " · " + hb.version : ""))),
      el("td", {}, badge(a.status, a.status)),
      el("td", { class: "why" }, a.status_reason),
      el("td", {}, parts.length ? el("div", { class: "parts" }, ...parts) : el("span", { class: "muted" }, "-")),
      el("td", { class: "num" }, a.heartbeat ? bytes(hb.backlog_bytes) : "-"),
      el("td", { class: "num" }, a.event_count));
  });
  $("agents").replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: 6, class: "empty" }, "No agents yet. Start one with make run-honeypot-online."))]));
  $("stat-online").textContent = agents.filter((a) => a.status === "online").length + " / " + agents.length;
  $("stat-attention").textContent = agents.filter((a) => a.status === "offline" || a.status === "degraded").length;
  $("stat-events").textContent = agents.reduce((n, a) => n + a.event_count, 0);
}

function renderEvents(events) {
  const rows = events.map((e) => el("tr", {},
    el("td", { class: "mono nowrap" }, e.occurred_at.replace("T", " ").replace(/\.\d+/, "").replace("Z", "")),
    el("td", {}, badge("sev-" + e.severity, e.severity)),
    el("td", { class: "nowrap" }, e.agent_id),
    el("td", { class: "mono nowrap" }, e.type),
    el("td", { class: "summary" }, e.summary)));
  $("events").replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: 5, class: "empty" }, "No events yet. Try make simulate."))]));
}

function renderReport(rep) {
  $("report-meta").textContent = rep.incidents.length + " incident(s) from " + rep.events_analyzed + " events · " + rep.provider;
  if (!rep.incidents.length) {
    $("incidents").replaceChildren(el("p", { class: "empty" }, "No incidents in the last 24 h."));
    return;
  }
  $("incidents").replaceChildren(...rep.incidents.map((inc) => {
    const ai = inc.ai || {};
    return el("article", { class: "incident sev-border-" + inc.severity },
      el("div", { class: "incident-head" }, badge("sev-" + inc.severity, inc.severity), el("h3", {}, inc.title),
        inc.status ? badge("inc-" + inc.status, inc.status) : null),
      ai.summary ? el("p", {}, el("span", { class: "label" }, "What "), ai.summary) : null,
      ai.why_it_matters ? el("p", {}, el("span", { class: "label" }, "Why "), ai.why_it_matters) : null,
      inc.attack_techniques ? el("p", { class: "techniques" }, el("span", { class: "label" }, "ATT&CK "),
        ...inc.attack_techniques.map((t) => el("span", { class: "tech", title: t.name || "" }, t.id))) : null,
      el("ul", { class: "actions" }, ...inc.recommended_actions.map((a) => el("li", {}, a))),
      el("p", { class: "muted small" },
        "AI: " + (ai.status || "-") + (ai.note ? " (" + ai.note + ")" : "") +
        " · evidence: " + inc.evidence_event_ids.length + " event(s) · rule: " + inc.rule));
  }));
}

// --- flow ---

async function refresh() {
  try {
    const [agents, events] = await Promise.all([api("/v1/agents"), api("/v1/events?limit=20")]);
    renderAgents(agents.agents);
    renderEvents(events.events);
    $("stat-refresh").textContent = new Date().toLocaleTimeString();
  } catch (err) {
    if (err instanceof Unauthorized) return signOut("The token was not accepted.");
    $("stat-refresh").textContent = "failed: " + err.message;
  }
}

async function checkHealth() {
  const pill = $("api-status");
  try {
    const res = await fetch("/healthz", { cache: "no-store" });
    const h = await res.json();
    pill.textContent = "API: " + h.status + " · " + h.version;
    pill.className = "pill pill-ok";
  } catch {
    pill.textContent = "API: unreachable";
    pill.className = "pill pill-bad";
  }
}

async function buildReport() {
  const btn = $("report-btn");
  btn.disabled = true;
  btn.textContent = "Building…";
  try {
    renderReport(await api("/v1/report"));
  } catch (err) {
    if (err instanceof Unauthorized) return signOut("The token was not accepted.");
    $("incidents").replaceChildren(el("p", { class: "error" }, "Report failed: " + err.message));
  } finally {
    btn.disabled = false;
    btn.textContent = "Build report";
  }
}

function signIn() {
  const tok = $("token").value.trim();
  if (!tok) return;
  sessionStorage.setItem(TOKEN_KEY, tok);
  $("token").value = "";
  show();
}

function signOut(message) {
  sessionStorage.removeItem(TOKEN_KEY);
  clearInterval(timer);
  timer = null;
  $("login-error").textContent = message || "";
  $("login-error").hidden = !message;
  show();
}

function show() {
  const signedIn = !!sessionStorage.getItem(TOKEN_KEY);
  $("login").hidden = signedIn;
  $("app").hidden = !signedIn;
  $("logout").hidden = !signedIn;
  if (signedIn) {
    $("login-error").hidden = true;
    refresh();
    if (!timer) timer = setInterval(refresh, REFRESH_MS);
  } else {
    $("token").focus();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("signin").addEventListener("click", signIn);
  $("token").addEventListener("keydown", (e) => { if (e.key === "Enter") signIn(); });
  $("logout").addEventListener("click", () => signOut());
  $("report-btn").addEventListener("click", buildReport);
  checkHealth();
  setInterval(checkHealth, 15000);
  show();
});
