// The texts shown here were written by attackers. el() only ever makes text
// nodes out of strings; nothing in this file parses HTML (a test checks it).

const $ = (id) => document.getElementById(id);

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (value !== null && value !== false) node.setAttribute(name, value);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

// Most serious first: this is also the order they are named in.
const RULES = {
  LOG4SHELL: ["Log4Shell", "A lookup like ${jndi:…} that makes old Log4j versions run the attacker's code."],
  LOGIN_AFTER_FAILURES: ["Login after failures", "A login that worked right after several that failed. The password may have been guessed."],
  COMMAND_INJECTION: ["Command injection", "Shell commands inside a parameter."],
  SQL_INJECTION: ["SQL injection", "Database commands inside a parameter."],
  XSS: ["Cross-site scripting", "Script code that would run in another visitor's browser."],
  FILE_INCLUSION: ["File inclusion", "Tries to make the site load a file of the attacker's choice."],
  SSRF: ["Server-side request forgery", "Tries to make the server fetch an internal address."],
  CRLF_INJECTION: ["Header injection", "Encoded line breaks that would add headers to the response."],
  PATH_TRAVERSAL: ["Path traversal", "Uses ../ to reach files outside the site."],
  OPEN_REDIRECT: ["Open redirect", "Tries to send visitors on to another site."],
  DOUBLE_ENCODING: ["Double encoding", "Encoded twice, a common way past filters. Some sites do this themselves."],
  SCANNER_UA: ["Scanning tool", "The User-Agent belongs to a known scanner."],
  OVERSIZED_REQUEST: ["Oversized request", "Too long to check completely, which can hide something at the end."],
  BRUTE_FORCE: ["Brute force", "Repeated failed logins or forbidden pages from one address."],
  HIGH_ERROR_RATE: ["Many errors", "Most of this address's requests failed, as when guessing page names."],
  RATE_ANOMALY: ["Too many requests", "More requests per minute than this site's limit."],
};
const seriousFirst = (rules) => {
  const rank = (rule) => (rule in RULES ? Object.keys(RULES).indexOf(rule) : 99);
  return [...rules].sort((a, b) => rank(a) - rank(b));
};
const ruleName = (rule) => (RULES[rule] ?? [rule])[0];
const SEVERITY = { HIGH: "High", MEDIUM: "Medium", LOW: "Low" };
const VERDICT = { real: "a real attack", false: "a false alarm" };
const count = (n, one, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;

const state = { incidents: [], total: 0, selected: null, ip: "", waiting: new Set() };

// ---- talking to the server ---------------------------------------------------

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(path, body) {
  const response = await fetch("/api" + path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  if (response.ok) return response.json();
  const detail = (await response.json().catch(() => ({}))).detail;
  if (response.status === 401 && path !== "/login") showLogin();
  throw new HttpError(response.status,
    typeof detail === "string" ? detail : `the server answered ${response.status}`);
}

function guarded(action) {              // an error is shown, never swallowed
  return async (...args) => {
    try { return await action(...args); } catch (error) {
      if (error.status !== 401) toast(`That didn't work: ${error.message}`);
    }
  };
}

let toastTimer;
function toast(text, undo) {
  $("toast").replaceChildren(text, undo ? el("button", { class: "plain", onclick: undo }, "Undo") : "");
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").hidden = true; }, 6000);
}

// ---- times and attacker-written text -------------------------------------------

const dayAndTime = new Intl.DateTimeFormat(undefined,
  { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const exact = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
const when = (iso, format = dayAndTime) => format.format(new Date(iso));

// Control and direction-changing characters can make a request look like
// something else, so they are shown by their number.
const visible = (text) => text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
  (c) => `⟨U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`);

function decoded(text) {
  for (let i = 0; i < 5; i++) {
    const next = text.replace(/(%[0-9a-f]{2})+/gi, (part) => {
      try { return decodeURIComponent(part); } catch { return part; }
    });
    if (next === text) break;
    text = next;
  }
  return text;
}

// ---- login -----------------------------------------------------------------------

function showLogin() {
  socket?.close();
  $("desk").hidden = true;
  $("login").hidden = false;
  $("login-form").elements.name.focus();
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const { name, password } = event.target.elements;
  $("login-error").textContent = "";
  try {
    await api("/login", { name: name.value, password: password.value });
    password.value = "";
    await start();
  } catch (error) { $("login-error").textContent = error.message; }
});

$("logout").addEventListener("click", guarded(async () => { await api("/logout", {}); showLogin(); }));

// ---- the last 24 hours --------------------------------------------------------------

async function loadOverview() {
  const o = await api("/overview");
  showHealth(o.detectors);
  const total = o.severities.reduce((sum, s) => sum + s.incidents, 0);
  const open = o.severities.reduce((sum, s) => sum + s.open, 0);
  const high = o.severities.find((s) => s.severity === "HIGH")?.open ?? 0;
  $("summary").textContent = o.until === null ? "No alerts yet."
    : `${count(total, "incident")} in the 24 hours up to ${when(o.until)}. ` + (open === 0
      ? "All of them are reviewed."
      : `${open.toLocaleString()} still to review${high === open ? ", all high" : high ? `, ${high.toLocaleString()} of them high` : ""}.`);
  drawHours(o.hours, o.until);
  fillRules(o.rules);
  state.rules = o.rules;
  if (state.selected === null) showNothingSelected();
}

function showHealth(detectors) {
  const late = detectors.filter((d) => d.seconds_ago > 30);
  const problems = detectors.filter((d) => d.stats.without_models || d.stats.without_history || d.stats.failed);
  const file = (d) => d.source.split("/").pop();
  $("health").className = late.length || problems.length || !detectors.length ? "bad" : "";
  $("health").textContent = !detectors.length ? "No detector has connected yet. Start one with: python -m app watch"
    : late.length ? `The detector for ${file(late[0])} last reported ${when(new Date(Date.now() - late[0].seconds_ago * 1000))}`
    : problems.length ? `The detector for ${file(problems[0])} is running with problems: ` + [
        [problems[0].stats.without_models, "judged without the models"],
        [problems[0].stats.without_history, "judged without history"],
        [problems[0].stats.failed, "failed"]].filter(([n]) => n).map(([n, what]) => `${count(n, "line")} ${what}`).join(", ")
    : `Watching ${detectors.map(file).join(", ")}`;
}

function drawHours(rows, until) {
  const hours = Array.from({ length: 24 }, (_, i) => ({ ago: 23 - i, HIGH: 0, MEDIUM: 0 }));
  for (const r of rows) {               // hours_ago 0 is the newest alert itself
    const column = hours[23 - Math.min(Math.max(r.hours_ago - 1, 0), 23)];
    if (r.severity in column) column[r.severity] += r.alerts;
  }
  $("chart").replaceChildren();
  $("chart-table").replaceChildren();
  if (until === null) return;
  const end = new Date(until).getTime();
  const label = (h) => `${when(end - (h.ago + 1) * 3600e3)} to ${when(end - h.ago * 3600e3)}`;
  const svg = (tag, attributes, ...children) => {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
    node.append(...children);
    return node;
  };
  const W = Math.max($("chart").clientWidth, 240), base = 66, top = 14, slot = W / 24;
  const width = Math.min(slot - 3, 24);
  const max = Math.max(...hours.map((h) => h.HIGH + h.MEDIUM), 1);
  const scale = (n) => (n === 0 ? 0 : Math.max((n / max) * (base - top), 2));
  const picture = svg("svg", { viewBox: `0 0 ${W} 84`, role: "img",
    "aria-label": `Alerts per hour, at most ${max}. The table below has the numbers.` });
  hours.forEach((h, i) => {
    const x = i * slot + (slot - width) / 2;
    let y = base;
    for (const severity of ["HIGH", "MEDIUM"]) {
      const height = scale(h[severity]);
      if (!height) continue;
      const last = severity === "MEDIUM" || h.MEDIUM === 0;
      const r = last ? Math.min(4, height, width / 2) : 0;
      picture.append(svg("path", { class: severity,
        d: `M${x} ${y}v${-(height - r)}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}v${height - r}z` }));
      y -= height + 2;
    }
    const total = h.HIGH + h.MEDIUM;
    if (total === max) picture.append(svg("text", { x: x + width / 2, y: y - 2, "text-anchor": "middle" }, String(total)));
    const hit = svg("rect", { class: "hit", x: i * slot, y: 0, width: slot, height: base });
    hit.addEventListener("pointermove", (e) => showTooltip(e, `${label(h)}\nHigh ${h.HIGH}\nMedium ${h.MEDIUM}`));
    hit.addEventListener("pointerleave", () => { $("tooltip").hidden = true; });
    picture.append(hit);
  });
  picture.append(svg("line", { x1: 0, x2: W, y1: base + .5, y2: base + .5 }),
    svg("text", { x: 0, y: 81 }, when(end - 24 * 3600e3)),
    svg("text", { x: W, y: 81, "text-anchor": "end" }, when(end)));
  $("chart").append(picture);
  $("chart-table").append(table(["Hour", "High", "Medium"], hours.map((h) => [label(h), h.HIGH, h.MEDIUM])));
}

function showTooltip(event, text) {
  const tip = $("tooltip");
  tip.textContent = text;
  tip.hidden = false;
  tip.style.left = `${Math.min(event.clientX + 12, innerWidth - tip.offsetWidth - 8)}px`;
  tip.style.top = `${event.clientY + 14}px`;
}

const table = (head, rows) => el("table", {},
  el("thead", {}, el("tr", {}, ...head.map((h) => el("th", { scope: "col" }, h)))),
  el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c) => el("td", {}, String(c)))))));

function fillRules(rules) {
  const select = $("filters").elements.rule;
  const chosen = select.value;
  select.replaceChildren(el("option", { value: "" }, "Any"),
    ...rules.map((r) => el("option", { value: r.rule }, ruleName(r.rule))));
  select.value = chosen;
}

// ---- the list --------------------------------------------------------------------------

async function loadList(more = false) {
  const form = $("filters").elements;
  const query = new URLSearchParams({ sort: form.sort.value });
  for (const name of ["review", "severity", "rule"]) if (form[name].value) query.set(name, form[name].value);
  if (state.ip) query.set("ip", state.ip);
  if (more) query.set("offset", state.incidents.length);
  const answer = await api(`/incidents?${query}`);
  const known = new Set(more ? state.incidents.map((i) => i.id) : []);
  state.incidents = [...(more ? state.incidents : []), ...answer.incidents.filter((i) => !known.has(i.id))];
  state.total = answer.total;
  if (!more) { state.waiting.clear(); state.stale = false; showNews(); }
  drawList();
}

function title(rules, most) {
  const names = seriousFirst(rules).map(ruleName);
  if (!names.length) return "Flagged by the models";
  return names.slice(0, most).join(", ") + (names.length > most ? ` and ${names.length - most} more` : "");
}

function row(i) {
  return el("li", {}, el("button", {
    "data-id": i.id, "aria-current": String(i.id === state.selected), class: i.verdict ? "judged" : null,
    onclick: guarded(() => select(i.id)),
  },
  el("span", { class: `severity ${i.severity}` }, SEVERITY[i.severity]),
  el("span", { class: "what" }, title(i.rules, 2)),
  el("span", { class: "count" }, i.verdict ? (i.verdict === "real" ? "Real" : "False alarm") : count(i.alert_count, "alert")),
  el("span", { class: "who" }, visible(i.ip)),
  el("span", { class: "when" }, when(i.last_seen))));
}

function drawList() {
  $("list").replaceChildren(...state.incidents.map(row));
  $("clear-ip").hidden = !state.ip;
  $("clear-ip").textContent = `Only ${visible(state.ip)}. Show all addresses`;
  const shown = state.incidents.length;
  $("list-end").replaceChildren(shown === 0
    ? ($("filters").elements.review.value === "open" ? "Nothing left to review with these filters." : "No incidents match these filters.")
    : shown < state.total
      ? el("button", { onclick: guarded(() => loadList(true)) }, `Show more (${shown} of ${state.total})`)
      : count(state.total, "incident"));
}

$("filters").addEventListener("change", guarded(() => loadList()));
$("clear-ip").addEventListener("click", guarded(() => { state.ip = ""; return loadList(); }));

// New incidents wait behind a button: a list that moves by itself makes you
// judge the wrong row.
function showNews() {
  $("news").hidden = state.waiting.size === 0 && !state.stale;
  $("news").textContent = state.stale ? "The list may be out of date. Load it again"
    : `Show ${count(state.waiting.size, "new or changed incident")}`;
}
$("news").addEventListener("click", guarded(() => loadList()));

// ---- one incident ------------------------------------------------------------------------

async function select(id) {
  const incident = await api(`/incidents/${id}`);
  state.selected = id;
  history.replaceState(null, "", `#${id}`);
  for (const b of $("list").querySelectorAll("button")) b.setAttribute("aria-current", String(b.dataset.id === id));
  showIncident(incident);
  $("detail").scrollTop = 0;
  if (matchMedia("(max-width: 860px)").matches) $("detail").scrollIntoView();
}

function request(alert, network) {
  const raw = `${alert.path}${alert.query ? "?" + alert.query : ""}`;
  const plain = decoded(raw);
  const models = Object.entries(alert.models).map(([name, v]) => `${name.replace("_", " ")} ${v.toFixed(2)}`);
  return el("div", { class: "request" },
    el("p", { class: "line" }, `${alert.method} ${visible(raw)}`),
    plain === raw ? null : el("div", { class: "decoded" },
      el("p", { class: "label" }, "Decoded"), el("p", { class: "line" }, visible(plain))),
    el("p", { class: "meta" }, `${when(alert.time, exact)}, answered with ${alert.status}. ` +
      `${SEVERITY[alert.severity]}, score ${alert.score.toFixed(2)}: ${seriousFirst(alert.rules).map(ruleName).join(", ") || "no rule"}`),
    alert.ip && alert.ip !== network ? el("p", { class: "meta" }, "From ", el("span", { class: "mono" }, visible(alert.ip))) : null,
    models.length ? el("p", { class: "meta" }, `Model scores: ${models.join(", ")}`) : null,
    el("p", { class: "meta" }, "User-Agent: ", el("span", { class: "mono" }, visible(alert.user_agent) || "none")),
    alert.referer ? el("p", { class: "meta" }, "Referer: ", el("span", { class: "mono" }, visible(alert.referer))) : null);
}

function showIncident(i) {
  const note = el("input", { "aria-label": "Note", placeholder: "Note (optional)", maxlength: 2000, id: "note" });
  note.value = i.note;
  const alerts = el("div", {}, ...i.alerts.map((a) => request(a, i.ip)));
  const more = el("button", { onclick: guarded(async () => {
    const next = await api(`/incidents/${i.id}?offset=${alerts.childElementCount}`);
    alerts.append(...next.alerts.map((a) => request(a, i.ip)));
    more.hidden = alerts.childElementCount >= next.alert_count || next.alerts.length === 0;
  }) }, "Show more requests");
  more.hidden = i.alerts.length >= i.alert_count;

  $("detail").replaceChildren(
    el("h2", {}, title(i.rules, 3)),
    el("p", { class: "facts" }, el("span", { class: `severity ${i.severity}` }, SEVERITY[i.severity]),
      ` with ${count(i.alert_count, "alert")} from `, el("span", { class: "mono" }, visible(i.ip)),
      i.first_seen === i.last_seen ? `, ${when(i.last_seen, exact)}. `
        : `, ${when(i.first_seen, exact)} to ${when(i.last_seen, exact)}. `,
      el("button", { class: "plain", onclick: guarded(() => {
        state.ip = i.ip; $("filters").elements.review.value = ""; return loadList();
      }) }, "Everything from this address")),
    el("div", { class: "verdict" },
      i.verdict ? el("p", {}, `${i.reviewed_by} marked this as ${VERDICT[i.verdict]}` +
        (i.alerts_since_review > 0 ? `. ${count(i.alerts_since_review, "alert")} came after that.` : "."),
      " ", el("button", { class: "plain", onclick: guarded(() => judge(i, null)) }, "Take it back"))
        : null,
      el("button", { class: "primary", onclick: guarded(() => judge(i, "real")) }, "Real attack", el("kbd", {}, "R")),
      el("button", { onclick: guarded(() => judge(i, "false")) }, "False alarm", el("kbd", {}, "F")),
      note),
    el("h3", {}, "Why it was flagged"),
    el("dl", { class: "why" }, ...seriousFirst(i.rules).map((r) => el("div", {}, el("dt", {}, ruleName(r)),
      el("dd", {}, (RULES[r] ?? ["", "No description."])[1])))),
    el("h3", {}, "Requests, oldest first"), alerts, more);
  state.current = i;
}

function showNothingSelected() {
  const rules = state.rules ?? [];
  $("detail").replaceChildren(
    el("h2", {}, "Choose an incident to see its requests"),
    el("p", { class: "hint" }, "Or press J. Then press R for a real attack or F for a false alarm, and the next one opens."),
    ...(rules.length ? [el("h3", {}, "How often each rule was right"),
      table(["Rule", "Incidents", "Real", "False alarm"], rules.map((r) => [ruleName(r.rule), r.incidents, r.real, r.false])),
      el("p", { class: "hint" }, "Counted from your reviews. An incident counts for every rule that fired in it.")] : []));
}

async function judge(incident, verdict) {
  const changed = await api(`/incidents/${incident.id}/review`,
    { verdict, note: $("note")?.value ?? incident.note });
  update(changed);
  if (verdict === null) return select(incident.id);
  toast(`Marked as ${VERDICT[verdict]}.`, guarded(async () => {
    $("toast").hidden = true;
    update(await api(`/incidents/${incident.id}/review`, { verdict: incident.verdict, note: changed.note }));
    await select(incident.id);
  }));
  const from = state.incidents.findIndex((i) => i.id === incident.id);
  const next = state.incidents.slice(from + 1).find((i) => !i.verdict) ?? state.incidents.find((i) => !i.verdict);
  if (next) await select(next.id);
  else { state.selected = null; history.replaceState(null, "", "#"); drawList(); showNothingSelected(); }
}

function update(incident) {
  const at = state.incidents.findIndex((i) => i.id === incident.id);
  if (at < 0) return false;
  state.incidents[at] = incident;
  const old = $("list").children[at];
  const focused = old.contains(document.activeElement);
  const fresh = row(incident);
  old.replaceWith(fresh);
  if (focused) fresh.firstChild.focus();
  return true;
}

document.addEventListener("keydown", (event) => {
  if (event.target.matches("input, select, textarea") || event.metaKey || event.ctrlKey || event.altKey || $("desk").hidden) return;
  const key = event.key.toLowerCase();
  const at = state.incidents.findIndex((i) => i.id === state.selected);
  const go = guarded(async (i) => {
    if (!state.incidents[i]) return;
    await select(state.incidents[i].id);
    $("list").children[i].scrollIntoView({ block: "nearest" });
  });
  if (key === "j") go(at + 1);
  else if (key === "k" && at > 0) go(at - 1);
  else if ((key === "r" || key === "f") && state.selected && state.current && !event.repeat)
    guarded(judge)(state.current, key === "r" ? "real" : "false");
});

// ---- live updates --------------------------------------------------------------------------

let socket, overviewTimer, retry = 1000;
function soon() { clearTimeout(overviewTimer); overviewTimer = setTimeout(guarded(loadOverview), 1000); }

function maybeStale() { state.stale = true; showNews(); soon(); }

function connect(reconnecting = false) {
  const address = new URL("/api/live", location.href);
  address.protocol = address.protocol.replace("http", "ws");
  const mine = socket = new WebSocket(address);
  mine.addEventListener("open", () => {
    retry = 1000;
    $("connection").textContent = "Live";
    $("connection").className = "";
    if (reconnecting) maybeStale();     // nobody told us what changed in between
  });
  mine.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.reload) return maybeStale();
    for (const incident of message.incidents) {
      if (!update(incident) && !incident.verdict) state.waiting.add(incident.id);
    }
    showNews();
    soon();
  });
  mine.addEventListener("close", (event) => {
    if (mine !== socket || $("desk").hidden) return;
    if (event.code === 4401) return showLogin();
    $("connection").textContent = "Not live, reconnecting";
    $("connection").className = "bad";
    setTimeout(() => { if (mine === socket && !$("desk").hidden) connect(true); }, retry);
    retry = Math.min(retry * 2, 30000);
  });
}

async function start() {
  const me = await api("/me");
  $("login").hidden = true;
  $("desk").hidden = false;
  $("user").textContent = me.name;
  state.selected = null;
  await Promise.all([loadOverview(), loadList()]);
  connect();
  const linked = location.hash.slice(1);
  if (linked) await guarded(select)(linked);
}

setInterval(() => { if (!$("desk").hidden) guarded(loadOverview)(); }, 30000);
let resizeTimer;
addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => { if (!$("desk").hidden) guarded(loadOverview)(); }, 200); });
guarded(start)();
