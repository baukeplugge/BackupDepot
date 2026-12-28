"use strict";
const $ = (id) => document.getElementById(id);
const PAGES = ["summary", "monitor", "access", "networking", "firewall", "time", "services", "update",
  "administration", "syslog", "backup", "protocols", "quota", "sessions", "help", "about"];
let token = sessionStorage.getItem("mgmt") || "";
let pending = false;
let opened = false;
let session = { idle: 15, max: 480 };      // minutes; replaced by the server's setting

const SERVICES = {
  sshd: "SSH server: receives the SFTP backups and allows SSH logins.",
  backupweb: "Web interface on port 443: overview, retention, users, notifications and plug-ins.",
  "backupadmin.path": "Waits for changes to backup users and folders from the web interface and carries them out.",
  "systemd-timesyncd": "Keeps the clock in step with the time servers.",
  iptables: "Firewall: allows only the ports the appliance uses.",
};

// First-use tour of the management page.
const TOUR = [
  { title: "Welcome to Backup Depot", text: "This page manages the appliance itself. A short tour shows where everything is. You can skip it and start it later from the root menu." },
  ...[
    ["summary", "Summary", "Health, storage and uptime at a glance."],
    ["networking", "Networking", "Address, DNS and host name. A new address must be confirmed within 3 minutes."],
    ["time", "Time", "Set the time servers, test them and synchronize the clock."],
    ["services", "Services", "The services of the appliance, what they do and whether they run."],
    ["administration", "Administration", "Root password, certificate and two-step verification."],
    ["backup", "Backup", "Export the configuration of the appliance and import it again."],
    ["protocols", "Protocols", "How products can deliver backups, with the address to use."],
    ["help", "Help", "Explanations for every page."],
  ].map(([page, title, text]) => ({ page, title, text, target: `.sidenav a[href="#${page}"]` })),
];

// What stopping a service means, asked before doing it.
const STOP_WARNINGS = {
  sshd: "All SFTP backups and SSH logins fail while it is stopped.",
  backupweb: "The web interface on port 443 and the plug-ins are unavailable, and retention does not run.",
  "backupadmin.path": "Changes to backup users and folders from the web interface wait until it runs again.",
  "systemd-timesyncd": "The clock is no longer synchronized.",
  iptables: "THE FIREWALL IS SWITCHED OFF: every listening port is reachable from the network.",
};

// Start, Stop and Restart for one service.
function serviceButtons(service) {
  const actions = service.state === "active" ? [["restart", "Restart"], ["stop", "Stop"]] : [["start", "Start"]];
  return actions.map(([action, label]) => {
    const button = Object.assign(document.createElement("button"), { type: "button", className: "action", textContent: label });
    button.setAttribute("aria-label", `${label} ${service.name}`);
    button.onclick = guard(async () => {
      if (action === "stop" && !confirm(`Stop ${service.name}? ${STOP_WARNINGS[service.name] || ""} It starts again after a reboot if its startup type is enabled.`)) return;
      if (action === "restart" && !confirm(`Restart ${service.name}? It is briefly unavailable.`)) return;
      message(`${label}: ${service.name}...`);
      await api("extra/service", { name: service.name, action });
      await load(false);
      message(`${label} of ${service.name} done.`);
    });
    return button;
  });
}

// Message at the top of the page.
function message(text, bad) {
  $("message").hidden = !text;
  $("message").textContent = text || "";
  $("message").classList.toggle("bad", Boolean(bad));
}

// Management API call with the session token.
async function api(path, body) {
  const options = { headers: { "X-Mgmt-Token": token } };
  if (body) {
    options.method = "POST";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(`api/${path}`, options);
  const data = await response.json();
  if (response.status === 401 && path !== "login") showLogin();
  if (!response.ok) throw Object.assign(new Error(data.error || response.statusText), { totp: data.totp });
  return data;
}

// Clears the session and shows the login screen.
function showLogin() {
  tour.stop();
  token = "";
  opened = false;
  sessionStorage.removeItem("mgmt");
  $("app").hidden = true;
  $("loginpage").hidden = false;
}

// Rows with text cells; a cell may also be {text, kind} for a status mark.
function fill(id, rows, headers) {
  const line = (cells, tag) => {
    const tr = document.createElement("tr");
    for (const cell of cells) {
      const node = document.createElement(tag);
      node.textContent = cell?.text ?? cell;
      if (cell?.kind) node.className = cell.kind;
      tr.append(node);
    }
    return tr;
  };
  $(id).replaceChildren(...(headers ? [line(headers, "th")] : []), ...rows.map((r) => line(r, "td")));
}

const gb = (n) => `${(n / 1024 ** 3).toFixed(1)} GB`;
const words = (text) => text.split(/[\s,]+/).filter(Boolean);
const grade = (percent, limit) => (percent < limit ? { text: `Good (${percent}%)`, kind: "good" } : { text: `Warning (${percent}%)`, kind: "warn" });

// Shows the page named in the address.
function route() {
  const page = PAGES.includes(location.hash.slice(1)) ? location.hash.slice(1) : "summary";
  document.querySelectorAll("[data-page]").forEach((s) => { s.hidden = s.dataset.page !== page; });
  document.querySelectorAll(".sidenav a").forEach((a) => {
    if (a.hash === `#${page}`) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  for (const id of ["network", "ntp", "ntpresults"]) $(id).hidden = true;
  if (token && !$("app").hidden) openPage(page);
}

// A newer version of Backup Depot on GitHub.
async function checkRelease(force) {
  const r = await api(force ? "extra/release?force=1" : "extra/release");
  $("release-state").textContent = r.newer ? `Version ${r.latest} is available. This appliance runs ${r.current}.`
    : r.error || `Version ${r.current} is up to date.`;
  $("release-links").hidden = !r.newer;
  $("release-download").href = r.download;
  $("release-page").href = r.page;
  $("release-notice").hidden = !r.newer;
  $("release-notice-text").textContent = `Backup Depot ${r.latest} is available.`;
}
$("release-check").onclick = () => checkRelease(true).catch((error) => message(error.message, true));

// forms: also fill the input fields; not on periodic refresh, that would overwrite typing.
async function load(forms) {
  const s = await api("status");
  session = s.session;
  $("loginpage").hidden = true;
  $("app").hidden = false;
  if (forms && !opened) { opened = true; openPage(location.hash.slice(1)); tour.first("tour:mgmt", TOUR); checkRelease().catch(() => {}); }
  const now = new Date(s.time * 1000).toUTCString();
  $("clock").textContent = now;

  const facts = [["Hostname", s.hostName], ["Product", "Backup Depot"], ["Operating system", s.release],
    ["Uptime", `${Math.floor(s.uptime / 86400)} days ${Math.floor((s.uptime % 86400) / 3600)} hours ${Math.floor((s.uptime % 3600) / 60)} minutes`]];
  $("facts").replaceChildren(...facts.flatMap(([label, value]) => [
    Object.assign(document.createElement("dt"), { textContent: `${label}:` }),
    Object.assign(document.createElement("dd"), { textContent: value })]));

  const used = (d) => Math.round((100 * d.used) / d.total);
  const full = Math.max(...s.disks.map(used));
  const stopped = s.services.some((x) => x.state !== "active");
  const bad = stopped || full >= 90 || s.health.cpu >= 90 || s.health.memory >= 90 || s.health.swap >= 80;
  fill("health", [
    ["Overall Health", bad ? { text: "Warning", kind: "warn" } : { text: "Good", kind: "good" }],
    ["CPU", grade(s.health.cpu, 90)], ["Memory", grade(s.health.memory, 90)], ["Storage", grade(full, 90)],
    ["Swap", grade(s.health.swap, 80)],
    ["TLS certificate", s.certificateDays === null || s.certificateDays === undefined ? "-" : s.certificateDays <= 30
      ? { text: s.certificateDays < 0 ? "Expired" : `Expires in ${s.certificateDays} days`, kind: "warn" } : { text: `Good (${s.certificateDays} days)`, kind: "good" }],
    ["Services", stopped ? { text: "Warning", kind: "warn" } : { text: "Good", kind: "good" }]]);
  fill("storage", s.disks.map((d) => [d.path, `${gb(d.used)} of ${gb(d.total)}`, `${gb(d.free)} free`]));

  $("about-version").textContent = `Backup Depot version ${s.version}.`;
  $("about-license").textContent = `Open source under the ${s.about.license} license.`;
  fill("about-languages", s.about.languages, ["Language", "Used for"]);
  fill("about-software", s.about.software, ["Software", "License", "Used for"]);

  const n = s.network;
  fill("nettable", [["Hostname", s.hostName], ["DNS Servers", n.dns.join(", ")], ["Search domain", n.domain || "-"],
    ["Interface", n.interface], ["MAC Address", n.mac], ["IPv4 Address", `${n.address} / ${n.prefix}`],
    ["IPv4 Default Gateway", n.gateway]]);
  fill("zonetable", [["Time zone", s.timezone]]);
  fill("timetable", [["Mode", "NTP"],
    ["Time servers", s.ntp.join(", ") || "default"],
    ["Synchronization", s.synchronised ? { text: "Synchronized", kind: "good" } : { text: "Not synchronized", kind: "warn" }],
    ["Current server time", now]]);
  fill("services", s.services.map((x) => [x.name, SERVICES[x.name] || "-", x.startup,
    x.state === "active" ? { text: "Healthy", kind: "good" } : { text: "Not healthy", kind: "warn" }, x.state, ""]),
  ["Name", "Description", "Startup Type", "Health", "State", "Actions"]);
  s.services.forEach((x, i) => { $("services").rows[i + 1].cells[5].append(...serviceButtons(x)); });

  pending = Boolean(s.pending);
  $("pending").hidden = !pending;
  if (pending) {
    $("pending-text").textContent = `New address ${s.pending.address}: the old settings return in ${s.pending.seconds} seconds unless you keep them from https://${s.pending.address}:5480/`;
  }
  if (forms) {
    $("hostname-form").hostName.value = s.hostName;
    $("ntp").servers.value = s.ntp.join(" ");
    const form = $("network");
    for (const key of ["address", "prefix", "gateway", "domain"]) form[key].value = n[key];
    form.dns.value = n.dns.join(" ");
  }
}

// Wraps an action: clear the message and show errors.
const guard = (action) => async (event) => {
  event?.preventDefault();
  message("");
  document.querySelectorAll(".menu").forEach((m) => { m.open = false; });
  try { await action(); } catch (error) { message(error.message, true); }
};

$("login").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.target;
  $("login-error").textContent = "";
  try {
    token = (await api("login", { username: form.username.value, password: form.password.value, code: form.code.value })).token;
    sessionStorage.setItem("mgmt", token);
    lastActive = lastPing = Date.now();
    form.password.value = form.code.value = "";
    form.code.hidden = true;
    message("");      // drop the "Not logged in" left from the expired session
    await load(true);
  } catch (error) {
    if (error.totp) {
      form.code.hidden = false;
      form.code.value = "";
      form.code.focus();
    }
    $("login-error").textContent = error.message;
  }
};
$("tour-start").onclick = guard(async () => tour.start("tour:mgmt", TOUR));
// Idle timeout in the browser; the server enforces it too. Activity keeps the session alive.
let lastActive = Date.now();
let lastPing = Date.now();
async function signOutWhenIdle() {
  if (!token || Date.now() - lastActive < session.idle * 60000) return false;
  const minutes = session.idle;
  try { await api("logout", {}); } catch { /* the server ended it already */ }
  showLogin();
  $("login-error").textContent = `Signed out after ${minutes} minutes without activity.`;
  return true;
}
for (const type of ["pointerdown", "pointermove", "keydown", "wheel"]) {
  document.addEventListener(type, async () => {
    if (await signOutWhenIdle()) return;      // for example after the computer slept
    lastActive = Date.now();
    if (token && Date.now() - lastPing > 60000) {
      lastPing = Date.now();
      api("extra/ping").catch(() => {});
    }
  }, { passive: true });
}
setInterval(signOutWhenIdle, 15000);
$("logout").onclick = async () => { try { await api("logout", {}); } finally { showLogin(); } };
document.querySelectorAll("[data-edit]").forEach((button) => {
  button.onclick = guard(async () => { await load(true); $(button.dataset.edit).hidden = false; });
});
document.querySelectorAll("[data-cancel]").forEach((button) => {
  button.onclick = () => { button.closest("form").hidden = true; };
});
$("ntp").onsubmit = guard(async () => {
  await api("ntp", { servers: words($("ntp").servers.value) });
  $("ntp").hidden = true;
  await load(false);
  message("Time servers saved.");
});
$("network").onsubmit = guard(async () => {
  const form = $("network");
  const address = form.address.value.trim();
  if (!confirm(`Apply these network settings? You then have 3 minutes to open https://${address}:5480/ and keep them.`)) return;
  await api("network", {
    address, prefix: Number(form.prefix.value), gateway: form.gateway.value.trim(),
    dns: words(form.dns.value), domain: form.domain.value.trim(),
  });
  form.hidden = true;
  message(`Applying. Open https://${address}:5480/, log in and choose Keep these settings.`);
});
$("confirm-network").onclick = guard(async () => {
  await api("network/confirm", {});
  await load(true);
  message("Network settings kept.");
});
$("revert-network").onclick = guard(async () => {
  await api("network/revert", {});
  message("Reverting to the previous settings.");
});
for (const [id, text] of [["reboot", "Reboot"], ["shutdown", "Shutdown"]]) {
  $(id).onclick = guard(async () => {
    if (!confirm(`${text} the appliance now? Running backups are interrupted.`)) return;
    await api(id, {});
    message(`${text} started.`);
  });
}
window.addEventListener("hashchange", () => { message(""); route(); });
// Top bar menus close on an outside click (also on the other menu) and with Escape.
const closeMenus = (except) => document.querySelectorAll(".menu").forEach((m) => { if (m !== except) m.open = false; });
document.addEventListener("click", (event) => closeMenus(event.target.closest(".menu")));
document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeMenus(); });

// Refresh only while a change is pending.
setInterval(() => { if (token && pending) load(false).catch(() => {}); }, 5000);
wirePages();
route();
if (token) load(true).catch(showLogin); else showLogin();
