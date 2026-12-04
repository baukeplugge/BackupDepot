"use strict";
// Pages Monitor, Access, Firewall, Update, Administration, Syslog and Backup.
// Uses $, api, fill, message, guard and words from mgmt.js (only needed when called).
const SVG = "http://www.w3.org/2000/svg";
let updateTimer = null;
let accessState = {};
const ACCESS = [
  ["ssh", "SSH service (SFTP backups and SSH)", "All backups to this appliance fail while it is off."],
  ["rootSsh", "SSH login for root", "Root can no longer log in over SSH."],
  ["console", "VM console login", "You can no longer log in on the console in vCenter."],
];

// Draws a simple line chart in SVG.
function chart(id, samples, series, max) {
  const box = $(id);
  if (samples.length < 2) { box.textContent = "Collecting data, the first points appear after two minutes."; return; }
  const top = max || Math.max(1, ...samples.flatMap((s) => series.map(([key]) => s[key])));
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 1000 100");
  svg.setAttribute("preserveAspectRatio", "none");
  for (const [key, , kind] of series) {
    const line = document.createElementNS(SVG, "polyline");
    line.setAttribute("class", kind);
    line.setAttribute("points", samples.map((s, i) => `${(1000 * i) / (samples.length - 1)},${100 - (100 * s[key]) / top}`).join(" "));
    svg.append(line);
  }
  const legend = document.createElement("div");
  legend.className = "legend";
  for (const [key, label, kind] of series) {
    legend.append(Object.assign(document.createElement("span"), { className: kind, textContent: `${label}: ${samples.at(-1)[key]}` }));
  }
  const range = Object.assign(document.createElement("span"), {
    textContent: `top = ${Math.round(top)}, ${new Date(samples[0].time * 1000).toLocaleTimeString()} - ${new Date(samples.at(-1).time * 1000).toLocaleTimeString()}`,
  });
  legend.append(range);
  box.replaceChildren(svg, legend);
}

// Shows the pending certificate request, if any.
function showCsr(csr) {
  $("csr-text").textContent = csr || "";
  $("csr-result").hidden = !csr;
}

// Loads the selected log.
async function showLog() {
  $("log-text").textContent = (await api(`extra/logs?unit=${$("log-unit").value}`)).text;
}

const pageLoaders = {
  // Sessions: open connections, with a button to disconnect.
  async sessions() {
    const data = await api("extra/sessions");
    fill("sessiontable", data.connections.length ? data.connections.map((c) => [c.service, c.client, c.user || "-", c.kind || "-", ""]) : [["No open sessions", "", "", "", ""]],
      ["Service", "Client address", "User", "Type", ""]);
    data.connections.forEach((c, i) => {
      if (!c.closable) return;
      const button = Object.assign(document.createElement("button"), { type: "button", className: "action", textContent: "Disconnect" });
      button.onclick = guard(async () => {
        if (!confirm(`Disconnect ${c.service} session of ${c.user || "unknown user"} from ${c.client}? A running backup or command in it is aborted.`)) return;
        await api("extra/sessions/disconnect", { id: c.id });
        await new Promise((resolve) => setTimeout(resolve, 1000));   // the process needs a moment to stop
        await pageLoaders.sessions();
        message("Session disconnected.");
      });
      $("sessiontable").rows[i + 1].cells[4].append(button);
    });
    fill("disktable", data.disk.length ? data.disk.map((d) => [d.process, String(d.pid), d.path]) : [["Nothing is using the backup disk", "", ""]],
      ["Process", "PID", "Open folder or file"]);
  },
  async monitor() {
    const { samples } = await api("extra/monitor");
    const now = samples.at(-1);
    $("tiles").replaceChildren(...[["CPU", now && `${now.cpu}%`], ["Memory", now && `${now.memory}%`],
      ["Received", now && `${now.rx} KB/s`], ["Sent", now && `${now.tx} KB/s`]].map(([label, value]) => {
      const tile = Object.assign(document.createElement("div"), { className: "panel" });
      tile.append(Object.assign(document.createElement("span"), { className: "hint", textContent: label }),
        Object.assign(document.createElement("strong"), { textContent: value ?? "-" }));
      return tile;
    }));
    chart("chart-load", samples, [["cpu", "CPU %", "first"], ["memory", "Memory %", "second"]], 100);
    chart("chart-net", samples, [["rx", "Received KB/s", "first"], ["tx", "Sent KB/s", "second"]]);
    await showLog();
  },
  async access() {
    accessState = await api("extra/access");
    fill("accesstable", ACCESS.map(([key, label]) => [label, accessState[key] ? "Activated" : "Deactivated"]));
  },
  async firewall() {
    const data = await api("extra/firewall");
    $("firewall-fields").replaceChildren(...Object.entries(data.ports).map(([port, label]) => {
      const field = Object.assign(document.createElement("label"), { textContent: `Port ${port}: ${label}` });
      field.append(Object.assign(document.createElement("input"), { name: port, value: (data.rules[port] || []).join(" "), placeholder: `everyone (your address: ${data.client})` }));
      return field;
    }));
  },
  async update() {
    const data = await api("extra/update");
    $("update-state").textContent = data.running ? "An update is running..." : "";
    $("update-log").textContent = data.log;
    $("update-check").disabled = data.running;
    clearTimeout(updateTimer);
    if (data.running && location.hash === "#update") updateTimer = setTimeout(() => pageLoaders.update().catch(() => {}), 5000);
  },
  async protocols() {
    const data = await api("extra/protocols");
    const form = $("protocol-form");
    for (const key of ["ftp", "ftps", "http", "https"]) form[key].checked = data[key];
    form.clients.value = data.nfs.clients.join(" ");
    $("nfs-folders").replaceChildren(...data.folders.filter((name) => !name.includes("/")).map((name) => {
      const label = document.createElement("label");
      label.append(Object.assign(document.createElement("input"), { type: "checkbox", value: name, checked: data.nfs.folders.includes(name), className: "inline" }), ` /${name}`);
      return label;
    }));
    const host = location.hostname;
    const rows = [["SFTP", `sftp://${host}:22/<folder>`]];
    if (data.ftps) rows.push(["FTPS", `ftps://${host}:21/<folder>`]);
    if (data.ftp) rows.push(["FTP", `ftp://${host}:21/<folder>`]);
    if (data.https) rows.push(["HTTPS", `https://${host}:8443/<folder>`]);
    if (data.http) rows.push(["HTTP", `http://${host}:80/<folder>`]);
    for (const name of data.nfs.folders) rows.push(["NFS", `nfs://${host}/backup/${name}`]);
    fill("locations", rows.map((r) => [...r, ""]), ["Protocol", "Location", ""]);
    rows.forEach(([, address], i) => {
      const button = Object.assign(document.createElement("button"), { type: "button", className: "action", textContent: "Copy" });
      button.onclick = guard(async () => {
        await navigator.clipboard.writeText(address);
        message("Address copied.");
      });
      $("locations").rows[i + 1].cells[2].append(button);
    });
  },
  async quota() {
    const data = await api("extra/quota");
    $("quota-state").textContent = `Checked every ${data.seconds} seconds and when you save.`;
    const kinds = { OK: "good", Warning: "warn", Blocked: "warn" };
    fill("quotatable", data.folders.map((f) => [`/${f.folder}`, f.used == null ? "-" : gb(f.used), { text: f.status, kind: kinds[f.status] }, ""]),
      ["Folder", "Used", "Status", "Limit (GB)"]);
    data.folders.forEach((f, i) => {
      const input = Object.assign(document.createElement("input"), { type: "number", min: 0, step: 1, value: f.gb, ariaLabel: `Limit for ${f.folder}` });
      const button = Object.assign(document.createElement("button"), { type: "button", className: "action", textContent: "Save" });
      button.onclick = guard(async () => {
        message("Applying the limit...");
        await api("extra/quota", { folder: f.folder, gb: Number(input.value) });
        await pageLoaders.quota();
        message("Limit saved.");
      });
      $("quotatable").rows[i + 1].cells[3].append(input, button);
    });
  },
  async administration() {
    const { expires } = await api("extra/administration");
    $("expiry-form").days.value = expires ?? "";
    const tls = await api("extra/tls");
    $("tls-info").textContent = tls.text;
    const form = $("csr-form");
    // Suggest the name in the address bar, unless that is an IP address.
    if (!form.commonName.value && !/^[\d.]+$|:/.test(location.hostname)) form.commonName.value = location.hostname;
    showCsr(tls.csr);
    $("twostep-recovery").hidden = true;       // shown once
    await showTwoStep();
    $("session-form").idle.value = session.idle;
    $("session-form").max.value = session.max;
  },
  async backup() {
    const data = await api("extra/exports");
    const form = $("schedule-form");
    form.every.value = data.every;
    form.keep.value = data.keep;
    form.encrypted.checked = data.encrypted;
    form.passphrase.value = "";
    $("export-state").textContent = data.error ? `Last scheduled export failed: ${data.error}` : data.files.length ? "" : "No exports saved yet.";
    fill("exporttable", data.files.map((f) => [f.name, new Date(f.time * 1000).toLocaleString(), ""]), data.files.length ? ["File", "Made", ""] : null);
    data.files.forEach((f, i) => {
      const button = Object.assign(document.createElement("button"), { type: "button", className: "action", textContent: "Download" });
      button.onclick = guard(async () => saveFile(f.name, JSON.stringify(await api("extra/exports/download", { name: f.name }), null, 2), "application/json"));
      $("exporttable").rows[i + 1].cells[2].append(button);
    });
  },
  async syslog() {
    const data = await api("extra/syslog");
    const form = $("syslog-form");
    form.host.value = data.host || "";
    form.port.value = data.port || 514;
    form.protocol.value = data.protocol || "udp";
    $("syslog-state").textContent = !data.host ? "Forwarding is off." : data.error ? `Error: ${data.error}` : `Forwarding to ${data.host}:${data.port} (${data.protocol}).`;
  },
};

// Offers text as a download.
function saveFile(name, text, type) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  link.click();
  URL.revokeObjectURL(link.href);
}

// State of the two-step verification of root.
let twoStepOn = false;
async function showTwoStep() {
  twoStepOn = (await api("extra/totp")).enabled;
  $("twostep-state").textContent = twoStepOn ? "On: logging in asks for a code from your authenticator app."
    : "Off. Adds a code from an authenticator app to the root password.";
  $("twostep-button").textContent = twoStepOn ? "Switch off" : "Set up";
  $("twostep-setup").hidden = true;
  $("twostep-qr").replaceChildren();
  $("twostep-key").textContent = "";
}

function wireTwoStep() {
  $("twostep-form").onsubmit = async (event) => {
    event.preventDefault();
    message("");
    const form = event.target;
    try {
      const data = await api("extra/totp", { action: twoStepOn ? "disable" : "start", current: form.current.value });
      form.current.value = "";
      $("twostep-recovery").hidden = true;
      if (twoStepOn) {
        await showTwoStep();
        message("Two-step verification switched off.");
        return;
      }
      const code = qrCanvas(data.uri, "QR code for your authenticator app");
      $("twostep-qr").replaceChildren(...(code ? [code] : []));
      $("twostep-key").textContent = data.secret;
      $("twostep-setup").hidden = false;
    } catch (error) { message(error.message, true); }
  };
  $("twostep-confirm").onsubmit = async (event) => {
    event.preventDefault();
    const form = event.target;
    try {
      const done = await api("extra/totp", { action: "enable", code: form.code.value });
      form.code.value = "";
      await showTwoStep();
      $("twostep-codes").textContent = done.recovery.join("\n");
      $("twostep-recovery").hidden = false;
      message("Two-step verification is on.");
    } catch (error) { message(error.message, true); }
  };
}

// Loads the data of the selected page.
function openPage(page) {
  if (pageLoaders[page]) pageLoaders[page]().catch((error) => message(error.message, true));
}

// Wires the buttons of the extra pages.
function wirePages() {
  wireTwoStep();
  $("schedule-form").onsubmit = guard(async () => {
    const form = $("schedule-form");
    await api("extra/exports", { every: form.every.value, keep: Number(form.keep.value), encrypted: form.encrypted.checked, passphrase: form.passphrase.value });
    await pageLoaders.backup();
    message("Schedule saved.");
  });
  $("export-now").onclick = guard(async () => {
    message("Exporting...");
    await api("extra/exports/run", {});
    await pageLoaders.backup();
    message("Export saved.");
  });
  $("recovery-download").onclick = guard(async () => {
    const { text } = await api("extra/recovery", {});
    saveFile(`backup-depot-recovery-${new Date().toISOString().slice(0, 10)}.md`, text, "text/markdown");
  });  $("session-form").onsubmit = guard(async () => {
    const form = $("session-form");
    const next = { idle: Number(form.idle.value), max: Number(form.max.value) };
    await api("extra/session", next);
    session = next;
    message("Saved.");
  });
  // Tabs work within their own page.
  document.querySelectorAll("[data-tab]").forEach((button) => {
    button.onclick = () => {
      message("");
      const section = button.closest("section");
      section.querySelectorAll("[data-tab]").forEach((b) => b.setAttribute("aria-selected", String(b === button)));
      section.querySelectorAll("[data-panel]").forEach((p) => { p.hidden = p.dataset.panel !== button.dataset.tab; });
    };
  });
  $("log-refresh").onclick = guard(showLog);
  const showTimes = (results) => {
    $("ntpresults").hidden = false;
    fill("ntpresults", results.map((r) => [r.server,
      r.error ? { text: `No time: ${r.error}`, kind: "warn" } : { text: "Answers", kind: "good" },
      r.error ? "-" : `${r.offset > 0 ? "+" : ""}${r.offset} s`, r.error ? "-" : `${r.delay} ms`]),
    ["Server", "Result", "Difference with this clock", "Response time"]);
  };
  $("ntp-test").onclick = guard(async () => {
    message("Asking the time servers...");
    const typed = $("ntp").hidden ? [] : words($("ntp").servers.value);
    showTimes((await api("extra/time/test", { servers: typed })).results);
    message("");
  });
  $("ntp-sync").onclick = guard(async () => {
    message("Synchronizing...");
    const data = await api("extra/time/sync", {});
    showTimes(data.results);
    await load(false);
    const done = data.synchronised && data.results.some((r) => !r.error && Math.abs(r.offset) < 1);
    message(done ? "The clock is synchronized." : "Not synchronized yet; see the results below and check again in a minute.", !done);
  });
  $("monitor-refresh").onclick = guard(pageLoaders.monitor);
  $("log-unit").onchange = guard(showLog);
  $("sessions-refresh").onclick = guard(pageLoaders.sessions);
  $("log-download").onclick = guard(async () => {
    const unit = $("log-unit").value;
    const { text } = await api(`extra/logs/download?unit=${unit}`);
    const link = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([text], { type: "text/plain" })),
      download: `backup-appliance-${unit}-${new Date().toISOString().slice(0, 19).replace(/:/g, "")}.log`,
    });
    link.click();
    URL.revokeObjectURL(link.href);
  });
  $("access-edit").onclick = guard(async () => {
    await pageLoaders.access();
    for (const [key] of ACCESS) $("access-form")[key].checked = accessState[key];
    $("access-error").textContent = "";
    $("access-dialog").showModal();
  });
  document.querySelectorAll("#access-dialog [data-close]").forEach((b) => { b.onclick = () => $("access-dialog").close(); });
  $("access-form").onsubmit = async (event) => {
    event.preventDefault();
    const form = $("access-form");
    // Switch on first, then off: that way one way in always remains.
    const changes = ACCESS.filter(([key]) => form[key].checked !== accessState[key])
      .sort((a, b) => Number(form[b[0]].checked) - Number(form[a[0]].checked));
    const off = changes.filter(([key]) => !form[key].checked);
    if (off.length && !confirm(off.map(([, label, warning]) => `Deactivate ${label}? ${warning}`).join("\n"))) return;
    try {
      for (const [key] of changes) await api("extra/access", { setting: key, enabled: form[key].checked });
      form.closest("dialog").close();
      message(changes.length ? "Access settings saved." : "");
    } catch (error) { $("access-error").textContent = error.message; }
    await pageLoaders.access().catch((error) => message(error.message, true));
  };
  $("firewall-form").onsubmit = guard(async () => {
    const rules = Object.fromEntries([...$("firewall-form").querySelectorAll("input")].map((i) => [i.name, words(i.value)]));
    if (!confirm("Apply these firewall rules? Systems that are not listed are blocked immediately.")) return;
    await api("extra/firewall", { rules });
    await pageLoaders.firewall();
    message("Firewall rules applied.");
  });
  $("update-check").onclick = guard(async () => {
    $("update-state").textContent = "Checking, this can take a minute...";
    try {
      const { packages } = await api("extra/update/check", {});
      $("update-state").textContent = packages.length ? `${packages.length} updates available.` : "The appliance is up to date.";
      fill("updatetable", packages.map((p) => [p.name, p.version]), packages.length ? ["Package", "Version"] : null);
      $("update-install").hidden = !packages.length;
    } catch (error) { $("update-state").textContent = ""; throw error; }
  });
  $("update-install").onclick = guard(async () => {
    if (!confirm("Install all updates now? Take a VM snapshot first. Services may restart.")) return;
    await api("extra/update/install", {});
    $("update-install").hidden = true;
    await pageLoaders.update();
  });
  $("protocol-form").onsubmit = guard(async () => {
    const form = $("protocol-form");
    const body = Object.fromEntries(["ftp", "ftps", "http", "https"].map((k) => [k, form[k].checked]));
    body.nfs = { clients: words(form.clients.value), folders: [...$("nfs-folders").querySelectorAll("input:checked")].map((i) => i.value) };
    if ((body.ftp || body.http) && !confirm("FTP and HTTP send passwords and backups without encryption. Continue?")) return;
    message("Applying...");
    await api("extra/protocols", body);
    await pageLoaders.protocols();
    message("Protocols saved.");
  });
  $("disk-expand").onclick = guard(async () => {
    message("Expanding...");
    const { before, after } = await api("extra/disk/expand", {});
    await load(false);
    message(after > before ? `The backup disk grew from ${gb(before)} to ${gb(after)}.`
      : `Nothing to expand: the file system already uses the whole disk (${gb(after)}). Did you enlarge it in vCenter?`);
  });
  $("password-form").onsubmit = guard(async () => {
    const form = $("password-form");
    if (form.next.value !== form.again.value) throw new Error("The new passwords differ.");
    await api("extra/password", { current: form.current.value, new: form.next.value });
    form.reset();
    message("Root password changed.");
  });
  $("expiry-form").onsubmit = guard(async () => {
    const value = $("expiry-form").days.value;
    await api("extra/expiry", { days: value ? Number(value) : null });
    message("Password expiration saved.");
  });
  $("syslog-form").onsubmit = guard(async () => {
    const form = $("syslog-form");
    await api("extra/syslog", { host: form.host.value.trim(), port: Number(form.port.value), protocol: form.protocol.value });
    await pageLoaders.syslog();
    message("Syslog settings saved.");
  });
  const backupForm = $("backup-form");
  backupForm.encrypt.onchange = () => {
    const on = backupForm.encrypt.checked;
    $("backup-passphrase").hidden = !on;
    $("backup-plain").hidden = on;
    backupForm.passphrase.required = backupForm.again.required = on;
    if (!on) backupForm.passphrase.value = backupForm.again.value = "";
  };
  backupForm.onsubmit = guard(async () => {
    const encrypt = backupForm.encrypt.checked;
    if (encrypt && backupForm.passphrase.value !== backupForm.again.value) throw new Error("The passphrases differ.");
    const data = await api("extra/backup", { passphrase: encrypt ? backupForm.passphrase.value : "" });
    backupForm.passphrase.value = backupForm.again.value = "";
    const link = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" })),
      download: `backup-appliance-config-${new Date().toISOString().slice(0, 10)}${encrypt ? "-encrypted" : ""}.json`,
    });
    link.click();
    URL.revokeObjectURL(link.href);
  });
  $("restore").onclick = guard(async () => {
    const file = $("restore-file").files[0];
    if (!file) throw new Error("Choose a configuration file first.");
    let backup;
    try { backup = JSON.parse(await file.text()); } catch { throw new Error("The file is not valid JSON."); }
    if (!confirm("Restore this configuration? Web users are replaced.")) return;
    message("Restoring...");
    const { warnings } = await api("extra/restore", { backup, passphrase: $("restore-passphrase").value });
    $("restore-passphrase").value = "";
    message(["Configuration restored. Check retention before switching it on again.", ...warnings].join(" "), warnings.length > 0);
  });
  const certificateDone = "Certificate installed. The services restart: reload this page in a few seconds and accept the new certificate.";
  $("tls-form").onsubmit = guard(async () => {
    const form = $("tls-form");
    const [certificate, key] = [form.certificate.files[0], form.key.files[0]];
    if (!certificate) throw new Error("Choose the certificate.");
    if (!confirm("Install this certificate? The web services restart.")) return;
    await api("extra/tls", { certificate: await certificate.text(), key: key ? await key.text() : "" });
    form.reset();
    message(certificateDone);
  });
  $("csr-form").onsubmit = guard(async () => {
    const form = $("csr-form");
    if (!$("csr-result").hidden && !confirm("Replace the pending request? A certificate for it can then no longer be installed.")) return;
    message("Generating...");
    const body = Object.fromEntries(["commonName", "organisation", "unit", "city", "state", "country"].map((k) => [k, form[k].value.trim()]));
    body.names = words(form.names.value);
    body.bits = Number(form.bits.value);
    showCsr((await api("extra/csr", body)).csr);
    message("CSR generated. Download it and have your certificate authority sign it.");
  });
  $("csr-download").onclick = () => {
    const link = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([$("csr-text").textContent], { type: "application/pkcs10" })),
      download: "backup-appliance.csr",
    });
    link.click();
    URL.revokeObjectURL(link.href);
  };
  $("tls-selfsigned").onclick = guard(async () => {
    if (!confirm("Replace the certificate with a new self-signed one? Browsers and plug-ins must trust it again.")) return;
    await api("extra/tls", { selfSigned: true });
    message(certificateDone);
  });
  $("hostname-form").onsubmit = guard(async () => {
    const form = $("hostname-form");
    if (!confirm(`Change the host name to ${form.hostName.value}? The web interface restarts.`)) return;
    message("Changing...");
    const { hostName } = await api("hostname", { hostName: form.hostName.value, certificate: form.certificate.checked });
    message(`Host name changed to ${hostName}.`);
  });
}
