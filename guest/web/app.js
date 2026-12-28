"use strict";
// All paths are relative, so the page also works behind a (plug-in) proxy.
// File names come from the backup source: show them through textContent only.
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
// In an iframe the browser may block storage; the session then only lives in memory.
const store = {
  get(key) { try { return sessionStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { if (value === null) sessionStorage.removeItem(key); else sessionStorage.setItem(key, value); } catch { /* not available */ } },
};
let token = store.get("token") || "";
const isAdmin = () => summary?.me.role === "admin";
let summary = null;
let selected = "";

// Creates a DOM element; text never enters the page as HTML.
function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props || {});
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}
const bytes = (n) => {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
};
const date = (t) => (t ? new Date(t * 1000).toLocaleString() : "-");
const badge = (text, kind) => el("span", { className: `badge ${kind}`, textContent: text });
const card = (title, ...children) => el("section", { className: "card" }, title ? el("h2", { textContent: title }) : null, ...children);

// Table, or a message when there are no rows.
function table(headers, rows, emptyText) {
  if (!rows.length) return el("div", { className: "empty", textContent: emptyText });
  return el("div", { className: "tablewrap" }, el("table", null,
    el("thead", null, el("tr", null, ...headers.map((h) => el("th", { textContent: h })))),
    el("tbody", null, ...rows.map((cells) => el("tr", null, ...cells.map((c) => el("td", { className: "path" }, c)))))));
}

// Message at the top of the page.
function message(text, bad) {
  const box = $("message");
  box.hidden = !text;
  box.textContent = text || "";
  box.classList.toggle("bad", Boolean(bad));
}

// API call; a 401 takes you back to the login screen.
let renewing = null;
function renewVsphereSession() {
  // Silently renew an expired vSphere session; vCenter then checks the rights again.
  renewing ||= vsphereToken().finally(() => { renewing = null; });
  return renewing;
}

async function api(path, body, retried) {
  const options = { headers: { "X-Backup-Token": token } };
  if (body) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(`api/v1/${path}`, options);
  const data = await response.json();
  if (response.status === 401 && !retried && token && store.get("via") === "vsphere" && !path.startsWith("vsphere")) {
    try {
      await renewVsphereSession();
      return api(path, body, true);
    } catch { /* no access any more: fall through to the login screen */ }
  }
  if (response.status === 401 && path !== "login" && path !== "vsphere/session") showLogin();
  if (!response.ok) throw Object.assign(new Error(data.error || response.statusText), { totp: data.totp });
  return data;
}

// Clears the session and shows the login screen.
function showLogin() {
  tour.stop();
  token = "";
  store.set("token", null);
  store.set("via", null);
  summary = null;
  $("view").replaceChildren();
  $("shell").hidden = true;
  closeMenus();
  $("gear-menu").hidden = true;
  $("account-menu").hidden = true;
  $("login").hidden = false;
  // No SSO in an iframe (vSphere Client, VCF Operations): the identity provider cannot be embedded.
  if (window.self === window.top) {
    fetch("api/v1/sso").then((r) => r.json()).then((d) => { $("sso-login").hidden = !d.enabled; }).catch(() => {});
  }
}

// Label with the retention policy of a folder.
function retentionBadge(policy) {
  return policy.enabled
    ? badge(`${policy.maxAgeDays} days, keep ${policy.keep}`, "ok")
    : badge("off", "off");
}

// Button that goes to the backups of a folder.
function folderLink(name) {
  const button = el("button", { className: "link", type: "button", textContent: `/${name}` });
  button.onclick = () => { selected = name; location.hash = "backups"; };
  return button;
}

// Drop-down list with the folders.
function folderSelect(onChange) {
  const select = el("select", { ariaLabel: "Folder" }, ...summary.folders.map((f) => el("option", { value: f.name, textContent: `/${f.name}` })));
  select.value = selected;
  select.onchange = () => { selected = select.value; onChange(); };
  return select;
}

// Data per component for the Backup setup page. A row is [field, value to copy, explanation].
const remember = (key, value) => { try { localStorage.setItem(key, value); } catch { /* not available */ } };
const passwordRow = (user) => ["Password", "", `The password of ${user}. The appliance does not store it, so it cannot be copied here.`];
const passphraseRow = (label) => [label, "", "Choose your own, following the rules the product shows. Store it safely: a restore needs it."];
const fingerprintRow = ["SSH fingerprint", "", "Compare with the table below, then tick Confirm fingerprint."];
const sftpRows = ({ host, user, folder }, hostLabel, folderLabel) => [
  [hostLabel, host], ["Port", "22"], ["Transfer protocol", "SFTP"], ["Username", user], passwordRow(user), [folderLabel, `/${folder}`],
];
const retentionNote = "Let one side handle retention. If the product removes old backups itself, leave retention on this appliance off for this folder. Check the Backups page before switching it on.";
const GUIDES = {
  vcenter: {
    name: "vCenter", addressName: "vCenter", store: "vcenter", folder: /vcenter/i, linkText: "the vCenter Management backup page",
    url: (host) => `https://${host}:5480/#/ui/backup`,
    steps: ["Open the link and log in as root.", "Go to Backup and choose Configure, or Edit for an existing schedule.",
      "Fill in the values below and choose Save.", "Choose Backup now and check that the backup appears on the Backups page here."],
    rows: ({ host, user, folder }) => [["Backup location", `sftp://${host}:22/${folder}`], ["User name", user], passwordRow(user),
      ["Schedule", "", "Daily, 11:59 P.M. (choose a quiet time)"], ["Encryption password", "", "Optional. If you set one, store it safely: a restore needs it."],
      ["Number of backups to retain", "7"], ["Data", "", "Keep all boxes checked"]],
    notes: [retentionNote],
  },
  sddc: {
    name: "SDDC Manager and NSX Manager", addressName: "VCF Operations", store: "operations", folder: /sddc/i, linkText: "VCF Operations",
    url: (host) => `https://${host}/`,
    steps: ["In VCF Operations go to Administration > SDDC Manager and select your VCF instance.", "Open Backup Settings > Site Settings.",
      "Fill in the values below, compare and confirm the SSH fingerprint, and choose Save.",
      "Open SDDC Manager Configurations on the same tab to set the SDDC Manager schedule.", "Run a backup and check the Backups page here."],
    rows: (c) => [...sftpRows(c, "Host FQDN or IP", "Backup Directory"), fingerprintRow, passphraseRow("Encryption Passphrase")],
    notes: ["This location is used for both SDDC Manager and NSX Manager. NSX Manager backups are then scheduled automatically.", retentionNote],
  },
  nsx: {
    name: "NSX Manager (without SDDC Manager)", addressName: "NSX Manager", store: "nsx", folder: /nsx/i, linkText: "NSX Manager",
    url: (host) => `https://${host}/`,
    steps: ["Only use this if SDDC Manager does not manage this NSX Manager.", "Log in to NSX Manager and open System > Backup & Restore.",
      "Edit the SFTP server, fill in the values below and save.", "Set the schedule, choose Back Up Now and check the Backups page here."],
    rows: ({ host, user, folder }) => [["FQDN or IP address", host], ["Protocol", "SFTP"], ["Port", "22"], ["Directory path", `/${folder}`],
      ["Username", user], passwordRow(user), fingerprintRow, passphraseRow("Passphrase")],
    notes: [retentionNote],
  },
  operations: {
    name: "VCF Operations (VCF Management)", addressName: "VCF Operations", store: "operations", folder: /operations/i, linkText: "VCF Operations",
    url: (host) => `https://${host}/`,
    steps: ["In VCF Operations go to Build > Lifecycle > VCF Management > Backup & Restore.", "Choose Add Backup Location and select the VCF instance.",
      "Fill in the values below, compare and confirm the SSH fingerprint, and choose Add.", "Choose Create Schedule, then Back Up Now, and check the Backups page here."],
    rows: ({ host, user, folder }) => [["SFTP host FQDN or IP address", host], ["Port", "22"], ["Username", user], passwordRow(user),
      ["Backup directory", `/${folder}`], passphraseRow("Encryption passphrase"), fingerprintRow],
    notes: ["This covers the VCF management services, such as log management, identity broker, Salt master, VCF Automation and software depot. The VCF documentation lists the supported components.", retentionNote],
  },
  automation: {
    name: "VCF Automation", addressName: "VCF Operations", store: "operations", folder: /automation|operations/i, linkText: "VCF Operations",
    url: (host) => `https://${host}/`,
    steps: ["VCF Automation is backed up through VCF Management, not from its own console.", "In VCF Operations go to Build > Lifecycle > VCF Management > Backup & Restore.",
      "If there is no backup location yet, add one with the values below.", "Check that the schedule includes VCF Automation, choose Back Up Now and check the Backups page here."],
    rows: ({ host, user, folder }) => [["SFTP host FQDN or IP address", host], ["Port", "22"], ["Username", user], passwordRow(user),
      ["Backup directory", `/${folder}`], passphraseRow("Encryption passphrase"), fingerprintRow],
    notes: ["There is one backup location per VCF instance: if you already set it up for VCF Operations, keep it and use that folder.",
      "No Automation backups after an upgrade? Save the backup location again so it is pushed to VCF Automation.", retentionNote],
  },
};

// First-time setup: remembered per browser and user.
const wizardKey = () => `wizard:${summary.me.username}`;
const wizardDone = () => { try { return localStorage.getItem(wizardKey()) !== null; } catch { return true; } };
const finishWizard = () => { remember(wizardKey(), "done"); wizardStep = 0; };
let wizardStep = 0;

async function wizardSteps() {
  const [storage, notifications] = await Promise.all([api("storage"), api("notifications")]);
  const s = notifications.settings;
  const text = (t, className) => el("p", { textContent: t, className: className || "" });
  const input = (value, type, placeholder) => el("input", { value: value ?? "", type: type || "text", placeholder: placeholder || "", size: 40, autocomplete: "off" });
  const field = (label, node) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), node));
  const open = (label, href) => el("p", null, el("a", { href, textContent: label }));
  const management = (label, page) => el("p", null, el("a", { href: `https://${location.hostname}:5480/#${page}`, target: "_blank", rel: "noopener", textContent: label }));
  const action = (label, run) => {
    const button = el("button", { type: "button", textContent: label });
    button.onclick = async () => {
      message("");
      try { await run(); } catch (error) { message(error.message, true); }
    };
    return el("div", { className: "toolbar" }, button);
  };

  const recipients = el("textarea", { rows: 2, cols: 40, ariaLabel: "Recipients", value: s.recipients.join("\n") });
  const sender = input(s.sender);
  const host = input(s.smtpHost);
  const port = input(s.smtpPort, "number");
  const security = el("select", { ariaLabel: "Encryption" }, ...["none", "starttls", "tls"].map((v) => el("option", { value: v, textContent: v })));
  security.value = s.smtpSecurity;
  const hours = input(Object.values(s.expect)[0] || 26, "number");
  const graph = s.mailMethod === "graph";

  const days = input(30, "number");
  const keep = input(3, "number");
  const chosen = summary.folders.map((f) => [f, el("input", { type: "checkbox" })]);

  return [
    ["Name and time", [text(`This appliance is ${summary.hostName}. Backups, retention and sign-in need a correct name in DNS and a correct clock.`),
      management("Check the time servers (management page)", "time"), management("Check the host name and network", "networking")]],
    ["Backup users", [text(`VCF products sign in with a backup user. The first one is "${summary.sftpUser}"; there ${storage.users.length === 1 ? "is 1 extra user" : `are ${storage.users.length} extra users`}. A separate user and folder per product limits the damage when one password leaks.`),
      open("Open Users", "#users")]],
    ["Alerts", [text("Get a message when a backup does not arrive or the disk fills up."),
      field("Recipients, one per line", recipients), field("Sender address", sender),
      graph ? text("E-mail goes through Microsoft 365; change that under Settings.", "hint")
        : el("div", null, field("Mail server", host), field("Port", port), field("Encryption", security)),
      field("Warn when a folder has no new backup for this many hours", hours),
      open("Mail account, Microsoft 365, webhook and per-folder values", "#settings"),
      action("Save alerts", async () => {
        const next = { ...s, smtpPassword: "", graphSecret: "", sender: sender.value.trim(),
          recipients: recipients.value.split(/[\s,;]+/).filter(Boolean),
          expect: Object.fromEntries(summary.folders.map((f) => [f.name, Number(hours.value)])) };
        if (!graph) Object.assign(next, { mailMethod: "smtp", smtpHost: host.value.trim(), smtpPort: Number(port.value), smtpSecurity: security.value });
        await api("notifications", next);
        Object.assign(s, next);
        message("Alerts saved. Send a test message under Settings.");
      })]],
    ["Retention", [text("Retention deletes old backups every night. Tick only folders where that is what you want; you can skip this."),
      field("Delete backups older than (days)", days), field("Always keep the newest", keep),
      ...chosen.map(([f, box]) => el("p", null, el("label", null, box, ` /${f.name} (${f.count} backups${f.policy.enabled ? ", retention already on" : ""})`))),
      action("Switch on for the ticked folders", async () => {
        const picked = chosen.filter(([, box]) => box.checked);
        if (!picked.length) throw new Error("Tick at least one folder.");
        if (!(await confirmDialog("Switch on retention?", text(`Old backups in ${picked.map(([f]) => `/${f.name}`).join(", ")} are deleted from the next run.`)))) return;
        for (const [f] of picked) {
          await api("retention", { folder: f.name, policy: { enabled: true, maxAgeDays: Number(days.value), keep: Number(keep.value), depth: f.policy.depth } });
        }
        message("Retention saved.");
      })]],
    ["Connect products", [text("Point the backup of each VCF product at this appliance, then check on the Backups page that it arrives."), open("Open Backup setup", "#setup")]],
    ["Protect the appliance", [text("Do these on the management page, and keep the files somewhere else."),
      management("Schedule the configuration export and download the recovery document", "backup"),
      management("Two-step verification for root", "administration"), open("Two-step verification for your own account", "#account")]],
  ];
}

const pages = {
  async wizard() {
    const steps = await wizardSteps();
    const box = el("div");
    const draw = () => {
      const [title, content] = steps[wizardStep];
      const move = (label, to, primary) => {
        const button = el("button", { type: "button", textContent: label, className: primary ? "primary" : "" });
        button.onclick = () => { message(""); wizardStep = to; draw(); };
        return button;
      };
      const last = wizardStep === steps.length - 1;
      const done = el("button", { type: "button", textContent: last ? "Finish" : "Skip the wizard", className: last ? "primary" : "" });
      done.onclick = () => { finishWizard(); location.hash = "overview"; tour.first(tourName(), tourSteps()); };
      box.replaceChildren(card(`Step ${wizardStep + 1} of ${steps.length}: ${title}`, ...content),
        el("div", { className: "toolbar" }, wizardStep ? move("Back", wizardStep - 1) : null, last ? null : move("Next", wizardStep + 1, true), done));
    };
    draw();
    return [box];
  },

  // Overview: disk and folders.
  overview() {
    const { disk, folders } = summary;
    const percent = disk.total ? Math.round((disk.used / disk.total) * 100) : 0;
    const latest = Math.max(0, ...folders.map((f) => f.latest || 0));
    const kpi = (label, value, extra) => el("section", { className: "card" },
      el("div", { className: "label", textContent: label }), el("div", { className: "kpi", textContent: value }), extra);
    const notices = [];
    if (summary.certificateDays !== null && summary.certificateDays !== undefined && summary.certificateDays <= 30) {
      notices.push(card("TLS certificate", el("p", null, badge(summary.certificateDays < 0 ? "expired" : `expires in ${summary.certificateDays} days`, "bad"),
        " Replace it on the management page under Administration > TLS certificate.")));
    }
    if (release?.newer) notices.push(card("Update available", ...releaseText()));
    if (isAdmin() && !wizardDone()) {
      const later = el("button", { type: "button", textContent: "Dismiss" });
      later.onclick = () => { finishWizard(); render(); };
      notices.push(card("Finish setting up", el("p", { textContent: "A short wizard walks through users, alerts, retention and protecting the appliance." }),
        el("div", { className: "toolbar" }, el("a", { href: "#wizard", textContent: "Start the setup wizard" }), later)));
    }
    return [
      ...notices,
      el("div", { className: "cards" },
        kpi("Capacity used", `${percent}%`, el("div", null,
          el("progress", { max: 100, value: percent }),
          el("div", { textContent: `${bytes(disk.used)} of ${bytes(disk.total)}` }))),
        kpi("Free space", bytes(disk.free), badge(percent >= 90 ? "critical" : percent >= 75 ? "warning" : "healthy", percent >= 90 ? "bad" : percent >= 75 ? "warn" : "ok")),
        kpi("Backups", String(folders.reduce((s, f) => s + f.count, 0)), el("div", { textContent: `${folders.length} folders` })),
        kpi("Latest backup", latest ? new Date(latest * 1000).toLocaleDateString() : "-", el("div", { textContent: date(latest) })),
        kpi("Disk full in", summary.daysUntilFull === null || summary.daysUntilFull === undefined ? "-" : `${summary.daysUntilFull} days`,
          el("div", { textContent: summary.daysUntilFull === null || summary.daysUntilFull === undefined ? "no growth measured yet (needs 3 days)" : "at the growth of the last 30 days" }))),
      card("Folders", table(["Folder", "Backups", "Size", "Latest backup", "Retention"],
        folders.map((f) => [folderLink(f.name), f.error ? badge(f.error, "bad") : String(f.count), bytes(f.size),
          el("div", null, date(f.latest), f.overdue ? " " : null, f.overdue ? badge("overdue", "bad") : null,
            f.issue ? " " : null, f.issue ? Object.assign(badge("check content", "warn"), { title: f.issue }) : null), retentionBadge(f.policy)]),
        "No folders configured.")),
    ];
  },

  // Backups per folder, with a filter.
  async backups() {
    const data = await api(`backups?folder=${encodeURIComponent(selected)}`);
    const filter = el("input", { type: "search", placeholder: "Filter", ariaLabel: "Filter" });
    const list = el("div");
    const draw = () => {
      const needle = filter.value.toLowerCase();
      list.replaceChildren(table(["Backup", "Type", "Files", "Size", "Last modified", "Status"],
        data.backups.filter((b) => b.path.toLowerCase().includes(needle)).map((b) => [
          b.path, b.type, String(b.files), bytes(b.size), date(b.modified),
          el("div", null, b.expired ? badge("expires at next run", "warn") : badge("retained", "ok"),
            b.writing ? " " : null, b.writing ? badge("still being written", "off") : null,
            b.issue ? " " : null, b.issue ? badge(b.issue, "bad") : null),
        ]), "No backups found in this folder."));
    };
    filter.oninput = draw;
    draw();
    return [card(null, el("div", { className: "toolbar" }, folderSelect(render), filter, retentionBadge(data.policy)), list)];
  },

  // Retention: set the policy, preview and run it.
  retention() {
    const folder = summary.folders.find((f) => f.name === selected);
    const p = folder.policy;
    const enabled = el("input", { type: "checkbox", checked: p.enabled });
    const number = (value, min, max) => el("input", { type: "number", value, min, max, step: 1, required: true });
    const age = number(p.maxAgeDays, 1, 3650);
    const keep = number(p.keep, 1, 1000);
    const depth = number(p.depth, 1, 4);
    const result = el("div");
    const policy = () => ({ enabled: enabled.checked, maxAgeDays: Number(age.value), keep: Number(keep.value), depth: Number(depth.value) });
    const preview = () => api("retention/preview", { folder: selected, policy: policy() });
    const names = (items) => el("ul", null, ...items.map((b) => el("li", { textContent: `${b.path} (${bytes(b.size)}, ${date(b.modified)})` })));
    const guard = (action) => async () => {
      message("");
      try { await action(); } catch (error) { message(error.message, true); }
    };

    const previewButton = el("button", { type: "button", textContent: "Preview" });
    previewButton.onclick = guard(async () => {
      const data = await preview();
      result.replaceChildren(el("p", { textContent: `${data.expired.length} of ${data.total} backups would be deleted.` }), names(data.expired));
    });

    const save = el("button", { type: "button", className: "primary", textContent: "Save policy" });
    save.onclick = guard(async () => {
      const wanted = policy();
      const data = await preview();
      if (wanted.enabled && !(await confirmDialog(`Enable retention for /${selected}?`, el("div", null,
        el("p", { textContent: `At the next run ${data.expired.length} of ${data.total} backups are permanently deleted.` }), names(data.expired))))) return;
      await api("retention", { folder: selected, policy: wanted });
      await load();
      message("Policy saved.");
    });

    const run = el("button", { type: "button", textContent: "Run now", disabled: !p.enabled });
    run.onclick = guard(async () => {
      const data = await api("retention/preview", { folder: selected, policy: p });
      if (!(await confirmDialog(`Delete expired backups in /${selected}?`, el("div", null,
        el("p", { textContent: `${data.expired.length} backups will be permanently deleted, using the saved policy.` }), names(data.expired))))) return;
      const record = await api("retention/run", { folder: selected });
      await load();
      message(`Removed ${record.removed.length} backups, freed ${bytes(record.freed)}.`, record.errors.length > 0);
    });

    const field = (label, input, help) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), input), el("br"),
      el("span", { className: "hint", textContent: help }));
    if (!isAdmin()) {
      [enabled, age, keep, depth].forEach((input) => { input.disabled = true; });
      save.hidden = true;
      run.hidden = true;
    }
    return [
      card("Folders", table(["Folder", "Retention", "Backups", "Size", "Backup level"],
        summary.folders.map((f) => {
          const button = el("button", { className: "link", type: "button", textContent: `/${f.name}` });
          button.onclick = () => { selected = f.name; render(); };
          return [el("div", null, button, f.name === selected ? " " : null, f.name === selected ? badge("shown below", "off") : null),
            retentionBadge(f.policy), String(f.count), bytes(f.size), String(f.policy.depth)];
        }), "No folders configured.")),
      card(`Policy for /${selected}`,
        el("p", null, el("label", null, enabled, " Delete old backups automatically")),
        el("div", { className: "grid" },
          field("Delete backups older than (days)", age, "Age is based on the newest file in the backup"),
          field("Always keep the newest", keep, "Counted per parent folder, for example per source host"),
          field("Backup level", depth, "1 = items directly in this folder, 2 = one level deeper. vCenter backups are recognised automatically")),
        el("p", { className: "hint", textContent: `Runs daily at ${summary.runHour}:00. Items changed in the last 24 hours are never deleted.` }),
        el("div", { className: "toolbar" }, previewButton, save, run), result),
    ];
  },


  // Steps per VCF component to make it write its backup to this appliance.
  async setup() {
    const sshCard = await sshCheckCard();
    const input = (value, label) => el("input", { value, size: 40, ariaLabel: label, autocomplete: "off" });
    const product = el("select", { ariaLabel: "Component" }, ...Object.entries(GUIDES).map(([key, g]) => el("option", { value: key, textContent: g.name })));
    product.value = Object.hasOwn(GUIDES, localStorageGet("component") || "") ? localStorageGet("component") : "vcenter";
    const address = input("", "Address");
    const addressLabel = el("label");
    const user = input(summary.sftpUser, "SFTP user");
    const folder = el("select", { ariaLabel: "Folder" }, ...summary.folders.map((f) => el("option", { value: f.name, textContent: `/${f.name}` })));
    const result = el("div");
    const copy = (value, what) => [el("code", { textContent: value }), copyButton(value, what)];
    const draw = () => {
      const guide = GUIDES[product.value];
      const host = address.value.trim();
      const link = guide.url && /^[A-Za-z0-9.-]+$/.test(host) ? guide.url(host) : "";
      const context = { host: summary.hostName, user: user.value, folder: folder.value, copy };
      const rows = guide.rows(context).map(([label, value, note]) => (value
        ? [label, el("div", null, el("code", { textContent: value }), note ? el("div", { className: "label", textContent: note }) : null), copyButton(value, label.toLowerCase())]
        : [label, note, ""]));
      result.replaceChildren(
        guide.url ? el("p", null, link
          ? el("a", { href: link, target: "_blank", rel: "noopener", textContent: `Open ${guide.linkText} (${host})` })
          : `Enter the ${guide.addressName} address to get the link.`) : "",
        el("ol", null, ...guide.steps.map((step) => el("li", { textContent: step }))),
        table(["Field", "Value", "Copy"], rows, ""),
        ...(guide.notes || []).map((note) => el("p", { textContent: note })));
    };
    const choose = () => {
      const guide = GUIDES[product.value];
      address.value = localStorageGet(guide.store) || (product.value === "vcenter" ? summary.vcenterHost : "");
      addressLabel.replaceChildren(`${guide.addressName} `, address);
      addressLabel.hidden = !guide.url;
      folder.value = (summary.folders.find((f) => guide.folder.test(f.name)) || summary.folders[0])?.name || "";
      draw();
    };
    product.onchange = () => { remember("component", product.value); choose(); };
    address.oninput = () => { remember(GUIDES[product.value].store, address.value.trim()); draw(); };
    user.oninput = draw;
    folder.onchange = draw;
    choose();
    const prints = summary.sshFingerprints || [];
    const choice = (label, node) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), node));
    addressLabel.className = "choice";
    return tabs("setup", [["Set up a product", [
      card("1. Choose", el("div", { className: "grid" }, choice("Component", product), el("p", null, addressLabel),
        choice("Folder", folder), choice("SFTP user", user))),
      card("2. Follow these steps", result),
    ]], ["SSH fingerprint and compatibility", [
      card("SSH fingerprint of this appliance",
        table(["Key type", "SHA256 fingerprint", "Copy"], prints.map((p) => [p.type, el("code", { textContent: p.fingerprint }), copyButton(p.fingerprint, `${p.type} fingerprint`)]),
          "The host keys of the appliance could not be read."),
        el("p", { textContent: "VCF 9 normally shows the ECDSA fingerprint. Compare the value the product shows with this table and only confirm when it is identical to one of these." })),
      sshCard,
    ]]]);
  },

  // Users: web interface accounts and SFTP users.
  async users() {
    const data = await api("users");
    const roleSelect = (value) => {
      const select = el("select", { ariaLabel: "Role" }, ...["viewer", "admin"].map((r) => el("option", { value: r, textContent: r })));
      select.value = value;
      return select;
    };
    const passwordInput = (label) => el("input", { type: "password", placeholder: label, ariaLabel: label, autocomplete: "new-password" });
    const change = async (body, done) => {
      message("");
      try { await api("users", body); await render(); message(done); } catch (error) { message(error.message, true); }
    };
    const rows = data.users.map((u) => {
      const own = u.username === summary.me.username;
      const role = roleSelect(u.role);
      role.onchange = async () => {
        if (own && !(await confirmDialog("Change your own role?", el("p", { textContent: "As viewer you lose access to this page." })))) { role.value = u.role; return; }
        await change({ action: "update", username: u.username, role: role.value }, "Role changed.");
        if (own) await load();
      };
      const password = passwordInput("New password");
      const reset = el("button", { type: "button", textContent: "Set password" });
      reset.onclick = () => change({ action: "update", username: u.username, password: password.value }, "Password reset.");
      const remove = el("button", { type: "button", className: "link", textContent: "Delete user" });
      remove.onclick = async () => {
        if (await confirmDialog("Delete user?", el("p", { textContent: u.username }))) await change({ action: "delete", username: u.username }, "User deleted.");
      };
      const twoStep = el("button", { type: "button", textContent: "Switch off two-step" });
      twoStep.onclick = async () => {
        if (await confirmDialog("Switch off two-step verification?", el("p", { textContent: `${u.username} then signs in with the password only.` }))) {
          await change({ action: "update", username: u.username, totp: false }, "Two-step verification switched off.");
        }
      };
      return [el("div", null, u.username, own ? " " : null, own ? badge("you", "ok") : null), role,
        u.totp ? badge("on", "ok") : badge("off", "off"),
        el("details", null, el("summary", { textContent: "Manage" }),
          el("div", { className: "toolbar manage" }, password, reset, u.totp && !own ? twoStep : null, own ? null : remove))];
    });
    const name = el("input", { placeholder: "Username", ariaLabel: "Username", autocomplete: "off" });
    const password = passwordInput("Password");
    const role = roleSelect("viewer");
    const add = el("button", { type: "button", className: "primary", textContent: "Add user" });
    add.onclick = () => change({ action: "create", username: name.value, password: password.value, role: role.value }, "User added.");
    const [accounts, folders] = await backupUsers();
    return tabs("users", [
      ["Backup users (SFTP)", accounts],
      ["Backup folders", folders],
      ["Web users", [
        card("Web interface users", table(["User", "Role", "Two-step", ""], rows, "No users.")),
        card("Add web interface user", el("div", { className: "toolbar" }, name, password, role, add),
          el("p", { className: "hint", textContent: "Viewer: read only. Admin: retention, users and integration. These accounts cannot use SFTP." })),
      ]],
    ]);
  },

  // My account: change your own password.
  account() {
    const input = (label, auto) => el("input", { type: "password", placeholder: label, ariaLabel: label, autocomplete: auto });
    const current = input("Current password", "current-password");
    const next = input("New password", "new-password");
    const again = input("Repeat new password", "new-password");
    const save = el("button", { type: "button", className: "primary", textContent: "Change password" });
    save.onclick = async () => {
      if (next.value !== again.value) return message("The new passwords differ.", true);
      try {
        await api("password", { current: current.value, new: next.value });
        current.value = next.value = again.value = "";
        message("Password changed.");
      } catch (error) { message(error.message, true); }
    };
    if (summary.me.vsphere) {
      return [card(`Signed in as ${summary.me.username} (${summary.me.role})`,
        el("p", { textContent: "Signed in with your vSphere Client session. Change your password in vCenter or your identity provider." }))];
    }
    if (summary.me.sso) {
      return [card(`Signed in as ${summary.me.username} (${summary.me.role})`,
        el("p", { textContent: "Signed in with VCF Single Sign-On. Change your password in your identity provider." }))];
    }
    return [card(`Signed in as ${summary.me.username} (${summary.me.role})`, el("div", { className: "toolbar" }, current, next, again, save)),
      twoStepCard()];
  },

  // Settings: SSO, vCenter, Operations and embedding.
  async settings() {
    const data = await api("integration");
    const origins = el("textarea", { rows: 4, cols: 50, ariaLabel: "Allowed addresses", value: data.origins.join("\n") });
    const save = el("button", { type: "button", className: "primary", textContent: "Save" });
    save.onclick = async () => {
      try {
        const list = origins.value.split(/\s+/).filter(Boolean).map((o) => o.replace(/\/+$/, ""));
        await api("integration", { origins: list });
        message("Saved. Reload the dashboard in VCF Operations.");
      } catch (error) { message(error.message, true); }
    };
    const saved = data.operations;
    const field = (label, input) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), input));
    const text = (value, placeholder) => el("input", { value: value || "", placeholder, size: 40, autocomplete: "off" });
    const host = text(saved.host, "operations.example.com");
    const username = text(saved.username || "admin", "");
    const source = text(saved.authSource, "empty = local account");
    const password = el("input", { type: "password", size: 40, autocomplete: "new-password" });
    const appliance = text(location.origin, "https://appliance.example.com");
    const status = el("p", { role: "status" });
    const button = el("button", { type: "button", className: "primary", textContent: "Install in VCF Operations" });
    button.onclick = async () => {
      message("");
      button.disabled = true;
      try {
        status.textContent = "Reading the certificate...";
        const certificate = await api("operations/certificate", { host: host.value });
        const confirmed = await confirmDialog("Trust this VCF Operations server?", el("div", null,
          el("p", { textContent: `Certificate SHA-256 of ${host.value}:` }), el("code", { textContent: certificate.fingerprint }),
          el("p", { textContent: `A shared dashboard named "Backup Depot" is created or overwritten.` })));
        if (!confirmed) { status.textContent = ""; return; }
        status.textContent = "Installing, this can take a few minutes...";
        await api("operations/install", {
          host: host.value, username: username.value, password: password.value, authSource: source.value,
          fingerprint: certificate.fingerprint, applianceUrl: appliance.value.replace(/\/+$/, ""),
        });
        password.value = "";
        status.textContent = "";
        message("Dashboard imported. VCF Operations can take up to 10 minutes to finish it: do not install again. Then open it and use Add to Product Home.");
      } catch (error) {
        status.textContent = "";
        message(error.message, true);
      } finally { button.disabled = false; }
    };
    const vc = data.vcenter;
    const vcHost = text(vc.host, "vcenter.example.com");
    const vcUser = text(vc.username || "administrator@vsphere.local", "");
    const vcPassword = el("input", { type: "password", size: 40, autocomplete: "new-password" });
    const vcAppliance = text(location.origin, "https://appliance.example.com");
    const vcStatus = el("p", { role: "status" });
    const vcInstall = el("button", { type: "button", className: "primary", textContent: "Install in vCenter" });
    const vcRemove = el("button", { type: "button", textContent: "Remove from vCenter" });
    const vcRun = (action) => async () => {
      message("");
      vcInstall.disabled = vcRemove.disabled = true;
      try {
        vcStatus.textContent = "Reading the certificate...";
        const certificate = await api("vcenter/certificate", { host: vcHost.value });
        const confirmed = await confirmDialog("Trust this vCenter?", el("div", null,
          el("p", { textContent: `Certificate SHA-256 of ${vcHost.value}:` }), el("code", { textContent: certificate.fingerprint }),
          el("p", { textContent: action === "install" ? "The plug-in is registered in this vCenter, or updated." : "The plug-in is removed from this vCenter." })));
        if (!confirmed) return;
        vcStatus.textContent = "Working...";
        await api(`vcenter/${action}`, {
          host: vcHost.value, username: vcUser.value, password: vcPassword.value,
          fingerprint: certificate.fingerprint, applianceUrl: vcAppliance.value.replace(/\/+$/, ""),
        });
        vcPassword.value = "";
        message(action === "install" ? "Plug-in registered. Log out of the vSphere Client and log in again." : "Plug-in removed.");
      } catch (error) {
        message(error.message, true);
      } finally {
        vcStatus.textContent = "";
        vcInstall.disabled = vcRemove.disabled = false;
      }
    };
    vcInstall.onclick = vcRun("install");
    vcRemove.onclick = vcRun("remove");
    const signinOn = el("input", { type: "checkbox", checked: data.signin.enabled, disabled: !data.signin.available });
    const viewers = el("textarea", { rows: 3, cols: 50, ariaLabel: "Read-only vSphere users", value: data.signin.viewers.join("\n") });
    const signinSave = el("button", { type: "button", className: "primary", textContent: "Save", disabled: !data.signin.available });
    signinSave.onclick = async () => {
      try {
        await api("vsphere/config", { enabled: signinOn.checked, viewers: viewers.value.split("\n").map((v) => v.trim()).filter(Boolean) });
        message("Saved.");
      } catch (error) { message(error.message, true); }
    };
    const cards = [
      card("vCenter plug-in",
        el("p", { textContent: vc.installed ? `Registered in ${vc.host}: ${date(vc.installed)}` : "Not registered from this appliance." }),
        field("vCenter address", vcHost), field("Username", vcUser), field("Password (not stored)", vcPassword),
        field("Address of this appliance, as vCenter reaches it", vcAppliance),
        el("div", { className: "toolbar" }, vcInstall, vcRemove), vcStatus,
        el("p", { className: "label", textContent: "Adds Backup Depot to the menu of the vSphere Client. vCenter must reach this appliance on port 443." })),
      card("Automatic sign-in from the vSphere Client",
        data.signin.available ? null : el("p", { textContent: "Install the plug-in in vCenter (again) above to make this available." }),
        el("p", null, el("label", null, signinOn, " Sign in with the vSphere Client session")),
        field("Read-only users, one per line, for example VSPHERE.LOCAL\\jane", viewers),
        el("div", { className: "toolbar" }, signinSave),
        el("p", { className: "label", textContent: "vCenter administrators get the administrator role. Other users have no access unless listed here. Works only inside the vSphere Client." })),
      card("VCF Operations plug-in",
        el("p", { textContent: saved.installed ? `Last installed on ${saved.host}: ${date(saved.installed)}` : "Not installed yet." }),
        field("VCF Operations address", host), field("Username", username), field("Password (not stored)", password),
        field("Authentication source", source), field("Address of this appliance, as your browser reaches it", appliance),
        el("div", { className: "toolbar" }, button), status,
        el("p", { className: "label", textContent: "After installing, VCF Operations can take up to 10 minutes to finish the dashboard. Until then it shows an hourglass. Installing again restarts the wait." }),
        el("p", { className: "label", textContent: "With VCF SSO switched on, the link in the dashboard signs in with VCF SSO directly. Install again after switching VCF SSO on or off." }),
        el("p", { className: "label", textContent: "To remove it, delete the dashboard in VCF Operations. Browsers must trust the certificate of this appliance." })),
      card("Sites allowed to embed this page",
        el("p", { className: "label", textContent: "One address per line, without a path" }), origins,
        el("div", { className: "toolbar" }, save),
        el("p", { textContent: `Set during installation: ${data.installed.join(", ") || "none"}` })),
    ];
    const [plugin, signin, operations, embedding] = cards;
    return tabs("settings", [
      ["Notifications", [await notificationCard()]],
      ["Single sign-on", [await ssoCard()]],
      ["vCenter", [plugin, signin]],
      ["VCF Operations", [operations]],
      ["Embedding", [embedding]],
      ["Sessions", [timeoutCard()]],
    ]);
  },

  // Help: explanation per topic, collapsible. Fixed texts only.
  help() {
    const management = `https://${summary.hostName || location.hostname}:5480/`;
    const link = (href, text) => el("a", { href, textContent: text });
    const external = (href, text) => el("a", { href, textContent: text, target: "_blank", rel: "noopener" });
    const text = (...parts) => el("p", null, ...parts);
    const list = (...items) => el("ul", null, ...items.map((item) => el("li", { textContent: item })));
    const topic = (title, ...content) => el("details", { className: "topic" }, el("summary", { textContent: title }), ...content);
    const hour = `${String(summary.runHour).padStart(2, "0")}:00`;
    return [
      card("Getting started",
        el("ol", null,
          el("li", null, "Open ", link("#setup", "Backup setup"), ", choose a product and copy the values into that product."),
          el("li", null, "Run a backup in the product and check that it appears on the ", link("#backups", "Backups"), " page."),
          el("li", null, "Decide per folder whether this appliance removes old backups, on the ", link("#retention", "Retention"), " page."),
          el("li", null, "Test a restore. A backup you never restored is not proven."))),
      card("Topics",
        topic("Pages in this interface",
          list("Overview: disk usage and the newest backup per folder.", "Backups: what is stored in each folder.",
            "Retention: rules for removing old backups.", "Backup setup: values to enter in vCenter, SDDC Manager, NSX, Operations and Automation.",
            "Activity: what retention removed and when.", "Users and Settings (administrators): accounts, sign-in and plug-ins.")),
        topic("What counts as one backup",
          text("A file or folder at the depth set in the retention rule of that folder. A vCenter backup folder always counts as one backup, whatever the depth.")),
        topic("Retention",
          list(`Retention runs every day at ${hour} for folders where it is switched on.`,
            "A backup is removed when it is older than the maximum age, but the newest ones you chose to keep always stay.",
            "Backups changed in the last 24 hours are never removed.", "Use Preview to see what would be removed before you save.",
            "Let one side handle retention: either the product or this appliance."),
          text("Removed backups cannot be restored.")),
        topic("Users and roles",
          list("Viewer: read only.", "Admin: retention, users, settings and integration.",
            "Web interface accounts cannot use SFTP. SFTP accounts are managed separately on the Users page.",
            "Passwords need at least 12 characters and 3 character types.")),
        topic("Signing in",
          list("Local account: username and password.", "VCF Single Sign-On: when set up under Settings. Not available inside the vSphere Client.",
            "vSphere Client: signs in with your vSphere session. vCenter administrators are administrators here; others need to be listed under Settings."),
          text("A session ends after 8 hours; with VCF Single Sign-On after 1 hour. In the vSphere Client your rights are checked again every 15 minutes.")),
        topic("Disk space, folder limits and protocols",
          text("These are on the management page, which uses the root password: ", external(management, management)),
          list("Summary: expand the backup disk after enlarging the virtual disk in vCenter.",
            "Folder limits: a folder that reaches its limit is blocked for new uploads until there is room again.",
            "Protocols: SFTP is always on; FTP, FTPS, HTTP, HTTPS and NFS can be switched on. FTP and HTTP send passwords unencrypted.",
            "Sessions, logs, firewall, updates and configuration export."))),
      card("Notifications, keys and folders",
        topic("Missed backups and messages",
          list("Under Settings > Notifications set the maximum age per folder; an overdue folder is marked on Overview.",
            "Messages go by e-mail (SMTP or Microsoft 365 Graph API) and/or webhook, also for a full disk, a blocked folder and retention errors.",
            "The appliance cannot warn when it is switched off or unreachable itself.")),
        topic("E-mail through Microsoft 365", m365Guide("", ""),
          text("The appliance must reach login.microsoftonline.com and graph.microsoft.com on port 443.")),
        topic("SSH keys for backup users",
          list("On the Users page select the backup user and paste public keys, one per line, without options.",
            "Keys work for SFTP only; the password keeps working.")),
        topic("Renaming and deleting folders",
          list("Change the path in the product after renaming.", "Only a folder without files can be deleted.",
            "Remove an NFS share or folder limit of that folder first.")),
        topic("Audit log", text("The Activity page shows administrators who changed what."))),
      card("Checks and security",
        topic("Incomplete backups",
          list("A backup is marked when it holds an empty archive or an unfinished file, when vCenter metadata is missing, or when it is less than half the size of earlier ones.",
            "A backup changed in the last 15 minutes is shown as still being written.",
            "These are signs only. A backup without a mark is not proven: test a restore.")),
        topic("Disk forecast",
          text("The appliance records disk use daily and estimates when the disk is full from the last 30 days. It needs at least three days of measurements.")),
        topic("Weekly report", text("Switch it on under Settings > Notifications.")),
        topic("SSH compatibility",
          text("Backup setup shows whether the SSH server offers the host keys VCF asks for. With OpenSSH 9.8 or later, enter the addresses of SDDC Manager and NSX Manager as exempt.")),
        topic("Limiting a backup user to addresses",
          list("On the Users page select the backup user and enter the addresses of the products that use it.",
            "The limit applies to SFTP and SSH. For the other protocols use the firewall on the management page.",
            "An existing session stays open.")),
        topic("Two-step verification",
          list("Switch it on under My account. It applies to local accounts of this web interface, not to the management page or SFTP.",
            "Phone lost: use a recovery code, or ask another administrator to switch it off on the Users page.",
            "No other administrator and no codes: on the VM console run python3 /opt/backupweb/backupweb.py --reset-totp admin",
            "The clock of the appliance must be right; set NTP on the management page."))),
      card("Troubleshooting",
        topic("A backup does not appear",
          list("Check the folder, username and password in the product against Backup setup.",
            "Check that the product reaches this appliance on the port of the protocol (SFTP: 22).",
            "Press Refresh. Check Overview for free space and the management page for a blocked folder.")),
        topic("The SSH fingerprint does not match",
          text("Compare with the table on Backup setup. If it still differs, do not confirm: another system may be answering on this name.")),
        topic("Automatic sign-in in the vSphere Client fails",
          list("Install the plug-in again under Settings, also after the vCenter certificate changed.",
            "Log out of the vSphere Client and log in again.", "The reason is shown below the login form and in the backupweb log.")),
        topic("The dashboard in VCF Operations stays empty with an hourglass",
          list("This is normal for up to 10 minutes after installing: VCF Operations finishes imported dashboards in rounds.",
            "Do not install again in the meantime, that restarts the wait.", "Afterwards close the dashboard, open it again and refresh the browser.")),
        topic("The plug-in in the vSphere Client does not change after an update",
          text("Install it again under Settings, then log out of the vSphere Client and log in again."))),
    ];
  },

  // About and disclaimer.
  async about() {
    const text = (value) => el("p", { textContent: value });
    const last = isAdmin() ? await api("update") : {};
    const check = el("button", { type: "button", textContent: "Check now" });
    check.onclick = () => { check.disabled = true; checkRelease(true); };
    return [
      card("Backup Depot", text(`Version ${summary.version}. Backup target for VMware Cloud Foundation. SFTP backups with retention, running on Photon OS.`),
        text(`Backup Depot is open source under the ${summary.about.license} license.`)),
      card("Programming languages", table(["Language", "Used for"], summary.about.languages, "")),
      card("Open-source software used", table(["Software", "License", "Used for"], summary.about.software, ""),
        text("Each product stays under its own license. The web pages use no third-party libraries.")),
      card("Updates", ...releaseText(),
        last.time ? text(`Last update from this page (${date(last.time)}): ${last.message}`) : null,
        el("div", { className: "toolbar" }, check),
        text("The appliance reads the version number from GitHub once a day. Nothing about this appliance is sent.")),
      card("Disclaimer",
        text("This is not a Broadcom or VMware product. It is not developed, certified, endorsed or supported by Broadcom Inc. VMware, vSphere, vCenter and VMware Cloud Foundation are trademarks of Broadcom."),
        text("No support is provided, by Broadcom or by anyone else."),
        text("The software is provided \"as is\", without warranty of any kind. Use it at your own risk."),
        text("No rights can be derived from this software or from its backup retention. There is no guarantee that backups are stored, kept, deleted on schedule, complete or restorable."),
        text("To the extent permitted by law, no liability is accepted for loss of data, loss of backups or any other damage resulting from its use."),
        text("You are responsible for verifying your backups, testing restores and keeping a separate copy.")),
    ];
  },

  // Activity: retention runs.
  async activity() {
    const audit = isAdmin() ? (await api("audit")).entries : null;
    // A table with a filter on every visible value.
    const filtered = (headers, rows, emptyText) => {
      const filter = el("input", { type: "search", placeholder: "Filter", ariaLabel: "Filter" });
      const list = el("div");
      const draw = () => {
        const needle = filter.value.toLowerCase();
        list.replaceChildren(table(headers, rows.filter((r) => r.text.toLowerCase().includes(needle)).map((r) => r.cells()), emptyText));
      };
      filter.oninput = draw;
      draw();
      return [el("div", { className: "toolbar" }, filter), list];
    };
    const trigger = (value) => ({ gepland: "scheduled", handmatig: "manual" })[value] || value;
    const runs = summary.history.map((h) => ({
      text: [date(h.time), `/${h.folder}`, trigger(h.trigger), ...h.removed, ...h.errors].join(" "),
      cells: () => [date(h.time), `/${h.folder}`, trigger(h.trigger),
        h.removed.length ? el("details", null, el("summary", { textContent: String(h.removed.length) }), el("div", { textContent: h.removed.join(", ") })) : "0",
        bytes(h.freed), h.errors.length ? badge(h.errors.join("; "), "bad") : badge("success", "ok")],
    }));
    const runCard = card("Retention runs", ...filtered(["Time", "Folder", "Trigger", "Removed", "Freed", "Result"], runs, "No retention runs found."));
    if (!audit) return [runCard];
    const entries = audit.map((a) => ({
      text: [date(a.time), a.user, a.from, a.action, a.detail, a.result].join(" "),
      cells: () => [date(a.time), a.user, a.from, a.action, a.detail, a.result === "ok" ? badge("ok", "ok") : badge(a.result, "bad")],
    }));
    return tabs("activity", [
      ["Retention runs", [runCard]],
      ["Audit log", [card("Audit log", ...filtered(["Time", "User", "Address", "Action", "Details", "Result"], entries, "Nothing found."),
        el("p", { className: "hint", textContent: "Actions in this web interface. Actions on the management page are in its Monitor > Logs > audit. File operations over SFTP and the other protocols are not recorded here." }))]],
    ]);
  },
};

// Steps for sending through Microsoft 365, limited to one mailbox. Used on Settings and Help.
function m365Guide(appId, sender, objectId) {
  // Only fill in values that are harmless inside a PowerShell command.
  const id = /^[0-9a-fA-F-]{36}$/.test(appId) ? appId : "<Application ID>";
  const object = /^[0-9a-fA-F-]{36}$/.test(objectId) ? objectId : "<Object ID from Enterprise applications>";
  const box = /^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+$/.test(sender) ? sender : "<sender@example.com>";
  const list = (...items) => el("ol", null, ...items.map((item) => el("li", { textContent: item })));
  const code = (...lines) => {
    const text = lines.join("\n");
    return el("div", null, el("pre", { textContent: text }), copyButton(text, "commands"));
  };
  return el("div", null,
    el("h3", { textContent: "A. Microsoft Entra ID" }),
    list("Register an application (App registrations > New registration). Note the tenant ID and the application (client) ID.",
      "Under Certificates & secrets create a client secret and copy its value. Note when it expires.",
      "Do not add the Mail.Send API permission here when you limit the application in step B. If it is already there, remove it and its admin consent: a permission in Entra ID covers every mailbox and cancels the limit.",
      "Open Enterprise applications, select the same application and note the Object ID there. The Object ID under App registrations is a different one."),
    el("h3", { textContent: "B. Exchange Online: allow sending as one mailbox only" }),
    el("p", { textContent: "You need the Organization Management role group in Exchange Online. Run in PowerShell, with your Object ID filled in:" }),
    code("Install-Module ExchangeOnlineManagement -Scope CurrentUser", "Connect-ExchangeOnline",
      `New-ServicePrincipal -AppId ${id} -ObjectId ${object} -DisplayName "Backup Depot"`,
      `New-ManagementScope -Name "Backup Depot sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq \u0027${box}\u0027"`,
      `New-ManagementRoleAssignment -App ${object} -Role "Application Mail.Send" -CustomResourceScope "Backup Depot sender"`),
    el("p", { textContent: "Check: InScope must be True for the sender and False for any other mailbox." }),
    code(`Test-ServicePrincipalAuthorization -Identity ${id} -Resource ${box}`,
      `Test-ServicePrincipalAuthorization -Identity ${id} -Resource <another mailbox>`),
    el("p", { textContent: "A change can take 30 minutes to 2 hours before sending works. This test does not show permissions granted in Entra ID, so check step A as well." }),
    el("h3", { textContent: "C. This appliance" }),
    list("Under Settings > Notifications choose Microsoft 365 (Graph API) and fill in tenant ID, application ID, client secret, sender and recipients.",
      "Choose Save notifications, then Send test message."),
    el("p", { textContent: "Without step B: add Microsoft Graph > Application permissions > Mail.Send in Entra ID and grant admin consent. The application can then send as every mailbox in your organisation." }));
}

// Creates the app registration with a temporary sign-in of an administrator at Microsoft.
function graphSetupBox(tenant, sender, recipients) {
  const grant = el("input", { type: "checkbox" });
  const status = el("div", { role: "status" });
  const button = el("button", { type: "button", textContent: "Set up automatically" });
  // Errors appear here: the message at the top of the page is out of view this far down.
  const problem = (text) => status.replaceChildren(el("p", { className: "error", textContent: text }));
  button.onclick = async () => {
    message("");
    status.replaceChildren();
    const missing = [[sender, "Sender address"], [recipients, "Recipients"]].filter(([node]) => !node.value.trim());
    if (missing.length) {
      problem(`Fill in first: ${missing.map(([, label]) => label).join(", ")}.`);
      missing[0][0].focus();
      return;
    }
    if (grant.checked && !(await confirmDialog("Allow sending as every mailbox?", el("p", { textContent: "The application gets Mail.Send for your whole organisation: it can send as any mailbox." })))) return;
    button.disabled = true;
    try {
      status.replaceChildren(el("p", { textContent: "Asking Microsoft for a code..." }));
      const begun = await api("graph-setup", { action: "start", tenant: tenant.value.trim(), sender: sender.value.trim(),
        recipients: recipients.value.split(/[\s,;]+/).filter(Boolean), grant: grant.checked });
      status.replaceChildren(
        el("p", null, "Open ", el("a", { href: "https://microsoft.com/devicelogin", target: "_blank", rel: "noopener noreferrer", textContent: "microsoft.com/devicelogin" }),
          ", enter this code and sign in as an administrator:"),
        el("p", null, el("code", { textContent: begun.code }), " ", copyButton(begun.code, "code")),
        el("p", { className: "hint", textContent: "Microsoft shows the application \"Microsoft Graph Command Line Tools\". Only continue with a code you started here yourself. Keep this page open." }));
      let done;
      do {
        await new Promise((resolve) => setTimeout(resolve, begun.interval * 1000));
        if (!status.isConnected) return;       // left the page
        done = await api("graph-setup", { action: "poll", id: begun.id });
      } while (done.waiting);
      await load();
      message(`${done.name} created and saved. ${done.granted ? "Send a test message in a few minutes."
        : "Now run step B under \"How to set this up in Microsoft 365\"; the IDs are filled in. Sending works 30 minutes to 2 hours later."}`);
    } catch (error) {
      problem(error.message);
    } finally { button.disabled = false; }
  };
  return el("div", null,
    el("h3", { textContent: "Set up automatically" }),
    el("p", { className: "hint", textContent: "Fill in the sender and recipients above; leave the application ID and client secret empty. The tenant is optional: empty means the home tenant of the account you sign in with, so fill it in when you are a guest there. The appliance then creates the app registration and a client secret (valid 12 months) and saves them. It never sees your password and does not keep the sign-in. Needed role: Application Administrator; with the box below, Global Administrator or Privileged Role Administrator. Unsaved changes elsewhere on this tab are lost." }),
    el("p", null, el("label", null, grant, " Also allow sending as every mailbox (otherwise limit it to the sender with step B below)")),
    el("div", { className: "toolbar" }, button), status);
}

// Warnings about missed backups and a full disk.
async function notificationCard() {
  const data = await api("notifications");
  const s = data.settings;
  const input = (value, size, type) => el("input", { value: value ?? "", size: size || 40, type: type || "text", autocomplete: "off" });
  const number = (value, max) => el("input", { type: "number", min: 0, max, step: 1, value });
  const field = (label, node) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), node));
  const hours = data.folders.map((name) => [name, number(s.expect[name] || 0, 8760)]);
  const disk = number(s.diskPercent, 99);
  const webhook = input(s.webhook, 60);
  const host = input(s.smtpHost);
  const port = number(s.smtpPort, 65535);
  const security = el("select", { ariaLabel: "Encryption" }, ...["none", "starttls", "tls"].map((v) => el("option", { value: v, textContent: v })));
  security.value = s.smtpSecurity;
  const user = input(s.smtpUser);
  const password = el("input", { type: "password", size: 40, autocomplete: "new-password", placeholder: data.hasPassword ? "stored; leave empty to keep" : "" });
  const sender = input(s.sender);
  const method = el("select", { ariaLabel: "Send e-mail with" }, el("option", { value: "smtp", textContent: "SMTP server" }),
    el("option", { value: "graph", textContent: "Microsoft 365 (Graph API)" }));
  method.value = s.mailMethod || "smtp";
  const tenant = input(s.graphTenant);
  const appId = input(s.graphClientId);
  const appSecret = el("input", { type: "password", size: 40, autocomplete: "new-password", placeholder: data.hasSecret ? "stored; leave empty to keep" : "" });
  const recipients = el("textarea", { rows: 3, cols: 50, ariaLabel: "Recipients", value: s.recipients.join("\n") });
  const content = el("input", { type: "checkbox", checked: s.checkContent });
  const forecast = number(s.forecastDays, 365);
  const report = el("input", { type: "checkbox", checked: s.report });
  const reportDay = el("select", { ariaLabel: "Day of the report" },
    ...["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"].map((d, i) => el("option", { value: i, textContent: d })));
  reportDay.value = s.reportDay;
  const sendReport = el("button", { type: "button", textContent: "Send report now" });
  sendReport.onclick = async () => {
    message("Sending...");
    try { await api("notifications/report", {}); message("Report sent."); } catch (error) { message(error.message, true); }
  };
  const save = el("button", { type: "button", className: "primary", textContent: "Save notifications" });
  save.onclick = async () => {
    message("");
    try {
      await api("notifications", {
        expect: Object.fromEntries(hours.map(([name, node]) => [name, Number(node.value)])), diskPercent: Number(disk.value),
        webhook: webhook.value.trim(), smtpHost: host.value.trim(), smtpPort: Number(port.value), smtpSecurity: security.value,
        smtpUser: user.value.trim(), smtpPassword: password.value, sender: sender.value.trim(),
        mailMethod: method.value, graphTenant: tenant.value.trim(), graphClientId: appId.value.trim(), graphSecret: appSecret.value,
        recipients: recipients.value.split(/[\s,;]+/).filter(Boolean),
        checkContent: content.checked, forecastDays: Number(forecast.value), report: report.checked, reportDay: Number(reportDay.value),
      });
      await load();
      message("Notification settings saved.");
    } catch (error) { message(error.message, true); }
  };
  const test = el("button", { type: "button", textContent: "Send test message" });
  test.onclick = async () => {
    message("Sending...");
    try { await api("notifications/test", {}); message("Test message sent."); } catch (error) { message(error.message, true); }
  };
  const grid = (...children) => el("div", { className: "grid" }, ...children);
  const guide = el("div");
  const drawGuide = () => guide.replaceChildren(m365Guide(appId.value.trim(), sender.value.trim(), s.graphObjectId));
  appId.oninput = drawGuide;
  sender.oninput = drawGuide;
  drawGuide();
  const smtpFields = el("div", null,
    grid(field("Mail server (empty = no e-mail)", host), field("Port", port), field("Encryption", security),
      field("Mail user (empty = no authentication)", user), field("Mail password", password)));
  const graphFields = el("div", null,
    grid(field("Tenant ID or domain (optional for automatic setup)", tenant), field("Application (client) ID", appId), field("Client secret (value)", appSecret)),
    s.graphExpires ? el("p", { className: "hint", textContent: `The client secret expires on ${date(s.graphExpires)}. A warning is sent 30 days before.` }) : null,
    graphSetupBox(tenant, sender, recipients),
    el("details", null, el("summary", { textContent: "How to set this up in Microsoft 365" }), guide),
    el("p", { className: "hint", textContent: "The appliance must reach login.microsoftonline.com and graph.microsoft.com on port 443." }));
  const showMethod = () => { graphFields.hidden = method.value !== "graph"; smtpFields.hidden = method.value === "graph"; };
  method.onchange = showMethod;
  showMethod();
  return el("div", null,
    card("What to watch",
      el("p", { textContent: "Maximum age of the newest backup per folder, in hours (0 = not watched). For a daily backup, 26 is a good value." }),
      table(["Folder", "Maximum age (hours)"], hours.map(([name, node]) => [`/${name}`, node]), "No folders."),
      field("Warn when the backup disk is this full, in percent (0 = off)", disk),
      field("Warn when the disk will be full within this number of days (0 = off)", forecast),
      el("p", null, el("label", null, content, " Warn when the newest backup looks incomplete (empty or unfinished files, missing vCenter metadata, much smaller than before)"))),
    card("Weekly report",
      el("p", null, el("label", null, report, " Send a status report every week, after 07:00 (appliance time)")),
      grid(field("Day", reportDay)),
      el("p", { className: "hint", textContent: "Disk use, forecast, backups per folder, retention and open problems, to the e-mail recipients and webhook below." })),
    card("E-mail",
      grid(field("Send with", method)),
      grid(field("Sender address", sender), field("Recipients, one per line", recipients)), smtpFields, graphFields),
    card("Webhook", grid(field("Address (receives JSON with a \"text\" field)", webhook))),
    el("div", { className: "toolbar" }, save, test, sendReport),
    el("p", { className: "hint", textContent: "Save stores everything on this tab. Checked every 15 minutes. A new problem is sent once, repeated daily while it lasts, and reported when resolved. The test uses the saved settings. The mail password or client secret is stored on the appliance." }));
}

// What the SSH server offers, and the OpenSSH exemption list.
async function sshCheckCard() {
  const data = await api("ssh-check");
  const rows = data.checks.map((c) => [c.name, c.ok ? badge("ok", "ok") : badge("missing", "bad"), c.detail]);
  const parts = [data.error ? el("p", { textContent: data.error })
    : table(["Requirement", "Result", "Offered"], rows, ""),
  el("p", { className: "hint", textContent: `${data.banner || ""} These are the host key requirements in the VCF documentation, read from the SSH server itself.` })];
  if (data.penalties) {
    parts.push(el("p", { textContent: "This OpenSSH version temporarily blocks addresses after failed or broken connections. VCF asks to exempt SDDC Manager and NSX Manager." }));
    if (isAdmin()) {
      const area = el("textarea", { rows: 4, cols: 40, ariaLabel: "Exempt addresses", value: data.exempt.join("\n") });
      const save = el("button", { type: "button", textContent: "Save exempt addresses" });
      save.onclick = async () => {
        message("Working...");
        try {
          await api("storage", { action: "ssh-exempt", exempt: area.value.split(/[\s,;]+/).filter(Boolean) });
          await render();
          message("Exempt addresses saved.");
        } catch (error) { message(error.message, true); }
      };
      parts.push(el("p", null, area), el("div", { className: "toolbar" }, save));
    }
  } else if (!data.error) {
    parts.push(el("p", { textContent: "This OpenSSH version has no per-address blocking, so no exemption is needed." }));
  }
  return card("SSH compatibility with VCF", ...parts);
}

// Two-step verification for the own local account.
// Idle timeout and maximum session length of this web interface.
function timeoutCard() {
  const number = (value, min) => el("input", { type: "number", min, max: 1440, step: 1, value, required: true });
  const idle = number(summary.session.idle, 5);
  const max = number(summary.session.max, 15);
  const field = (label, input) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), input));
  const save = el("button", { type: "button", className: "primary", textContent: "Save" });
  save.onclick = async () => {
    message("");
    try {
      const next = { idle: Number(idle.value), max: Number(max.value) };
      await api("session-timeout", next);
      summary.session = next;
      message("Saved.");
    } catch (error) { message(error.message, true); }
  };
  return card("Session timeout",
    field("Sign out after this many minutes without activity", idle),
    field("Sign out at the latest after this many minutes", max),
    el("div", { className: "toolbar" }, save),
    el("p", { className: "label", textContent: "5 to 1440 minutes (24 hours) idle, 15 to 1440 in total. The idle timeout applies at once, the total from the next sign-in. Sessions with VCF SSO last at most 60 minutes; automatic sign-in from the vSphere Client renews itself. The management page on port 5480 has its own setting." }));
}

function twoStepCard() {
  const current = el("input", { type: "password", placeholder: "Current password", ariaLabel: "Current password for two-step verification", autocomplete: "current-password" });
  const area = el("div");
  const button = el("button", { type: "button", textContent: summary.me.totp ? "Switch off" : "Set up" });
  button.onclick = async () => {
    message("");
    try {
      if (summary.me.totp) {
        await api("totp", { action: "disable", current: current.value });
        await load();
        message("Two-step verification switched off.");
        return;
      }
      const data = await api("totp", { action: "start", current: current.value });
      const code = el("input", { placeholder: "6-digit code", ariaLabel: "6-digit code", autocomplete: "one-time-code" });
      const confirm = el("button", { type: "button", className: "primary", textContent: "Confirm code" });
      confirm.onclick = async () => {
        try {
          const done = await api("totp", { action: "enable", code: code.value });
          summary.me.totp = true;
          area.replaceChildren(el("p", { textContent: "Two-step verification is on. Store these recovery codes now; each works once and they are not shown again." }),
            el("pre", { textContent: done.recovery.join("\n") }), copyButton(done.recovery.join("\n"), "recovery codes"));
          button.hidden = current.hidden = true;
          message("");
        } catch (error) { message(error.message, true); }
      };
      area.replaceChildren(
        el("p", { textContent: "Scan the QR code with your authenticator app, or type the key (time based, 6 digits). Then enter the code the app shows." }),
        qrCanvas(data.uri, "QR code for your authenticator app"),
        el("p", null, el("code", { textContent: data.secret }), copyButton(data.secret, "key")),
        el("p", null, el("a", { href: data.uri, textContent: "Open in an authenticator app on this device" })),
        el("div", { className: "toolbar" }, code, confirm));
    } catch (error) { message(error.message, true); }
  };
  return card("Two-step verification",
    el("p", { textContent: summary.me.totp ? "On: signing in asks for a code from your authenticator app." : "Off. Adds a code from an authenticator app to your password." }),
    el("div", { className: "toolbar" }, current, button), area);
}

// Tabs; the chosen one is remembered, also when the page is drawn again.
const chosenTab = {};
function tabs(name, entries) {
  const panels = entries.map(([, nodes]) => el("div", { role: "tabpanel" }, ...nodes));
  const buttons = entries.map(([label]) => el("button", { type: "button", role: "tab", textContent: label }));
  const show = (index) => {
    chosenTab[name] = index;
    buttons.forEach((b, i) => b.setAttribute("aria-selected", String(i === index)));
    panels.forEach((p, i) => { p.hidden = i !== index; });
  };
  buttons.forEach((b, i) => { b.onclick = () => { message(""); show(i); }; });
  show(chosenTab[name] || 0);
  return [el("div", { className: "tabs", role: "tablist" }, ...buttons), ...panels];
}

// Settings for signing in with VCF Single Sign-On.
async function ssoCard() {
  const data = await api("sso/config");
  const s = data.settings;
  const text = (value, placeholder) => el("input", { value: value || "", placeholder: placeholder || "", size: 60, autocomplete: "off" });
  const list = (value, label) => el("textarea", { rows: 3, cols: 50, ariaLabel: label, value: (value || []).join("\n") });
  const field = (label, input) => el("p", null, el("label", null, el("strong", { textContent: label }), el("br"), input));
  const enabled = el("input", { type: "checkbox", checked: Boolean(s.enabled) });
  const issuer = text(s.issuer, "https://broker.example.com/acs/t/CUSTOMER");
  const clientId = text(s.clientId);
  const secret = el("input", { type: "password", size: 60, autocomplete: "new-password", placeholder: data.hasSecret ? "stored; leave empty to keep" : "" });
  const admins = list(s.admins, "Administrators");
  const viewers = list(s.viewers, "Viewers");
  const lines = (input) => input.value.split("\n").map((v) => v.trim()).filter(Boolean);
  const save = el("button", { type: "button", className: "primary", textContent: "Save single sign-on" });
  save.onclick = async () => {
    message("");
    save.disabled = true;
    try {
      const certificate = await api("sso/certificate", { issuer: issuer.value.trim() });
      if (certificate.fingerprint !== s.fingerprint && !(await confirmDialog("Trust this identity broker?", el("div", null,
        el("p", { textContent: `Certificate SHA-256 of ${issuer.value.trim()}:` }), el("code", { textContent: certificate.fingerprint }))))) return;
      await api("sso/config", {
        enabled: enabled.checked, issuer: issuer.value.trim(), clientId: clientId.value.trim(), clientSecret: secret.value,
        fingerprint: certificate.fingerprint, admins: lines(admins), viewers: lines(viewers),
      });
      await render();
      message("Single sign-on saved.");
    } catch (error) { message(error.message, true); } finally { save.disabled = false; }
  };
  const last = data.last;
  return card("VCF Single Sign-On",
    el("ol", null, ...[
      "VCF Single Sign-On must already be configured for your VCF environment.",
      "In VCF Operations go to Fleet Management > Identity & Access > VCF SSO Overview > Other Components and choose Add Component.",
      "Enter a name, select the identity broker, paste the redirect URI below and generate the OIDC client.",
      "Copy the Identity Broker issuer URL, client ID and client secret into the fields below.",
      "List who is administrator and who may only view, tick Allow signing in with VCF SSO, save and confirm the certificate.",
      "Log out and choose Sign in with VCF SSO. Refused? Log in locally and open Last sign-in attempt to see which values to list.",
    ].map((step) => el("li", { textContent: step }))),
    el("p", null, "Redirect URI: ", el("code", { textContent: data.redirectUri }), copyButton(data.redirectUri, "redirect URI")),
    el("p", null, el("label", null, enabled, " Allow signing in with VCF SSO")),
    field("Issuer URL", issuer), field("Client ID", clientId), field("Client secret", secret),
    field("Administrators (users or groups, one per line)", admins), field("Viewers (read only)", viewers),
    el("div", { className: "toolbar" }, save),
    last.time ? el("details", null, el("summary", { textContent: `Last sign-in attempt: ${last.result} (${date(last.time)})` }),
      el("p", { textContent: `User values: ${last.users.join(", ") || "none"}` }),
      el("p", { textContent: `Group values: ${last.groups.join(", ") || "none"}` }),
      el("p", { textContent: `Claims received: ${last.claims.join(", ") || "none"}` })) : null,
    el("p", { textContent: "Only listed users and groups can sign in. Local accounts keep working, also when the identity broker is down. Single sign-on is not offered inside the vSphere Client or VCF Operations." }));
}

const openUsers = new Set();
// Folders and SFTP users; changes are made by a root service on the appliance.
async function backupUsers() {
  const data = await api("storage");
  const change = async (body, done) => {
    message("Working...");
    try {
      await api("storage", body);
      await load();
      message(done);
      return true;
    } catch (error) { message(error.message, true); return false; }
  };
  const secret = (label) => el("input", { type: "password", placeholder: label, ariaLabel: label, autocomplete: "new-password" });
  const picker = (granted) => {
    const boxes = data.folders.map((name) => el("input", { type: "checkbox", value: name, checked: granted.includes(name) }));
    return {
      node: el("div", { className: "toolbar" }, ...boxes.map((box) => el("label", null, box, ` /${box.value}`))),
      selected: () => boxes.filter((box) => box.checked).map((box) => box.value),
    };
  };
  const passwordCell = (username) => {
    const input = secret("New password");
    const button = el("button", { type: "button", textContent: "Reset password" });
    button.onclick = () => change({ action: "user-password", username, password: input.value }, `Password of ${username} changed.`);
    return el("div", { className: "toolbar" }, input, button);
  };
  const section = (title, ...children) => el("div", { className: "section" }, el("h3", { textContent: title }), ...children);
  const keySection = (username, keys) => {
    const area = el("textarea", { rows: 3, ariaLabel: `SSH public keys of ${username}`, value: keys.join("\n") });
    const button = el("button", { type: "button", textContent: "Save keys" });
    button.onclick = () => change({ action: "user-keys", username, keys: area.value }, `SSH keys of ${username} saved.`);
    return section("SSH public keys", el("p", { className: "hint", textContent: "One per line, without options. The password keeps working." }),
      area, el("div", null, button));
  };
  const sourceSection = (username, sources) => {
    const area = el("textarea", { rows: 3, ariaLabel: `Allowed addresses of ${username}`, value: sources.join("\n") });
    const button = el("button", { type: "button", textContent: "Save addresses" });
    button.onclick = () => change({ action: "user-sources", username, sources: area.value.split(/[\s,;]+/).filter(Boolean) },
      `Allowed addresses of ${username} saved.`);
    return section("Allowed addresses",
      el("p", { className: "hint", textContent: "IP addresses or networks, one per line. Empty = everywhere. SFTP and SSH only." }),
      area, el("div", null, button));
  };
  // One collapsible panel per user; it stays open when the page is drawn again.
  const userPanel = (username, first, folders, keys, sources, ...content) => {
    const part = (text) => el("span", { className: "hint", textContent: text });
    const panel = el("details", { className: "user", open: openUsers.has(username) },
      el("summary", null, el("strong", { textContent: username }), first ? badge("first user", "ok") : null,
        part(folders.map((f) => `/${f}`).join(", ")),
        part(`${keys.length} SSH key${keys.length === 1 ? "" : "s"}`),
        part(sources.length ? `limited to ${sources.length} address${sources.length === 1 ? "" : "es"}` : "any address")),
      el("div", { className: "grid" }, ...content));
    panel.ontoggle = () => { if (panel.open) openUsers.add(username); else openUsers.delete(username); };
    return panel;
  };

  const folderActions = (name) => {
    const input = el("input", { value: name.split("/").pop(), size: 20, ariaLabel: `New name for ${name}` });
    const rename = el("button", { type: "button", textContent: "Rename" });
    rename.onclick = async () => {
      if (await confirmDialog(`Rename /${name}?`, el("p", { textContent: "Backup jobs that point to the old path fail until you change them. Open sessions in this folder are cut off." }))) {
        await change({ action: "folder-rename", folder: name, newName: input.value.trim() }, "Folder renamed.");
      }
    };
    const remove = el("button", { type: "button", className: "link", textContent: "Delete" });
    remove.onclick = async () => {
      if (await confirmDialog(`Delete /${name}?`, el("p", { textContent: "Only a folder without files can be deleted." }))) {
        await change({ action: "folder-delete", folder: name }, "Folder deleted.");
      }
    };
    return el("div", { className: "toolbar" }, input, rename, remove);
  };
  const panels = data.users.map((u) => {
    const access = picker(u.folders);
    const save = el("button", { type: "button", textContent: "Save folders" });
    save.onclick = () => change({ action: "user-folders", username: u.username, folders: access.selected() }, `Folders of ${u.username} saved.`);
    const remove = el("button", { type: "button", className: "link", textContent: "Delete this user" });
    remove.onclick = async () => {
      if (await confirmDialog("Delete backup user?", el("p", { textContent: `${u.username} can no longer log in. The backups are kept.` }))) {
        await change({ action: "user-delete", username: u.username }, "Backup user deleted.");
      }
    };
    return userPanel(u.username, false, u.folders, u.keys, u.sources,
      section("Folders", access.node, save), section("Password", passwordCell(u.username)),
      keySection(u.username, u.keys), sourceSection(u.username, u.sources), el("div", { className: "section" }, remove));
  });
  const primaryFolders = data.primaryFolders || data.folders;
  const primaryAccess = picker(primaryFolders);
  const primarySave = el("button", { type: "button", textContent: "Save folders" });
  primarySave.onclick = async () => {
    const folders = primaryAccess.selected();
    if (folders.length < data.folders.length && !(await confirmDialog(`Limit ${data.primary}?`,
      el("p", { textContent: "Backup jobs that write to an unchecked folder with this user will fail." })))) return;
    await change({ action: "user-folders", username: data.primary, folders }, `Folders of ${data.primary} saved.`);
  };
  panels.unshift(userPanel(data.primary, true, primaryFolders, data.primaryKeys, data.primarySources,
    section("Folders", primaryAccess.node, primarySave,
      el("p", { className: "hint", textContent: "All checked also includes folders added later." })),
    section("Password", passwordCell(data.primary)), keySection(data.primary, data.primaryKeys),
    sourceSection(data.primary, data.primarySources)));

  const name = el("input", { placeholder: "Username", ariaLabel: "Username", autocomplete: "off" });
  const password = secret("Password");
  const access = picker([]);
  const add = el("button", { type: "button", className: "primary", textContent: "Add backup user" });
  add.onclick = () => change({ action: "user-create", username: name.value, password: password.value, folders: access.selected() }, "Backup user added.");

  const folder = el("input", { placeholder: "vcf/new-folder", ariaLabel: "New folder" });
  const addFolder = el("button", { type: "button", textContent: "Add folder" });
  addFolder.onclick = () => change({ action: "folder-add", folder: folder.value.trim().replace(/^\/+|\/+$/g, "") }, "Folder added.");

  const accounts = [
    card("Backup users", el("p", { className: "hint", textContent: "Select a user to change folders, password, SSH keys or allowed addresses." }), ...panels),
    card("Add backup user", el("div", { className: "toolbar" }, name, password), access.node, add,
      el("p", { className: "hint", textContent: "A user only sees the selected folders. Several users can share a folder." })),
  ];
  const folderCards = [
    card("Backup folders", table(["Folder", "Users with access", "Manage"],
      data.folders.map((f) => [`/${f}`, [{ username: data.primary, folders: primaryFolders }, ...data.users].filter((u) => u.folders.some((g) => f === g || f.startsWith(`${g}/`))).map((u) => u.username).join(", "),
        el("details", null, el("summary", { textContent: "Rename or delete" }), folderActions(f))]),
      "No folders.")),
    card("Add folder", el("div", { className: "toolbar" }, folder, addFolder)),
  ];
  return [accounts, folderCards];
}

// localStorage may be blocked in an iframe.
function localStorageGet(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}

// Copy button; in an iframe the clipboard may be blocked, then use a temporary text field.
function copyButton(text, what) {
  const button = el("button", { type: "button", className: "copy", title: `Copy ${what}`, ariaLabel: `Copy ${what}`, textContent: "\u29C9" });
  button.onclick = async () => {
    let done = true;
    try { await navigator.clipboard.writeText(text); } catch {
      const area = el("textarea", { value: text });
      document.body.append(area);
      area.select();
      done = document.execCommand("copy");
      area.remove();
    }
    button.textContent = done ? "\u2713" : "\u2715";
    setTimeout(() => { button.textContent = "\u29C9"; }, 1500);
  };
  return button;
}

// Confirmation dialog; returns true when the user agrees.
function confirmDialog(title, body) {
  const dialog = $("confirm");
  $("confirm-title").textContent = title;
  $("confirm-body").replaceChildren(body);
  dialog.returnValue = "no";
  dialog.showModal();
  return new Promise((resolve) => dialog.addEventListener("close", () => resolve(dialog.returnValue === "yes"), { once: true }));
}

// Draws the page named in the address (#name).
async function render() {
  if (!summary) return;
  let name = Object.hasOwn(pages, location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  if (!isAdmin() && ["users", "settings", "wizard"].includes(name)) name = "overview";
  $("title").textContent = name === "wizard" ? "First-time setup" : name === "setup" ? "Backup setup" : name === "account" ? "My account" : name[0].toUpperCase() + name.slice(1);
  closeMenus();
  document.querySelectorAll(".sidenav a, .dropdown a").forEach((a) => {
    if (a.hash === `#${name}`) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  try { $("view").replaceChildren(...(await pages[name]())); } catch (error) { message(error.message, true); }
}

// A newer version on GitHub; asked after login without delaying the page.
let release = null;
async function checkRelease(force) {
  try { release = await api(force ? "release?force=1" : "release"); } catch { return; }
  if (force || (release.newer && ["", "#overview", "#about"].includes(location.hash))) await render();
}
function releaseText() {
  if (!release) return [el("p", { textContent: "Not checked yet." })];
  if (release.newer) {
    return [el("p", null, badge(`version ${release.latest} is available`, "warn"), ` This appliance runs ${release.current}.`),
      el("p", null, el("a", { href: release.download, target: "_blank", rel: "noopener", textContent: "Download" }), " | ",
        el("a", { href: release.page, target: "_blank", rel: "noopener", textContent: "See what changed" })),
      ...(isAdmin() ? updateControls() : [el("p", { textContent: "An administrator can install it here." })])];
  }
  return [el("p", { textContent: release.error || `Version ${release.current} is up to date.` })];
}

// "Update now": a root service on the appliance downloads the signed release and installs it.
let updating = false;
function updateControls() {
  const button = el("button", { type: "button", className: "primary", textContent: updating ? "Updating..." : "Update now", disabled: updating });
  const state = el("p", { role: "status" });
  button.onclick = async () => {
    message("");
    const target = release.latest;
    if (!(await confirmDialog(`Update to version ${target}?`, el("p", { textContent: "The appliance downloads the signed release from GitHub, tests it and installs it. Settings and backups are kept. The web pages restart and you sign in again. Take a VM snapshot first." })))) return;
    button.disabled = updating = true;
    button.textContent = "Updating...";
    try {
      const before = (await api("update")).time || 0;
      await api("update", {});
      state.textContent = "Starting the update...";
      await followUpdate(before, state);
    } catch (error) {
      message(error.message, true);
    } finally {
      updating = button.disabled = false;
      button.textContent = "Update now";
    }
  };
  return [el("div", { className: "toolbar" }, button), state,
    el("p", { className: "hint", textContent: "Needs internet access from the appliance to github.com. You can also use Update appliance in Backup Depot Setup." })];
}

// Waits for a result newer than "before". The service restarts on the way, which ends the session.
async function followUpdate(before, state) {
  for (let attempt = 0; attempt < 300; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 3000));
    let response, result;
    try {
      response = await fetch("api/v1/update", { headers: { "X-Backup-Token": token } });
      result = await response.json();
    } catch { state.textContent = "The web interface is restarting..."; continue; }
    if (response.status === 401) {
      showLogin();
      $("login-error").textContent = "The web interface restarted for the update. Sign in again and check the version under About.";
      return;
    }
    if (!(result.time > before)) continue;
    if (result.state === "failed") throw new Error(result.message);
    state.textContent = result.message;
    if (result.state === "done") { location.reload(); return; }
  }
  throw new Error("No result after 15 minutes. On the VM console: journalctl -u backupupdate");
}

// First-use tour: one step per page; administrator pages only for administrators.
function tourSteps() {
  const link = (page) => `.sidenav a[href="#${page}"]`;
  return [
    { title: "Welcome to Backup Depot", text: "This appliance receives and keeps your VMware Cloud Foundation (VCF) backups. A short tour shows where everything is. You can skip it and start it later from the person icon at the top right." },
    { title: "Overview", page: "overview", target: link("overview"), text: "Free space, the state of every backup folder and anything that needs attention." },
    { title: "Backups", page: "backups", target: link("backups"), text: "The backups that arrived, per folder." },
    { title: "Retention", page: "retention", target: link("retention"), text: "Choose per folder how long backups are kept. Preview shows what would be deleted before you switch it on." },
    { title: "Backup setup", page: "setup", target: link("setup"), text: "Start here: choose a VCF product and follow the steps to point its backup at this appliance." },
    { title: "Activity", page: "activity", target: link("activity"), text: "Retention runs and the audit log." },
    ...(isAdmin() ? [
      { title: "Users", page: "users", target: "#gear-menu .icon", text: "Under the gear icon: backup users for SFTP and the accounts for this web interface." },
      { title: "Settings", page: "settings", target: "#gear-menu .icon", text: "Also under the gear icon: notifications, single sign-on and the plug-ins." },
    ] : []),
    { title: "Help", page: "help", target: link("help"), text: "Explanations per page. Set a backup up under Backup setup, then check here that it arrives." },
  ];
}
const tourName = () => `tour:${summary.me.username}`;
$("tour-start").onclick = () => { if (summary) tour.start(tourName(), tourSteps()); };

// Loads the summary and shows the application.
async function load() {
  try {
    summary = await api("summary");
  } catch (error) {
    if (token) message(error.message, true);
    return;
  }
  if (!summary.folders.some((f) => f.name === selected)) selected = summary.folders[0]?.name || "";
  $("host").textContent = summary.hostName;
  $("login").hidden = true;
  $("shell").hidden = false;
  $("account-menu").hidden = false;
  $("gear-menu").hidden = false;
  document.querySelectorAll("[data-admin]").forEach((link) => { link.hidden = !isAdmin(); });
  $("who").textContent = `${summary.me.username} (${summary.me.role})`;
  // Neither the wizard nor the tour opens by itself inside vCenter or VCF Operations; both are in the menus.
  const embedded = document.body.classList.contains("embed");
  // First sign-in of an administrator: the wizard first, the tour when it is finished or skipped.
  const setUp = !embedded && isAdmin() && !wizardDone() && ["", "#overview", "#wizard"].includes(location.hash);
  if (setUp && location.hash !== "#wizard") history.replaceState(null, "", "#wizard");
  await render();
  checkRelease();
  if (!embedded && !setUp) tour.first(tourName(), tourSteps());
}

$("login").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.target;
  $("login-error").textContent = "";
  try {
    const data = await api("login", { username: form.username.value, password: form.password.value, code: form.code.value });
    token = data.token;
    lastActive = lastPing = Date.now();
    store.set("token", token);
    form.password.value = form.code.value = "";
    $("code-row").hidden = true;
    message("");      // drop the "Not logged in" left from the expired session
    await load();
  } catch (error) {
    if (error.totp) {
      $("code-row").hidden = false;
      form.code.value = "";
      form.code.focus();
    }
    $("login-error").textContent = error.message;
  }
};
// Idle timeout in the browser; the server enforces it too. Activity keeps the session alive.
let lastActive = Date.now();
let lastPing = Date.now();
const idleApplies = () => token && summary && store.get("via") !== "vsphere";
async function signOutWhenIdle() {
  if (!idleApplies() || Date.now() - lastActive < summary.session.idle * 60000) return false;
  const minutes = summary.session.idle;
  try { await api("logout", {}); } catch { /* the server ended it already */ }
  showLogin();
  $("login-error").textContent = `Signed out after ${minutes} minutes without activity.`;
  return true;
}
for (const type of ["pointerdown", "pointermove", "keydown", "wheel"]) {
  document.addEventListener(type, async () => {
    if (await signOutWhenIdle()) return;      // for example after the computer slept
    lastActive = Date.now();
    if (idleApplies() && Date.now() - lastPing > 60000) {
      lastPing = Date.now();
      api("ping").catch(() => {});
    }
  }, { passive: true });
}
setInterval(signOutWhenIdle, 15000);
$("logout").onclick = async () => { try { await api("logout", {}); } finally { showLogin(); } };
$("refresh").onclick = () => { message(""); load(); };
$("theme").onclick = () => {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
  localStorage.setItem("theme", root.dataset.theme);
};
// Top bar menus: open/close, close on an outside click or Escape.
function closeMenus(except) {
  document.querySelectorAll(".menu").forEach((menu) => {
    if (menu === except) return;
    menu.querySelector(".dropdown").hidden = true;
    menu.querySelector(".icon").setAttribute("aria-expanded", "false");
  });
}
document.querySelectorAll(".menu").forEach((menu) => {
  const button = menu.querySelector(".icon");
  const list = menu.querySelector(".dropdown");
  button.onclick = () => {
    closeMenus(menu);
    list.hidden = !list.hidden;
    button.setAttribute("aria-expanded", String(!list.hidden));
  };
  list.onclick = (event) => { if (event.target.closest("a, button")) closeMenus(); };
});
document.addEventListener("click", (event) => { if (!event.target.closest(".menu")) closeMenus(); });
document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeMenus(); });
window.addEventListener("hashchange", () => { message(""); render(); });

// Embedding: ?embed=1 hides the top bar, ?theme=dark follows the surroundings.
document.documentElement.dataset.theme = params.get("theme") || localStorage.getItem("theme") || "light";
document.body.classList.toggle("embed", params.get("embed") === "1" || window.self !== window.top);

// In the vSphere Client (same origin through the vCenter proxy) the theme follows the client.
// Derived from the visible background colour, so independent of vCenter class names.
function hostTheme() {
  try {
    for (let frame = window.frameElement; frame; frame = frame.ownerDocument.defaultView.frameElement) {
      for (let node = frame.parentElement; node; node = node.parentElement) {
        const color = frame.ownerDocument.defaultView.getComputedStyle(node).backgroundColor;
        const [r, g, b, alpha = 1] = (color.match(/[\d.]+/g) || []).map(Number);
        if (color.startsWith("rgb") && alpha > 0.5) return 0.299 * r + 0.587 * g + 0.114 * b < 128 ? "dark" : "light";
      }
    }
  } catch { /* other origin (e.g. VCF Operations): theme cannot be read */ }
  return null;
}
if (!params.get("theme") && hostTheme()) {
  const follow = () => {
    const theme = hostTheme();
    if (theme) document.documentElement.dataset.theme = theme;
  };
  follow();
  $("theme").hidden = true;
  setInterval(follow, 1000);   // "Switch Theme" works without reloading the page
}
$("sso-login").onclick = () => { location.href = "sso/login"; };
const SSO_ERRORS = {
  denied: "Your account has no access to this appliance. Ask an administrator to add you.",
  unreachable: "The identity broker cannot be reached.",
  disabled: "Single sign-on is switched off.",
  busy: "Too many sign-ins at once. Try again in a few minutes.",
  failed: "Single sign-on failed. Try again.",
};

// In the vSphere Client, vCenter's client library provides the plug-in session.
// The library is served by vCenter itself; outside the vSphere Client this address does not exist.
function vsphereSession() {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("The vSphere Client did not answer.")), 10000);
    const fail = (text) => { clearTimeout(timer); reject(new Error(text)); };
    const ask = () => window.htmlClientSdk.app.getSessionInfo((info) => {
      if (!info?.sessionToken) return fail("The vSphere Client gave no session.");
      clearTimeout(timer);
      resolve(info.sessionToken);
    });
    // When renewing, the library is already loaded.
    if (window.htmlClientSdk) return ask();
    const script = el("script", { src: "/api/ui/htmlClientSdk.js" });
    script.onerror = () => fail("The vSphere Client library is not available here.");
    script.onload = () => {
      try {
        window.htmlClientSdk.initialize(ask);
      } catch (error) { fail(`vSphere Client library: ${error.message}`); }
    };
    document.head.append(script);
  });
}

async function vsphereToken() {
  token = (await api("vsphere/session", { session: await vsphereSession() })).token;
  store.set("token", token);
  store.set("via", "vsphere");
}

// Signs in automatically when the page runs in the vSphere Client.
async function vsphereLogin() {
  if (window.self === window.top || !(await api("vsphere")).enabled) return;
  $("login-error").textContent = "Signing in with your vSphere Client session...";
  await vsphereToken();
  $("login-error").textContent = "";
  message("");
  await load();
}

// After returning from the identity broker the address holds a one-time code or an error code.
async function start() {
  const [key, value] = location.hash.slice(1).split("=");
  if (key === "sso" || key === "ssoerror") history.replaceState(null, "", location.pathname + location.search);
  let problem = key === "ssoerror" ? SSO_ERRORS[value] || SSO_ERRORS.failed : "";
  if (key === "sso") {
    try {
      token = (await api("sso/session", { ticket: value })).token;
      store.set("token", token);
    } catch (error) { problem = error.message; }
  }
  if (token) await load(); else showLogin();
  if (problem) $("login-error").textContent = problem;
  // No or expired session: try the vSphere Client one; after "Log out" only when the page is opened again.
  if (!token) {
    try { await vsphereLogin(); }
    catch (error) { $("login-error").textContent = `Automatic sign-in failed: ${error.message}`; }
  }
}
start();
