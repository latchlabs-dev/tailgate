"use strict";
const main = document.querySelector("#main"),
  modal = document.querySelector("#modal"),
  drawer = document.querySelector("#drawer");
const POLL_INTERVAL_MS = 30000,
  FRESHNESS_INTERVAL_MS = 15000,
  BRIDGE_TELEMETRY_INTERVAL_MS = 2000;
let data = null,
  csrf = "",
  query = "",
  filter = "all",
  owner = "all",
  osFilter = "all",
  approvalFilter = "all",
  sortBy = "name",
  sortDir = "asc",
  inventoryTag = "",
  userQuery = "",
  userStatus = "all",
  requestQuery = "",
  showAllRequests = false,
  auditQuery = "",
  auditCategory = "all",
  auditAction = "all",
  auditActor = "all",
  auditRange = "30d",
  auditFrom = "",
  auditTo = "",
  auditOffset = 0,
  auditLimit = 25,
  auditResult = null,
  auditReqSeq = 0,
  preAuthKeysState = { keys: [], loading: false, error: "", loaded: false },
  preAuthKeysReqSeq = 0,
  lastAppliedHash = "",
  timer,
  pollTimer,
  freshnessTimer,
  bridgeTelemetryTimer,
  authEpoch = 0,
  refreshID = 0,
  inFlightRefreshes = 0,
  lastUpdatedAt = 0,
  pollDeferred = false,
  lastRefreshFailed = false,
  signingOut = false,
  authMode = "unknown",
  publicSiteURL = "",
  drawerReturnFocus = null,
  drawerRestoreFocus = true,
  drawerFooterObserver = null,
  modalReturnFocus = null,
  modalRestoreFocus = true,
  pendingFocusRestore = null,
  pointerDownRowAction = null;
const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';
const pendingRequests = new Set(),
  selectedDevices = new Set(),
  liveStatusTimers = new Map();
function clearLiveStatusTimers(container = null) {
  for (const [id, element] of liveStatusTimers) {
    if (!container || !element.isConnected || container.contains?.(element)) {
      clearTimeout(id);
      liveStatusTimers.delete(id);
    }
  }
}
const el = (tag, attrs = {}, ...children) => {
  const n = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") n.className = value;
    else if (key.startsWith("on")) n.addEventListener(key.slice(2), value);
    else n.setAttribute(key, value);
  }
  for (const c of children.flat()) {
    if (c !== null && c !== undefined)
      n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
};
const button = (label, cls, fn, attrs = {}) =>
  el("button", { class: cls, type: "button", onclick: fn, ...attrs }, label);
const closeButton = (label, onClose) =>
  el(
    "button",
    { class: "close", type: "button", "aria-label": label, onclick: onClose },
    el("span", { "aria-hidden": "true" }, "×"),
  );
const dataTable = (columns, rows = [], attrs = {}) =>
  el(
    "table",
    attrs,
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        ...columns.map((column) => {
          const col = typeof column === "string" ? { label: column } : column;
          const thAttrs = { scope: "col" };
          const cls = col.class || col.className;
          if (cls) thAttrs.class = cls;
          return el(
            "th",
            thAttrs,
            col.srOnly ? el("span", { class: "sr-only" }, col.label) : col.label,
          );
        }),
      ),
    ),
    el("tbody", {}, ...rows),
  );
const liveStatus = ({ className = "", srOnly = false, debounceMs = 250 } = {}) => {
  const cls = srOnly ? (className ? `${className} sr-only` : "sr-only") : className;
  const attrs = {
    role: "status",
    "aria-live": "polite",
    "aria-atomic": "true",
  };
  if (cls) attrs.class = cls;
  const visual = srOnly ? null : el("span", { "aria-hidden": "true" });
  const live = srOnly ? null : el("span", { class: "sr-only" });
  const element = srOnly ? el("div", attrs) : el("div", attrs, visual, live);
  const target = srOnly ? element : live;
  let pendingTimer = null;
  const cancel = () => {
    if (pendingTimer !== null) {
      clearTimeout(pendingTimer);
      liveStatusTimers.delete(pendingTimer);
      pendingTimer = null;
    }
  };
  const announce = (text, { debounce = false } = {}) => {
    cancel();
    const message = String(text ?? "");
    if (!debounce || debounceMs <= 0) {
      target.textContent = message;
      return;
    }
    const epoch = authEpoch;
    const wasConnected = element.isConnected;
    pendingTimer = setTimeout(() => {
      liveStatusTimers.delete(pendingTimer);
      pendingTimer = null;
      if (epoch !== authEpoch) return;
      if (wasConnected && (!element.isConnected || element.closest?.("dialog:not([open])"))) return;
      target.textContent = message;
    }, debounceMs);
    liveStatusTimers.set(pendingTimer, element);
  };
  const update = (
    visualNodes,
    liveText,
    { announce: shouldAnnounce = true, debounce = false } = {},
  ) => {
    if (visual) {
      const nodes = Array.isArray(visualNodes) ? visualNodes : [visualNodes];
      visual.replaceChildren(...nodes);
    }
    if (!shouldAnnounce) {
      cancel();
      if (!srOnly) target.textContent = String(liveText ?? "");
      return;
    }
    announce(liveText, { debounce });
  };
  return { element, announce, update, cancel };
};
const humanDateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});
const humanDate = (value) => {
  if (!value || value.startsWith("0001-")) return "Not reported";
  const d = new Date(value);
  return Number.isNaN(d.valueOf())
    ? "Not reported"
    : humanDateFormat.format(d);
};
const age = (value) => {
  if (!value) return "Not reported";
  const d = new Date(value);
  if (Number.isNaN(d.valueOf()) || d.getFullYear() < 2000)
    return "Not reported";
  const mins = Math.max(0, Math.floor((Date.now() - d) / 60000));
  return mins < 1
    ? "Just now"
    : mins < 60
      ? `${mins}m ago`
      : mins < 1440
        ? `${Math.floor(mins / 60)}h ago`
        : `${Math.floor(mins / 1440)}d ago`;
};
const deviceName = (n) => n.givenName || n.name || "Unnamed device";
const devicePlatform = (n) => [n.model, [n.os, n.osVersion].filter(Boolean).join(" ")].filter(Boolean).join(" · ") || "Device details not reported";
const noExpiry = (n) => !n.expiry || n.expiry.startsWith("0001-");
const expired = (n) => !noExpiry(n) && new Date(n.expiry) < new Date();
const isDefaultRoute = (r) => r === "0.0.0.0/0" || r === "::/0";
const approvedRoutes = (n) => n.approvedRoutes || [];
const availableRoutes = (n) => n.availableRoutes || [];
const allDeviceRoutes = (n) => [
  ...new Set([...availableRoutes(n), ...approvedRoutes(n)]),
];
const hasPendingRoutes = (n) => {
  const approved = new Set(approvedRoutes(n));
  return availableRoutes(n).some((r) => !approved.has(r));
};
const isExit = (n) => approvedRoutes(n).some(isDefaultRoute);
function hideToast() {
  clearTimeout(timer);
  const t = document.querySelector("#toast");
  if (!t) return;
  if (typeof t.hidePopover === "function") {
    try {
      if (t.matches?.(":popover-open")) t.hidePopover();
    } catch {}
  }
  t.className = "toast";
  t.setAttribute("role", "status");
  t.hidden = true;
}
const toast = (message, { error = false } = {}) => {
  const t = document.querySelector("#toast");
  clearTimeout(timer);
  t.className = error ? "toast toast-error" : "toast";
  t.setAttribute("role", error ? "alert" : "status");
  if (error) {
    t.replaceChildren(
      el("span", {}, message),
      el(
        "button",
        {
          class: "toast-dismiss",
          type: "button",
          "aria-label": "Dismiss notification",
          onclick: hideToast,
        },
        "Dismiss",
      ),
    );
  } else {
    t.textContent = message;
  }
  t.hidden = false;
  if (typeof t.showPopover === "function") {
    try {
      if (t.matches?.(":popover-open")) t.hidePopover();
      t.showPopover();
    } catch {}
  }
  if (!error) {
    timer = setTimeout(() => {
      hideToast();
    }, 3000);
  }
};
function clearRefreshBanner() {
  const existing = document.querySelector("#refresh-banner");
  if (existing) existing.remove();
}
function showRefreshBanner(message) {
  clearRefreshBanner();
  const updatedTime = data?.updatedAt
    ? new Date(data.updatedAt).toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
      })
    : "";
  const summary = updatedTime
    ? `Could not refresh latest network state (${message}). Showing last loaded view from ${updatedTime}.`
    : `Could not refresh latest network state: ${message}`;
  const retry = button("Retry", "secondary", () => refresh(), {
    "data-focus-key": "refresh-retry",
  });
  const banner = el(
    "div",
    { class: "refresh-banner", id: "refresh-banner", role: "alert" },
    el("p", {}, summary),
    el(
      "div",
      { class: "refresh-banner-actions" },
      retry,
      button("Dismiss", "quiet", clearRefreshBanner),
    ),
  );
  main.prepend(banner);
  if (!modal.open && !drawer.open) retry.focus();
}
class StaleRequest extends Error {}
function setConsoleVisible(visible) {
  const skip = document.querySelector("#skip-link");
  if (skip) skip.hidden = !visible;
  document.querySelector("#console-header").hidden = !visible;
  document.querySelector("#console-footer").hidden = !visible;
  main.className = visible ? "wrap" : "wrap login-shell";
}
function clearPollingTimers() {
  clearTimeout(pollTimer);
  pollTimer = undefined;
  clearTimeout(freshnessTimer);
  freshnessTimer = undefined;
  clearTimeout(bridgeTelemetryTimer);
  bridgeTelemetryTimer = undefined;
}
function isEditableFocus(node) {
  const tag = node?.tagName?.toLowerCase?.();
  return tag === "input" || tag === "textarea" || tag === "select";
}
function isUserBusy(nextFocus) {
  if (modal.open || drawer.open) return true;
  if (document.querySelector(".row-action[open]")) return true;
  const active = nextFocus !== undefined ? nextFocus : document.activeElement;
  return isEditableFocus(active);
}
function formatFreshness(timestamp) {
  if (!timestamp || Number.isNaN(timestamp)) return "";
  const mins = Math.max(0, Math.floor((Date.now() - timestamp) / 60000));
  if (mins < 1) return "Updated just now";
  if (mins < 60) return `Updated ${mins}m ago`;
  if (mins < 1440) return `Updated ${Math.floor(mins / 60)}h ago`;
  return `Updated ${Math.floor(mins / 1440)}d ago`;
}
function updateFreshnessLabel() {
  const label = document.querySelector("#freshness-label");
  if (!label) return;
  if (!data) {
    label.textContent = "";
    label.className = "freshness";
    return;
  }
  if (lastRefreshFailed) {
    label.textContent = "Refresh failed";
    label.className = "freshness error";
    return;
  }
  const ts =
    lastUpdatedAt || (data.updatedAt ? new Date(data.updatedAt).valueOf() : 0);
  label.textContent = formatFreshness(ts);
  label.className = "freshness";
}
function setRefreshButtonState() {
  const btn = document.querySelector("#global-refresh");
  if (!btn) return;
  const busy = inFlightRefreshes > 0;
  btn.disabled = busy;
  if (busy) btn.setAttribute("aria-busy", "true");
  else btn.removeAttribute("aria-busy");
}
function scheduleFreshnessTimer() {
  clearTimeout(freshnessTimer);
  freshnessTimer = undefined;
  if (!data || document.hidden) return;
  const epoch = authEpoch;
  freshnessTimer = setTimeout(() => {
    if (epoch !== authEpoch || !data || document.hidden) return;
    updateFreshnessLabel();
    scheduleFreshnessTimer();
  }, FRESHNESS_INTERVAL_MS);
}
function schedulePoll(delay = POLL_INTERVAL_MS) {
  clearTimeout(pollTimer);
  pollTimer = undefined;
  if (!data || document.hidden) return;
  const epoch = authEpoch;
  pollTimer = setTimeout(() => {
    pollTimer = undefined;
    if (epoch !== authEpoch || !data || document.hidden) return;
    if (isUserBusy()) {
      pollDeferred = true;
      return;
    }
    refresh({ background: true });
  }, Math.max(0, delay));
}
function resumeDeferredPoll(event) {
  if (!pollDeferred || !data || document.hidden) return;
  if (isUserBusy(event?.relatedTarget)) return;
  pollDeferred = false;
  refresh({ background: true });
}
function clearProtectedState() {
  setConsoleVisible(false);
  authEpoch++;
  refreshID++;
  clearPollingTimers();
  inFlightRefreshes = 0;
  lastUpdatedAt = 0;
  pollDeferred = false;
  lastRefreshFailed = false;
  for (const controller of pendingRequests) controller.abort();
  pendingRequests.clear();
  selectedDevices.clear();
  clearLiveStatusTimers();
  data = null;
  csrf = "";
  query = "";
  filter = "all";
  owner = "all";
  osFilter = "all";
  approvalFilter = "all";
  sortBy = "name";
  sortDir = "asc";
  inventoryTag = "";
  userQuery = "";
  userStatus = "all";
  requestQuery = "";
  showAllRequests = false;
  auditQuery = "";
  auditCategory = "all";
  auditAction = "all";
  auditActor = "all";
  auditRange = "30d";
  auditFrom = "";
  auditTo = "";
  auditOffset = 0;
  auditResult = null;
  auditReqSeq++;
  preAuthKeysState = { keys: [], loading: false, error: "", loaded: false };
  preAuthKeysReqSeq++;
  lastAppliedHash = "";
  pendingFocusRestore = null;
  closeDrawer({ restoreFocus: false });
  drawer.replaceChildren();
  closeModal({ restoreFocus: false });
  modal.replaceChildren();
  clearRefreshBanner();
  clearTimeout(timer);
  const notice = document.querySelector("#toast");
  hideToast();
  notice.textContent = "";
  updateFreshnessLabel();
  setRefreshButtonState();
  document.querySelector("#signout").hidden = true;
  document.querySelector("#network-name").textContent = "Your network";
  document.querySelector("#mode-badge").textContent = "Private console";
  document.querySelector("#mode-badge").className = "local-badge health-summary";
  document.querySelector("#mode-badge").setAttribute("href", "#settings");
  document.querySelector("#mode-badge").setAttribute("aria-label", "System health");
  document.querySelector("#updated").textContent = "";
  document.querySelectorAll("[data-page]").forEach((a) =>
    a.removeAttribute("aria-current"),
  );
  document.title = "Sign in · Tailgate";
}
async function request(path, body, { revokeSession = false } = {}) {
  const epoch = authEpoch,
    controller = new AbortController();
  // The sign-out request must revoke its original cookie after local clearing.
  // All other pending results belong to the current authentication epoch.
  if (!revokeSession) pendingRequests.add(controller);
  try {
    const response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      headers:
        body === undefined
          ? {}
          : { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    if (!revokeSession && epoch !== authEpoch) throw new StaleRequest();
    const value = await response.json();
    if (!revokeSession && epoch !== authEpoch) throw new StaleRequest();
    if (response.status === 401 && path !== "/api/login") {
      if (!revokeSession) await showLogin();
      throw new Error("Sign in to continue");
    }
    if (!response.ok) throw new Error(value.error || "The request failed");
    return value;
  } finally {
    pendingRequests.delete(controller);
  }
}
async function copy(text) {
  const epoch = authEpoch;
  try {
    await navigator.clipboard.writeText(text);
    if (epoch !== authEpoch) return;
    toast("Copied to clipboard");
  } catch {
    if (epoch !== authEpoch) return;
    toast("Clipboard unavailable. Select and copy the text.");
  }
}
function preview() {
  return data.demo
    ? el(
        "div",
        { class: "preview" },
        el("strong", {}, "Local preview"),
        el(
          "span",
          {},
          "Fictitious devices and users. Try the controls safely.",
        ),
        el("span", {}, "Changes reset on restart"),
      )
    : null;
}
function heading(title, subtitle, action) {
  return el(
    "div",
    { class: "page-head" },
    el(
      "div",
      {},
      el("h1", {}, title),
      el("p", { class: "subtitle" }, subtitle),
    ),
    action || null,
  );
}
const isSubnetRouter = (n) =>
  (n.approvedRoutes || []).some((r) => r !== "0.0.0.0/0" && r !== "::/0");
function deviceApproval(n, approvalById) {
  if (!data?.workflow) return null;
  const wf = approvalById
    ? approvalById.get(n.id)
    : (data.workflow.devices || []).find((d) => d.id === n.id);
  if (!wf) return null;
  if (wf.quarantined)
    return {
      status: "quarantined",
      label: "Quarantined",
      badgeClass: "badge amber",
      reason: wf.quarantine_reason || wf.reason || "",
    };
  if (wf.approved)
    return {
      status: "approved",
      label: "Approved",
      badgeClass: "badge green",
      reason: wf.reason || "",
    };
  if (wf.eligible)
    return {
      status: "pending",
      label: "Pending approval",
      badgeClass: "badge pending",
      reason: wf.reason || "",
    };
  return {
    status: "ineligible",
    label: "Ineligible",
    badgeClass: "badge muted",
    reason: wf.reason || "",
  };
}
const MACHINE_QUALIFIERS = new Set([
  "os",
  "tag",
  "owner",
  "status",
  "property",
  "approval",
  "version",
]);
function parseMachineQuery(raw) {
  const qualifiers = [];
  const terms = [];
  const input = String(raw || "").trim();
  let i = 0;
  while (i < input.length) {
    while (i < input.length && /\s/.test(input[i])) i++;
    if (i >= input.length) break;
    const startsWithQuote = input[i] === '"';
    let token = "";
    let inQuote = false;
    while (i < input.length) {
      const ch = input[i];
      if (ch === '"') {
        inQuote = !inQuote;
        i++;
      } else if (!inQuote && /\s/.test(ch)) {
        break;
      } else {
        token += ch;
        i++;
      }
    }
    if (!token) continue;
    const colon = token.indexOf(":");
    if (!startsWithQuote && colon > 0) {
      const key = token.slice(0, colon).toLowerCase();
      const value = token.slice(colon + 1).toLowerCase();
      if (MACHINE_QUALIFIERS.has(key) && value) {
        qualifiers.push({ key, value });
        continue;
      }
    }
    terms.push(token.toLowerCase());
  }
  return { qualifiers, terms };
}
function matchesMachineQualifier(n, { key, value }, approval, isExpired = expired(n)) {
  switch (key) {
    case "os":
      return [n.os, n.osVersion]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(value);
    case "tag": {
      const want = value.startsWith("tag:") ? value : "tag:" + value;
      return (n.tags || []).some((t) => {
        const lower = t.toLowerCase();
        return lower === value || lower === want || lower.includes(value);
      });
    }
    case "owner":
      return [
        n.user?.displayName,
        n.user?.name,
        n.user?.email,
        n.tags?.length ? "tagged device" : "",
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(value);
    case "status":
      if (value === "online" || value === "connected")
        return Boolean(n.online && !isExpired);
      if (
        value === "offline" ||
        value === "disconnected" ||
        value === "not-connected"
      )
        return !n.online;
      if (value === "expired") return isExpired;
      return false;
    case "property": {
      const prop = value.replace(/\s+/g, "-");
      if (prop === "exit" || prop === "exit-node" || prop === "exitnode")
        return isExit(n);
      if (
        prop === "subnet" ||
        prop === "subnet-router" ||
        prop === "subnetrouter" ||
        prop === "routes"
      )
        return isSubnetRouter(n);
      if (
        prop === "no-expiry" ||
        prop === "noexpiry" ||
        prop === "expiry-disabled"
      )
        return noExpiry(n);
      if (prop === "expired") return isExpired;
      if (prop === "tagged" || prop === "tag")
        return (n.tags || []).length > 0;
      return false;
    }
    case "approval":
      if (!data?.workflow || !approval) return false;
      if (value === "approved") return approval.status === "approved";
      if (
        value === "pending" ||
        value === "pending-approval" ||
        value === "pending approval"
      )
        return approval.status === "pending";
      if (value === "ineligible") return approval.status === "ineligible";
      return false;
    case "version":
      return (n.version || "").toLowerCase().includes(value);
    default:
      return false;
  }
}
function machineHaystack(n, approval) {
  return [
    deviceName(n),
    n.name,
    n.model,
    n.os,
    n.osVersion,
    n.architecture,
    n.version,
    ...(n.ipAddresses || []),
    n.user?.displayName,
    n.user?.email,
    n.user?.name,
    ...(n.tags || []),
    ...approvedRoutes(n),
    ...availableRoutes(n),
    approval?.label,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
}
function matchesMachineQuery(n, parsed, approval, haystack, isExpired = expired(n)) {
  for (const q of parsed.qualifiers) {
    if (!matchesMachineQualifier(n, q, approval, isExpired)) return false;
  }
  if (!parsed.terms.length) return true;
  const text = haystack ?? machineHaystack(n, approval);
  return parsed.terms.every((term) => text.includes(term));
}
function parseIPSortKey(n) {
  const ip = (n.ipAddresses || [])[0];
  if (!ip) return null;
  const parts = ip.split(".");
  if (
    parts.length === 4 &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  ) {
    return {
      family: 4,
      value:
        ((Number(parts[0]) * 256 + Number(parts[1])) * 256 + Number(parts[2])) *
          256 +
        Number(parts[3]),
    };
  }
  return { family: 6, value: ip.toLowerCase() };
}
function lastSeenSortKey(n, isExpired = expired(n)) {
  if (n.online && !isExpired) return Number.MAX_SAFE_INTEGER;
  if (!n.lastSeen || n.lastSeen.startsWith("0001-")) return null;
  const ts = Date.parse(n.lastSeen);
  if (Number.isNaN(ts) || new Date(ts).getFullYear() < 2000) return null;
  return ts;
}
function machineOwnerLabel(n) {
  if (n.tags?.length) return "Tagged device";
  return n.user?.displayName || n.user?.name || n.user?.email || "";
}
function sortMachineItems(items) {
  const dir = sortDir === "desc" ? -1 : 1;
  const compareNames = (a, b) =>
    a.name.localeCompare(b.name, undefined, {
      numeric: true,
      sensitivity: "base",
    }) || a.id.localeCompare(b.id);
  return [...items].sort((a, b) => {
    if (sortBy === "name") return dir * compareNames(a, b);
    if (sortBy === "address") {
      const ka = a.ipKey,
        kb = b.ipKey;
      if (!ka && !kb) return compareNames(a, b);
      if (!ka) return 1;
      if (!kb) return -1;
      if (ka.family !== kb.family) return dir * (ka.family - kb.family);
      const cmp =
        ka.family === 4
          ? ka.value - kb.value
          : ka.value.localeCompare(kb.value);
      return cmp !== 0 ? dir * cmp : compareNames(a, b);
    }
    if (sortBy === "owner") {
      const oa = a.ownerLabel,
        ob = b.ownerLabel;
      if (!oa && !ob) return compareNames(a, b);
      if (!oa) return 1;
      if (!ob) return -1;
      const cmp = oa.localeCompare(ob, undefined, {
        numeric: true,
        sensitivity: "base",
      });
      return cmp !== 0 ? dir * cmp : compareNames(a, b);
    }
    if (sortBy === "lastSeen") {
      const ta = a.lastSeenKey,
        tb = b.lastSeenKey;
      if (ta === null && tb === null) return compareNames(a, b);
      if (ta === null) return 1;
      if (tb === null) return -1;
      const cmp = ta - tb;
      return cmp !== 0 ? dir * cmp : compareNames(a, b);
    }
    return compareNames(a, b);
  });
}
function badges(n, approvalById, isExpired = expired(n)) {
  const values = (n.tags || []).map((t) =>
    el("span", { class: "badge purple" }, t),
  );
  if (isExit(n)) values.push(el("span", { class: "badge blue" }, "Exit node"));
  if (isSubnetRouter(n))
    values.push(el("span", { class: "badge blue" }, "Subnet router"));
  const approval = deviceApproval(n, approvalById);
  if (approval)
    values.push(
      el(
        "span",
        {
          class: approval.badgeClass,
          ...(approval.reason ? { title: approval.reason } : {}),
        },
        approval.label,
      ),
    );
  if (noExpiry(n)) values.push(el("span", { class: "badge" }, "No expiry"));
  if (isExpired) values.push(el("span", { class: "badge" }, "Expired"));
  if (hasPendingRoutes(n))
    values.push(el("span", { class: "badge amber" }, "Pending routes"));
  return values.length ? el("div", { class: "badges" }, values) : null;
}
function duplicateHostnamePill(wf) {
  const ids = wf?.duplicate_hostname_ids;
  if (!ids || !ids.length) return null;
  const others = ids.map((id) => "#" + id).join(", ");
  return el(
    "span",
    {
      class: "pill amber diag-pill",
      title: `Other devices share this hostname: ${others}`,
    },
    `Duplicate hostname (${others})`,
  );
}
function staleDevicePill(wf) {
  if (!wf?.stale) return null;
  const days = wf.stale_days ? `${wf.stale_days}d` : ">30d";
  return el(
    "span",
    {
      class: "pill muted diag-pill",
      title: "Offline for more than 30 days",
    },
    `Stale (${days} offline)`,
  );
}
function diagnosticPillsRow(wf) {
  const dup = duplicateHostnamePill(wf);
  const stale = staleDevicePill(wf);
  if (!dup && !stale) return null;
  return el("div", { class: "diag-pills" }, dup, stale);
}
function readinessRow(wf, { compact = false } = {}) {
  const r = wf?.readiness;
  if (!r) return null;
  const grants = Number(r.grant_count || 0);
  const isReady = Boolean(r.enrolled && r.approved && r.active_tag && grants > 0);
  const gates = [
    { label: "Enrolled", ok: Boolean(r.enrolled) },
    { label: "Approved", ok: Boolean(r.approved) },
    { label: "Active tag", ok: Boolean(r.active_tag) },
    { label: `${grants} ${grants === 1 ? "grant" : "grants"}`, ok: grants > 0 },
  ];
  const gateNodes = [];
  gates.forEach((gate, i) => {
    if (i > 0) {
      gateNodes.push(
        el("span", { class: "readiness-sep", "aria-hidden": "true" }, "→"),
      );
    }
    gateNodes.push(
      el(
        "span",
        { class: "readiness-gate " + (gate.ok ? "ok" : "missing") },
        (gate.ok ? "✓ " : "○ ") + gate.label,
      ),
    );
  });
  return el(
    "div",
    {
      class:
        "readiness-block" +
        (compact ? " compact" : "") +
        (isReady ? " ready" : " not-ready"),
    },
    el("div", { class: "readiness-gates" }, gateNodes),
    (!isReady || !compact) && r.summary
      ? el(
          "div",
          { class: "readiness-summary" + (isReady ? " ready" : "") },
          r.summary,
        )
      : null,
  );
}
function status(n, isExpired = expired(n)) {
  const online = n.online && !isExpired;
  return el(
    "div",
    { class: "status" + (online ? "" : " offline") },
    el("span", { class: "dot" + (online ? "" : " offline") }),
    online ? "Connected" : isExpired ? "Expired" : age(n.lastSeen),
  );
}
function icon(n) {
  const symbol =
    { macOS: "⌘", Linux: ">_", Windows: "⊞", iOS: "▯", Android: "▯" }[n.os] ||
    "▣";
  return el("span", { class: "os-icon", "aria-hidden": "true" }, symbol);
}
function focusKeyOf(node) {
  return node?.getAttribute?.("data-focus-key") || null;
}
function findFocusTarget(key, root = document) {
  if (!key || !root?.querySelectorAll) return null;
  for (const node of root.querySelectorAll("[data-focus-key]")) {
    if (node.getAttribute?.("data-focus-key") === key) return node;
  }
  return null;
}
function firstFocusable(container) {
  if (!container?.querySelectorAll) return null;
  return [...container.querySelectorAll(FOCUSABLE_SELECTOR)].find(
    (node) => !node.hidden && !node.disabled && node.offsetParent !== null,
  ) || null;
}
function activeFocusTarget(explicitTarget) {
  if (explicitTarget) return explicitTarget;
  const active = document.activeElement;
  if (!active || active === document.body) return null;
  const rowAction = active.closest?.(".row-action");
  return rowAction ? rowAction.querySelector("summary") : active;
}
function captureFocusTarget(explicitTarget) {
  const element = activeFocusTarget(explicitTarget);
  if (!element) return null;
  return { element, focusKey: focusKeyOf(element) };
}
function replacePreservingFocus(
  container,
  renderChildren,
  { fallback = null, pending = null } = {},
) {
  const active = document.activeElement;
  const activeInContainer = !!(active && container.contains?.(active));
  const activeInClosedOverlay = !!(
    active &&
    ((!modal.open && modal.contains?.(active)) ||
      (!drawer.open && drawer.contains?.(active)))
  );
  const activeOutsideContainer = !!(
    active &&
    active !== document.body &&
    !activeInContainer &&
    !activeInClosedOverlay
  );
  const focusKey = activeInContainer
    ? focusKeyOf(activeFocusTarget(active))
    : null;
  renderChildren();
  if (modal.open || drawer.open) return;
  if (pending && !activeOutsideContainer) {
    restoreFocusIfConnected(pending.target, {
      fallback: pending.fallback ?? fallback,
    });
    return;
  }
  if (!activeInContainer) return;
  if (focusKey) {
    const target = findFocusTarget(focusKey, container);
    if (
      target?.isConnected &&
      !target.disabled &&
      !target.hidden &&
      typeof target.focus === "function"
    ) {
      target.focus();
      return;
    }
  }
  if (fallback?.isConnected && typeof fallback.focus === "function") {
    fallback.focus();
  }
}
function closeOverlaysForRefresh() {
  let target = modalReturnFocus;
  if (
    drawer.open &&
    drawerReturnFocus &&
    (!target || (target.element && drawer.contains?.(target.element)))
  ) {
    target = drawerReturnFocus;
  }
  if (target) pendingFocusRestore = { target, fallback: main };
  closeModal({ restoreFocus: false });
  closeDrawer({ restoreFocus: false });
}
function clearDrawerFooterSync() {
  if (drawerFooterObserver) {
    drawerFooterObserver.disconnect();
    drawerFooterObserver = null;
  }
  drawer.classList?.remove?.("has-footer");
  drawer.style?.removeProperty?.("--drawer-footer-height");
}
function syncDrawerFooter() {
  if (drawerFooterObserver) {
    drawerFooterObserver.disconnect();
    drawerFooterObserver = null;
  }
  const footer = drawer.querySelector(".drawer-footer");
  if (!footer) {
    drawer.classList?.remove?.("has-footer");
    drawer.style?.removeProperty?.("--drawer-footer-height");
    return;
  }
  drawer.classList?.add?.("has-footer");
  const updateFooterHeight = () => {
    const height = footer.getBoundingClientRect?.().height;
    if (typeof height === "number" && height > 0) {
      drawer.style?.setProperty?.(
        "--drawer-footer-height",
        `${Math.ceil(height)}px`,
      );
    }
  };
  updateFooterHeight();
  if (typeof ResizeObserver === "function") {
    drawerFooterObserver = new ResizeObserver(updateFooterHeight);
    drawerFooterObserver.observe(footer);
  }
}
function openDrawer(nodes, returnFocusTarget) {
  if (returnFocusTarget) drawerReturnFocus = captureFocusTarget(returnFocusTarget);
  else if (!drawer.open) drawerReturnFocus = captureFocusTarget();
  drawerRestoreFocus = true;
  drawer.replaceChildren(
    ...nodes.filter((node) => node !== null && node !== undefined),
  );
  if (!drawer.open) drawer.showModal();
  syncDrawerFooter();
  drawer.querySelector(".close")?.focus();
}
function closeDrawer({ restoreFocus = true } = {}) {
  drawerRestoreFocus = restoreFocus;
  if (!restoreFocus) drawerReturnFocus = null;
  if (drawer.open) drawer.close();
}
function closeModal({ restoreFocus = true } = {}) {
  modalRestoreFocus = restoreFocus;
  if (!restoreFocus) modalReturnFocus = null;
  if (modal.open) modal.close();
}
function showDialog(title, ...content) {
  let returnFocusTarget;
  const last = content[content.length - 1];
  if (
    last &&
    typeof last === "object" &&
    !(last instanceof Node) &&
    "returnFocusTarget" in last
  ) {
    returnFocusTarget = content.pop().returnFocusTarget;
  }
  if (returnFocusTarget) modalReturnFocus = captureFocusTarget(returnFocusTarget);
  else if (!modal.open) modalReturnFocus = captureFocusTarget();
  modalRestoreFocus = true;
  clearLiveStatusTimers(modal);
  modal.replaceChildren(
    closeButton("Close dialog", () => modal.close()),
    el("h2", { id: "modal-title" }, title),
    ...content.filter((node) => node !== null && node !== undefined),
  );
  if (!modal.open) modal.showModal();
  firstFocusable(modal)?.focus();
}
function labeledField(id, labelText, control, hintText) {
  control.setAttribute("id", id);
  control.removeAttribute("aria-label");
  const children = [el("label", { for: id }, labelText), control];
  if (hintText) {
    const hintId = `${id}-hint`;
    const existing = control.getAttribute?.("aria-describedby");
    control.setAttribute(
      "aria-describedby",
      existing ? `${existing} ${hintId}` : hintId,
    );
    children.push(el("p", { id: hintId, class: "field-hint" }, hintText));
  }
  return el("div", { class: "form-field" }, ...children);
}
function deviceFieldset(legendText, devices, selectedSet) {
  const items = (devices || []).map((n) => {
    const input = el("input", {
      type: "checkbox",
      value: n.id,
      onchange: () =>
        input.checked ? selectedSet.add(n.id) : selectedSet.delete(n.id),
    });
    input.checked = selectedSet.has(n.id);
    return el(
      "label",
      {},
      input,
      " " + n.name + " · " + (n.email || "No owner") + " (#" + n.id + ")",
    );
  });
  return el(
    "fieldset",
    { class: "card approval-picker" },
    el("legend", {}, legendText),
    ...(items.length
      ? items
      : [el("p", { class: "secondary-text" }, "No eligible devices.")]),
  );
}
function informationLinks() {
  if (!publicSiteURL) return null;
  return el("nav", {class:"information-links", "aria-label":"Tailgate information"},
    ...[["Privacy","/privacy"],["Terms","/terms"],["Support","/support"]].map(([label,path]) =>
      el("a", {href:publicSiteURL+path},label)));
}
function loginBrand() {
  return el("div", {class:"brand login-brand"},
    el("img", {src:"/favicon.svg",alt:"",width:"32",height:"32"}), "tailgate");
}
function setInformationSite(value) {
  publicSiteURL = typeof value === "string" && /^https:\/\/[a-z0-9.-]+$/.test(value) ? value : "";
  const footer = document.querySelector("#public-links");
  if (footer) {
    footer.hidden = !publicSiteURL;
    footer.replaceChildren();
    if (publicSiteURL) footer.append(...[["Home","/"],["Privacy","/privacy"],["Terms","/terms"],["Support","/support"]].map(([label,path]) => el("a",{href:publicSiteURL+path},label)));
  }
}
function closeActions(details) {
  document.querySelectorAll(".row-action[open]").forEach((d) => {
    if (d !== details) d.open = false;
  });
}
function canEditRoutes() {
  return Boolean(data?.writes && (!data.workflow || data.workflow.writes));
}
function actions(n) {
  const summary = el(
    "summary",
    {
      "aria-label": "Actions for " + deviceName(n),
      "data-focus-key": `device-actions:${n.id}`,
    },
    "⋯",
  );
  const details = el("details", { class: "row-action" }, summary);
  details.addEventListener("toggle", () => {
    if (details.open) {
      closeActions(details);
      const rect = summary.getBoundingClientRect();
      menu.style.top = `${Math.max(8, Math.min(innerHeight - 200, rect.bottom + 6))}px`;
      menu.style.right = `${Math.max(16, innerWidth - rect.right)}px`;
    } else {
      resumeDeferredPoll();
    }
  });
  const menu = el(
    "div",
    { class: "menu" },
    button("View details", "", () => {
      details.open = false;
      showDevice(n, summary);
    }),
  );
  if (canEditRoutes()) {
    menu.append(
      button("Edit route settings…", "", () => {
        details.open = false;
        showDevice(n, summary, { focusRoutes: true });
      }),
    );
  }
  if (data.writes) {
    for (const [title, action] of [
      ["Rename…", "rename"],
      ["Expire access…", "expire"],
      ["Remove…", "delete"],
    ])
      menu.append(
        button(title, action === "delete" ? "remove" : "", () => {
          details.open = false;
          changeDevice(n, action, summary);
        }),
      );
  }
  details.append(menu);
  return details;
}
function changeApprovalExpiry(n, receipt, workflow) {
  const disabled = !receipt.expiry_disabled;
  const action = disabled ? "Disable approval expiry" : "Enable approval expiry";
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const confirm = button(action, disabled ? "danger" : "primary", () =>
    workflowAction("expiry", {
      id: n.id, disabled, revision: workflow.revision, inventory: workflow.inventory,
    }, { errorEl: error, submitBtn: confirm }),
  );
  showDialog(action + " for " + deviceName(n) + "?",
    el("p", {}, disabled
      ? "Tailgate approval will have no deadline, even after sign-in. Headscale key expiry and revocation still apply."
      : "Approval will expire in 90 days or when the current Headscale key expires, whichever comes first."),
    error,
    el("div", { class: "dialog-actions" },
      button("Cancel", "secondary", () => modal.close()), confirm),
  );
}

function transferSharedLogin(device, workflow) {
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const confirm = button("Approve shared login", "primary", () =>
    workflowAction("transfer-shared", {
      transfer: { id: device.id, from: device.email, to: device.transfer_to },
      revision: workflow.revision, inventory: workflow.inventory,
    }, { errorEl: error, submitBtn: confirm }));
  showDialog("Transfer shared login for " + device.name + " (#" + device.id + ")?",
    el("p", {}, "Current owner: " + device.email),
    el("p", {}, "New verified login: " + device.transfer_to),
    el("p", {}, "The device will stay shared and inherit no personal permissions. " +
      (device.approved ? "Existing device rules can resume after verification." :
        "Access will remain off until an administrator approves device rules.")),
    error, el("div", { class: "dialog-actions" },
      button("Cancel", "secondary", () => modal.close()), confirm));
}

function changeDeviceClass(n, receipt, workflow) {
  const nextShared = !receipt.exclude_user_grants;
  const action = nextShared ? "Mark as shared device" : "Mark as personal device";
  const label = n.name || deviceName(n);
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const confirm = button(action, nextShared ? "primary" : "secondary", () =>
    workflowAction("device-class", {
      id: n.id,
      device_class: nextShared ? "shared" : "personal",
      exclude_user_grants: nextShared,
      revision: workflow.revision,
      inventory: workflow.inventory,
    }, { errorEl: error, submitBtn: confirm }),
  );
  showDialog(action + " for " + label + "?",
    el("p", {}, nextShared
      ? "Shared devices do not inherit user-wide service grants, identity-wide SSH pins, or group inventory rules. Only explicit per-device grants will apply."
      : "Personal devices inherit the owner's user-wide service grants, identity-wide SSH pins, and group inventory rules."),
    error,
    el("div", { class: "dialog-actions" },
      button("Cancel", "secondary", () => modal.close()), confirm),
  );
}

function showDevice(n, returnFocusTarget, { focusRoutes = false } = {}) {
  const approval = deviceApproval(n);
  const workflow = data.workflow;
  const receipt = workflow?.devices?.find((d) => d.id === n.id);
  const primaryRows = [
    ["Address", (n.ipAddresses || []).join("\n") || "Not reported"],
    [
      "DNS name",
      data.settings.deviceDomain
        ? deviceName(n) + "." + data.settings.deviceDomain
        : "Not available",
    ],
    ["Owner", n.user.email || n.user.name || "Tagged device"],
    ...(approval
      ? [
          [
            "Approval",
            approval.reason
              ? `${approval.label} (${approval.reason})`
              : approval.label,
          ],
        ]
      : []),
  ];
  const detailRows = [
    ["Reported hostname", n.name || "Not reported"],
    ["Model", n.model || "Not reported"],
    ["Operating system", [n.os, n.osVersion].filter(Boolean).join(" ") || "Not reported"],
    ["Architecture", n.architecture || "Not reported"],
    ["Metadata collected", n.metadataCollectedAt ? humanDate(n.metadataCollectedAt) : "Not reported"],
    ["Client version", n.version || "Not reported"],
    ["Created", humanDate(n.createdAt)],
    ["Last seen", n.online ? "Connected" : humanDate(n.lastSeen)],
    ["Key expires", noExpiry(n) ? "No expiry" : humanDate(n.expiry)],
  ];
  if (receipt?.approval_expiry) {
    detailRows.push(["Approval expires", receipt.expiry_disabled
      ? "Disabled" : humanDate(receipt.approval_expiry)]);
  }
  if (receipt?.device_class && receipt.device_class !== "workload") {
    detailRows.push(["Device class", receipt.exclude_user_grants
      ? "Shared (no user inheritance)" : "Personal"]);
  }
  const primaryDl = el("dl", { class: "definition drawer-summary-dl" });
  for (const [k, v] of primaryRows) primaryDl.append(el("dt", {}, k), el("dd", {}, v));
  const detailDl = el("dl", { class: "definition" });
  for (const [k, v] of detailRows) detailDl.append(el("dt", {}, k), el("dd", {}, v));

  const copyButtons = [];
  if (n.ipAddresses?.length)
    copyButtons.push(
      button("Copy address", "secondary", () => copy(n.ipAddresses[0])),
    );
  if (data.settings.deviceDomain)
    copyButtons.push(
      button("Copy DNS name", "secondary", () =>
        copy(deviceName(n) + "." + data.settings.deviceDomain),
      ),
    );
  const copyRow = copyButtons.length
    ? el("div", { class: "drawer-copy-actions" }, ...copyButtons)
    : null;
  const lifecycleRow = data.writes
    ? el(
        "div",
        { class: "drawer-lifecycle" },
        el(
          "div",
          { class: "drawer-lifecycle-group" },
          button("Rename…", "secondary", (e) =>
            changeDevice(n, "rename", e?.currentTarget || e?.target),
          ),
          button("Expire access…", "secondary", (e) =>
            changeDevice(n, "expire", e?.currentTarget || e?.target),
          ),
        ),
        button("Remove…", "danger", (e) =>
          changeDevice(n, "delete", e?.currentTarget || e?.target),
        ),
      )
    : null;

  const allRoutes = allDeviceRoutes(n);
  const approvedSet = new Set(approvedRoutes(n));
  const exitRoutes = ["0.0.0.0/0", "::/0"].filter((r) => allRoutes.includes(r));
  const subnets = allRoutes.filter((r) => !isDefaultRoute(r));
  const canEdit = canEditRoutes();
  let exitEnabled = exitRoutes.some((r) => approvedSet.has(r));
  const selectedSubnets = new Set(subnets.filter((r) => approvedSet.has(r)));
  const routeError = el("div", { class: "login-error", role: "alert" });
  let firstRouteControl = null;

  const routeSection = el(
    "section",
    { class: "route-settings" },
    el("h3", {}, "Route settings"),
  );
  if (!exitRoutes.length && !subnets.length) {
    routeSection.append(
      el("p", { class: "route-empty" }, "No advertised or approved routes."),
    );
  }
  if (exitRoutes.length) {
    const exitSwitch = el(
      "button",
      {
        type: "button",
        role: "switch",
        class: "route-switch",
        "aria-checked": String(exitEnabled),
        "aria-label": "Use as exit node",
        onclick: () => {
          if (!canEdit) return;
          exitEnabled = !exitEnabled;
          exitSwitch.setAttribute("aria-checked", String(exitEnabled));
        },
      },
      el("span", { class: "route-switch-thumb", "aria-hidden": "true" }),
    );
    if (!canEdit) exitSwitch.disabled = true;
    firstRouteControl = exitSwitch;
    const descParts = [];
    exitRoutes.forEach((r, idx) => {
      if (idx > 0) descParts.push(" and ");
      descParts.push(el("span", { class: "mono" }, r));
    });
    routeSection.append(
      el(
        "div",
        { class: "route-group" },
        el("div", { class: "route-subheading" }, "Exit node"),
        el(
          "div",
          { class: "route-card" },
          el(
            "div",
            { class: "route-card-copy" },
            el("div", { class: "route-card-title" }, "Use as exit node"),
            el("p", { class: "route-card-desc" }, "Allows internet traffic through ", ...descParts),
          ),
          exitSwitch,
        ),
      ),
    );
  }
  if (subnets.length) {
    const subnetList = el("div", { class: "route-list" });
    for (const cidr of subnets) {
      const isApproved = approvedSet.has(cidr);
      const checkbox = el("input", {
        type: "checkbox",
        value: cidr,
        "aria-label": `Approve subnet route ${cidr}`,
        onchange: () => {
          if (checkbox.checked) selectedSubnets.add(cidr);
          else selectedSubnets.delete(cidr);
        },
      });
      checkbox.checked = isApproved;
      if (!canEdit) checkbox.disabled = true;
      if (!firstRouteControl) firstRouteControl = checkbox;
      subnetList.append(
        el(
          "label",
          { class: "route-item" + (canEdit ? "" : " readonly") },
          el(
            "span",
            { class: "route-cidr" },
            checkbox,
            el("span", { class: "mono" }, cidr),
          ),
          el(
            "span",
            { class: isApproved ? "pill" : "pill amber" },
            isApproved ? "Approved" : "Awaiting approval",
          ),
        ),
      );
    }
    routeSection.append(
      el(
        "div",
        { class: "route-group" },
        el("div", { class: "route-subheading" }, "Subnet routes"),
        subnetList,
      ),
    );
  }
  if (data.workflow) {
    routeSection.append(
      el(
        "p",
        { class: "route-note" },
        "Exit-node client access is still governed by Access controls.",
      ),
    );
  }
  routeSection.append(routeError);

  let routeFooter = null;
  if (canEdit && (exitRoutes.length || subnets.length)) {
    const saveRoutes = button("Save route settings", "primary", async () => {
      const epoch = authEpoch;
      saveRoutes.disabled = true;
      routeError.textContent = "";
      const desired = [
        ...(exitEnabled ? exitRoutes : []),
        ...subnets.filter((r) => selectedSubnets.has(r)),
      ];
      try {
        await request(`/api/machines/${n.id}/routes`, { routes: desired });
        if (epoch !== authEpoch) return;
        const wasOpen = drawer.open;
        await refresh();
        if (epoch !== authEpoch || !data) return;
        const updated = data.nodes.find((item) => item.id === n.id);
        if (wasOpen && updated) {
          const freshTrigger =
            main.querySelector(`summary[aria-label="Actions for ${deviceName(updated)}"]`) ||
            [...main.querySelectorAll(".device-link")].find(
              (b) => b.textContent === deviceName(updated),
            ) ||
            null;
          showDevice(updated, freshTrigger);
        }
        toast(data.demo ? "Sample route settings updated" : "Route settings updated");
      } catch (e) {
        if (epoch !== authEpoch || e instanceof StaleRequest) return;
        routeError.textContent = e.message;
      } finally {
        saveRoutes.disabled = false;
      }
    });
    routeFooter = el(
      "div",
      { class: "drawer-footer" },
      button("Cancel", "secondary", () => closeDrawer()),
      saveRoutes,
    );
  }

  openDrawer(
    [
      closeButton("Close device details", () => closeDrawer()),
      icon(n),
      el("h2", { id: "drawer-title" }, deviceName(n)),
      status(n),
      badges(n),
      diagnosticPillsRow(receipt),
      receipt?.readiness
        ? el(
            "section",
            { class: "drawer-readiness-section" },
            el("h3", {}, "Readiness"),
            readinessRow(receipt, { compact: false }),
          )
        : null,
      primaryDl,
      routeSection,
      el("section", { class: "drawer-details-section" }, el("h3", {}, "Device details"), detailDl),
      copyRow,
      workflow?.writes && receipt?.can_toggle_expiry
        ? button(receipt.expiry_disabled ? "Enable approval expiry…" : "Disable approval expiry…",
            "secondary", () => changeApprovalExpiry(n, receipt, workflow))
        : null,
      workflow?.writes && receipt?.transfer_to
        ? button("Transfer shared login…", "secondary", () => transferSharedLogin(receipt, workflow))
        : null,
      workflow?.writes && receipt?.can_set_device_class
        ? button(receipt.exclude_user_grants ? "Mark as personal device…" : "Mark as shared device…",
            "secondary", () => changeDeviceClass(n, receipt, workflow))
        : null,
      lifecycleRow,
      routeFooter,
    ],
    returnFocusTarget,
  );
  if (focusRoutes && firstRouteControl && !firstRouteControl.disabled) {
    routeSection.scrollIntoView?.({ block: "nearest" });
    firstRouteControl.focus();
  }
}
function changeDevice(n, action, returnFocusTarget) {
  const name = deviceName(n),
    input = el("input", {
      id: "device-change",
      autocomplete: "off",
      maxlength: 63,
      value: action === "rename" ? name : "",
    }),
    error = el("div", { class: "login-error", role: "alert" }),
    title = {
      rename: "Rename device",
      expire: "Expire device access",
      delete: "Remove device",
    }[action];
  const explanation = {
    rename:
      "Use a short, descriptive name. This also changes its private DNS name.",
    expire: "The device will need to authenticate again to regain access.",
    delete:
      "Remove this device from the network. It must enroll again to reconnect.",
  }[action];
  const save = button(
    action === "rename"
      ? "Save name"
      : action === "expire"
        ? "Expire access"
        : "Remove device",
    action === "rename" ? "primary" : "danger",
    async () => {
      const epoch = authEpoch;
      save.disabled = true;
      error.textContent = "";
      try {
        await request(
          `/api/machines/${n.id}/${action}`,
          action === "rename"
            ? { name: input.value }
            : { confirmation: input.value },
        );
        if (epoch !== authEpoch) return;
        closeOverlaysForRefresh();
        await refresh();
        if (epoch !== authEpoch || !data) return;
        toast(data.demo ? "Sample device updated" : "Device updated");
      } catch (e) {
        if (epoch !== authEpoch || e instanceof StaleRequest) return;
        error.textContent = e.message;
      } finally {
        save.disabled = false;
      }
    },
  );
  showDialog(
    title,
    el("p", {}, explanation),
    el(
      "label",
      { for: "device-change" },
      action === "rename" ? "Device name" : `Type ${name} to confirm`,
    ),
    input,
    error,
    el(
      "div",
      { class: "dialog-actions" },
      button("Cancel", "secondary", () => modal.close()),
      save,
    ),
    { returnFocusTarget },
  );
  input.focus();
}
function bulkChangeDevices(action, returnFocusTarget) {
  const targets = data.nodes.filter((n) => selectedDevices.has(n.id));
  if (!targets.length) return;
  const verb = action === "expire" ? "expire" : "remove",
    phrase =
      targets.length === 1
        ? deviceName(targets[0])
        : `${verb} ${targets.length}`,
    noun = targets.length === 1 ? "device" : "devices",
    title =
      action === "expire"
        ? `Expire access for ${targets.length} ${noun}`
        : `Remove ${targets.length} ${noun}`,
    explanation =
      action === "expire"
        ? "Selected devices will need to authenticate again to regain access."
        : "Remove these devices from the network. They must enroll again to reconnect.",
    input = el("input", {
      id: "bulk-device-change",
      autocomplete: "off",
      maxlength: 63,
    }),
    error = el("div", { class: "login-error", role: "alert" }),
    cancel = button("Cancel", "secondary", () => modal.close());
  let keepDisabled = false;
  const save = button(
    action === "expire" ? "Expire selected" : "Remove selected",
    "danger",
    async () => {
      const confirmation = input.value.trim();
      if (confirmation !== phrase) {
        error.textContent = `Type "${phrase}" to confirm.`;
        return;
      }
      const epoch = authEpoch;
      save.disabled = true;
      error.replaceChildren();
      try {
        const result = await request("/api/machines/bulk", {
          action,
          confirmation,
          devices: targets.map((n) => ({ id: n.id, name: deviceName(n) })),
        });
        if (epoch !== authEpoch) return;
        const succeeded = result.succeeded || [],
          failed = result.failed || [];
        for (const item of succeeded) selectedDevices.delete(item.id);
        if (!failed.length) {
          selectedDevices.clear();
          closeOverlaysForRefresh();
          await refresh();
          if (epoch !== authEpoch || !data) return;
          toast(
            data.demo
              ? "Sample devices updated"
              : `${succeeded.length} ${succeeded.length === 1 ? "device" : "devices"} updated`,
          );
          return;
        }
        const summaryText = succeeded.length
          ? `${succeeded.length} of ${targets.length} devices updated. Could not update:`
          : `Could not update ${failed.length === 1 ? "this device" : "these devices"}:`;
        error.replaceChildren(
          el("div", {}, summaryText),
          el(
            "ul",
            { class: "bulk-failures" },
            ...failed.map((f) =>
              el("li", {}, `${f.name || f.id}: ${f.error || "Request failed"}`),
            ),
          ),
        );
        cancel.textContent = "Close";
        if (succeeded.length) {
          keepDisabled = true;
          closeDrawer({ restoreFocus: false });
          await refresh();
        }
      } catch (e) {
        if (epoch !== authEpoch || e instanceof StaleRequest) return;
        error.textContent = e.message;
      } finally {
        if (!keepDisabled) save.disabled = false;
      }
    },
  );
  showDialog(
    title,
    el("p", {}, explanation),
    el(
      "ul",
      { class: "bulk-device-list" },
      ...targets.map((n) => el("li", {}, deviceName(n))),
    ),
    el("label", { for: "bulk-device-change" }, `Type ${phrase} to confirm`),
    input,
    error,
    el("div", { class: "dialog-actions" }, cancel, save),
    { returnFocusTarget },
  );
  input.focus();
}
function addDevice() {
  if (!data.settings.controlURL) {
    toast("Controller configuration is unavailable");
    return;
  }
  const platformStatus = liveStatus({ srOnly: true });
  const onboarding = TailgateOnboarding.renderOnboardingPanel({
    controlURL: data.settings.controlURL,
    includeLinuxServer: true,
    workflowActive: Boolean(data.workflow),
    onNavigateSettings: () => {
      modal.close();
      location.hash = "#settings";
      render();
    },
    onStatus: toast,
    onPlatformChange: (platform, spec) => {
      platformStatus.announce(`${platform} selected. ${spec.guidance}`);
    },
  });
  showDialog(
    "Connect a device",
    el(
      "p",
      {},
      "Keep the standard Tailscale client. Sign in to this network through its configured identity provider.",
    ),
    onboarding,
    platformStatus.element,
    el(
      "p",
      { class: "onboarding-policy-note" },
      "Joining the network does not grant access to other devices. Access is governed by your network policy.",
    ),
    el(
      "div",
      { class: "dialog-actions" },
      button("Close", "secondary", () => modal.close()),
    ),
  );
}
function machines() {
  const section = el(
    "section",
    {},
    preview(),
    heading(
      "Machines",
      "Manage the devices connected to your network.",
      button("Add device", "primary", addDevice, {
        "data-focus-key": "machines-add-device",
      }),
    ),
  );
  if (!data.writes || !data.nodes.length) {
    selectedDevices.clear();
  } else {
    const liveIDs = new Set(data.nodes.map((n) => n.id));
    for (const id of [...selectedDevices]) {
      if (!liveIDs.has(id)) selectedDevices.delete(id);
    }
  }
  if (!data.nodes.length) {
    section.append(el("div", {class: "empty empty-network"},
      el("div", {class: "empty-icon", "aria-hidden": "true"}, el("img", {src: "/favicon.svg", alt: "", width: "32", height: "32"})),
      el("h2", {}, "Connect your first device"),
      el("p", {}, data.workflow ? "Connect with the standard Tailscale client, then review and approve its access." : "Connect with the standard Tailscale client to start using your private network."),
      button("Add device", "primary", addDevice, {
        "data-focus-key": "machines-empty-add-device",
      }),
      el("p", {class: "empty-note"}, data.workflow?.blocked && !data.workflow.denial_verified ? "Access enforcement is unverified. Review access before relying on this network." : data.workflow ? "Devices of approved company members receive their assigned access after enrollment." : "Access is governed by your network policy.")));
    return section;
  }
  const approvalById = new Map(
    (data.workflow?.devices || []).map((d) => [d.id, d]),
  );
  const search = el("input", {
    type: "search",
    placeholder: "Search machines, IPs, tags, or os:macos…",
    "aria-label": "Search machines",
    maxlength: 200,
    value: query,
  });
  const state = el("select", { "aria-label": "Connection status" });
  for (const [v, t] of [
    ["all", "All statuses"],
    ["online", "Connected"],
    ["offline", "Not connected"],
    ["expired", "Expired"],
    ["pending-routes", "Pending routes"],
  ])
    state.append(el("option", { value: v }, t));
  state.value = filter;
  const ownerSelect = el(
    "select",
    { "aria-label": "Device owner" },
    el("option", { value: "all" }, "All owners"),
  );
  for (const u of data.users)
    ownerSelect.append(
      el("option", { value: u.id }, u.displayName || u.email || u.name),
    );
  ownerSelect.value = owner;
  const osValues = [
    ...new Set(data.nodes.map((n) => n.os).filter(Boolean)),
  ].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  if (osFilter !== "all" && !osValues.includes(osFilter))
    osValues.push(osFilter);
  const osSelect = el(
    "select",
    { "aria-label": "Operating system" },
    el("option", { value: "all" }, "All OS"),
  );
  for (const v of osValues) osSelect.append(el("option", { value: v }, v));
  osSelect.value = osFilter;
  let approvalSelect = null;
  if (data.workflow) {
    approvalSelect = el("select", { "aria-label": "Approval status" });
    for (const [v, t] of [
      ["all", "All approvals"],
      ["approved", "Approved"],
      ["pending", "Pending approval"],
      ["ineligible", "Ineligible"],
    ])
      approvalSelect.append(el("option", { value: v }, t));
    approvalSelect.value = approvalFilter;
  }
  const tags = data.workflow?.inventory_tags || {};
  const labels = data.workflow?.inventory_labels || {};
  const tagSelect = el("select", {"aria-label": "Inventory tag"}, el("option", {value: ""}, "All inventory tags"));
  const options = [...new Set([...Object.keys(labels), ...Object.values(tags).flat()])].sort();
  for (const tag of options) tagSelect.append(el("option", {value: tag}, labels[tag] || tag));
  if (!options.includes(inventoryTag)) inventoryTag = "";
  tagSelect.value = inventoryTag;
  const hasActiveFilters = () =>
    Boolean(
      query.trim() ||
        filter !== "all" ||
        owner !== "all" ||
        osFilter !== "all" ||
        inventoryTag !== "" ||
        (data.workflow && approvalFilter !== "all"),
    );
  const resetFilters = () => {
    query = "";
    filter = "all";
    owner = "all";
    osFilter = "all";
    approvalFilter = "all";
    inventoryTag = "";
    tagSelect.value = "";
    search.value = "";
    state.value = "all";
    ownerSelect.value = "all";
    osSelect.value = "all";
    if (approvalSelect) approvalSelect.value = "all";
    selectedDevices.clear();
    fill({ announce: true, debounce: false });
    search.focus();
  };
  const clearBtn = button("Clear filters", "secondary clear-filters", resetFilters);
  const counts = liveStatus({ className: "counts" }),
    bulkCount = el("span", { class: "bulk-bar-count" }),
    bulkBar = el(
      "div",
      { class: "bulk-bar", role: "region", "aria-label": "Bulk device actions" },
      bulkCount,
      el(
        "div",
        { class: "bulk-bar-actions" },
        button("Expire selected", "secondary", (e) =>
          bulkChangeDevices("expire", e?.currentTarget || e?.target),
        ),
        button("Remove selected", "danger", (e) =>
          bulkChangeDevices("delete", e?.currentTarget || e?.target),
        ),
        button("Clear selection", "quiet", () => {
          selectedDevices.clear();
          syncSelection();
        }),
      ),
    ),
    list = el("div", { class: "table-scroll" });
  bulkBar.hidden = true;
  let visibleItems = [];
  let selectAll = null;
  const syncSelection = () => {
    if (!data.writes) {
      bulkBar.hidden = true;
      return;
    }
    let checkedVisible = 0;
    for (const item of visibleItems) {
      const isSelected = selectedDevices.has(item.node.id);
      if (item.checkbox) item.checkbox.checked = isSelected;
      if (isSelected) checkedVisible++;
    }
    if (selectAll) {
      selectAll.checked =
        visibleItems.length > 0 && checkedVisible === visibleItems.length;
      selectAll.indeterminate =
        checkedVisible > 0 && checkedVisible < visibleItems.length;
    }
    bulkBar.hidden = selectedDevices.size === 0;
    bulkCount.textContent = `${selectedDevices.size} selected`;
  };
  if (data.writes) {
    selectAll = el("input", {
      type: "checkbox",
      "aria-label": "Select all visible devices",
      onchange: () => {
        for (const item of visibleItems) {
          if (selectAll.checked) selectedDevices.add(item.node.id);
          else selectedDevices.delete(item.node.id);
        }
        syncSelection();
      },
    });
  }
  const columns = [
    { key: "name", label: "Machine" },
    { key: "address", label: "Address" },
    { key: "owner", label: "Managed by", cls: "owner-col" },
    { key: "lastSeen", label: "Last seen" },
  ];
  let connectedCount = 0;
  const items = data.nodes.map((n) => {
    const isExpired = expired(n);
    const isOnline = Boolean(n.online);
    const pendingRoutes = hasPendingRoutes(n);
    if (isOnline && !isExpired) connectedCount++;
    const approval = deviceApproval(n, approvalById);
    const wfDevice = approvalById ? approvalById.get(n.id) : null;
    const haystack = machineHaystack(n, approval);
    let cb = null;
    let selectCell = null;
    if (data.writes) {
      cb = el("input", {
        type: "checkbox",
        "aria-label": "Select " + deviceName(n),
        onchange: () => {
          if (cb.checked) selectedDevices.add(n.id);
          else selectedDevices.delete(n.id);
          syncSelection();
        },
      });
      cb.checked = selectedDevices.has(n.id);
      selectCell = el("td", { class: "select-col" }, cb);
    }
    const row = el(
      "tr",
      {},
      selectCell,
      el(
        "td",
        {},
        el(
          "div",
          { class: "device-cell" },
          icon(n),
          el(
            "div",
            {},
            button(
              deviceName(n),
              "device-link",
              (e) => showDevice(n, e?.currentTarget || e?.target),
              { "data-focus-key": `device-open:${n.id}` },
            ),
            el(
              "div",
              { class: "secondary-text" },
              devicePlatform(n),
            ),
            badges(n, approvalById, isExpired),
            diagnosticPillsRow(wfDevice),
            readinessRow(wfDevice, { compact: true }),
            ...(tags[n.id]?.length ? [el("div", {class: "secondary-text"}, tags[n.id].map(tag => labels[tag] || tag).join(" · "))] : []),
          ),
        ),
      ),
      el(
        "td",
        {},
        (n.ipAddresses || []).length
          ? button(
              [
                el("span", { class: "mono" }, n.ipAddresses[0]),
                el(
                  "span",
                  { class: "copy-mark", "aria-hidden": "true" },
                  "⧉",
                ),
              ],
              "copy-ip",
              () => copy(n.ipAddresses[0]),
              { "data-focus-key": `device-copy-ip:${n.id}` },
            )
          : "—",
        el("div", { class: "secondary-text mono" }, n.version || ""),
      ),
      el(
        "td",
        { class: "owner-col" },
        el(
          "div",
          { class: "owner" },
          n.tags?.length
            ? "Tagged device"
            : n.user?.displayName || n.user?.name || "—",
        ),
        el(
          "div",
          { class: "owner-email" },
          n.tags?.length ? "Managed by policy" : n.user?.email || "",
        ),
      ),
      el("td", {}, status(n, isExpired)),
      el("td", {}, actions(n)),
    );
    return {
      node: n,
      id: String(n.id || ""),
      name: deviceName(n),
      ownerId: n.user?.id,
      ownerLabel: machineOwnerLabel(n),
      os: n.os || "",
      ipKey: parseIPSortKey(n),
      lastSeenKey: lastSeenSortKey(n, isExpired),
      online: isOnline,
      expired: isExpired,
      pendingRoutes,
      approval,
      haystack,
      row,
      checkbox: cb,
    };
  });
  const connectedText = `${connectedCount} connected`;
  const connectedBadge = el(
    "span",
    { class: "connected" },
    el("span", { class: "dot" }),
    connectedText,
  );
  const headerControls = new Map();
  const table = dataTable([
    ...(data.writes
      ? [{ label: [selectAll, el("span", { class: "sr-only" }, "Select")], class: "select-col" }]
      : []),
    ...columns.map((col) => {
      const indicator = el("span", {
        class: "sort-indicator",
        "aria-hidden": "true",
      });
      const sortBtn = el(
        "button",
        {
          type: "button",
          class: "sort-btn",
          "data-sort": col.key,
          onclick: () => {
            if (sortBy === col.key) sortDir = sortDir === "asc" ? "desc" : "asc";
            else {
              sortBy = col.key;
              sortDir = "asc";
            }
            fill({ focusSortKey: col.key });
          },
        },
        col.label,
        indicator,
      );
      headerControls.set(col.key, { sortBtn, indicator });
      return { label: sortBtn, ...(col.cls ? { class: col.cls } : {}) };
    }),
    { label: "Actions", srOnly: true },
  ]);
  const headerThs = table.querySelectorAll("thead th");
  const colOffset = data.writes ? 1 : 0;
  columns.forEach((col, index) => {
    headerControls.get(col.key).th = headerThs[index + colOffset];
  });
  const updateSortHeaders = () => {
    for (const [key, ctrl] of headerControls) {
      const active = sortBy === key;
      ctrl.th.setAttribute(
        "aria-sort",
        active ? (sortDir === "asc" ? "ascending" : "descending") : "none",
      );
      ctrl.sortBtn.className = "sort-btn" + (active ? " active" : "");
      ctrl.indicator.textContent = active
        ? sortDir === "asc"
          ? "↑"
          : "↓"
        : "⇅";
    }
  };
  const body = table.querySelector("tbody");
  const emptyTitle = el("h2", {}, "No matching devices");
  const emptyText = el("p", {}, "Try another search or clear the filters.");
  const emptyResetBtn = button("Clear filters", "secondary empty-reset", resetFilters);
  const emptyState = el("div", { class: "empty" }, emptyTitle, emptyText);
  let showingTable = false;
  const fill = ({ announce = false, debounce = false, focusSortKey = null } = {}) => {
    closeActions();
    const parsed = parseMachineQuery(query);
    const matched = [];
    for (const item of items) {
      if (
        matchesMachineQuery(
          item.node,
          parsed,
          item.approval,
          item.haystack,
          item.expired,
        ) &&
        (owner === "all" || item.ownerId === owner) &&
        (osFilter === "all" || item.os === osFilter) &&
        (!inventoryTag || (tags[item.node.id] || []).includes(inventoryTag)) &&
        (!data.workflow ||
          approvalFilter === "all" ||
          item.approval?.status === approvalFilter) &&
        (filter === "all" ||
          (filter === "online" && item.online && !item.expired) ||
          (filter === "offline" && !item.online) ||
          (filter === "expired" && item.expired) ||
          (filter === "pending-routes" && item.pendingRoutes))
      ) {
        matched.push(item);
      }
    }
    visibleItems = matched;
    const activeFilters = hasActiveFilters();
    clearBtn.hidden = !activeFilters;
    const deviceCount = inventoryTag && data.workflow?.inventory_counts
      ? `${matched.length} shown · ${data.workflow.inventory_counts[inventoryTag] || 0} in inventory`
      : `${matched.length} ${matched.length === 1 ? "device" : "devices"}`;
    counts.update(
      [deviceCount, connectedBadge],
      `${deviceCount}, ${connectedText}`,
      { announce, debounce },
    );
    if (!matched.length) {
      syncSelection();
      emptyState.replaceChildren(
        emptyTitle,
        emptyText,
        ...(activeFilters ? [emptyResetBtn] : []),
      );
      list.replaceChildren(emptyState);
      showingTable = false;
      return;
    }
    updateSortHeaders();
    const sortedRows = sortMachineItems(matched).map((item) => item.row);
    body.replaceChildren(...sortedRows);
    if (!showingTable) {
      list.replaceChildren(table);
      showingTable = true;
    }
    syncSelection();
    if (focusSortKey) headerControls.get(focusSortKey)?.sortBtn.focus();
  };
  search.addEventListener("input", () => {
    query = search.value;
    selectedDevices.clear();
    fill({ announce: true, debounce: true });
  });
  state.addEventListener("change", () => {
    filter = state.value;
    selectedDevices.clear();
    fill({ announce: true, debounce: false });
  });
  ownerSelect.addEventListener("change", () => {
    owner = ownerSelect.value;
    selectedDevices.clear();
    fill({ announce: true, debounce: false });
  });
  osSelect.addEventListener("change", () => {
    osFilter = osSelect.value;
    selectedDevices.clear();
    fill({ announce: true, debounce: false });
  });
  tagSelect.addEventListener("change", () => {
    inventoryTag = tagSelect.value;
    selectedDevices.clear();
    fill({ announce: true, debounce: false });
  });
  if (approvalSelect)
    approvalSelect.addEventListener("change", () => {
      approvalFilter = approvalSelect.value;
      selectedDevices.clear();
      fill({ announce: true, debounce: false });
    });
  fill({ announce: false });
  section.append(
    el(
      "div",
      { class: "toolbar" },
      el(
        "div",
        { class: "search" },
        el("span", { "aria-hidden": "true" }, "⌕"),
        search,
      ),
      state,
      ownerSelect,
      osSelect,
      approvalSelect,
      clearBtn,
      ...(options.length ? [tagSelect] : []),
    ),
    counts.element,
    data.writes ? bulkBar : null,
    list,
    el(
      "div",
      { class: "table-note" },
      el("span", {}, "Connected devices are governed by your access policy."),
      data.demo ? el("span", {}, "Sample network · 2 people") : null,
    ),
  );
  return section;
}
function permissionUsers() {
  return data.workflow?.users || [];
}
const personName = u => u.name || u.displayName || u.email || "Unnamed user";
function personButton(u, focusKey = `user-open:${u.id || u.email || personName(u)}`) {
  return button(
    personName(u),
    "person-link",
    (e) => showUser(u, e?.currentTarget || e?.target),
    { "data-focus-key": focusKey },
  );
}
function userAdmissionStatus(u) {
  if (u.status === "approved" || u.status === "revoked" || u.status === "legacy") return u.status;
  return u.request_id ? "approved" : "legacy";
}
function userStatusBadge(st) {
  const label = { approved: "Approved", revoked: "Revoked", legacy: "Legacy" }[st] || "Legacy";
  return el("span", { class: "pill" + (st === "approved" ? "" : " muted") }, label);
}
function userReviewMeta(u) {
  const st = userAdmissionStatus(u);
  if (st === "legacy") return "Device or legacy access (no company request)";
  const parts = [st === "approved" ? "Approved" : "Revoked"];
  if (u.reviewed_at) parts.push(humanDate(u.reviewed_at));
  if (u.reviewer) parts.push("by " + u.reviewer);
  return parts.join(" ");
}
function canRevokeUser(u) {
  return !!(data.workflow?.writes && userAdmissionStatus(u) === "approved" && u.request_id);
}
function reviewCompanyRequest(entry, decision) {
  const w = data.workflow;
  const note = el("textarea", {rows:"3", maxlength:"1000", placeholder:"Optional note for the requester"});
  // Automatic access is limited to the saved service catalog; the server enforces the same rule.
  const approvedDevices = new Map((w.devices || []).filter(n => n.approved).map(n => [String(n.id), n]));
  const catalog = (w.services || []).filter(s => approvedDevices.has(String(s.destination_id)));
  const destination = el("select", {}, el("option", {value:""}, "No service grant"), ...catalog.map((s, i) => el("option", {value:String(i)}, s.name + " · " + approvedDevices.get(String(s.destination_id)).name + " (#" + s.destination_id + ") " + s.port)));
  const error = el("p", {class:"error", role:"alert"});
  error.hidden = true;
  const submit = button(decision === "approved" ? "Approve company access" : decision === "revoked" ? "Revoke company access" : "Decline request", decision === "approved" ? "primary" : "danger", async () => {
    const epoch = authEpoch;
    submit.disabled = true;
    try {
      const chosen = decision === "approved" && destination.value ? catalog[Number(destination.value)] : undefined;
      const auto_access = chosen ? {service:chosen.name.slice(0, 64), destination_id:chosen.destination_id, port:chosen.port} : undefined;
      await request("/api/requests/review", {id:entry.id, decision, note:note.value, auto_access});
      if (epoch !== authEpoch) return;
      closeOverlaysForRefresh();
      await refresh();
      if (epoch === authEpoch) toast(decision === "revoked" ? "Company access revoked" : "Company request reviewed");
    } catch (e) { if (epoch === authEpoch && !(e instanceof StaleRequest)) { error.hidden=false; error.textContent=e.message; submit.disabled=false; } }
  });
  showDialog(decision === "approved" ? "Approve company access" : decision === "revoked" ? "Revoke company access" : "Decline company access",
    el("p", {}, entry.email),
    entry.reason ? el("p", {}, entry.reason) : null,
    el("p", {}, decision === "approved" ? "Devices enrolled with this verified Google account will be approved automatically. Choose a service from the catalog if they should receive one." : decision === "revoked" ? "This stops future automatic device admission and withdraws this person's approved device and service grants. It does not disable their Google account." : "This request will be declined."),
    decision === "approved" ? el("div", {},
      labeledField("review-service-destination", "Service (optional)", destination)) : null,
    labeledField("review-request-note", "Note for the requester", note), error, submit);
}
function revokeUser(u) {
  const entry = (data.workflow?.requests || []).find(r => r.id === u.request_id) || { id: u.request_id, email: u.email || personName(u), reason: "" };
  reviewCompanyRequest(entry, "revoked");
}
function showUser(u, returnFocusTarget) {
  const permissions = u.services || [];
  const devices = (u.device_ids || []).map(id => data.nodes.find(n => String(n.id) === String(id))).filter(Boolean);
  const st = data.workflow ? userAdmissionStatus(u) : null;
  openDrawer([closeButton("Close user details", () => closeDrawer()),
    el("h2", {id:"drawer-title"}, personName(u)), el("p", {class:"secondary-text"}, u.email || "Email not reported"),
    st ? el("div", {class:"drawer-status"}, userStatusBadge(st), el("span", {class:"secondary-text"}, userReviewMeta(u))) : null,
    el("h3", {}, "Service permissions"),
    el("p", {class:"secondary-text"}, "Assigned access through this person’s approved devices."),
    ...permissions.map(service => el("div", {class:"permission-item"}, el("strong", {}, service.name),
      el("p", {}, serviceDevice(service.destination_id)), el("span", {class:"badge blue"}, service.port.toUpperCase().replace(":", " ")))),
    !permissions.length ? el("p", {class:"permission-empty"}, data.workflow ? "No service permissions assigned." : "Service permissions are managed by your network policy.") : null,
    data.workflow ? el("a", {href:"#services", onclick:() => closeDrawer({ restoreFocus: false })}, "Manage permissions in Services") : null,
    el("h3", {}, "Devices"), ...devices.map(n => el("p", {}, deviceName(n))),
    !devices.length ? el("p", {class:"secondary-text"}, "No enrolled devices.") : null,
    canRevokeUser(u) ? el("div", {class:"drawer-offboard"},
      el("p", {class:"secondary-text"}, "Stops future automatic device admission and withdraws all approved devices and service grants."),
      button("Revoke company access", "danger", () => revokeUser(u))) : null], returnFocusTarget);
}
function users() {
  const workflow = !!data.workflow;
  const people = workflow ? permissionUsers() : (data.users || []);
  const section = el("section", {}, preview(), heading("Users", workflow ? "See each person’s devices, admission status, and assigned service permissions." : "See each person’s devices and assigned service permissions."));
  if (!people.length) {
    section.append(el("div", {class:"empty"}, el("h2", {}, "No users yet"), el("p", {}, "Approved members appear here.")));
    return section;
  }
  const normalized = people.map(original => workflow ? original : {...original, device_ids:data.nodes.filter(n => n.user?.id === original.id).map(n => n.id)});
  const search = el("input", {
    type: "search",
    placeholder: workflow ? "Search by name, email, or service…" : "Search by name or email…",
    "aria-label": "Search users",
    maxlength: 200,
    value: userQuery,
  });
  let statusSelect = null;
  if (workflow) {
    statusSelect = el("select", { "aria-label": "Filter by status" });
    for (const [v, t] of [["all", "All statuses"], ["approved", "Approved"], ["revoked", "Revoked"], ["legacy", "Legacy"]])
      statusSelect.append(el("option", { value: v }, t));
    statusSelect.value = userStatus;
  }
  const counts = liveStatus({ className: "counts" }),
    list = el("div", { class: "table-scroll" });
  const fill = ({ announce = false, debounce = false } = {}) => {
    const q = userQuery.trim().toLowerCase();
    const matching = normalized.filter(u => {
      const hay = [personName(u), u.email, ...(u.services || []).map(s => s.name)].join(" ").toLowerCase();
      if (q && !hay.includes(q)) return false;
      if (workflow && userStatus !== "all" && userAdmissionStatus(u) !== userStatus) return false;
      return true;
    });
    const parts = [`${matching.length} ${matching.length === 1 ? "user" : "users"}`];
    if (workflow) {
      const approved = matching.filter(u => userAdmissionStatus(u) === "approved").length;
      const revoked = matching.filter(u => userAdmissionStatus(u) === "revoked").length;
      const legacy = matching.filter(u => userAdmissionStatus(u) === "legacy").length;
      if (approved) parts.push(`${approved} approved`);
      if (revoked) parts.push(`${revoked} revoked`);
      if (legacy) parts.push(`${legacy} legacy`);
    }
    const summary = parts.join(" · ");
    counts.update([summary], summary, { announce, debounce });
    list.replaceChildren();
    if (!matching.length) {
      list.append(el("div", { class: "empty" }, el("h2", {}, "No matching users"), el("p", {}, "Try another search or clear the filters.")));
      return;
    }
    const columns = workflow
      ? ["User", "Status", "Devices", "Service permissions", { label: "Actions", class: "actions-col" }]
      : ["User", "Devices", "Service permissions"];
    const table = dataTable(
      columns,
      matching.map(u => {
        const st = workflow ? userAdmissionStatus(u) : null;
        const svcCount = (u.services || []).length;
        return el("tr", {},
          el("td", {}, personButton(u), el("div", {class:"secondary-text"}, u.email || "Email not reported")),
          workflow ? el("td", {}, userStatusBadge(st)) : null,
          el("td", {}, String((u.device_ids || []).length)),
          el("td", {}, workflow ? `${svcCount} ${svcCount === 1 ? "service" : "services"}` : "Policy managed separately"),
          workflow ? el("td", { class: "actions-col" }, canRevokeUser(u) ? button("Revoke", "secondary", () => revokeUser(u), { "data-focus-key": `user-revoke:${u.id || u.request_id}` }) : el("span", { class: "secondary-text" }, "—")) : null);
      }),
    );
    list.append(table);
  };
  search.addEventListener("input", () => {
    userQuery = search.value;
    fill({ announce: true, debounce: true });
  });
  if (statusSelect) {
    statusSelect.addEventListener("change", () => {
      userStatus = statusSelect.value;
      fill({ announce: true, debounce: false });
    });
  }
  fill({ announce: false });
  section.append(
    el("div", { class: "toolbar" },
      el("div", { class: "search" }, el("span", { "aria-hidden": "true" }, "⌕"), search),
      statusSelect),
    counts.element,
    list);
  return section;
}
function card(title, ...content) {
  return el("article", { class: "card" }, el("h2", {}, title), ...content);
}
function access() {
  if (data.workflow) return approvals();
  const source =
    data.settings.policyMode === "file"
      ? "Deployment file"
      : data.settings.policyMode === "database"
        ? "Headscale database"
        : "Not available";
  return el(
    "section",
    {},
    preview(),
    heading(
      "Access controls",
      "Define who can reach the devices and services in your network.",
    ),
    el(
      "div",
      { class: "card" },
      el(
        "div",
        { class: "card-header" },
        el("h2", {}, "Network policy"),
        el("span", { class: "pill muted" }, "Read-only"),
      ),
      el(
        "div",
        { class: "policy-tools" },
        el("span", {}, "Source: " + source),
        button("Copy policy", "secondary", () => copy(data.policy), {
          "data-focus-key": "access-copy-policy",
        }),
      ),
      el("pre", { class: "code" }, data.policy || "Policy is not available."),
      el(
        "p",
        {},
        "Policy changes are reviewed and applied through deployment configuration.",
      ),
      el(
        "div",
        { class: "rule-line" },
        el("span", {}, "Explicit grants control connectivity"),
        el("span", {}, "Membership alone grants no access"),
      ),
    ),
  );
}
async function workflowAction(action, payload, { errorEl, submitBtn } = {}) {
  const epoch = authEpoch;
  if (submitBtn) submitBtn.disabled = true;
  if (errorEl) {
    errorEl.textContent = "";
    errorEl.hidden = true;
  }
  try {
    await request("/api/workflow/" + action, payload);
    if (epoch !== authEpoch) return;
    closeOverlaysForRefresh();
    await refresh();
    if (epoch === authEpoch) toast("Access workflow updated");
  } catch (e) {
    if (epoch !== authEpoch || e instanceof StaleRequest) return;
    if (errorEl) {
      errorEl.textContent = e.message;
      errorEl.hidden = false;
    } else {
      toast(e.message, { error: true });
    }
    await refresh();
    if (epoch === authEpoch && submitBtn) submitBtn.disabled = false;
  }
}
const PLAN_TEAM_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;
const PLAN_EXACT_PORT_RE = /^(tcp|udp):([1-9][0-9]{0,4})$/;

function isValidExactPort(value) {
  const m = PLAN_EXACT_PORT_RE.exec(value);
  if (!m) return false;
  const num = Number(m[2]);
  return Number.isInteger(num) && num >= 1 && num <= 65535;
}

function clonePlanState(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const out = {
    device_ids: Array.isArray(src.device_ids) ? [...new Set(src.device_ids.map(String))] : [],
    teams: Array.isArray(src.teams)
      ? src.teams.map((t) => ({
          name: String(t?.name || ""),
          device_ids: Array.isArray(t?.device_ids) ? [...new Set(t.device_ids.map(String))] : [],
        }))
      : [],
    grants: Array.isArray(src.grants)
      ? src.grants.map((g) => ({
          team: String(g?.team || ""),
          destination_ids: Array.isArray(g?.destination_ids) ? [...new Set(g.destination_ids.map(String))] : [],
          ports: Array.isArray(g?.ports) ? [...new Set(g.ports.map(String))] : [],
        }))
      : [],
  };
  if (Array.isArray(src.device_grants) && src.device_grants.length) {
    out.device_grants = src.device_grants.map((dg) => ({
      destination_id: String(dg?.destination_id || ""),
      port: String(dg?.port || ""),
      device_ids: Array.isArray(dg?.device_ids) ? [...new Set(dg.device_ids.map(String))] : [],
    }));
  }
  if (Array.isArray(src.transport_grants) && src.transport_grants.length) {
    out.transport_grants = src.transport_grants.map((tg) => ({
      kind: String(tg?.kind || ""),
      source_ids: Array.isArray(tg?.source_ids) ? [...new Set(tg.source_ids.map(String))] : [],
      destination_id: String(tg?.destination_id || ""),
    }));
  }
  return out;
}

function rawJsonDisclosure(plan) {
  return el(
    "details",
    { class: "raw-json-disclosure" },
    el("summary", {}, "View raw JSON"),
    el("pre", { class: "code" }, JSON.stringify(plan, null, 2)),
  );
}

function planDiffCard(title, diff, names) {
  const label = (id) => (names[id] || "device") + " (#" + id + ")";
  const rows = [];
  const pushRow = (kind, symbol, subject, detail, badge) => {
    rows.push(
      el(
        "div",
        { class: `plan-diff-row plan-diff-${kind}` },
        el("span", { class: "plan-diff-symbol", "aria-hidden": "true" }, symbol),
        el(
          "div",
          { class: "plan-diff-body" },
          el("span", { class: "plan-diff-subject" }, subject),
          el("span", { class: "plan-diff-detail" }, detail),
        ),
        el("span", { class: "plan-diff-badge" }, badge),
      ),
    );
  };
  for (const id of diff?.added_devices || []) {
    pushRow("added", "+", `device:${names[id] || id}`, `Approve ${label(id)}`, "Added");
  }
  for (const id of diff?.removed_devices || []) {
    pushRow("removed", "−", `device:${names[id] || id}`, `Withdraw ${label(id)}`, "Removed");
  }
  for (const t of diff?.added_teams || []) {
    pushRow("added", "+", `team:${t.name}`, `Members: ${(t.device_ids || []).map(label).join(", ")}`, "Added");
  }
  for (const t of diff?.removed_teams || []) {
    pushRow("removed", "−", `team:${t.name}`, `Members: ${(t.device_ids || []).map(label).join(", ")}`, "Removed");
  }
  for (const ut of diff?.updated_teams || []) {
    const parts = [];
    if (ut.added_devices?.length) parts.push("Added " + ut.added_devices.map(label).join(", "));
    if (ut.removed_devices?.length) parts.push("Removed " + ut.removed_devices.map(label).join(", "));
    pushRow("modified", "~", `team:${ut.name}`, parts.join(" · "), "Modified");
  }
  for (const g of diff?.added_grants || []) {
    pushRow("added", "+", `grant:${g.team}`, `Allow ${(g.ports || []).join(", ")} to ${(g.destination_ids || []).map(label).join(", ")}`, "Added");
  }
  for (const g of diff?.removed_grants || []) {
    pushRow("removed", "−", `grant:${g.team}`, `Allow ${(g.ports || []).join(", ")} to ${(g.destination_ids || []).map(label).join(", ")}`, "Removed");
  }
  for (const dg of diff?.added_device_grants || []) {
    pushRow("added", "+", `device-grant:${dg.port} → ${label(dg.destination_id)}`, `Devices: ${(dg.device_ids || []).map(label).join(", ")}`, "Added");
  }
  for (const dg of diff?.removed_device_grants || []) {
    pushRow("removed", "−", `device-grant:${dg.port} → ${label(dg.destination_id)}`, `Devices: ${(dg.device_ids || []).map(label).join(", ")}`, "Removed");
  }
  for (const udg of diff?.updated_device_grants || []) {
    const parts = [];
    if (udg.added_devices?.length) parts.push("Added " + udg.added_devices.map(label).join(", "));
    if (udg.removed_devices?.length) parts.push("Removed " + udg.removed_devices.map(label).join(", "));
    pushRow("modified", "~", `device-grant:${udg.port} → ${label(udg.destination_id)}`, parts.join(" · "), "Modified");
  }
  for (const tg of diff?.added_transport || []) {
    pushRow("added", "+", `transport:${tg.kind}`, `${(tg.source_ids || []).map(label).join(", ")} via ${label(tg.destination_id)}`, "Added");
  }
  for (const tg of diff?.removed_transport || []) {
    pushRow("removed", "−", `transport:${tg.kind}`, `${(tg.source_ids || []).map(label).join(", ")} via ${label(tg.destination_id)}`, "Removed");
  }
  for (const utg of diff?.updated_transport || []) {
    const parts = [];
    if (utg.added_sources?.length) parts.push("Added " + utg.added_sources.map(label).join(", "));
    if (utg.removed_sources?.length) parts.push("Removed " + utg.removed_sources.map(label).join(", "));
    pushRow("modified", "~", `transport:${utg.kind} (${label(utg.destination_id)})`, parts.join(" · "), "Modified");
  }
  return card(
    title,
    rows.length
      ? el("div", { class: "plan-diff-list" }, ...rows)
      : el("p", { class: "secondary-text" }, "No plan changes."),
  );
}

function planEditor() {
  const w = data.workflow;
  const eligible = (w.devices || []).filter((n) => n.eligible);
  const deviceById = Object.fromEntries((w.devices || []).map((n) => [n.id, n]));
  const existingApproved = new Set((w.devices || []).filter((n) => n.approved).map((n) => n.id));
  const devLabel = (id) => {
    const d = deviceById[id];
    return d ? `${d.name} (#${d.id})` : `device (#${id})`;
  };

  let planState = clonePlanState(w.plan);
  let activeTab = "devices";
  let editingTeamIdx = null;
  let editingGrantIdx = null;
  let deviceQuery = "";
  let teamMemberQuery = "";
  let grantDestQuery = "";

  const draft = el("textarea", { rows: "12", cols: "75" });
  draft.value = JSON.stringify(planState, null, 2);
  const jsonError = el("div", { class: "inline-field-error", role: "alert" });
  jsonError.hidden = true;
  const setJsonError = (msg) => {
    jsonError.textContent = msg;
    jsonError.hidden = !msg;
  };

  const comment = el("input", {
    type: "text",
    placeholder: "Describe why this access change is needed...",
    maxlength: "512",
  });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const setError = (msg) => {
    error.textContent = msg;
    error.hidden = !msg;
  };

  const tabButtons = {};
  const updateTabCounts = () => {
    if (tabButtons.devices) tabButtons.devices.textContent = `Devices (${planState.device_ids.length})`;
    if (tabButtons.teams) tabButtons.teams.textContent = `Teams (${planState.teams.length})`;
    if (tabButtons.grants) tabButtons.grants.textContent = `Grants (${planState.grants.length})`;
    for (const key of ["devices", "teams", "grants"]) {
      const btn = tabButtons[key];
      if (!btn) continue;
      const isSelected = activeTab === key;
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
      btn.className = "plan-tab" + (isSelected ? " active" : "");
    }
  };

  const prunedPlan = (state) => {
    const approved = new Set(state.device_ids);
    const out = {
      device_ids: [...state.device_ids],
      teams: state.teams.map((t) => ({
        name: t.name,
        device_ids: t.device_ids.filter((id) => approved.has(id)),
      })),
      grants: state.grants.map((g) => ({
        team: g.team,
        destination_ids: g.destination_ids.filter((id) => approved.has(id)),
        ports: [...g.ports],
      })),
    };
    if (Array.isArray(state.device_grants) && state.device_grants.length) {
      const nextDeviceGrants = state.device_grants
        .filter((dg) => approved.has(dg.destination_id))
        .map((dg) => ({
          destination_id: dg.destination_id,
          port: dg.port,
          device_ids: dg.device_ids.filter((id) => approved.has(id)),
        }))
        .filter((dg) => dg.device_ids.length > 0);
      if (nextDeviceGrants.length) out.device_grants = nextDeviceGrants;
    }
    if (Array.isArray(state.transport_grants) && state.transport_grants.length) {
      const nextTransport = state.transport_grants
        .filter((tg) => approved.has(tg.destination_id))
        .map((tg) => ({
          kind: tg.kind,
          source_ids: tg.source_ids.filter((id) => approved.has(id)),
          destination_id: tg.destination_id,
        }))
        .filter((tg) => tg.source_ids.length > 0);
      if (nextTransport.length) out.transport_grants = nextTransport;
    }
    return out;
  };

  const syncDraftFromState = () => {
    draft.value = JSON.stringify(prunedPlan(planState), null, 2);
    setJsonError("");
    updateTabCounts();
  };

  const panelHost = el("div", { class: "plan-tab-panel" });

  const renderDevicesTab = () => {
    const selectedSet = new Set(planState.device_ids);
    const newCount = planState.device_ids.filter((id) => !existingApproved.has(id)).length;
    const unapprovedReferenced = new Set();
    for (const t of planState.teams) {
      for (const id of t.device_ids) if (!selectedSet.has(id)) unapprovedReferenced.add(id);
    }
    for (const g of planState.grants) {
      for (const id of g.destination_ids) if (!selectedSet.has(id)) unapprovedReferenced.add(id);
    }
    for (const dg of planState.device_grants || []) {
      if (!selectedSet.has(dg.destination_id)) unapprovedReferenced.add(dg.destination_id);
      for (const id of dg.device_ids) if (!selectedSet.has(id)) unapprovedReferenced.add(id);
    }
    for (const tg of planState.transport_grants || []) {
      if (!selectedSet.has(tg.destination_id)) unapprovedReferenced.add(tg.destination_id);
      for (const id of tg.source_ids) if (!selectedSet.has(id)) unapprovedReferenced.add(id);
    }
    const unapprovedWarning = unapprovedReferenced.size
      ? el(
          "div",
          { class: "notice notice-warning", role: "status" },
          `${unapprovedReferenced.size} unchecked ${unapprovedReferenced.size === 1 ? "device is" : "devices are"} still referenced by teams or grants and will be pruned on submit unless re-selected.`,
        )
      : null;
    const limitWarning =
      planState.device_ids.length > 512
        ? el("div", { class: "inline-field-error", role: "alert" }, "Plan exceeds the 512 approved devices limit.")
        : newCount > 16
          ? el("div", { class: "inline-field-error", role: "alert" }, `Approve at most 16 new devices per proposal (${newCount} selected).`)
          : null;

    const rowsWrap = el("div", { class: "plan-checklist-items" });
    const renderRows = () => {
      const q = deviceQuery.trim().toLowerCase();
      const filtered = eligible.filter((n) =>
        !q || `${n.name} ${n.email || ""} #${n.id}`.toLowerCase().includes(q),
      );
      if (!filtered.length) {
        rowsWrap.replaceChildren(
          el("p", { class: "secondary-text plan-empty-msg" }, eligible.length ? "No matching eligible devices." : "No eligible devices."),
        );
        return;
      }
      rowsWrap.replaceChildren(
        ...filtered.map((n) => {
          const input = el("input", {
            type: "checkbox",
            value: n.id,
            onchange: () => {
              if (input.checked) {
                if (!planState.device_ids.includes(n.id)) planState.device_ids.push(n.id);
              } else {
                planState.device_ids = planState.device_ids.filter((id) => id !== n.id);
              }
              syncDraftFromState();
              renderPanel();
            },
          });
          input.checked = selectedSet.has(n.id);
          return el(
            "label",
            { class: "plan-check-row" },
            input,
            el("span", { class: "plan-check-label" }, `${n.name} · ${n.email || "No owner"} (#${n.id})`),
            el("span", { class: n.approved ? "pill" : "pill muted" }, n.approved ? "Approved" : "Pending"),
          );
        }),
      );
    };

    const filterInput = el("input", {
      type: "search",
      class: "plan-filter-input",
      placeholder: "Filter devices or users...",
      "aria-label": "Filter eligible devices",
      value: deviceQuery,
      oninput: () => {
        deviceQuery = filterInput.value;
        renderRows();
      },
    });
    renderRows();

    const loadLastPlan = w.last_plan
      ? button("Load last approved plan", "secondary", () => {
          planState = clonePlanState(w.last_plan);
          editingTeamIdx = null;
          editingGrantIdx = null;
          syncDraftFromState();
          setError("");
          renderPanel();
        })
      : null;

    return el(
      "div",
      { class: "plan-section" },
      el("p", { class: "plan-intro" }, "Choose exact devices. Enrollment alone grants no access. Each approved device receives a unique protected tag and retains its original Google owner in Tailgate's approval ledger."),
      el(
        "fieldset",
        { class: "card approval-picker plan-device-fieldset" },
        el("legend", {}, "Approved device set"),
        el("div", { class: "plan-filter-bar" }, filterInput),
        rowsWrap,
      ),
      limitWarning,
      unapprovedWarning,
      loadLastPlan ? el("div", { class: "plan-draft-tools" }, loadLastPlan) : null,
    );
  };

  const renderTeamCard = (idx, initialTeam) => {
    const isNew = idx === -1;
    let draftName = initialTeam.name;
    const memberSet = new Set(initialTeam.device_ids);
    const cardErr = el("div", { class: "inline-field-error", role: "alert" });
    cardErr.hidden = true;
    const setCardErr = (msg) => {
      cardErr.textContent = msg;
      cardErr.hidden = !msg;
    };

    const countBadge = el("span", { class: "plan-card-count" }, `${memberSet.size} ${memberSet.size === 1 ? "member" : "members"} selected`);
    const titleSpan = el("span", { class: "plan-card-title" }, draftName || "New team");

    const validateTeamName = (candidate) => {
      const trimmed = candidate.trim();
      if (!PLAN_TEAM_NAME_RE.test(trimmed)) {
        return "Team name must start with a lowercase letter and use only lowercase letters, numbers, and hyphens (max 32 characters).";
      }
      const dup = planState.teams.some((t, i) => i !== idx && t.name === trimmed);
      if (dup) return `Team "${trimmed}" already exists.`;
      return "";
    };

    const nameInput = el("input", {
      type: "text",
      placeholder: "developers",
      maxlength: "32",
      value: draftName,
      oninput: () => {
        draftName = nameInput.value.trim();
        titleSpan.textContent = draftName || "New team";
        const msg = validateTeamName(draftName);
        setCardErr(msg);
        if (!isNew && !msg) {
          const oldName = planState.teams[idx].name;
          planState.teams[idx].name = draftName;
          if (oldName !== draftName) {
            for (const g of planState.grants) {
              if (g.team === oldName) g.team = draftName;
            }
          }
          syncDraftFromState();
        }
      },
    });

    const candidateIds = [...new Set([...planState.device_ids, ...memberSet])];
    const memberRows = el("div", { class: "plan-checklist-items" });
    const renderMembers = () => {
      const q = teamMemberQuery.trim().toLowerCase();
      const visible = candidateIds.filter((id) => {
        const d = deviceById[id];
        const text = d ? `${d.name} ${d.email || ""} #${d.id}` : `device #${id}`;
        return !q || text.toLowerCase().includes(q);
      });
      if (!visible.length) {
        memberRows.replaceChildren(
          el("p", { class: "secondary-text plan-empty-msg" }, candidateIds.length ? "No matching devices." : "Select approved devices in the Devices tab first."),
        );
        return;
      }
      memberRows.replaceChildren(
        ...visible.map((id) => {
          const input = el("input", {
            type: "checkbox",
            value: id,
            onchange: () => {
              if (input.checked) memberSet.add(id);
              else memberSet.delete(id);
              countBadge.textContent = `${memberSet.size} ${memberSet.size === 1 ? "member" : "members"} selected`;
              if (!isNew) {
                planState.teams[idx].device_ids = Array.from(memberSet);
                syncDraftFromState();
              }
              if (memberSet.size > 0 && cardErr.textContent.includes("at least one")) {
                setCardErr("");
              }
            },
          });
          input.checked = memberSet.has(id);
          return el("label", { class: "plan-check-row" }, input, el("span", { class: "plan-check-label" }, devLabel(id)));
        }),
      );
    };

    const filterInput = el("input", {
      type: "search",
      class: "plan-filter-input",
      placeholder: "Filter devices or users...",
      "aria-label": "Filter team members",
      value: teamMemberQuery,
      oninput: () => {
        teamMemberQuery = filterInput.value;
        renderMembers();
      },
    });
    renderMembers();

    const deleteTeam = () => {
      if (!isNew) {
        const removedName = planState.teams[idx].name;
        planState.teams.splice(idx, 1);
        planState.grants = planState.grants.filter((g) => g.team !== removedName);
        syncDraftFromState();
      }
      editingTeamIdx = null;
      setError("");
      renderPanel();
    };

    const saveTeam = () => {
      const trimmed = nameInput.value.trim();
      const nameErr = validateTeamName(trimmed);
      if (nameErr) {
        setCardErr(nameErr);
        return;
      }
      if (memberSet.size === 0) {
        setCardErr("Select at least one approved device for this team.");
        return;
      }
      if (isNew) {
        if (planState.teams.length >= 64) {
          setCardErr("Maximum of 64 teams reached.");
          return;
        }
        planState.teams.push({ name: trimmed, device_ids: Array.from(memberSet) });
      } else {
        const oldName = planState.teams[idx].name;
        planState.teams[idx] = { name: trimmed, device_ids: Array.from(memberSet) };
        if (oldName !== trimmed) {
          for (const g of planState.grants) {
            if (g.team === oldName) g.team = trimmed;
          }
        }
      }
      editingTeamIdx = null;
      setError("");
      syncDraftFromState();
      renderPanel();
    };

    return el(
      "div",
      { class: "plan-item-card plan-item-editing" },
      el("div", { class: "plan-card-head" }, titleSpan, countBadge),
      el(
        "div",
        { class: "plan-card-body" },
        labeledField("plan-team-name", "Team name", nameInput),
        el(
          "fieldset",
          { class: "card approval-picker plan-member-fieldset" },
          el("legend", {}, "Members"),
          el("div", { class: "plan-filter-bar" }, filterInput),
          memberRows,
        ),
        cardErr,
        el(
          "div",
          { class: "plan-card-actions" },
          button(isNew ? "Cancel" : "Delete team", "secondary danger-outline", deleteTeam),
          button("Save team", "secondary", saveTeam),
        ),
      ),
    );
  };

  const renderTeamsTab = () => {
    const items = planState.teams.map((t, idx) => {
      if (editingTeamIdx === idx) return renderTeamCard(idx, t);
      return el(
        "div",
        { class: "plan-item-row" },
        el(
          "div",
          { class: "plan-item-summary" },
          el("strong", {}, t.name),
          el("span", { class: "secondary-text" }, ` · ${t.device_ids.length} ${t.device_ids.length === 1 ? "member" : "members"}`),
        ),
        el(
          "div",
          { class: "plan-item-actions" },
          button("Edit", "secondary", () => {
            editingTeamIdx = idx;
            teamMemberQuery = "";
            renderPanel();
          }),
          button("Delete", "secondary danger-outline", () => {
            const removedName = planState.teams[idx].name;
            planState.teams.splice(idx, 1);
            planState.grants = planState.grants.filter((g) => g.team !== removedName);
            if (editingTeamIdx === idx) editingTeamIdx = null;
            else if (editingTeamIdx !== null && editingTeamIdx > idx) editingTeamIdx--;
            syncDraftFromState();
            renderPanel();
          }),
        ),
      );
    });

    if (editingTeamIdx === -1) {
      items.push(renderTeamCard(-1, { name: "", device_ids: [] }));
    }

    const addBtn = button("+ Add team", "secondary", () => {
      editingTeamIdx = -1;
      teamMemberQuery = "";
      renderPanel();
    });
    if (planState.teams.length >= 64 || editingTeamIdx === -1) addBtn.disabled = true;

    return el(
      "div",
      { class: "plan-section" },
      ...(items.length ? items : [el("p", { class: "secondary-text" }, "No teams yet. Add a team to group source devices for grants.")]),
      el("div", { class: "plan-add-row" }, addBtn),
    );
  };

  const renderGrantCard = (idx, initialGrant) => {
    const isNew = idx === -1;
    let draftTeam = initialGrant.team || planState.teams[0]?.name || "";
    const destSet = new Set(initialGrant.destination_ids);
    let portsList = [...initialGrant.ports];

    const cardErr = el("div", { class: "inline-field-error", role: "alert" });
    cardErr.hidden = true;
    const setCardErr = (msg) => {
      cardErr.textContent = msg;
      cardErr.hidden = !msg;
    };

    const teamSelect = el(
      "select",
      {
        onchange: () => {
          draftTeam = teamSelect.value;
          if (!isNew) {
            planState.grants[idx].team = draftTeam;
            syncDraftFromState();
          }
        },
      },
      ...planState.teams.map((t) => el("option", { value: t.name }, t.name)),
    );
    teamSelect.value = draftTeam;

    const candidateIds = [...new Set([...planState.device_ids, ...destSet])];
    const destRows = el("div", { class: "plan-checklist-items" });
    const renderDests = () => {
      const q = grantDestQuery.trim().toLowerCase();
      const visible = candidateIds.filter((id) => {
        const d = deviceById[id];
        const text = d ? `${d.name} ${d.email || ""} #${d.id}` : `device #${id}`;
        return !q || text.toLowerCase().includes(q);
      });
      if (!visible.length) {
        destRows.replaceChildren(
          el("p", { class: "secondary-text plan-empty-msg" }, candidateIds.length ? "No matching devices." : "Select approved devices in the Devices tab first."),
        );
        return;
      }
      destRows.replaceChildren(
        ...visible.map((id) => {
          const input = el("input", {
            type: "checkbox",
            value: id,
            onchange: () => {
              if (input.checked) destSet.add(id);
              else destSet.delete(id);
              if (!isNew) {
                planState.grants[idx].destination_ids = Array.from(destSet);
                syncDraftFromState();
              }
            },
          });
          input.checked = destSet.has(id);
          return el("label", { class: "plan-check-row" }, input, el("span", { class: "plan-check-label" }, devLabel(id)));
        }),
      );
    };

    const filterInput = el("input", {
      type: "search",
      class: "plan-filter-input",
      placeholder: "Filter destination devices...",
      "aria-label": "Filter destination devices",
      value: grantDestQuery,
      oninput: () => {
        grantDestQuery = filterInput.value;
        renderDests();
      },
    });
    renderDests();

    const chipsWrap = el("div", { class: "port-chips" });
    const renderChips = () => {
      if (!portsList.length) {
        chipsWrap.replaceChildren(el("span", { class: "secondary-text" }, "No ports added yet."));
        return;
      }
      chipsWrap.replaceChildren(
        ...portsList.map((port) =>
          el(
            "span",
            { class: "port-chip" },
            el("span", {}, port),
            el(
              "button",
              {
                type: "button",
                class: "chip-remove",
                "aria-label": `Remove port ${port}`,
                onclick: () => {
                  portsList = portsList.filter((p) => p !== port);
                  if (!isNew) {
                    planState.grants[idx].ports = [...portsList];
                    syncDraftFromState();
                  }
                  renderChips();
                },
              },
              "×",
            ),
          ),
        ),
      );
    };
    renderChips();

    const portInput = el("input", {
      type: "text",
      placeholder: "tcp:443 or udp:53",
      maxlength: "16",
    });
    const addPortValue = () => {
      const raw = portInput.value.trim().toLowerCase();
      if (!raw) return;
      if (!isValidExactPort(raw)) {
        setCardErr("Ports require exact tcp:443 or udp:53 (1–65535); ranges and wildcards are forbidden.");
        return;
      }
      if (portsList.includes(raw)) {
        setCardErr(`Port ${raw} is already included.`);
        return;
      }
      if (portsList.length >= 32) {
        setCardErr("Maximum of 32 ports per grant reached.");
        return;
      }
      portsList.push(raw);
      portInput.value = "";
      setCardErr("");
      if (!isNew) {
        planState.grants[idx].ports = [...portsList];
        syncDraftFromState();
      }
      renderChips();
    };
    portInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        addPortValue();
      }
    });

    const deleteGrant = () => {
      if (!isNew) {
        planState.grants.splice(idx, 1);
        syncDraftFromState();
      }
      editingGrantIdx = null;
      setError("");
      renderPanel();
    };

    const saveGrant = () => {
      if (portInput.value.trim()) {
        addPortValue();
        if (!cardErr.hidden) return;
      }
      if (!draftTeam || !planState.teams.some((t) => t.name === draftTeam)) {
        setCardErr("Choose an existing team for this grant.");
        return;
      }
      if (destSet.size === 0) {
        setCardErr("Select at least one destination device.");
        return;
      }
      if (portsList.length === 0) {
        setCardErr("Add at least one concrete TCP or UDP port.");
        return;
      }
      const nextGrant = {
        team: draftTeam,
        destination_ids: Array.from(destSet),
        ports: [...portsList],
      };
      if (isNew) {
        if (planState.grants.length >= 128) {
          setCardErr("Maximum of 128 grants reached.");
          return;
        }
        planState.grants.push(nextGrant);
      } else {
        planState.grants[idx] = nextGrant;
      }
      editingGrantIdx = null;
      setError("");
      syncDraftFromState();
      renderPanel();
    };

    return el(
      "div",
      { class: "plan-item-card plan-item-editing" },
      el("div", { class: "plan-card-head" }, el("span", { class: "plan-card-title" }, isNew ? "New grant" : `grant:${draftTeam}`)),
      el(
        "div",
        { class: "plan-card-body" },
        labeledField("plan-grant-team", "Team", teamSelect),
        el(
          "fieldset",
          { class: "card approval-picker plan-member-fieldset" },
          el("legend", {}, "Destination devices"),
          el("div", { class: "plan-filter-bar" }, filterInput),
          destRows,
        ),
        el(
          "div",
          { class: "plan-ports-section" },
          labeledField("plan-allowed-ports", "Allowed ports", portInput, "Enter an exact TCP or UDP port such as tcp:443 or udp:53."),
          el("div", { class: "plan-port-add-row" }, button("Add port", "secondary", addPortValue)),
          chipsWrap,
        ),
        cardErr,
        el(
          "div",
          { class: "plan-card-actions" },
          button(isNew ? "Cancel" : "Delete grant", "secondary danger-outline", deleteGrant),
          button("Save grant", "secondary", saveGrant),
        ),
      ),
    );
  };

  const renderGrantsTab = () => {
    const items = planState.grants.map((g, idx) => {
      if (editingGrantIdx === idx) return renderGrantCard(idx, g);
      return el(
        "div",
        { class: "plan-item-row" },
        el(
          "div",
          { class: "plan-item-summary" },
          el("strong", {}, g.team),
          el("span", { class: "secondary-text" }, ` → ${g.destination_ids.map(devLabel).join(", ") || "No destinations"}`),
          el(
            "div",
            { class: "port-chips port-chips-inline" },
            ...g.ports.map((p) => el("span", { class: "badge blue" }, p)),
          ),
        ),
        el(
          "div",
          { class: "plan-item-actions" },
          button("Edit", "secondary", () => {
            editingGrantIdx = idx;
            grantDestQuery = "";
            renderPanel();
          }),
          button("Delete", "secondary danger-outline", () => {
            planState.grants.splice(idx, 1);
            if (editingGrantIdx === idx) editingGrantIdx = null;
            else if (editingGrantIdx !== null && editingGrantIdx > idx) editingGrantIdx--;
            syncDraftFromState();
            renderPanel();
          }),
        ),
      );
    });

    if (editingGrantIdx === -1) {
      items.push(renderGrantCard(-1, { team: planState.teams[0]?.name || "", destination_ids: [], ports: [] }));
    }

    const addBtn = button("+ Add grant", "secondary", () => {
      editingGrantIdx = -1;
      grantDestQuery = "";
      renderPanel();
    });
    if (!planState.teams.length || planState.grants.length >= 128 || editingGrantIdx === -1) {
      addBtn.disabled = true;
    }

    return el(
      "div",
      { class: "plan-section" },
      ...(items.length
        ? items
        : [
            el(
              "p",
              { class: "secondary-text" },
              planState.teams.length
                ? "No grants yet. Add a grant to allow a team to reach specific destinations and ports."
                : "Create a team in the Teams tab before adding grants.",
            ),
          ]),
      el("div", { class: "plan-add-row" }, addBtn),
    );
  };

  const renderPanel = () => {
    updateTabCounts();
    if (activeTab === "devices") panelHost.replaceChildren(renderDevicesTab());
    else if (activeTab === "teams") panelHost.replaceChildren(renderTeamsTab());
    else panelHost.replaceChildren(renderGrantsTab());
  };

  draft.addEventListener("input", () => {
    try {
      const parsed = JSON.parse(draft.value);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setJsonError("The draft must be a JSON object.");
        return;
      }
      planState = clonePlanState(parsed);
      editingTeamIdx = null;
      editingGrantIdx = null;
      setJsonError("");
      setError("");
      renderPanel();
    } catch {
      setJsonError("The draft must be valid JSON");
    }
  });

  const makeTab = (key) => {
    const btn = el("button", {
      type: "button",
      role: "tab",
      class: "plan-tab",
      "data-plan-tab": key,
      "aria-selected": activeTab === key ? "true" : "false",
      onclick: () => {
        activeTab = key;
        renderPanel();
      },
    });
    tabButtons[key] = btn;
    return btn;
  };

  const tabBar = el(
    "div",
    { class: "plan-tabs", role: "tablist", "aria-label": "Access plan sections" },
    makeTab("devices"),
    makeTab("teams"),
    makeTab("grants"),
  );

  const advancedDisclosure = el(
    "details",
    { class: "plan-advanced-json" },
    el("summary", {}, "Advanced JSON (optional)"),
    el(
      "div",
      { class: "plan-advanced-body" },
      labeledField(
        "plan-draft",
        "Complete proposed access plan",
        draft,
        "Review or edit the full JSON plan, including transport_grants. Valid JSON syncs with the structured tabs above; wildcards, IP selectors and port ranges are rejected.",
      ),
      jsonError,
    ),
  );

  const submit = button("Submit for review", "primary", () => {
    if (editingTeamIdx === -1) {
      setError("Save or cancel the unsaved new team in the Teams tab before submitting for review.");
      return;
    }
    if (editingGrantIdx === -1) {
      setError("Save or cancel the unsaved new grant in the Grants tab before submitting for review.");
      return;
    }
    let plan;
    try {
      plan = JSON.parse(draft.value);
    } catch {
      setError("The draft must be valid JSON");
      return;
    }
    const current = data.workflow || w;
    return workflowAction(
      "propose",
      { revision: current.revision, inventory: current.inventory, plan, comment: comment.value },
      { errorEl: error, submitBtn: submit },
    );
  });

  renderPanel();

  showDialog(
    "Propose access changes",
    tabBar,
    panelHost,
    advancedDisclosure,
    labeledField("plan-comment", "Change reason", comment),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit),
  );
}

async function approveSingleDevice(device, triggerBtn) {
  const epoch = authEpoch;
  const current = data.workflow;
  if (!current) return;
  if (triggerBtn) {
    if (triggerBtn.disabled) return;
    triggerBtn.disabled = true;
  }
  try {
    const result = await request("/api/workflow/device-approve", {
      id: device.id,
      revision: current.revision,
      inventory: current.inventory,
    });
    if (epoch !== authEpoch) return;
    await refresh();
    if (epoch !== authEpoch || !data) return;
    const latest = data.workflow || current;
    const deviceNames = Object.fromEntries((latest.devices || []).map((n) => [n.id, n.name]));
    const reviewError = el("div", { class: "modal-error", role: "alert" });
    reviewError.hidden = true;
    const cancelProposal = button("Cancel proposal", "secondary", () =>
      workflowAction("reject", { id: result.proposal_id }, { errorEl: reviewError, submitBtn: cancelProposal }),
    );
    const approveBtn = button("Approve and apply", "primary", () =>
      workflowAction("approve", { id: result.proposal_id }, { errorEl: reviewError, submitBtn: approveBtn }),
    );
    showDialog(
      "Approve device",
      el(
        "p",
        { class: "device-approve-target" },
        el("strong", {}, device.name),
        ` · ${device.email || "No original owner"} (#${device.id})`,
      ),
      el(
        "p",
        {},
        "Approving this device converts a personal device into a protected tagged node: personal Taildrop and upstream ownership semantics change. Tailgate preserves its original Google identity in the approval ledger.",
      ),
      planDiffCard("Proposed changes", result.diff, deviceNames),
      result.ssh_access?.length
        ? sshAccessCard("SSH logins after approval", result.ssh_access, deviceNames)
        : null,
      reviewError,
      el("div", { class: "dialog-actions" }, cancelProposal, approveBtn),
    );
  } catch (e) {
    if (epoch !== authEpoch || e instanceof StaleRequest) return;
    toast(e.message, { error: true });
    await refresh();
  } finally {
    if (epoch === authEpoch && triggerBtn) triggerBtn.disabled = false;
  }
}
function sshAccessCard(title, rows, names) {
  const label = id => (names[id] || "device") + " (#" + id + ")";
  const lines = (rows || []).map(s => el("div", {class:"rule-line"},
    el("span", {}, label(s.source_id) + " → " + label(s.destination_id) + " as " + s.user + " · " + s.action + (s.check_period ? " every " + s.check_period : "")),
    el("span", {}, s.active ? "Active" : "Inactive: " + s.reason)));
  return card(title, el("p", {}, "Host-account SSH logins are pinned by administrators outside proposals. A pin activates whenever the plan grants tcp:22 from a team containing its source device to its destination."), ...(lines.length ? lines : [el("p", {}, "No SSH login pins configured.")]));
}
function edgeDiffCard(title, diff, names) {
  const label = id => (names[id] || "device") + " (#" + id + ")";
  const added = diff?.added_edges || [];
  const removed = diff?.removed_edges || [];
  const items = [];
  for (const e of added) {
    items.push(el("div", { class: "rule-line edge-diff-line edge-added" },
      el("span", {}, "+ " + label(e.source_id) + " → " + label(e.destination_id)),
      el("span", { class: "badge green" }, e.port)));
  }
  for (const e of removed) {
    items.push(el("div", { class: "rule-line edge-diff-line edge-removed" },
      el("span", {}, "− " + label(e.source_id) + " → " + label(e.destination_id)),
      el("span", { class: "badge amber" }, e.port)));
  }
  return card(title,
    el("p", { class: "secondary-text" }, `${added.length} added · ${removed.length} removed`),
    ...(items.length ? items : [el("p", { class: "secondary-text" }, "No device-level connection changes.")]));
}
function approvals() {
  const w = data.workflow;
  const section = el("section", {}, heading("Access approvals", "Approve devices, select team members and grant exact services. Revision " + w.revision,
    w.writes && !w.blocked ? button("Propose changes", "primary", planEditor, { "data-focus-key": "access-propose-changes" }) : null));
  if (w.blocked) {
    const blockedActions = [];
    if (w.writes) {
      blockedActions.push(
        button("Reconcile to deny-all", "danger", () => {
          const error = el("div", {class: "modal-error", role: "alert"});
          error.hidden = true;
          const confirm = button("Verify deny-all and reconcile", "danger", () =>
            workflowAction("reconcile", {}, {errorEl: error, submitBtn: confirm}));
          showDialog("Reconcile access",
            el("p", {}, "This withdraws all network grants. It does not restore personal ownership of tagged devices."),
            error,
            el("div", {class: "dialog-actions"}, button("Cancel", "secondary", () => modal.close()), confirm));
        }, { "data-focus-key": "access-reconcile" }),
      );
    }
    if (w.last_plan) {
      blockedActions.push(
        button("Preview last approved plan", "secondary", () =>
          showDialog("Last approved plan",
            el("p", {}, "Saved before access was withdrawn. Reconcile to deny-all first, then open Propose changes to load and review this plan."),
            el("pre", {class: "code"}, JSON.stringify(w.last_plan, null, 2)),
            el("div", {class: "dialog-actions"}, button("Close", "secondary", () => modal.close())))),
      );
    }
    section.append(card("Access changes blocked",
      el("p", {class: "error"}, w.blocked),
      w.blocked_detail
        ? el("div", {class: "drift-detail"}, el("code", {class: "mono"}, "Drift cause: " + w.blocked_detail))
        : null,
      el("div", {class: "recovery-checklist"},
        el("p", {class: "recovery-title"}, "Recovery checklist"),
        el("ol", {class: "recovery-steps"},
          el("li", {}, "Verify deny-all and reconcile to clear the block."),
          el("li", {}, w.last_plan
            ? "Open Propose changes and load the last approved plan to review and re-apply."
            : "Open Propose changes to recreate and review a fresh plan before restoring access."))),
      blockedActions.length ? el("div", {class: "blocked-actions"}, ...blockedActions) : null));
  } else if (w.degraded || w.writes_paused) {
    const degradedActions = [];
    if (w.writes) {
      degradedActions.push(
        button("Retry reconcile", "primary", () => {
          const error = el("div", {class: "modal-error", role: "alert"});
          error.hidden = true;
          const confirm = button("Reconcile now", "primary", () =>
            workflowAction("reconcile", {}, {errorEl: error, submitBtn: confirm}));
          showDialog("Retry workflow reconciliation",
            el("p", {}, "Checks Headscale policy and inventory health and resumes access writes if the controller has recovered."),
            error,
            el("div", {class: "dialog-actions"}, button("Cancel", "secondary", () => modal.close()), confirm));
        }, { "data-focus-key": "access-degraded-reconcile" }),
      );
    }
    section.append(card("Access writes paused",
      el("div", {class: "notice notice-warning", role: "alert"},
        el("div", {},
          el("strong", {}, "Transient controller error — live access remains intact"),
          el("p", {}, "New access mutations are paused until Headscale recovers. Existing approved connectivity has not been withdrawn."))),
      w.degraded
        ? el("div", {class: "drift-detail"}, el("code", {class: "mono"}, "Detail: " + w.degraded))
        : null,
      degradedActions.length ? el("div", {class: "blocked-actions"}, ...degradedActions) : null));
  }
  const quarantinedList = Object.values(w.quarantined || {});
  if (quarantinedList.length) {
    section.append(el("div", {class: "notice notice-warning", role: "status"},
      el("div", {},
        el("strong", {}, `${quarantinedList.length} ${quarantinedList.length === 1 ? "device" : "devices"} quarantined`),
        el("p", {}, "Quarantined devices are temporarily excluded from live grants until their identity or expiry is restored. Healthy devices remain unaffected."))));
  }
  if (w.inventory_unavailable) section.append(el("p", {class: "notice"}, "The inventory snapshot is unavailable or expired."));
  if (w.inventory_rules?.length) {
    const rules = w.inventory_rules.map(rule => el("p", {},
      el("strong", {}, rule.group), " → ", w.inventory_labels?.[rule.tag] || rule.tag,
      " · ", rule.ports.includes("*") ? "Full network access" : rule.ports.join(", ")));
    section.append(card("Configured inventory access", ...rules));
  }
  const company = w.requests || [];
  const reviewed = company.filter(r => r.status !== "pending").slice().reverse();
  const companyCard = card("Company access requests", el("p", {}, "Review new users before they begin device setup."),
    ...company.filter(r => r.status === "pending").map(r => el("div", {class:"card"}, el("strong", {}, r.email), el("p", {}, r.reason), el("p", {}, humanDate(r.created_at)),
      w.writes ? button("Review request", "primary", () => reviewCompanyRequest(r, "approved"), { "data-focus-key": `company-request-approve:${r.id}` }) : null,
      w.writes ? button("Decline", "secondary", () => reviewCompanyRequest(r, "rejected"), { "data-focus-key": `company-request-decline:${r.id}` }) : null)),
    !company.some(r => r.status === "pending") ? el("p", {}, "No requests awaiting review.") : null);
  if (reviewed.length) {
    const reqSearch = el("input", {
      type: "search",
      placeholder: "Search reviewed requests by email, status, or note…",
      "aria-label": "Search reviewed company requests",
      maxlength: 200,
      value: requestQuery,
    });
    const reviewedList = el("div", { class: "reviewed-requests" });
    const reviewedStatus = liveStatus({ srOnly: true });
    const reviewedEntries = reviewed.map((r) => ({
      r,
      searchText: [r.email, r.status, r.reason, r.note, r.reviewer]
        .join(" ")
        .toLowerCase(),
      row: null,
    }));
    const emptyState = el(
      "p",
      { class: "secondary-text" },
      "No matching reviewed requests.",
    );
    let toggleRow = null,
      toggleButton = null;
    const ensureRow = (entry) => {
      if (!entry.row) {
        const { r } = entry;
        entry.row = el(
          "div",
          { class: "rule-line" },
          el("span", {}, r.email + " · " + r.status + " · " + humanDate(r.reviewed_at)),
          r.status === "approved" && w.writes
            ? button("Revoke", "secondary", () => reviewCompanyRequest(r, "revoked"), {
                "data-focus-key": `company-request-revoke:${r.id}`,
              })
            : null,
        );
      }
      return entry.row;
    };
    const fillReviewed = ({ announce = false, debounce = false } = {}) => {
      const q = requestQuery.trim().toLowerCase();
      const filtered = q
        ? reviewedEntries.filter((entry) => entry.searchText.includes(q))
        : reviewedEntries;
      const visible = q || showAllRequests ? filtered : filtered.slice(0, 5);
      replacePreservingFocus(reviewedList, () => {
        if (!visible.length) {
          reviewedList.replaceChildren(emptyState);
          return;
        }
        const nodes = visible.map(ensureRow);
        if (!q && filtered.length > 5) {
          if (!toggleRow) {
            toggleButton = button(
              "",
              "secondary",
              () => {
                showAllRequests = !showAllRequests;
                fillReviewed({ announce: true, debounce: false });
              },
              { "data-focus-key": "reviewed-requests-toggle" },
            );
            toggleRow = el("div", { class: "reviewed-toggle-row" }, toggleButton);
          }
          toggleButton.textContent = showAllRequests
            ? "Show fewer"
            : `Show all (${filtered.length})`;
          nodes.push(toggleRow);
        }
        reviewedList.replaceChildren(...nodes);
      });
      if (announce) {
        if (!visible.length) {
          reviewedStatus.announce("No matching reviewed requests.", { debounce });
        } else {
          const message = visible.length < filtered.length
            ? `Showing ${visible.length} of ${filtered.length} reviewed requests.`
            : `${filtered.length} ${filtered.length === 1 ? "reviewed request" : "reviewed requests"} shown.`;
          reviewedStatus.announce(message, { debounce });
        }
      }
    };
    reqSearch.addEventListener("input", () => {
      requestQuery = reqSearch.value;
      fillReviewed({ announce: true, debounce: true });
    });
    fillReviewed({ announce: false });
    companyCard.append(
      el("div", { class: "reviewed-toolbar" }, el("div", { class: "search" }, el("span", { "aria-hidden": "true" }, "⌕"), reqSearch)),
      reviewedStatus.element,
      reviewedList,
    );
  }
  section.append(companyCard);
  const deviceHeader = el("div", {class: "devices-card-header"},
    el("p", {}, "Devices of approved company members are admitted after their verified Google identity is matched. Existing tagged servers still need a separate administrator enrollment process."),
    quarantinedList.length
      ? el("span", {class: "pill amber", title: `${quarantinedList.length} quarantined ${quarantinedList.length === 1 ? "device" : "devices"}`}, `${quarantinedList.length} quarantined`)
      : null);
  section.append(card("Devices", deviceHeader, ...w.devices.map(n => el("div", {class: "rule-line" + (n.quarantined ? " device-quarantined" : "")},
    el("span", {}, n.name + " · " + (n.email || "No original owner") + " (#" + n.id + ")"),
    duplicateHostnamePill(n),
    staleDevicePill(n),
    n.approved && n.device_class && n.device_class !== "workload"
      ? el("span", {
          class: n.exclude_user_grants ? "pill amber" : "pill",
          title: n.exclude_user_grants ? "Shared device: excluded from user-wide grants, identity SSH pins, and group inventory rules" : "Personal device: inherits user-wide grants",
        }, n.exclude_user_grants ? "Shared (no user inheritance)" : "Personal")
      : null,
    n.quarantined
      ? el("span", {class: "quarantine-status"},
          el("span", {class: "pill amber", title: n.quarantine_reason || n.reason || "Device quarantined"}, "Quarantined"),
          n.quarantine_reason || n.reason
            ? el("span", {class: "quarantine-reason"}, n.quarantine_reason || n.reason)
            : null)
      : el("span", {}, n.approved ? "Approved" : n.eligible ? "Pending approval" : n.reason),
    !n.approved && n.eligible && w.writes && !w.blocked && !w.writes_paused
      ? (() => {
          const approveBtn = button(
            "Approve device",
            "secondary",
            () => approveSingleDevice(n, approveBtn),
            { "data-focus-key": `approval-device-approve:${n.id}` },
          );
          return approveBtn;
        })()
      : null,
    n.transfer_to && w.writes
      ? button("Transfer shared login…", "secondary", () => transferSharedLogin(n, w))
      : null,
    n.can_set_device_class && w.writes
      ? button(n.exclude_user_grants ? "Set personal" : "Set shared", "secondary", () => changeDeviceClass(n, n, w), { "data-focus-key": `approval-device-class:${n.id}` })
      : null,
    n.approved && w.writes ? button("Revoke access", "secondary", () => {
      const error = el("div", {class: "modal-error", role: "alert"});
      error.hidden = true;
      const confirm = button("Revoke access", "danger", () =>
        workflowAction("revoke", {id: n.id}, {errorEl: error, submitBtn: confirm}));
      showDialog("Revoke " + n.name,
        el("p", {}, "Remove this device from every source team and destination grant. Its protected tag and original identity receipt are retained. Delete and re-enroll to restore personal-device ownership."),
        error,
        el("div", {class: "dialog-actions"}, button("Cancel", "secondary", () => modal.close()), confirm));
    }, { "data-focus-key": `approval-device-revoke:${n.id}` }) : null,
    readinessRow(n, { compact: true })))));
  const deviceNames = Object.fromEntries((w.devices || []).map(n => [n.id, n.name]));
  section.append(card("Pending proposals", ...(w.proposals || []).filter(p => p.status === "pending").map(p => el("div", {class:"card"},
    el("p", {}, p.comment || "Access change"), el("p", {}, "Proposed by " + p.actor + " · revision " + p.revision + " · " + humanDate(p.created_at)),
    planDiffCard("Proposed changes", (w.proposal_diffs || {})[p.id], deviceNames),
    edgeDiffCard("Connection changes (exact device edges)", (w.proposal_edges || {})[p.id], deviceNames),
    rawJsonDisclosure(p.plan),
    sshAccessCard("SSH logins after approval", (w.proposal_ssh_access || {})[p.id], deviceNames),
    w.writes && !w.blocked ? button("Review and approve", "primary", () => {
      const error = el("div", {class: "modal-error", role: "alert"});
      error.hidden = true;
      const approve = button("Approve and apply", "primary", () =>
        workflowAction("approve", {id: p.id}, {errorEl: error, submitBtn: approve}));
      showDialog("Approve complete access plan",
        el("p", {}, "Approval applies exactly this plan after checking the current device keys, owners, tags and revision. New approvals convert personal devices to protected tagged nodes: personal Taildrop and upstream ownership semantics change. Tailgate preserves their original Google identity."),
        planDiffCard("Proposed changes", (w.proposal_diffs || {})[p.id], deviceNames),
        edgeDiffCard("Connection changes (exact device edges)", (w.proposal_edges || {})[p.id], deviceNames),
        rawJsonDisclosure(p.plan),
        sshAccessCard("SSH logins after approval", (w.proposal_ssh_access || {})[p.id], deviceNames),
        error,
        el("div", {class: "dialog-actions"}, button("Cancel", "secondary", () => modal.close()), approve));
    }, { "data-focus-key": `proposal-approve:${p.id}` }) : null,
    w.writes ? button("Reject", "secondary", () => workflowAction("reject", {id:p.id}), { "data-focus-key": `proposal-reject:${p.id}` }) : null))));
  section.append(card("Applied plan", el("pre", {class:"code"}, JSON.stringify(w.plan, null, 2)), el("p", {}, "Only enrolled destination devices and concrete ports are supported. Subnet, exit-node and server-key provisioning remain separate administrator operations.")));
  section.append(sshAccessCard("SSH logins (applied plan)", w.ssh_access, deviceNames));
  section.append(card("Recent approval journal",
    el("div", { class: "card-header" },
      el("p", { class: "subtitle" }, "Latest 12 policy and membership decisions."),
      el("a", { href: "#audit?category=access", class: "audit-view-all" }, "View all in Audit logs")),
    ...(w.audit || []).slice(-12).reverse().map(a => el("p", {}, humanDate(a.at) + " · " + a.actor + " · " + a.action + " · revision " + a.revision))));
  return section;
}
function serviceRecipients(service) {
  return data.workflow?.service_access?.find(entry => entry.destination_id === service.destination_id && entry.port === service.port)?.user_ids || [];
}
function inheritedRules(service) {
  return (data.workflow.inherited_access || []).filter(({destinations,rule}) =>
    destinations.includes(service.destination_id) && (rule.ports.includes("*") || rule.ports.includes(service.port)));
}
function inheritanceDetails(service) {
  return inheritedRules(service).map(({rule,users}) => {
    const names = permissionUsers().filter(u => users.includes(u.id)).map(u => u.email);
    const tag = data.workflow.inventory_labels?.[rule.tag] || rule.tag;
    return el("p", {class:"secondary-text"}, `Inherited via ${rule.group || "inventory"} · ${tag || "inventory rule"} · ${rule.ports.join(", ")} — ${names.join(", ")}`);
  });
}
function serviceDevice(id) {
  const n = data.nodes.find(n => n.id === id);
  const owner = data.workflow?.devices.find(n => n.id === id)?.email;
  return n ? `${deviceName(n)}${owner ? " · " + owner : ""}` : `Unavailable device #${id}`;
}
function hasActiveServiceGrants(service) {
  const w = data.workflow;
  if (!w) return false;
  const destination = (w.devices || []).find(n => n.id === service.destination_id);
  const direct = serviceRecipients(service);
  if (destination?.approved && direct.length > 0) return true;
  if ((w.plan?.grants || []).some(g => (g.destination_ids || []).includes(service.destination_id) && (g.ports || []).includes(service.port))) return true;
  if ((w.plan?.device_grants || []).some(dg => dg.destination_id === service.destination_id && dg.port === service.port && (dg.device_ids || []).length > 0)) return true;
  return false;
}
function formatPeopleList(people) {
  if (!people.length) return "";
  if (people.length === 1) return personName(people[0]);
  if (people.length === 2) return `${personName(people[0])} and ${personName(people[1])}`;
  const rest = people.length - 2;
  return `${personName(people[0])}, ${personName(people[1])}, and ${rest} ${rest === 1 ? "other" : "others"}`;
}
function editService(existing) {
  const w = data.workflow;
  const name = el("input", {type:"text", maxlength:80, value: existing?.name || ""});
  const approvedDevices = (w.devices || []).filter(n => n.approved && n.eligible);
  const destination = el("select", {}, ...approvedDevices.map(n => el("option", {value:n.id}, n.name)));
  const protocol = el("select", {}, el("option", {value:"tcp"}, "TCP"), el("option", {value:"udp"}, "UDP"));
  const port = el("input", {type:"number", min:1, max:65535, value:existing?.port.split(":")[1] || "443"});
  const privileged = el("input", {type:"checkbox", id:"service-privileged"});
  privileged.checked = !!existing?.privileged;
  if (existing) {
    destination.value = existing.destination_id;
    protocol.value = existing.port.split(":")[0];
  } else if (approvedDevices.length) {
    destination.value = approvedDevices[0].id;
    protocol.value = "tcp";
  }
  const directRecipients = existing ? serviceRecipients(existing) : [];
  const directPeople = existing ? permissionUsers().filter(u => directRecipients.includes(u.id)) : [];
  const activeGrants = existing ? hasActiveServiceGrants(existing) : false;
  const error = el("div", {class:"modal-error", role:"alert"});
  error.hidden = true;
  const endpointChanged = () => Boolean(existing && (destination.value !== existing.destination_id || `${protocol.value}:${port.value}` !== existing.port));
  const save = button("Save service", "primary", async () => {
    const current = data.workflow || w;
    const servicePayload = {
      name: name.value,
      destination_id: destination.value,
      port: protocol.value + ":" + port.value,
      ...(privileged.checked ? { privileged: true } : {}),
    };
    if (!existing) {
      return workflowAction(
        "service-save",
        {revision:current.revision, inventory:current.inventory, service:servicePayload},
        {errorEl:error, submitBtn:save},
      );
    }
    const epoch = authEpoch;
    save.disabled = true;
    error.textContent = "";
    error.hidden = true;
    try {
      const result = await request("/api/workflow/service-update", {
        revision: current.revision,
        inventory: current.inventory,
        original_destination_id: existing.destination_id,
        original_port: existing.port,
        service: servicePayload,
        comment: `Update service: ${(name.value || existing.name).trim()} (${existing.port} -> ${servicePayload.port})`,
      });
      if (epoch !== authEpoch) return;
      if (!result?.proposal_id) {
        closeOverlaysForRefresh();
        await refresh();
        if (epoch === authEpoch) toast("Service updated");
        return;
      }
      await refresh();
      if (epoch !== authEpoch || !data) return;
      const reviewError = el("div", {class:"modal-error", role:"alert"});
      reviewError.hidden = true;
      const cancelProposal = button("Cancel proposal", "secondary", () => workflowAction("reject", {id:result.proposal_id}, {errorEl:reviewError, submitBtn:cancelProposal}));
      const applyChanges = button("Apply changes", "primary", () => workflowAction("approve", {id:result.proposal_id}, {errorEl:reviewError, submitBtn:applyChanges}));
      const reviewNames = Object.fromEntries(((data.workflow || w).devices || []).map(n => [n.id, n.name]));
      const oldEndpoint = `${serviceDevice(existing.destination_id)} · ${existing.port.toUpperCase().replace(":", " ")}`;
      const newEndpoint = `${serviceDevice(servicePayload.destination_id)} · ${servicePayload.port.toUpperCase().replace(":", " ")}`;
      showDialog("Review service migration",
        el("h3", {}, servicePayload.name.trim() || existing.name),
        el("p", {}, `${oldEndpoint} → ${newEndpoint}`),
        el("h4", {}, "Migrated recipients"),
        ...(directPeople.length
          ? directPeople.map(u => el("p", {}, `${personName(u)} · ${u.email}`))
          : [el("p", {}, "Existing service grants will move to the new endpoint.")]),
        edgeDiffCard("Exact device connection changes", { added_edges: result.added_edges || [], removed_edges: result.removed_edges || [] }, reviewNames),
        el("p", {}, "Approving updates the service catalog, migrates access rules, and applies the compiled Headscale policy atomically."),
        reviewError,
        el("div", {class:"dialog-actions"}, cancelProposal, applyChanges));
    } catch (e) {
      if (epoch !== authEpoch || e instanceof StaleRequest) return;
      error.textContent = e.message;
      error.hidden = false;
      await refresh();
      if (epoch === authEpoch) save.disabled = false;
    }
  });
  const updateSubmitLabel = () => {
    save.textContent = existing && activeGrants && endpointChanged() ? "Review migration" : "Save service";
  };
  destination.addEventListener("change", updateSubmitLabel);
  protocol.addEventListener("change", updateSubmitLabel);
  port.addEventListener("input", updateSubmitLabel);
  port.addEventListener("change", updateSubmitLabel);
  const migrationCallout = existing && activeGrants
    ? el("div", {class:"service-migration-callout"},
        el("p", {},
          el("strong", {}, directPeople.length
            ? `${directPeople.length} ${directPeople.length === 1 ? "person has" : "people have"} access. `
            : "Active grants exist. "),
          directPeople.length
            ? `Saving an endpoint change will migrate ${formatPeopleList(directPeople)} after approval.`
            : "Saving an endpoint change will create an approval proposal to migrate existing access."))
    : null;
  showDialog(existing ? "Edit service" : "Add service",
    el("p", {}, existing
      ? "Changing destination, protocol, or port creates an approval proposal to migrate active access."
      : "Choose an approved destination and one port. Saving a service does not grant access."),
    labeledField("service-name", "Name", name),
    labeledField("service-destination", "Destination", destination),
    el("div", {class:"service-form-row"},
      labeledField("service-protocol", "Protocol", protocol),
      labeledField("service-port", "Port", port)),
    el("label", {class:"checkbox-field"}, privileged, el("span", {}, "Privileged (device-only) — require explicit per-device grants and disallow user-wide access")),
    migrationCallout,
    error,
    el("div", {class:"dialog-actions"}, button("Cancel", "secondary", () => modal.close()), save));
}
function deleteService(service) {
  const w = data.workflow;
  const directRecipients = serviceRecipients(service);
  const directPeople = permissionUsers().filter(u => directRecipients.includes(u.id));
  const activeGrants = hasActiveServiceGrants(service);
  const error = el("div", {class:"modal-error", role:"alert"});
  error.hidden = true;
  const confirm = button(activeGrants ? "Review deletion" : "Delete service", "danger", async () => {
    const epoch = authEpoch;
    confirm.disabled = true;
    error.textContent = "";
    error.hidden = true;
    try {
      const current = data.workflow || w;
      const result = await request("/api/workflow/service-delete", {
        revision: current.revision,
        inventory: current.inventory,
        destination_id: service.destination_id,
        port: service.port,
        comment: `Delete service: ${service.name} (${service.port})`,
      });
      if (epoch !== authEpoch) return;
      if (!result?.proposal_id) {
        closeOverlaysForRefresh();
        await refresh();
        if (epoch === authEpoch) toast("Service deleted");
        return;
      }
      await refresh();
      if (epoch !== authEpoch || !data) return;
      const reviewError = el("div", {class:"modal-error", role:"alert"});
      reviewError.hidden = true;
      const cancelProposal = button("Cancel proposal", "secondary", () => workflowAction("reject", {id:result.proposal_id}, {errorEl:reviewError, submitBtn:cancelProposal}));
      const applyChanges = button("Apply changes", "danger", () => workflowAction("approve", {id:result.proposal_id}, {errorEl:reviewError, submitBtn:applyChanges}));
      const reviewNames = Object.fromEntries(((data.workflow || w).devices || []).map(n => [n.id, n.name]));
      showDialog("Review service deletion",
        el("h3", {}, service.name),
        el("p", {}, `${serviceDevice(service.destination_id)} · ${service.port.toUpperCase().replace(":", " ")}`),
        el("h4", {}, "Users losing access"),
        ...(directPeople.length
          ? directPeople.map(u => el("p", {}, `${personName(u)} · ${u.email}`))
          : [el("p", {}, "Existing service grants will be revoked.")]),
        edgeDiffCard("Exact device connection changes", { added_edges: result.added_edges || [], removed_edges: result.removed_edges || [] }, reviewNames),
        el("p", {}, "Approving removes the service from the catalog and revokes its grants in Headscale policy atomically."),
        reviewError,
        el("div", {class:"dialog-actions"}, cancelProposal, applyChanges));
    } catch (e) {
      if (epoch !== authEpoch || e instanceof StaleRequest) return;
      error.textContent = e.message;
      error.hidden = false;
      await refresh();
      if (epoch === authEpoch) confirm.disabled = false;
    }
  });
  showDialog(`Delete ${service.name}?`,
    el("p", {}, `${serviceDevice(service.destination_id)} · ${service.port.toUpperCase().replace(":", " ")}`),
    ...(activeGrants
      ? [
          el("p", {}, "Deleting this service creates an approval proposal to revoke active access and remove it from the catalog."),
          directPeople.length ? el("h4", {}, "Users losing access") : null,
          ...directPeople.map(u => el("p", {}, `${personName(u)} · ${u.email}`)),
        ]
      : [el("p", {}, "This service has no active access grants. Deleting it removes it from the catalog immediately without changing network policy.")]),
    error,
    el("div", {class:"dialog-actions"}, button("Cancel", "secondary", () => modal.close()), confirm));
}
function manageService(service) {
  const w = data.workflow, before = serviceRecipients(service), selected = new Set(before);
  const candidates = permissionUsers().filter(u => u.status !== "revoked" || before.includes(u.id));
  const list = el("div", {class:"approval-picker service-picker"});
  const count = el("p", {class:"selection-count", role:"status"});
  const error = el("p", {class:"login-error", role:"alert"});
  const updateCount = () => { count.textContent = `${selected.size} ${selected.size === 1 ? "person" : "people"} selected`; };
  const rows = candidates.map(u => {
    const input = el("input", {type:"checkbox", value:u.id, "aria-label":"Access for " + u.email, onchange:() => {input.checked ? selected.add(u.id) : selected.delete(u.id); updateCount();}});
    input.checked = selected.has(u.id);
    const row = el("label", {}, input, el("span", {}, el("strong", {}, personName(u)), el("small", {}, u.email),
      el("small", {}, `${(u.device_ids || []).length} enrolled ${(u.device_ids || []).length === 1 ? "device" : "devices"}`)));
    list.append(row); return {row, text:(personName(u)+" "+u.email).toLowerCase()};
  });
  const noMatches = el("p", {class:"secondary-text"}, "No matching users.");
  noMatches.hidden = true;
  const searchStatus = liveStatus({ srOnly: true });
  const search = el("input", {type:"search", placeholder:"Search by name or email…", "aria-label":"Find service recipients", oninput:() => {
    const query = search.value.toLowerCase();
    let visible = 0;
    rows.forEach(r => {
      const match = r.text.includes(query);
      r.row.hidden = !match;
      if (match) visible++;
    });
    noMatches.hidden = visible > 0;
    if (!visible) {
      searchStatus.announce("No matching users.", { debounce: true });
    } else if (visible < rows.length) {
      searchStatus.announce(`${visible} of ${rows.length} users shown.`, { debounce: true });
    } else {
      searchStatus.announce(`${visible} ${visible === 1 ? "user" : "users"} shown.`, { debounce: true });
    }
  }});
  const review = button("Review changes", "primary", async () => {
    const epoch = authEpoch, desired = [...selected];
    const added = desired.filter(id => !before.includes(id)), removed = before.filter(id => !selected.has(id));
    if (!added.length && !removed.length) {error.textContent = "Select a change to review."; return;}
    review.disabled = true; error.textContent = "";
    const label = id => { const u = candidates.find(u => u.id === id); return u ? `${personName(u)} · ${u.email}` : "Unavailable user"; };
    try {
      const current = data.workflow || w;
      const result = await request("/api/workflow/service-propose", {destination_id:service.destination_id, port:service.port, user_ids:desired, revision:current.revision, inventory:current.inventory, comment:`Service access: ${service.name} (${service.port})`});
      if (epoch !== authEpoch) return;
      await refresh();
      if (epoch !== authEpoch || !data) return;
      const reviewError = el("div", {class:"modal-error", role:"alert"});
      reviewError.hidden = true;
      const cancelProposal = button("Cancel proposal", "secondary", () => workflowAction("reject", {id:result.proposal_id}, {errorEl:reviewError, submitBtn:cancelProposal}));
      const applyAccess = button("Apply access", "primary", () => workflowAction("approve", {id:result.proposal_id}, {errorEl:reviewError, submitBtn:applyAccess}));
      const reviewNames = Object.fromEntries(((data.workflow || w).devices || []).map(n => [n.id, n.name]));
      showDialog("Review service access", el("h3", {}, service.name), el("p", {}, serviceDevice(service.destination_id)+" · "+service.port),
        el("h4", {}, "Grant access"), ...added.map(id => el("p", {}, label(id))), !added.length ? el("p", {}, "No additions") : null,
        el("h4", {}, "Remove direct access"), ...removed.map(id => el("p", {}, label(id))), !removed.length ? el("p", {}, "No removals") : null,
        edgeDiffCard("Exact device connection changes", { added_edges: result.added_edges || [], removed_edges: result.removed_edges || [] }, reviewNames),
        ...inheritanceDetails(service), el("p", {}, "Changes apply to these users’ approved personal devices after confirmation."),
        reviewError,
        el("div", {class:"dialog-actions"}, cancelProposal, applyAccess));
    } catch(e) {if(epoch === authEpoch && !(e instanceof StaleRequest)) {error.textContent=e.message; review.disabled=false;}}
  });
  updateCount();
  review.disabled = !candidates.length;
  showDialog("Access to "+service.name, el("p", {}, serviceDevice(service.destination_id)+" · "+service.port),
    el("p", {}, "Select people for direct access. Group access is managed by the inventory rules."), ...inheritanceDetails(service), search, searchStatus.element, count, list, noMatches,
    !candidates.length ? el("p", {}, "Approve a company member before assigning service access.") : null, error,
    el("div", {class:"dialog-actions"}, button("Cancel", "secondary", () => modal.close()), review));
}
function services() {
  const w = data.workflow;
  const section = el("section", {}, heading("Services", "Choose who can reach each service on your network.", w?.writes && !w.blocked ? button("Add service", "primary", () => editService(), { "data-focus-key": "services-add" }) : null));
  if (!w) {section.append(el("div", {class:"empty"}, "Service access management is not configured.")); return section;}
  const catalog = w.services || [];
  if (w.blocked) section.append(el("p", {class:"notice"}, "Access changes are paused. Resolve the issue in Access controls before changing permissions."));
  if (!catalog.length) section.append(el("div", {class:"empty"}, el("h2", {}, "No services yet"), el("p", {}, "Add an approved destination and a port, then choose who can access it.")));
  const grid = el("div", {class:"services-grid"});
  for (const service of catalog) {
    const recipients = [...new Set([...serviceRecipients(service), ...inheritedRules(service).flatMap(row => row.users)])], destination = w.devices.find(n => n.id === service.destination_id);
    const people = permissionUsers().filter(u => recipients.includes(u.id));
    grid.append(card(service.name, el("p", {class:"service-endpoint"}, serviceDevice(service.destination_id)),
      el("div", {class:"badges"},
        el("span", {class:"badge blue"}, service.port.toUpperCase().replace(":", " ")),
        service.privileged ? el("span", {class:"badge amber"}, "Privileged (device-only)") : null),
      el("h3", {}, service.privileged ? "Device-pinned access only" : (w.inherited_unverified ? "Effective group access could not be verified" : `${recipients.length} ${recipients.length === 1 ? "person has" : "people have"} access`)),
      !service.privileged ? el("div", {class:"service-people"}, ...people.map(u => el("div", {class:"service-person"}, personButton(u, `service-person:${service.destination_id}:${service.port}:${u.id || u.email || personName(u)}`), el("small", {}, u.email)))) : null,
      ...inheritanceDetails(service), !service.privileged && !recipients.length && !w.inherited_unverified ? el("p", {class:"secondary-text"}, "No user permissions assigned.") : null,
      service.privileged ? el("p", {class:"secondary-text"}, "User-wide grants are disabled for privileged services. Assign explicit per-device grants in Access approvals.") : null,
      w.writes && !w.blocked && destination?.eligible && destination.approved
        ? el("div", {class:"service-card-actions"},
            el("div", {class:"service-card-secondary-actions"},
              button("Edit", "secondary", () => editService(service), { "data-focus-key": `service-rename:${service.destination_id}:${service.port}` }),
              button("Delete", "secondary", () => deleteService(service), { "data-focus-key": `service-delete:${service.destination_id}:${service.port}` })),
            !service.privileged ? button("Manage access", "primary", () => manageService(service), { "data-focus-key": `service-manage:${service.destination_id}:${service.port}` }) : null)
        : el("div", {},
            el("p", {class:"secondary-text"}, !destination?.approved ? "Destination is not currently approved." : "Access changes are unavailable."),
            w.writes && !w.blocked
              ? el("div", {class:"service-card-actions"},
                  button("Delete", "danger-outline", () => deleteService(service), { "data-focus-key": `service-delete:${service.destination_id}:${service.port}` }))
              : null)));
  }
  section.append(grid); return section;
}

function operationalAlerts() {
  const checks = data.operations?.checks || [];
  const issues = checks.filter(c => c.status !== "pass");
  const pending = data.workflow?.proposals?.filter(p => p.status === "pending").length || 0;
  const company = data.workflow?.requests?.filter(r => r.status === "pending").length || 0;
  const devices = data.workflow?.devices?.filter(n => !n.approved && n.eligible).length || 0;
  const blocked = data.workflow?.blocked;
  const degraded = !blocked && (data.workflow?.degraded || data.workflow?.writes_paused);
  const quarantined = Object.keys(data.workflow?.quarantined || {}).length;
  if (!issues.length && !pending && !devices && !blocked && !degraded && !quarantined && !company) return null;
  const notices = el("div", {class: "notices", "aria-label": "Administrator notifications"});
  const notice = (title, message, href, label, severe = false) => el("div", {class: "notice" + (severe ? " notice-danger" : ""), role: severe ? "alert" : "status"},
    el("div", {}, el("strong", {}, title), el("p", {}, message)), el("a", {href, class: "notice-link"}, label));
  if (blocked) notices.append(notice("Access approvals paused",
    data.workflow.denial_verified ? "Deny-all verified. Review access before approving devices." : "denial unverified; existing connectivity may remain",
    "#access", "Review access", !data.workflow.denial_verified));
  if (degraded) notices.append(notice("Access writes paused",
    "Writes are paused due to a transient controller error while live access remains intact." + (data.workflow.degraded ? " " + data.workflow.degraded : ""),
    "#access", "Review status"));
  if (quarantined) notices.append(notice("Quarantined devices",
    `${quarantined} ${quarantined === 1 ? "device is" : "devices are"} temporarily excluded from live grants; healthy devices remain unaffected.`,
    "#access", "View devices"));
  if (issues.length) notices.append(notice("System needs attention", `${issues.length} ${issues.length === 1 ? "check needs" : "checks need"} review.`, "#settings", "View health", issues.some(c => c.status === "fail")));
  if (pending || devices) notices.append(notice("Awaiting approval", `${pending} pending access proposals · ${devices} devices awaiting approval`, "#access", "Review approvals"));
  if (company) notices.append(notice("Company access requested", `${company} ${company === 1 ? "person is" : "people are"} awaiting your review.`, "#access", "Review requests"));
  return notices;
}
function healthStatus() {
  const checks = data.operations?.checks || [];
  const passed = checks.filter(c => c.status === "pass").length;
  const checksHealthy = checks.length > 0 && passed === checks.length;
  const degraded = Boolean(data.workflow?.degraded || data.workflow?.writes_paused);
  return {checks, passed, checksHealthy, degraded, healthy: checksHealthy && !data.workflow?.blocked && !degraded};
}
function systemHealth() {
  const {checks, passed, checksHealthy} = healthStatus();
  const issueChecks = checks.filter(c => c.status !== "pass");
  const names = {controller_https: "Controller HTTPS", controller_certificate: "Controller certificate", off_host_backup: "Encrypted backup", admin_https: "Console HTTPS", admin_certificate: "Console certificate", operations: "Operational checks", "nginx.service": "Web proxy", "prometheus-node-exporter.service": "Monitoring exporter", "tailgate-admin-certificate.service": "Console certificate renewal", "tailgate-admin-certificate.timer": "Console renewal schedule", "tailgate-admin-key-rotation.service": "API credential rotation", "tailgate-admin-key-rotation.timer": "Credential rotation schedule", "tailgate-admin.service": "Administration service", "tailgate-backup.service": "Encrypted backup job", "tailgate-backup.timer": "Backup schedule", "tailgate-certificate.service": "Controller certificate renewal", "tailgate-certificate.timer": "Controller renewal schedule", "tailgate-health.timer": "Health-check schedule", "tailgate.service": "Controller service", "tailscaled.service": "Management connection"};
  const checkRow = c => el("div", {class: "health-check"},
    el("div", {}, el("strong", {}, names[c.name] || c.name), el("p", {}, c.message)),
    el("span", {class: "pill" + (c.status === "pass" ? "" : " muted")}, {pass: "Passed", warning: "Warning", fail: "Failed", disabled: "Disabled"}[c.status] || "Unknown"));
  const panel = card("System health",
    el("div", {class: "health-overview"}, el("span", {class: "pill" + (checksHealthy ? "" : " muted")}, checksHealthy ? "Operational checks passed" : checks.length ? "Needs attention" : "Status unavailable"),
      el("span", {}, checks.length ? `${passed} of ${checks.length} checks passed` : "No current health checks are available.")),
    data.operations?.generated_at ? el("p", {class: "health-updated"}, "Checked " + humanDate(data.operations.generated_at)) : null,
    ...issueChecks.map(checkRow));
  panel.className = "card full";
  if (checks.length) panel.append(el("details", {class: "health-details"},
    el("summary", {}, `View all ${checks.length} checks`), el("div", {class: "health-checks"}, ...checks.map(checkRow))));
  panel.append(el("p", {class: "health-note"}, "Visible to all administrators. Email alerts are not enabled."));
  return panel;
}
function dns() {
  const s = data.settings;
  const globals = s.globalNameservers || [],
    search = s.searchDomains || [],
    splits = Object.entries(s.splitNameservers || {});
  const effectiveSearch = [...new Set([...(s.magicDNS && s.deviceDomain ? [s.deviceDomain] : []), ...search])];
  const magic = card(
    "MagicDNS",
    el(
      "div",
      { class: "card-header" },
      el("p", {}, "Private device names are resolved by the Tailscale client on each enrolled device."),
      el(
        "span",
        { class: "pill" + (s.magicDNS ? "" : " muted") },
        s.magicDNS ? "Enabled" : "Disabled",
      ),
    ),
    el(
      "dl",
      { class: "definition" },
      el("dt", {}, "Network suffix"),
      el("dd", { class: "mono" }, s.deviceDomain || "Not available"),
    ),
    el(
      "div",
      { class: "rule-line" },
      s.magicDNS && s.deviceDomain ? "machine → machine." + s.deviceDomain : "MagicDNS short names are not enabled.",
    ),
    el("p", {class: "table-note"}, "Devices must enable Use Tailscale DNS settings to use these names automatically."),
  );
  const upstream = card(
    "Internet DNS",
    el("p", {}, "Default resolvers for names outside your private DNS zones. MagicDNS handles private device names separately."),
    el(
      "dl",
      { class: "definition" },
      el("dt", {}, "Default resolvers"),
      el(
        "dd",
        {},
        globals.length ? globals.join(", ") : "Use device’s existing DNS for internet names",
      ),
      el("dt", {}, "Replace device DNS"),
      el("dd", {}, s.overrideDNS ? "Enabled" : "Disabled"),
      el("dt", {}, "Search domains"),
      el("dd", {}, effectiveSearch.join(", ") || "None configured"),
      s.magicDNS && s.deviceDomain ? el("dt", {}, "Automatic suffix") : null,
      s.magicDNS && s.deviceDomain ? el("dd", {}, s.deviceDomain + " (MagicDNS)") : null,
    ),
  );
  const split = card(
    "Split DNS",
    splits.length
      ? el(
          "dl",
          { class: "definition" },
          splits.flatMap(([zone, resolvers]) => [
            el("dt", {}, zone),
            el("dd", {}, resolvers.join(", ")),
          ]),
        )
      : el("p", {}, "No split DNS zones configured."),
  );
  const records = card(
    "Application names",
    el("p", {}, "Private A and AAAA records for your services."),
  );
  records.classList.add("full");
  if (s.records?.length) {
    const table = dataTable(
      ["Name", "Type", "Address"],
      s.records.map((r) =>
        el(
          "tr",
          {},
          el("td", { class: "mono" }, r.name),
          el("td", {}, r.type),
          el("td", { class: "mono" }, r.value),
        ),
      ),
    );
    records.append(el("div", { class: "table-scroll" }, table));
  } else
    records.append(
      el("p", { class: "secondary-text" }, "No additional service records."),
    );
  return el(
    "section",
    {},
    preview(),
    heading("DNS", "Private names that work on enrolled devices."),
    !data.configAvailable
      ? el("div", { class: "error" }, "DNS configuration is unavailable.")
      : null,
    el(
      "div",
      { class: "cards" },
      magic,
      upstream,
      split,
      card(
        "Configuration",
        el("p", {}, "DNS settings are managed by deployment configuration."),
        el("span", { class: "pill muted" }, "Read-only"),
      ),
      records,
    ),
  );
}
function isPreAuthKeyExpired(k) {
  if (!k?.expiration || k.expiration.startsWith("0001-")) return false;
  const d = new Date(k.expiration);
  return !Number.isNaN(d.valueOf()) && d <= new Date();
}
function isPreAuthKeyActive(k) {
  if (isPreAuthKeyExpired(k)) return false;
  if (!k?.reusable && k?.used) return false;
  return true;
}
function formatKeyExpiry(value) {
  if (!value || value.startsWith("0001-")) return "Not reported";
  const d = new Date(value);
  if (Number.isNaN(d.valueOf())) return "Not reported";
  const diffMs = d.valueOf() - Date.now();
  if (diffMs <= 0) {
    const agoMins = Math.floor(-diffMs / 60000);
    if (agoMins < 60) return "Expired";
    if (agoMins < 1440) return `Expired ${Math.floor(agoMins / 60)}h ago`;
    return `Expired ${Math.floor(agoMins / 1440)}d ago`;
  }
  const mins = Math.max(1, Math.round(diffMs / 60000));
  if (mins < 60) return `In ${mins} min`;
  const hours = Math.round(mins / 60);
  if (hours === 1) return "In 1 hour";
  if (hours < 48) return `In ${hours} hours`;
  const days = Math.round(hours / 24);
  return days === 1 ? "In 1 day" : `In ${days} days`;
}
function preAuthKeyType(k) {
  const base = k?.reusable ? "Reusable" : "One-time";
  return k?.ephemeral ? `${base} · Ephemeral` : base;
}
function updatePreAuthKeysMount() {
  const mount = document.querySelector("#pre-auth-keys-body");
  if (!mount) return;
  mount.replaceChildren(renderPreAuthKeysBody());
}
async function loadPreAuthKeys({ force = false } = {}) {
  if (!data) return;
  if (!force && preAuthKeysState.loading) return;
  const epoch = authEpoch;
  const seq = ++preAuthKeysReqSeq;
  const hadLoaded = preAuthKeysState.loaded;
  const hadError = Boolean(preAuthKeysState.error);
  preAuthKeysState = { ...preAuthKeysState, loading: true, error: "" };
  if (!hadLoaded || hadError) {
    updatePreAuthKeysMount();
  }
  try {
    const result = await request("/api/preauth-keys");
    if (epoch !== authEpoch || seq !== preAuthKeysReqSeq) return;
    preAuthKeysState = {
      keys: Array.isArray(result?.preAuthKeys) ? result.preAuthKeys : [],
      loading: false,
      error: "",
      loaded: true,
    };
    updatePreAuthKeysMount();
  } catch (e) {
    if (epoch !== authEpoch || seq !== preAuthKeysReqSeq || e instanceof StaleRequest || e?.name === "AbortError") {
      return;
    }
    preAuthKeysState = {
      ...preAuthKeysState,
      loading: false,
      error: e?.message || "Pre-auth keys are unavailable",
      loaded: false,
    };
    updatePreAuthKeysMount();
  }
}
function showGeneratedKeySecret(rawKey, keyMeta) {
  let secretKey = String(rawKey || "");
  const controlURL = String(data?.settings?.controlURL || "").trim();
  const hasControlURL = Boolean(controlURL);
  const displayText = hasControlURL
    ? `sudo tailscale up --login-server=${controlURL} --auth-key=${secretKey}`
    : secretKey;
  const commandCode = el("code", { class: "preauth-secret-code" }, displayText);
  const copyCommandBtn = hasControlURL
    ? button("Copy command", "primary", () => {
        if (!secretKey) return;
        void TailgateOnboarding.copyText(commandCode.textContent, {
          targetElement: commandCode,
          onStatus: toast,
          label: "Command",
        });
      })
    : null;
  const copyKeyBtn = button("Copy key", hasControlURL ? "secondary" : "primary", () => {
    if (!secretKey) return;
    void TailgateOnboarding.copyText(secretKey, {
      targetElement: hasControlURL ? null : commandCode,
      onStatus: toast,
      label: "Pre-auth key",
    });
  });
  const doneBtn = button("Done", "secondary", () => modal.close());
  let secretCleared = false;
  const clearSecret = () => {
    if (secretCleared) return;
    secretCleared = true;
    secretKey = "";
    commandCode.textContent = "";
    if (typeof modal.removeEventListener === "function") {
      modal.removeEventListener("close", clearSecret);
    }
    modal.replaceChildren();
  };
  showDialog(
    "Pre-auth key generated",
    el(
      "p",
      { class: "preauth-secret-warning" },
      "Copy this key now. Raw secrets are shown only once and cannot be retrieved after you close this dialog.",
    ),
    !hasControlURL
      ? el(
          "p",
          { class: "preauth-footer-note", role: "alert" },
          "Control server URL is unavailable in the current configuration. Copy the raw key below and pass your server URL to --login-server.",
        )
      : null,
    keyMeta?.aclTags?.length
      ? el(
          "p",
          { class: "secondary-text" },
          `Scope: ${keyMeta.aclTags.join(", ")} · ${preAuthKeyType(keyMeta)} · ${formatKeyExpiry(keyMeta.expiration)}`,
        )
      : null,
    el(
      "div",
      { class: "preauth-secret-box" },
      commandCode,
      el("div", { class: "preauth-secret-actions" }, copyKeyBtn, copyCommandBtn),
    ),
    data?.workflow
      ? el(
          "p",
          { class: "preauth-footer-note workflow-active" },
          "Approval workflow is active: pre-tagged servers also require a workload pin before they can be reviewed and granted access.",
        )
      : null,
    el("div", { class: "dialog-actions" }, doneBtn),
  );
  modal.addEventListener("close", clearSecret);
}
function openGenerateKeyDialog(returnFocusTarget) {
  const tagInput = el("input", {
    type: "text",
    placeholder: "tag:build",
    autocomplete: "off",
    spellcheck: "false",
    autocapitalize: "none",
  });
  const expirySelect = el(
    "select",
    {},
    el("option", { value: "1" }, "1 hour"),
    el("option", { value: "12" }, "12 hours"),
    el("option", { value: "24" }, "24 hours"),
    el("option", { value: "168" }, "7 days"),
    el("option", { value: "720", selected: "" }, "30 days"),
    el("option", { value: "2160" }, "90 days"),
  );
  expirySelect.value = "720";
  const reusableInput = el("input", { type: "checkbox", id: "preauth-reusable" });
  const ephemeralInput = el("input", { type: "checkbox", id: "preauth-ephemeral" });
  const error = el("p", { class: "error", role: "alert", hidden: "" });
  const cancel = button("Cancel", "secondary", () => modal.close());
  const submit = button("Generate key", "primary", async () => {
    const tag = tagInput.value.trim();
    if (!tag) {
      error.textContent = "Enter a tag (for example, tag:build)";
      error.hidden = false;
      tagInput.focus();
      return;
    }
    const hours = Number(expirySelect.value || "720");
    if (!Number.isFinite(hours) || hours < 1 || hours > 2160) {
      error.textContent = "Choose an expiration between 1 hour and 90 days";
      error.hidden = false;
      return;
    }
    const epoch = authEpoch;
    submit.disabled = true;
    error.hidden = true;
    try {
      const expiration = new Date(Date.now() + hours * 3600 * 1000).toISOString();
      const result = await request("/api/preauth-keys", {
        aclTags: [tag],
        reusable: Boolean(reusableInput.checked),
        ephemeral: Boolean(ephemeralInput.checked),
        expiration,
      });
      if (epoch !== authEpoch) return;
      showGeneratedKeySecret(result.key, result.preAuthKey);
      void loadPreAuthKeys({ force: true });
    } catch (e) {
      if (epoch === authEpoch && !(e instanceof StaleRequest)) {
        error.textContent = e.message;
        error.hidden = false;
      }
    } finally {
      submit.disabled = false;
    }
  });
  showDialog(
    "Generate pre-auth key",
    el(
      "p",
      {},
      "Create a scoped enrollment key for unattended Linux servers. The raw secret is shown only once.",
    ),
    labeledField(
      "preauth-tag",
      "Tag",
      tagInput,
      "Lowercase tag:name format (for example, tag:build). Reserved tag:tailgate-* tags are not allowed.",
    ),
    labeledField(
      "preauth-expiry",
      "Expiration",
      expirySelect,
      "Finite lifetime between 1 hour and 90 days.",
    ),
    el(
      "label",
      { class: "checkbox-field", for: "preauth-reusable" },
      reusableInput,
      el("span", {}, "Reusable — allow multiple servers to enroll before this key expires"),
    ),
    el(
      "label",
      { class: "checkbox-field", for: "preauth-ephemeral" },
      ephemeralInput,
      el("span", {}, "Ephemeral — automatically remove servers when they go offline"),
    ),
    error,
    el("div", { class: "dialog-actions" }, cancel, submit),
    { returnFocusTarget },
  );
  tagInput.focus();
}
function openRevokeKeyDialog(keyMeta, returnFocusTarget) {
  const error = el("p", { class: "error", role: "alert", hidden: "" });
  const cancel = button("Cancel", "secondary", () => modal.close());
  const confirm = button("Revoke key", "danger", async () => {
    const epoch = authEpoch;
    confirm.disabled = true;
    error.hidden = true;
    try {
      await request(`/api/preauth-keys/${encodeURIComponent(keyMeta.id)}/expire`, {
        confirm: true,
      });
      if (epoch !== authEpoch) return;
      modal.close();
      await loadPreAuthKeys({ force: true });
      if (epoch !== authEpoch) return;
      toast("Pre-auth key revoked");
    } catch (e) {
      if (epoch === authEpoch && !(e instanceof StaleRequest)) {
        error.textContent = e.message;
        error.hidden = false;
      }
    } finally {
      confirm.disabled = false;
    }
  });
  showDialog(
    "Revoke pre-auth key",
    el(
      "p",
      {},
      `Revoke ${keyMeta.prefix}? Servers that have not enrolled yet will no longer be able to use this key. Already-enrolled servers remain connected.`,
    ),
    error,
    el("div", { class: "dialog-actions" }, cancel, confirm),
    { returnFocusTarget },
  );
  cancel.focus();
}
function renderPreAuthKeysBody() {
  if (preAuthKeysState.loading && !preAuthKeysState.loaded) {
    return el("p", { class: "preauth-empty" }, "Loading pre-auth keys…");
  }
  if (preAuthKeysState.error) {
    return el(
      "div",
      {},
      el("p", { class: "error", role: "alert" }, preAuthKeysState.error),
      button("Try again", "secondary", () => void loadPreAuthKeys({ force: true })),
    );
  }
  const keys = preAuthKeysState.keys || [];
  if (!keys.length) {
    return el("p", { class: "preauth-empty" }, "No pre-auth keys have been created yet.");
  }
  const rows = keys.map((k) => {
    const active = isPreAuthKeyActive(k);
    const expiredKey = isPreAuthKeyExpired(k);
    const statusLabel = expiredKey ? "Expired" : !k.reusable && k.used ? "Used" : "Active";
    const statusPill = el("span", { class: active ? "pill" : "pill muted" }, statusLabel);
    const tags = (k.aclTags || []).length
      ? el(
          "div",
          { class: "preauth-tags" },
          ...(k.aclTags || []).map((t) => el("span", { class: "badge mono" }, t)),
        )
      : el("span", { class: "preauth-revoked-label" }, "Untagged");
    let actionCell;
    if (active && data.keyWrites) {
      const revokeBtn = button(
        "Revoke",
        "secondary preauth-revoke-btn",
        () => openRevokeKeyDialog(k, revokeBtn),
        { "data-key-id": k.id },
      );
      actionCell = revokeBtn;
    } else if (!active) {
      actionCell = el("span", { class: "preauth-revoked-label" }, expiredKey ? "Revoked" : "Used");
    } else {
      actionCell = el("span", { class: "preauth-revoked-label" }, "Read-only");
    }
    return el(
      "tr",
      { "data-key-id": k.id },
      el("td", { class: "mono" }, k.prefix || "key…"),
      el("td", {}, tags),
      el("td", {}, preAuthKeyType(k)),
      el("td", {}, formatKeyExpiry(k.expiration)),
      el("td", {}, statusPill),
      el("td", { class: "preauth-actions-col" }, actionCell),
    );
  });
  return el(
    "div",
    { class: "preauth-table-scroll" },
    dataTable(
      [
        "Key prefix",
        "Tags",
        "Type",
        "Expires",
        "Status",
        { label: "Actions", class: "preauth-actions-col" },
      ],
      rows,
      { id: "pre-auth-keys-table", class: "preauth-table" },
    ),
  );
}
function preAuthKeysCard() {
  const generateBtn = data.keyWrites
    ? button(
        "Generate key",
        "primary",
        () => openGenerateKeyDialog(generateBtn),
        { "data-focus-key": "preauth-generate-key" },
      )
    : el("span", { class: "pill muted" }, "Read-only");
  const workflowNote = data.workflow
    ? el(
        "p",
        { class: "preauth-footer-note workflow-active" },
        "Approval workflow is active: pre-tagged servers also require a workload pin before they can be reviewed and granted access.",
      )
    : el(
        "p",
        { class: "preauth-footer-note" },
        "Pre-tagged servers also require a workload pin when the approval workflow is enabled.",
      );
  return el(
    "article",
    { class: "card full", id: "pre-auth-keys-card" },
    el(
      "div",
      { class: "preauth-card-header" },
      el(
        "div",
        {},
        el("h2", {}, "Pre-auth keys"),
        el(
          "p",
          { class: "preauth-subtitle" },
          "Issue scoped enrollment keys for unattended Linux servers. Raw secrets are shown only once at creation.",
        ),
      ),
      generateBtn,
    ),
    el("div", { id: "pre-auth-keys-body" }, renderPreAuthKeysBody()),
    workflowNote,
  );
}
function settings() {
  const s = data.settings;
  void loadPreAuthKeys({ force: true });
  return el(
    "section",
    {},
    preview(),
    heading(
      "Settings",
      "Your network’s control service and administration settings.",
    ),
    el(
      "div",
      { class: "cards" },
      card(
        "Network",
        el(
          "dl",
          { class: "definition" },
          el("dt", {}, "Control server"),
          el("dd", { class: "mono" }, s.controlURL || "Not available"),
          el("dt", {}, "Device domain"),
          el("dd", { class: "mono" }, s.deviceDomain || "Not available"),
          el("dt", {}, "Relay map"),
          el(
            "dd",
            {},
            s.ownRelaysOnly ? "Company-operated relays only" : "Not verified",
          ),
        ),
      ),
      card(
        "Administration",
        el(
          "dl",
          { class: "definition" },
          el("dt", {}, "Session"),
          el(
            "dd",
            {},
            data.demo ? "Local preview" : "Private administrator session",
          ),
          el("dt", {}, "Device changes"),
          el("dd", {}, data.writes ? "Enabled" : "Read-only"),
          el("dt", {}, "Pre-auth keys"),
          el("dd", {}, data.keyWrites ? "Enabled" : "Read-only"),
          el("dt", {}, "Access controls"),
          el("dd", {}, data.workflow ? "Reviewed approvals" : "Read-only policy"),
          el("dt", {}, "DNS settings"),
          el("dd", {}, "Read-only"),
        ),
        el(
          "div",
          { class: "rule-line" },
          data.demo
            ? "This preview has no connection to a live network."
            : "Only authorized administrators should use this console.",
        ),
      ),
      preAuthKeysCard(),
      systemHealth(),
    ),
  );
}
const BRIDGE_EMAIL_LOCAL_RE = /^[a-z0-9._+-]{1,64}$/;
const BRIDGE_EMAIL_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function validateBridgeEmail(raw) {
  const trimmed = String(raw || "").trim();
  const normalized = trimmed.toLowerCase();
  if (!normalized) {
    return { ok: false, email: "", error: "Enter an email address." };
  }
  const parts = normalized.split("@");
  if (
    normalized.length > 254 ||
    parts.length !== 2 ||
    !BRIDGE_EMAIL_LOCAL_RE.test(parts[0]) ||
    !parts[1].includes(".")
  ) {
    return {
      ok: false,
      email: trimmed,
      error: `Invalid email "${trimmed}": use a lowercase account email without groups or wildcards.`,
    };
  }
  for (const label of parts[1].split(".")) {
    if (!BRIDGE_EMAIL_LABEL_RE.test(label)) {
      return {
        ok: false,
        email: trimmed,
        error: `Invalid domain in "${trimmed}".`,
      };
    }
  }
  return { ok: true, email: normalized, normalizedCase: normalized !== trimmed };
}

function bridgeDirectoryUsers() {
  const byEmail = new Map();
  const statusLabels = { approved: "Approved", revoked: "Revoked", legacy: "Legacy" };
  const add = (u, fromWorkflow) => {
    const email = String(u?.email || "").trim().toLowerCase();
    if (!email || !validateBridgeEmail(email).ok) return;
    const existing = byEmail.get(email);
    const displayName = u?.displayName || personName(u);
    const name = displayName && displayName.toLowerCase() !== email ? displayName : existing?.name || "";
    let statusLabel = existing?.statusLabel || "";
    if (fromWorkflow && data?.workflow) {
      const st = userAdmissionStatus(u);
      statusLabel = statusLabels[st] || "";
    }
    byEmail.set(email, { email, name, statusLabel });
  };
  for (const u of data?.workflow?.users || []) add(u, true);
  for (const u of data?.users || []) add(u, false);
  return [...byEmail.values()].sort((a, b) =>
    (a.name || a.email).localeCompare(b.name || b.email),
  );
}

function formatHeartbeatAge(iso) {
  if (!iso) return "";
  const ts = new Date(iso).valueOf();
  if (Number.isNaN(ts)) return "";
  const secs = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (secs < 60) return `${Math.max(1, secs)}s ago`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function bridgeTelemetryStatusMeta(status) {
  switch (status) {
    case "connected":
      return { label: "Connected · Synced", tone: "connected" };
    case "syncing":
      return { label: "Syncing", tone: "syncing" };
    case "polling":
      return { label: "Polling", tone: "polling" };
    case "client_not_ready":
      return { label: "Client not ready", tone: "warning" };
    case "offline":
      return { label: "Offline", tone: "offline" };
    default:
      return { label: "Never seen", tone: "muted" };
  }
}

function buildBridgeReconciliationStrip(id, telemetry, savedRevision) {
  const t = telemetry || { status: "never_seen" };
  const meta = bridgeTelemetryStatusMeta(t.status);
  const segments = [
    el(
      "span",
      { class: `bridge-strip-status ${meta.tone}` },
      el("span", { class: "bridge-strip-dot", "aria-hidden": "true" }),
      meta.label,
    ),
  ];
  const hasApplied =
    t.applied_revision !== undefined && t.applied_revision !== null;
  if (hasApplied) {
    segments.push(
      el("span", { class: "bridge-strip-item" }, `Applied revision ${t.applied_revision} of ${savedRevision}`),
    );
  } else if (t.served_revision) {
    segments.push(
      el(
        "span",
        { class: "bridge-strip-item" },
        `Served revision ${t.served_revision} of ${savedRevision} (poll-only)`,
      ),
    );
  } else {
    segments.push(el("span", { class: "bridge-strip-item" }, "No polls recorded yet"));
  }
  const clientParts = [];
  if (t.client_state) clientParts.push(`Client: ${t.client_state}`);
  if (t.permitted_devices !== undefined && t.permitted_devices !== null) {
    clientParts.push(
      `${t.permitted_devices} permitted ${t.permitted_devices === 1 ? "device" : "devices"}`,
    );
  }
  if (clientParts.length) {
    segments.push(el("span", { class: "bridge-strip-item" }, clientParts.join(" · ")));
  }
  if (t.last_poll_at) {
    segments.push(
      el(
        "span",
        { class: "bridge-strip-item" },
        "Heartbeat ",
        el("time", { datetime: t.last_poll_at, title: t.last_poll_at }, formatHeartbeatAge(t.last_poll_at)),
      ),
    );
  }
  const children = [];
  segments.forEach((seg, idx) => {
    if (idx > 0) children.push(el("span", { class: "bridge-strip-sep", "aria-hidden": "true" }));
    children.push(seg);
  });
  return el(
    "div",
    {
      class: `bridge-reconciliation-strip ${meta.tone}`,
      "data-gateway-id": id,
      "data-status": t.status || "never_seen",
    },
    ...children,
  );
}

function updateBridgeTelemetryDOM(latest) {
  if (!latest || !data?.bridge) return;
  if (latest.telemetry) {
    data.bridge.telemetry = latest.telemetry;
  }
  const revisionChanged =
    typeof latest.revision === "number" && latest.revision !== data.bridge.revision;
  if (revisionChanged) {
    const hasDraft =
      Boolean(main.querySelector(".bridge-diff-pill")) ||
      [...main.querySelectorAll(".bridge-picker-input")].some((el) => el.value.trim() !== "");
    if (!hasDraft && !inFlightRefreshes) {
      void refresh({ background: true });
    }
  }
  const savedRev = latest.revision || data.bridge.revision;
  for (const strip of main.querySelectorAll(".bridge-reconciliation-strip")) {
    const id = strip.getAttribute("data-gateway-id");
    if (!id) continue;
    const next = buildBridgeReconciliationStrip(id, latest.telemetry?.[id], savedRev);
    strip.className = next.className;
    strip.setAttribute("data-status", next.getAttribute("data-status"));
    strip.replaceChildren(...(next.children || next.childNodes || []));
  }
}

function scheduleBridgeTelemetryPoll() {
  clearTimeout(bridgeTelemetryTimer);
  bridgeTelemetryTimer = undefined;
  if (!data || !data.bridge || data.bridge.error || document.hidden) return;
  if (parseRoute().page !== "bridge") return;
  const epoch = authEpoch;
  bridgeTelemetryTimer = setTimeout(async () => {
    bridgeTelemetryTimer = undefined;
    if (epoch !== authEpoch || !data || document.hidden || parseRoute().page !== "bridge") return;
    try {
      const latest = await request("/api/bridge-config");
      if (epoch !== authEpoch || !data || parseRoute().page !== "bridge") return;
      updateBridgeTelemetryDOM(latest);
    } catch {
      // Ignore transient telemetry poll errors; next tick will retry.
    }
    if (epoch === authEpoch && data && !document.hidden && parseRoute().page === "bridge") {
      scheduleBridgeTelemetryPoll();
    }
  }, BRIDGE_TELEMETRY_INTERVAL_MS);
}

function formatBridgeDiffList(items) {
  if (items.length <= 2) return items.join(", ");
  return `${items.slice(0, 2).join(", ")}, +${items.length - 2} more`;
}

function bridge() {
  const config = data.bridge;
  const content = el("div", {class:"bridge-page"}, heading("Migration bridge", "Choose which hosted-network accounts may access this network during migration."));
  if (!config || config.error) {
    content.append(el("p", {class:"subtitle"}, config?.error || "Configuration unavailable"));
    return content;
  }
  content.append(el("div", {class:"bridge-notice"},
    el("strong", {}, "Access is limited to listed accounts."),
    el("span", {}, " Destination permissions are managed in ", el("a", {href:"#access"}, "Access controls"), ".")));
  const directory = bridgeDirectoryUsers();
  const rules = el("div", {class:"bridge-rules"});
  for (const [id, rule] of Object.entries(config.gateways)) {
    const savedUsers = [...(rule.allowed_users || [])];
    const savedSet = new Set(savedUsers);
    let selectedUsers = [...savedUsers];
    let activeOptionIndex = 0;
    let currentOptions = [];
    let listboxOpen = false;

    const enabled = el("input", {type:"checkbox", id:`bridge-enabled-${id}`, "aria-labelledby":`bridge-enable-label-${id}`, "aria-describedby":`bridge-enable-help-${id}`});
    enabled.checked = rule.enabled;
    enabled.disabled = !config.writes;

    const chipsHost = el("div", {class:"bridge-chips"});
    const input = el("input", {
      type: "text",
      id: `bridge-users-${id}`,
      class: "bridge-picker-input",
      role: "combobox",
      "aria-autocomplete": "list",
      "aria-expanded": "false",
      "aria-controls": `bridge-listbox-${id}`,
      "aria-describedby": `bridge-users-help-${id}`,
      placeholder: selectedUsers.length ? "Add account…" : "Search users or add email…",
      autocomplete: "off",
      spellcheck: "false",
      autocapitalize: "none",
    });
    input.disabled = !config.writes;

    const pickerBox = el("div", {class:`bridge-picker-box${!config.writes ? " disabled" : ""}`}, chipsHost, input);
    const listbox = el("div", {
      id: `bridge-listbox-${id}`,
      class: "bridge-listbox",
      role: "listbox",
      "aria-label": "Matching workspace accounts",
      hidden: true,
    });
    const pickerError = el("p", {class:"bridge-picker-error", role:"alert"});
    const diffHost = el("div", {class:"bridge-diff", "aria-live":"polite"});
    const feedback = el("p", {class:"bridge-feedback", role:"status", "aria-live":"polite"});

    const parseUncommitted = () => {
      const raw = input.value.trim();
      if (!raw) return { emails: [], error: "" };
      const tokens = raw.split(/[\r\n,;]+/).map(t => t.trim()).filter(Boolean);
      const seen = new Set(selectedUsers);
      const added = [];
      for (const token of tokens) {
        const res = validateBridgeEmail(token);
        if (!res.ok) return { emails: [], error: res.error };
        if (seen.has(res.email)) {
          return { emails: [], error: `Duplicate account email "${res.email}" is already in the list.` };
        }
        seen.add(res.email);
        added.push(res.email);
      }
      return { emails: added, error: "" };
    };

    const updateDiff = () => {
      const draftSet = new Set(selectedUsers);
      const uncommitted = parseUncommitted();
      if (!uncommitted.error) {
        for (const email of uncommitted.emails) draftSet.add(email);
      }
      const added = [...draftSet].filter(u => !savedSet.has(u));
      const removed = savedUsers.filter(u => !draftSet.has(u));
      const pills = [];
      if (enabled.checked !== rule.enabled) {
        pills.push(el("span", {class:"bridge-diff-pill toggle"}, enabled.checked ? "Bridging enabled" : "Bridging disabled"));
      }
      if (added.length) {
        pills.push(el("span", {class:"bridge-diff-pill added"}, `+${added.length} added (${formatBridgeDiffList(added)})`));
      }
      if (removed.length) {
        pills.push(el("span", {class:"bridge-diff-pill removed"}, `-${removed.length} removed (${formatBridgeDiffList(removed)})`));
      }
      diffHost.replaceChildren(...pills);
    };

    const renderChips = () => {
      const nodes = selectedUsers.map(email => {
        const removeBtn = el("button", {
          type: "button",
          class: "bridge-chip-remove",
          "aria-label": `Remove ${email}`,
          disabled: !config.writes,
          onclick: () => {
            if (!config.writes) return;
            selectedUsers = selectedUsers.filter(u => u !== email);
            pickerError.textContent = "";
            renderChips();
            renderListbox();
            updateDiff();
            input.focus();
          },
        }, "×");
        return el("span", {class:"bridge-chip", "data-email":email}, el("span", {}, email), removeBtn);
      });
      chipsHost.replaceChildren(...nodes);
      input.placeholder = selectedUsers.length ? "Add account…" : "Search users or add email…";
    };

    const commitTokens = (rawText) => {
      const tokens = String(rawText || "").split(/[\r\n,;]+/).map(t => t.trim()).filter(Boolean);
      if (!tokens.length) return true;
      const errors = [];
      const seen = new Set(selectedUsers);
      let addedCount = 0;
      for (const token of tokens) {
        const res = validateBridgeEmail(token);
        if (!res.ok) {
          errors.push(res.error);
          continue;
        }
        if (seen.has(res.email)) {
          errors.push(`"${res.email}" is already in the list.`);
          continue;
        }
        seen.add(res.email);
        selectedUsers.push(res.email);
        addedCount++;
      }
      if (addedCount > 0) {
        renderChips();
        updateDiff();
      }
      if (errors.length) {
        pickerError.textContent = errors[0];
        return false;
      }
      pickerError.textContent = "";
      return true;
    };

    const closeListbox = () => {
      listboxOpen = false;
      listbox.hidden = true;
      input.setAttribute("aria-expanded", "false");
    };

    const renderListbox = () => {
      if (!config.writes || !listboxOpen) {
        listbox.hidden = true;
        input.setAttribute("aria-expanded", "false");
        return;
      }
      const q = input.value.trim().toLowerCase();
      const selectedSet = new Set(selectedUsers);
      const matches = directory.filter(u => {
        if (selectedSet.has(u.email)) return false;
        if (!q) return true;
        return u.email.includes(q) || (u.name && u.name.toLowerCase().includes(q));
      }).slice(0, 8);

      currentOptions = matches.map(u => ({ kind: "user", email: u.email, user: u }));
      const customCheck = q ? validateBridgeEmail(q) : { ok: false };
      if (
        customCheck.ok &&
        !selectedSet.has(customCheck.email) &&
        !matches.some(u => u.email === customCheck.email)
      ) {
        currentOptions.push({ kind: "custom", email: customCheck.email });
      }

      if (!currentOptions.length) {
        listbox.hidden = true;
        input.setAttribute("aria-expanded", "false");
        return;
      }
      if (activeOptionIndex >= currentOptions.length) activeOptionIndex = 0;
      if (activeOptionIndex < 0) activeOptionIndex = currentOptions.length - 1;

      const optionNodes = currentOptions.map((opt, idx) => {
        const selected = idx === activeOptionIndex;
        const choose = (e) => {
          e?.preventDefault?.();
          if (commitTokens(opt.email)) {
            input.value = "";
            closeListbox();
            updateDiff();
            input.focus();
          }
        };
        const preventBlur = (e) => {
          e?.preventDefault?.();
        };
        if (opt.kind === "user") {
          const u = opt.user;
          return el(
            "button",
            {
              type: "button",
              role: "option",
              class: `bridge-option${selected ? " active" : ""}`,
              "aria-selected": String(selected),
              onmousedown: preventBlur,
              onclick: choose,
            },
            el(
              "span",
              {},
              u.name ? `${u.name} — ` : "",
              el("span", {class:"bridge-option-email"}, u.email),
              u.statusLabel ? el("span", {class:"bridge-option-status"}, ` (${u.statusLabel})`) : null,
            ),
          );
        }
        return el(
          "button",
          {
            type: "button",
            role: "option",
            class: `bridge-option custom${selected ? " active" : ""}`,
            "aria-selected": String(selected),
            onmousedown: preventBlur,
            onclick: choose,
          },
          "Add custom hosted email: ",
          el("strong", {}, opt.email),
        );
      });
      listbox.replaceChildren(...optionNodes);
      listbox.hidden = false;
      input.setAttribute("aria-expanded", "true");
    };

    pickerBox.addEventListener("click", (e) => {
      if (!config.writes) return;
      if (e.target === pickerBox || e.target === chipsHost) input.focus();
    });
    input.addEventListener("focus", () => {
      if (!config.writes) return;
      listboxOpen = true;
      renderListbox();
    });
    input.addEventListener("blur", () => {
      closeListbox();
    });
    input.addEventListener("input", () => {
      pickerError.textContent = "";
      activeOptionIndex = 0;
      listboxOpen = true;
      renderListbox();
      updateDiff();
    });
    input.addEventListener("paste", (e) => {
      if (!config.writes) return;
      const text = e.clipboardData?.getData?.("text") || "";
      if (/[\r\n,;]/.test(text)) {
        e.preventDefault();
        if (commitTokens(text)) {
          input.value = "";
          closeListbox();
        }
        updateDiff();
      }
    });
    input.addEventListener("keydown", (e) => {
      if (!config.writes) return;
      if (e.key === "ArrowDown" && listboxOpen && currentOptions.length) {
        e.preventDefault();
        activeOptionIndex = (activeOptionIndex + 1) % currentOptions.length;
        renderListbox();
        return;
      }
      if (e.key === "ArrowUp" && listboxOpen && currentOptions.length) {
        e.preventDefault();
        activeOptionIndex = (activeOptionIndex - 1 + currentOptions.length) % currentOptions.length;
        renderListbox();
        return;
      }
      if (e.key === "Escape") {
        closeListbox();
        return;
      }
      if (e.key === "Backspace" && !input.value && selectedUsers.length) {
        e.preventDefault();
        selectedUsers.pop();
        pickerError.textContent = "";
        renderChips();
        renderListbox();
        updateDiff();
        return;
      }
      if (e.key === "Enter" || e.key === ",") {
        e.preventDefault();
        if (e.key === "Enter" && listboxOpen && currentOptions[activeOptionIndex] && !/[\r\n,;]/.test(input.value)) {
          if (commitTokens(currentOptions[activeOptionIndex].email)) {
            input.value = "";
            closeListbox();
            updateDiff();
          }
          return;
        }
        if (input.value.trim()) {
          if (commitTokens(input.value)) {
            input.value = "";
            closeListbox();
            updateDiff();
          }
        }
      }
    });
    enabled.addEventListener("change", () => updateDiff());

    const save = button("Save bridge rules", "btn primary", async () => {
      const epoch = authEpoch;
      const focusKey = focusKeyOf(save);
      if (document.activeElement === save && focusKey) {
        pendingFocusRestore = { target: { element: save, focusKey }, fallback: main };
      }
      feedback.textContent = "";
      pickerError.textContent = "";
      const uncommitted = parseUncommitted();
      if (uncommitted.error) {
        pickerError.textContent = uncommitted.error;
        pendingFocusRestore = null;
        return;
      }
      const allowedUsers = [...selectedUsers, ...uncommitted.emails];
      save.disabled = true;
      try {
        await request("/api/bridge-config", {
          id, revision: config.revision, enabled: enabled.checked,
          allowed_users: allowedUsers,
        });
        if (epoch !== authEpoch) return;
        await refresh();
        if (epoch !== authEpoch) return;
        toast("Bridge rules saved. Gateways will fetch the update.");
      } catch (e) {
        pendingFocusRestore = null;
        if (epoch === authEpoch && !(e instanceof StaleRequest)) {
          feedback.textContent = e.message;
          save.disabled = !config.writes;
          if (!save.disabled && document.activeElement === document.body) save.focus();
        }
      } finally { save.disabled = !config.writes; }
    }, { "data-focus-key": `bridge-save:${id}` });
    save.disabled = !config.writes;

    renderChips();
    updateDiff();

    const strip = buildBridgeReconciliationStrip(id, config.telemetry?.[id], config.revision);
    rules.append(el("section", {class:"bridge-config", "aria-labelledby":`bridge-title-${id}`},
      el("div", {class:"bridge-card-head"},
        el("div", {}, el("h2", {id:`bridge-title-${id}`}, id), el("p", {class:"bridge-meta"}, `Saved revision ${config.revision}`)),
        el("span", {class:`bridge-state${rule.enabled ? " enabled" : ""}`}, rule.enabled ? "Enabled" : "Disabled")),
      strip,
      el("div", {class:"bridge-card-body"},
        el("label", {class:"bridge-enable", for:`bridge-enabled-${id}`}, enabled,
          el("span", {}, el("strong", {id:`bridge-enable-label-${id}`}, "Enable bridging for listed accounts"),
            el("span", {class:"bridge-control-help", id:`bridge-enable-help-${id}`}, "When disabled, no accounts can cross through this gateway."))),
        el("div", {class:"bridge-field"},
          el("label", {for:`bridge-users-${id}`}, "Allowed account emails"),
          el("p", {class:"bridge-field-hint"}, "Search workspace accounts, type a hosted-network email, or paste a list."),
          pickerBox,
          listbox,
          pickerError,
          el("p", {class:"bridge-field-help", id:`bridge-users-help-${id}`}, "An empty list blocks everyone. Only devices owned by these accounts can bridge; tagged and shared devices remain excluded."))),
      el("div", {class:"bridge-card-footer"},
        el("div", {class:"bridge-save-row"}, save, diffHost,
          el("p", {class:"bridge-reconcile-note"}, config.writes ? "Gateway reconciles applied revision automatically within 2 seconds." : "Bridge rules are read-only in this console.")),
        feedback)));
  }
  const audit = el("section", {class:"bridge-audit", "aria-labelledby":"bridge-audit-title"},
    el("div", {class:"bridge-audit-head"}, el("h2", {id:"bridge-audit-title"}, "Recent changes"),
      el("div", {class:"bridge-audit-head-meta"},
        el("span", {class:"bridge-meta"}, "Last 10 updates"),
        el("a", {href:"#audit?category=bridge", class:"audit-view-all"}, "View all in Audit logs"))));
  const entries = el("div", {class:"bridge-audit-list"});
  for (const entry of (config.audit || []).slice(-10).reverse()) {
    const diffs = [
      ...(entry.added_accounts || []).map(u => "+" + u),
      ...(entry.removed_accounts || []).map(u => "-" + u),
    ];
    const accountSummary = diffs.length ? diffs.join(", ") : `${entry.rule.allowed_users.length} accounts`;
    entries.append(el("div", {class:"bridge-audit-entry"},
      el("div", {}, el("strong", {}, entry.gateway),
        el("span", {class:"bridge-audit-detail"}, `Revision ${entry.revision} · ${entry.rule.enabled ? "Enabled" : "Disabled"} · ${accountSummary}`),
        el("span", {class:"bridge-audit-actor"}, entry.actor)),
      el("time", {datetime:entry.at}, humanDate(entry.at))));
  }
  if (!config.audit?.length) entries.append(el("div", {class:"bridge-audit-empty"},
    el("strong", {}, "No changes yet."), el("p", {}, "Saved rule updates will appear here with who changed them and when.")));
  audit.append(entries);
  content.append(rules, audit);
  return content;
}
function buildAuditParams({ includePagination = true, format = "" } = {}) {
  const parts = [];
  const push = (k, v) => {
    if (v !== "" && v !== null && v !== undefined)
      parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(String(v)));
  };
  if (format) push("format", format);
  if (auditQuery.trim()) push("q", auditQuery.trim());
  if (auditCategory && auditCategory !== "all") push("category", auditCategory);
  if (auditAction && auditAction !== "all") push("action", auditAction);
  if (auditActor && auditActor !== "all") push("actor", auditActor);
  if (auditRange === "custom") {
    if (auditFrom) push("from", auditFrom);
    if (auditTo) push("to", auditTo);
  } else if (auditRange && auditRange !== "all") {
    push("range", auditRange);
  }
  if (includePagination) {
    push("limit", auditLimit);
    push("offset", auditOffset);
  }
  return parts.join("&");
}
function auditCategoryLabel(category) {
  return { access: "Access", bridge: "Bridge", device: "Device" }[category] || category || "Event";
}
function auditPage() {
  const exportCSV = button("Export CSV", "secondary", () => {
    location.assign("/api/audit/export?" + buildAuditParams({ includePagination: false, format: "csv" }));
  });
  const exportJSON = button("Export JSON", "secondary", () => {
    location.assign("/api/audit/export?" + buildAuditParams({ includePagination: false, format: "json" }));
  });
  const exportActions = el("div", { class: "audit-export-actions" }, exportCSV, exportJSON);

  const searchInput = el("input", {
    type: "search",
    placeholder: "Search actor, target, or action…",
    "aria-label": "Search actor, target, or action",
    value: auditQuery,
  });
  const categorySelect = el(
    "select",
    { "aria-label": "Filter by category" },
    el("option", { value: "all" }, "All categories"),
    el("option", { value: "device" }, "Device"),
    el("option", { value: "bridge" }, "Bridge"),
    el("option", { value: "access" }, "Access"),
  );
  categorySelect.value = auditCategory;

  const actionSelect = el(
    "select",
    { "aria-label": "Filter by action" },
    el("option", { value: "all" }, "All actions"),
  );
  const actorSelect = el(
    "select",
    { "aria-label": "Filter by actor" },
    el("option", { value: "all" }, "All actors"),
  );
  const rangeSelect = el(
    "select",
    { "aria-label": "Filter by time range" },
    el("option", { value: "30d" }, "Last 30 days"),
    el("option", { value: "7d" }, "Last 7 days"),
    el("option", { value: "24h" }, "Last 24 hours"),
    el("option", { value: "all" }, "All time"),
    el("option", { value: "custom" }, "Custom range"),
  );
  rangeSelect.value = auditRange;

  const fromInput = el("input", {
    type: "date",
    id: "audit-date-from",
    value: auditFrom,
  });
  const toInput = el("input", {
    type: "date",
    id: "audit-date-to",
    value: auditTo,
  });
  const dateRangeRow = el(
    "div",
    { class: "audit-date-range" },
    el("div", { class: "audit-date-field" }, el("label", { for: "audit-date-from" }, "From"), fromInput),
    el("div", { class: "audit-date-field" }, el("label", { for: "audit-date-to" }, "To"), toInput),
  );

  const hasActiveFilters = () =>
    Boolean(
      auditQuery.trim() ||
        auditCategory !== "all" ||
        auditAction !== "all" ||
        auditActor !== "all" ||
        auditRange !== "30d" ||
        auditFrom ||
        auditTo,
    );

  const secondaryRow = el("div", { class: "audit-toolbar-secondary" });
  const clearBtn = button("Clear filters", "secondary clear-filters", () => {
    auditQuery = "";
    auditCategory = "all";
    auditAction = "all";
    auditActor = "all";
    auditRange = "30d";
    auditFrom = "";
    auditTo = "";
    auditOffset = 0;
    searchInput.value = "";
    categorySelect.value = "all";
    actionSelect.value = "all";
    actorSelect.value = "all";
    rangeSelect.value = "30d";
    fromInput.value = "";
    toInput.value = "";
    syncFilterControls();
    loadAudit();
    searchInput.focus();
  });
  secondaryRow.append(dateRangeRow, clearBtn);

  const syncFilterControls = () => {
    const isCustom = auditRange === "custom";
    const active = hasActiveFilters();
    dateRangeRow.hidden = !isCustom;
    clearBtn.hidden = !active;
    secondaryRow.hidden = !isCustom && !active;
  };
  syncFilterControls();

  const body = el("tbody");
  const statusContainer = el("div", { class: "audit-status" });
  const summary = el("span", { class: "audit-pagination-summary" }, "Loading audit events…");
  const prevBtn = button("Previous", "secondary", () => {
    auditOffset = Math.max(0, auditOffset - auditLimit);
    loadAudit();
  });
  const nextBtn = button("Next", "secondary", () => {
    if (auditResult && auditOffset + auditResult.events.length < auditResult.total) {
      auditOffset += auditLimit;
      loadAudit();
    }
  });
  prevBtn.disabled = true;
  nextBtn.disabled = true;

  const populateActors = (actors) => {
    const list = [...new Set([...(actors || []), ...(auditActor !== "all" ? [auditActor] : [])])];
    actorSelect.replaceChildren(
      el("option", { value: "all" }, "All actors"),
      ...list.map((a) => el("option", { value: a }, a)),
    );
    actorSelect.value = auditActor;
  };
  const populateActions = (actions) => {
    const list = [...new Set([...(actions || []), ...(auditAction !== "all" ? [auditAction] : [])])];
    actionSelect.replaceChildren(
      el("option", { value: "all" }, "All actions"),
      ...list.map((a) => el("option", { value: a }, a)),
    );
    actionSelect.value = auditAction;
  };

  const renderRows = (res) => {
    statusContainer.replaceChildren();
    body.replaceChildren();
    populateActors(res.actors);
    populateActions(res.actions);
    const events = res.events || [];
    const total = res.total || 0;
    if (!events.length) {
      body.append(
        el(
          "tr",
          {},
          el("td", { colspan: "5", class: "audit-empty-cell" }, "No audit events match the active filters."),
        ),
      );
      summary.textContent = "Showing 0 of 0 events";
      prevBtn.disabled = true;
      nextBtn.disabled = true;
      return;
    }
    for (const ev of events) {
      body.append(
        el(
          "tr",
          {},
          el("td", { class: "audit-time" }, humanDate(ev.at)),
          el("td", { class: "audit-category" }, auditCategoryLabel(ev.category)),
          el("td", { class: "mono audit-action" }, ev.action || ""),
          el("td", { class: "audit-actor" }, ev.actor || ""),
          el("td", { class: "audit-details" }, ev.details || ""),
        ),
      );
    }
    const start = (res.offset || 0) + 1;
    const end = (res.offset || 0) + events.length;
    summary.textContent = `Showing ${start}–${end} of ${total} ${total === 1 ? "event" : "events"}`;
    prevBtn.disabled = (res.offset || 0) <= 0;
    nextBtn.disabled = end >= total;
  };

  const loadAudit = async () => {
    const epoch = authEpoch;
    const seq = ++auditReqSeq;
    try {
      const res = await request("/api/audit?" + buildAuditParams({ includePagination: true }));
      if (epoch !== authEpoch || seq !== auditReqSeq) return;
      auditResult = res;
      renderRows(res);
    } catch (e) {
      if (epoch !== authEpoch || seq !== auditReqSeq || e instanceof StaleRequest) return;
      body.replaceChildren();
      statusContainer.replaceChildren(el("div", { class: "error", role: "alert" }, e.message));
      summary.textContent = "Unable to load audit events";
      prevBtn.disabled = true;
      nextBtn.disabled = true;
    }
  };

  searchInput.addEventListener("input", () => {
    auditQuery = searchInput.value;
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });
  categorySelect.addEventListener("change", () => {
    auditCategory = categorySelect.value;
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });
  actionSelect.addEventListener("change", () => {
    auditAction = actionSelect.value;
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });
  actorSelect.addEventListener("change", () => {
    auditActor = actorSelect.value;
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });
  rangeSelect.addEventListener("change", () => {
    auditRange = rangeSelect.value;
    if (auditRange !== "custom") {
      auditFrom = "";
      auditTo = "";
      fromInput.value = "";
      toInput.value = "";
    }
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });
  fromInput.addEventListener("change", () => {
    auditFrom = fromInput.value;
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });
  toInput.addEventListener("change", () => {
    auditTo = toInput.value;
    auditOffset = 0;
    syncFilterControls();
    loadAudit();
  });

  const table = el(
    "table",
    { class: "audit-table" },
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        el("th", { scope: "col" }, "Time"),
        el("th", { scope: "col" }, "Category"),
        el("th", { scope: "col" }, "Action"),
        el("th", { scope: "col" }, "Actor"),
        el("th", { scope: "col" }, "Details"),
      ),
    ),
    body,
  );

  const cardEl = el(
    "section",
    { class: "audit-card", "aria-label": "Audit events" },
    el(
      "div",
      { class: "audit-toolbar" },
      el(
        "div",
        { class: "audit-toolbar-primary" },
        el("div", { class: "search audit-search" }, el("span", { "aria-hidden": "true" }, "⌕"), searchInput),
        el("div", { class: "audit-filters" }, categorySelect, actionSelect, actorSelect, rangeSelect),
      ),
      secondaryRow,
    ),
    statusContainer,
    el("div", { class: "table-scroll audit-table-scroll" }, table),
    el(
      "div",
      { class: "audit-pagination" },
      summary,
      el("div", { class: "audit-pagination-controls" }, prevBtn, nextBtn),
    ),
  );

  if (auditResult) {
    populateActors(auditResult.actors);
    populateActions(auditResult.actions);
  }
  loadAudit();

  return el(
    "section",
    { class: "audit-page" },
    preview(),
    heading(
      "Audit logs",
      "Search, filter, and export access approvals, migration bridge updates, and device lifecycle events.",
      exportActions,
    ),
    cardEl,
  );
}
function parseRoute() {
  const raw = location.hash.slice(1);
  const [name, queryStr = ""] = raw.split("?");
  const params = {};
  if (queryStr) {
    for (const pair of queryStr.split("&")) {
      const [k, v = ""] = pair.split("=");
      if (k) {
        try {
          params[decodeURIComponent(k)] = decodeURIComponent(v.replace(/\+/g, " "));
        } catch {}
      }
    }
  }
  const page = ["machines", "users", "services", "access", "bridge", "dns", "settings", "audit"].includes(name)
    ? name
    : "machines";
  return { page, params };
}
function render() {
  if (!data) return;
  clearLiveStatusTimers();
  closeDrawer({ restoreFocus: false });
  const { page, params } = parseRoute();
  if (location.hash !== lastAppliedHash) {
    lastAppliedHash = location.hash;
    if (page === "audit" && params.category && ["all", "access", "bridge", "device"].includes(params.category)) {
      auditCategory = params.category;
      auditOffset = 0;
    }
  }
  document.querySelectorAll("[data-page]").forEach((a) => {
    if (a.dataset.page === page) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  document.title =
    page === "access"
      ? "Access controls · Tailgate"
      : page === "audit"
        ? "Audit logs · Tailgate"
        : page === "dns"
          ? "DNS · Tailgate"
          : page[0].toUpperCase() + page.slice(1) + " · Tailgate";
  document.querySelector("#network-name").textContent = data.demo
    ? "Example network"
    : data.settings.deviceDomain || "Your network";
  const health = healthStatus(), paused = data.workflow?.blocked, degraded = !paused && health.degraded;
  const healthLink = document.querySelector("#mode-badge");
  healthLink.textContent = data.demo
    ? "Local preview"
    : paused ? data.workflow.denial_verified ? "Access paused" : "Access unverified" : degraded ? "Writes paused" : health.healthy ? "System healthy" : health.checks.length ? "Needs attention" : "Health unknown";
  healthLink.className = "local-badge health-summary" + (!data.demo && health.healthy ? " healthy" : !data.demo && (paused || degraded || health.checks.length) ? " attention" : "");
  healthLink.setAttribute("href", paused || degraded ? "#access" : "#settings");
  healthLink.setAttribute("aria-label", healthLink.textContent + (paused || degraded ? ". Review access approvals" : ". View system health"));
  document.querySelector("#updated").textContent =
    "Updated " +
    new Date(data.updatedAt).toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
    });
  updateFreshnessLabel();
  const alerts = operationalAlerts();
  const pending = pendingFocusRestore;
  pendingFocusRestore = null;
  replacePreservingFocus(
    main,
    () => {
      main.replaceChildren(
        ...(alerts ? [alerts] : []),
        { machines, users, services, access, bridge, dns, settings, audit: auditPage }[page](),
      );
    },
    { fallback: main, pending },
  );
  setConsoleVisible(true);
  if (page === "bridge") {
    scheduleBridgeTelemetryPoll();
  } else {
    clearTimeout(bridgeTelemetryTimer);
    bridgeTelemetryTimer = undefined;
  }
}
async function refresh({ background = false } = {}) {
  const epoch = authEpoch,
    currentRefresh = ++refreshID;
  clearTimeout(pollTimer);
  pollTimer = undefined;
  inFlightRefreshes++;
  setRefreshButtonState();
  try {
    const snapshot = await request("/api/snapshot");
    if (epoch !== authEpoch || currentRefresh !== refreshID) return;
    if (background && isUserBusy()) {
      pollDeferred = true;
      return;
    }
    data = snapshot;
    lastUpdatedAt = Date.now();
    lastRefreshFailed = false;
    pollDeferred = false;
    render();
    if (!document.hidden) {
      schedulePoll();
      scheduleFreshnessTimer();
    }
  } catch (e) {
    if (
      epoch !== authEpoch ||
      currentRefresh !== refreshID ||
      e instanceof StaleRequest ||
      e.name === "AbortError"
    )
      return;
    if (background && data) {
      if (!lastRefreshFailed)
        toast("Could not refresh data. Showing last update.");
      lastRefreshFailed = true;
      updateFreshnessLabel();
      if (!document.hidden) schedulePoll();
      return;
    }
    if (!data) {
      await showLogin();
      document.querySelector(".login-error").textContent = e.message;
    } else if (!document.querySelector(".login")) {
      pendingFocusRestore = null;
      showRefreshBanner(e.message);
    }
  } finally {
    if (epoch === authEpoch) {
      inFlightRefreshes = Math.max(0, inFlightRefreshes - 1);
      setRefreshButtonState();
    }
  }
}
async function showLogin() {
  clearProtectedState();
  const epoch = authEpoch;
  if (authMode !== "token" && authMode !== "demo") {
    const google = authMode === "google",
      signIn = button(
        google ? "Sign in with Google" : "Reload sign-in",
        "primary",
        () => {
          if (epoch !== authEpoch || signingOut || signIn.disabled) return;
          if (google) location.assign("/auth/google/start");
          else location.reload();
        },
      ),
      error = el("div", { class: "login-error", role: "alert" });
    if (google) {
      signIn.className = "primary google-signin";
      signIn.setAttribute("aria-label", "Sign in with Google");
      signIn.replaceChildren(el("img", {src:"/google-sign-in.png", alt:"", width:"177", height:"40", "aria-hidden":"true"}), el("span", {class:"sr-only"}, "Sign in with Google"));
    }
    signIn.disabled = signingOut;
    main.replaceChildren(
      el(
        "div",
        { class: "login" },
        loginBrand(),
        el("h1", {}, "Sign in to Tailgate"),
        el(
          "p",
          {},
          google
            ? "Use your approved Google administrator account."
            : "The administration service is unavailable. Reload to try again.",
        ),
        signIn,
        error,
        informationLinks(),
      ),
    );
    signIn.focus();
    return;
  }
  const input = el("input", {
      type: "password",
      id: "login-token",
      autocomplete: "current-password",
      required: "",
      maxlength: 8192,
    }),
    error = el("div", { class: "login-error", role: "alert" }),
    submit = el("button", { class: "primary", type: "submit" }, "Sign in");
  const form = el(
    "form",
    { class: "login" },
    loginBrand(),
    el("h1", {}, "Sign in to Tailgate"),
    el("p", {}, "Enter your private administrator token."),
    el("label", { for: "login-token" }, "Administrator token"),
    input,
    error,
    submit,
    informationLinks(),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (epoch !== authEpoch || signingOut || submit.disabled) return;
    submit.disabled = true;
    error.textContent = "";
    try {
      const result = await request("/api/login", { token: input.value });
      input.value = "";
      if (epoch !== authEpoch) return;
      csrf = result.csrf;
      document.querySelector("#signout").hidden = false;
      await refresh();
    } catch (e) {
      input.value = "";
      if (epoch !== authEpoch || e instanceof StaleRequest) return;
      error.textContent = e.message;
    } finally {
      submit.disabled = false;
    }
  });
  submit.disabled = signingOut;
  main.replaceChildren(form);
  input.focus();
}
document.querySelector("#signout").addEventListener("click", async () => {
  if (signingOut) return;
  signingOut = true;
  // Capture the old CSRF/cookie before clearing; never permit a new login to
  // race the old logout response and have its new cookie removed.
  const revocation = request("/api/logout", {}, { revokeSession: true });
  await showLogin();
  try {
    await revocation;
  } catch {
    const error = document.querySelector(".login-error");
    if (error)
      error.textContent =
        "Server sign-out could not be confirmed. Close this browser session before leaving the console.";
  } finally {
    signingOut = false;
    const submit = document.querySelector(".login .primary");
    if (submit) submit.disabled = false;
  }
});
document.querySelector("#global-refresh")?.addEventListener("click", async () => {
  if (!data) return;
  const btn = document.querySelector("#global-refresh");
  const hadFocus = document.activeElement === btn;
  await refresh();
  if (
    hadFocus &&
    data &&
    btn &&
    !btn.disabled &&
    !modal.open &&
    !drawer.open &&
    (!document.activeElement || document.activeElement === document.body)
  ) {
    restoreFocusIfConnected(btn);
  }
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    clearPollingTimers();
    return;
  }
  if (!data) return;
  updateFreshnessLabel();
  scheduleFreshnessTimer();
  if (parseRoute().page === "bridge") scheduleBridgeTelemetryPoll();
  const elapsed = lastUpdatedAt ? Date.now() - lastUpdatedAt : POLL_INTERVAL_MS;
  if (pollDeferred || elapsed >= POLL_INTERVAL_MS) {
    if (isUserBusy()) {
      pollDeferred = true;
    } else {
      pollDeferred = false;
      refresh({ background: true });
    }
  } else {
    schedulePoll(POLL_INTERVAL_MS - elapsed);
  }
});
document.addEventListener("focusout", resumeDeferredPoll);
document.addEventListener("blur", resumeDeferredPoll, true);
document.querySelector("#skip-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  main.focus();
});
window.addEventListener("hashchange", render);
function restoreFocusIfConnected(target, { fallback = null } = {}) {
  if (!target) return false;
  const element = target instanceof Node ? target : target.element;
  const focusKey = target instanceof Node ? focusKeyOf(target) : target.focusKey;
  if (
    element?.isConnected &&
    !element.disabled &&
    !element.hidden &&
    typeof element.focus === "function"
  ) {
    element.focus();
    return true;
  }
  if (focusKey) {
    const live = findFocusTarget(focusKey);
    if (
      live?.isConnected &&
      !live.disabled &&
      !live.hidden &&
      typeof live.focus === "function"
    ) {
      live.focus();
      return true;
    }
  }
  if (fallback?.isConnected && typeof fallback.focus === "function") {
    fallback.focus();
    return true;
  }
  return false;
}
function dismissOnBackdropClick(dialogEl, onClose) {
  dialogEl.addEventListener("click", (e) => {
    if (e.target === dialogEl) {
      const r = dialogEl.getBoundingClientRect();
      if (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      )
        onClose();
    }
  });
}
function trapTabInDialog(dialogEl) {
  dialogEl.addEventListener("keydown", (e) => {
    if (e.key !== "Tab" || !dialogEl.open) return;
    const focusable = [
      ...dialogEl.querySelectorAll(FOCUSABLE_SELECTOR),
    ].filter((el) => !el.hidden && !el.disabled && el.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0],
      last = focusable[focusable.length - 1];
    if (
      e.shiftKey &&
      (document.activeElement === first ||
        !dialogEl.contains?.(document.activeElement))
    ) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });
}
drawer.addEventListener("close", () => {
  clearDrawerFooterSync();
  const target = drawerRestoreFocus ? drawerReturnFocus : null;
  drawerReturnFocus = null;
  drawerRestoreFocus = true;
  restoreFocusIfConnected(target, { fallback: main });
  resumeDeferredPoll();
});
modal.addEventListener("close", () => {
  clearLiveStatusTimers(modal);
  const target = modalRestoreFocus ? modalReturnFocus : null;
  modalReturnFocus = null;
  modalRestoreFocus = true;
  restoreFocusIfConnected(target, { fallback: main });
  resumeDeferredPoll();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    const active = document.activeElement;
    let restoreSummary = null;
    let closedRowAction = false;
    document.querySelectorAll(".row-action[open]").forEach((d) => {
      if (active && d.contains?.(active))
        restoreSummary = d.querySelector("summary");
      d.open = false;
      closedRowAction = true;
    });
    restoreFocusIfConnected(restoreSummary);
    if (closedRowAction) resumeDeferredPoll();
  }
});
document.addEventListener("pointerdown", (e) => {
  const active = document.activeElement;
  pointerDownRowAction = null;
  document.querySelectorAll(".row-action[open]").forEach((d) => {
    if (!d.contains?.(e.target) && active && d.contains?.(active))
      pointerDownRowAction = d;
  });
});
document.addEventListener("click", (e) => {
  const active = document.activeElement;
  const focusedMenu = pointerDownRowAction;
  pointerDownRowAction = null;
  let closedRowAction = false;
  document.querySelectorAll(".row-action[open]").forEach((d) => {
    if (d.contains?.(e.target)) return;
    const hadFocus =
      (active && d.contains?.(active)) ||
      (focusedMenu === d && (!active || active === document.body));
    d.open = false;
    closedRowAction = true;
    if (hadFocus) restoreFocusIfConnected(d.querySelector("summary"));
  });
  if (closedRowAction) resumeDeferredPoll();
});
dismissOnBackdropClick(modal, () => modal.close());
dismissOnBackdropClick(drawer, () => closeDrawer());
trapTabInDialog(modal);
trapTabInDialog(drawer);
(async () => {
  const epoch = authEpoch;
  try {
    const s = await request("/api/session");
    if (epoch !== authEpoch) return;
    if (!["token", "google", "demo"].includes(s.authMode))
      throw new Error("Authentication mode unavailable");
    authMode = s.authMode;
    setInformationSite(s.publicSiteURL);
    csrf = s.csrf;
    if (s.authenticated && s.role === "member") { location.replace("/start"); return; }
    if (s.authenticated) {
      document.querySelector("#signout").hidden = s.demo;
      await refresh();
    } else await showLogin();
  } catch (e) {
    if (epoch !== authEpoch || e instanceof StaleRequest) return;
    await showLogin();
  }
})();
