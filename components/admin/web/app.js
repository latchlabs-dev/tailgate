"use strict";
const main = document.querySelector("#main"),
  modal = document.querySelector("#modal"),
  drawer = document.querySelector("#drawer");
const POLL_INTERVAL_MS = 30000,
  FRESHNESS_INTERVAL_MS = 15000,
  BRIDGE_TELEMETRY_INTERVAL_MS = 2000;
let data = null,
  snapshotETag = "",
  csrf = "",
  query = "",
  filter = "all",
  owner = "all",
  osFilter = "all",
  approvalFilter = "all",
  sortBy = "name",
  sortDir = "asc",
  inventoryTag = "",
  assetFilters = {},
  inventoryTab = "rules",
  userQuery = "",
  userRole = "all",
  userStatus = "all",
  userSortBy = "name",
  userSortDir = "asc",
  requestQuery = "",
  showAllRequests = false,
  accessDeviceQuery = "",
  accessDeviceFilter = "all",
  accessActiveTab = "",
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
  bridgeTelemetrySeq = 0,
  onModalCleanup = null,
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
    else if (typeof value === "boolean") {
      if (key in n || key === "disabled" || key === "hidden" || key === "checked" || key === "selected" || key === "required") {
        n[key] = value;
      }
      if (value) n.setAttribute(key, "");
      else n.removeAttribute?.(key);
    } else if (value !== null && value !== undefined) {
      n.setAttribute(key, value);
    }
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
const daysUntil = (value) => {
  if (!value || value.startsWith("0001-")) return null;
  const ts = Date.parse(value);
  if (!Number.isFinite(ts)) return null;
  return Math.ceil((ts - Date.now()) / 86400000);
};
const expiryDaysRemaining = (n) => (noExpiry(n) ? null : daysUntil(n.expiry));
const workflowDeviceFor = (n, approvalById) => {
  if (!data?.workflow) return null;
  if (approvalById instanceof Map) return approvalById.get(n.id) || null;
  return (data.workflow.devices || []).find((d) => d.id === n.id) || null;
};
const effectiveExpiryDays = (n, wfDevice) => {
  const candidates = [];
  const headscaleDays = expiryDaysRemaining(n);
  if (headscaleDays !== null && headscaleDays > 0) candidates.push(headscaleDays);
  if (wfDevice?.approval_expiry && !wfDevice.expiry_disabled) {
    const approvalDays = daysUntil(wfDevice.approval_expiry);
    if (approvalDays !== null && approvalDays > 0) candidates.push(approvalDays);
  }
  return candidates.length ? Math.min(...candidates) : null;
};
const expiringSoon = (n, wfDevice) => {
  const days = effectiveExpiryDays(n, wfDevice);
  return days !== null && days > 0 && days <= 30;
};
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
  const updatedSource = lastUpdatedAt || data?.updatedAt;
  const updatedTime = updatedSource
    ? new Date(updatedSource).toLocaleTimeString(undefined, {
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
  if (
    main.querySelector?.(".bridge-diff-pill") ||
    [...(main.querySelectorAll?.(".bridge-picker-input") || [])].some(
      (node) => (node.value || "").trim() !== "",
    )
  ) {
    return true;
  }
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
function updateUpdatedTimestamp(timestamp) {
  const updated = document.querySelector("#updated");
  if (!updated || !timestamp) return;
  updated.textContent =
    "Updated " +
    new Date(timestamp).toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
    });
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
  snapshotETag = "";
  csrf = "";
  query = "";
  filter = "all";
  owner = "all";
  osFilter = "all";
  approvalFilter = "all";
  sortBy = "name";
  sortDir = "asc";
  inventoryTag = "";
  assetFilters = {};
  inventoryTab = "rules";
  dynamicActiveTab = "rules";
  userQuery = "";
  userRole = "all";
  userStatus = "all";
  userSortBy = "name";
  userSortDir = "asc";
  requestQuery = "";
  showAllRequests = false;
  accessDeviceQuery = "";
  accessDeviceFilter = "all";
  accessActiveTab = "";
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
  bridgeTelemetrySeq++;
  if (typeof onModalCleanup === "function") {
    const fn = onModalCleanup;
    onModalCleanup = null;
    fn();
  }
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
async function request(
  path,
  body,
  { revokeSession = false, ifNoneMatch = "", returnMeta = false } = {},
) {
  const epoch = authEpoch,
    controller = new AbortController();
  // The sign-out request must revoke its original cookie after local clearing.
  // All other pending results belong to the current authentication epoch.
  if (!revokeSession) pendingRequests.add(controller);
  try {
    const headers =
      body === undefined
        ? {}
        : { "Content-Type": "application/json", "X-CSRF-Token": csrf };
    if (ifNoneMatch) headers["If-None-Match"] = ifNoneMatch;
    const response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    if (!revokeSession && epoch !== authEpoch) throw new StaleRequest();
    const etag = response.headers?.get?.("ETag") || "";
    if (response.status === 304) {
      return returnMeta ? { notModified: true, etag, value: null } : null;
    }
    const value = await response.json();
    if (!revokeSession && epoch !== authEpoch) throw new StaleRequest();
    if (response.status === 401 && path !== "/api/login") {
      if (!revokeSession) await showLogin();
      throw new Error("Sign in to continue");
    }
    if (!response.ok) throw new Error(value.error || "The request failed");
    return returnMeta ? { notModified: false, etag, value } : value;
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
// Display-only inventory labels. Never infer permissions from these fields.
const ASSET_FIELDS = [
  { key: "assetType", title: "Asset type", query: "type" },
  { key: "assetRole", title: "Role", query: "role" },
  { key: "location", title: "Hosting", query: "hosting" },
  { key: "country", title: "Country", query: "country" },
];
const assetValue = (n, key) => n[key] || "unknown";
const assetLabels = new Map([
  ["personal-device", "Personal device"], ["shared-device", "Shared device"],
  ["on-prem", "On-prem"], ["aws", "AWS"], ["gpu", "GPU"], ["sql", "SQL"],
]);
function assetLabel(slug) {
  return assetLabels.get(slug) || slug.split("-").map(
    word => assetLabels.get(word) || word.charAt(0).toUpperCase() + word.slice(1),
  ).join(" ");
}
function assetBadges(n) {
  const items = ASSET_FIELDS.map(({ key, title }) => {
    const value = assetValue(n, key);
    const label = assetLabel(value);
    return el("span", {
      class: "asset-badge" + (value === "unknown" ? " unclassified" : ""),
      title: title + ": " + label,
    }, value === "unknown" ? title + " unknown" : label);
  });
  if (n.environment) {
    items.push(el("span", {
      class: "asset-badge",
      title: "Environment: " + assetLabel(n.environment),
    }, "Env: " + assetLabel(n.environment)));
  }
  for (const project of n.projects || []) {
    items.push(el("span", {
      class: "asset-badge",
      title: "Project: " + assetLabel(project),
    }, assetLabel(project)));
  }
  if (n.taxonomyDrift) {
    items.push(el("span", {
      class: "asset-badge taxonomy-drift",
      title: "Ledger classification differs from the descriptive inventory file",
    }, "Taxonomy drift"));
  }
  return el("div", { class: "asset-badges", role: "group", "aria-label": "Inventory labels" }, ...items);
}
const MACHINE_QUALIFIERS = new Set([
  ...ASSET_FIELDS.map(field => field.query),
  "env",
  "project",
  "group",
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
function matchesMachineQualifier(
  n,
  { key, value },
  approval,
  isExpired = expired(n),
  wfDevice = workflowDeviceFor(n),
) {
  const field = ASSET_FIELDS.find(f => f.query === key);
  if (field) {
    const slug = assetValue(n, field.key);
    return slug === value || assetLabel(slug).toLowerCase() === value;
  }
  switch (key) {
    case "env":
      return Boolean(n.environment) && (n.environment === value || assetLabel(n.environment).toLowerCase() === value);
    case "project":
      return (n.projects || []).some((p) => p === value || assetLabel(p).toLowerCase() === value);
    case "group":
      return (wfDevice?.dynamic_groups || []).some((g) => g.toLowerCase() === value);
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
        wfDevice?.email,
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
      if (
        value === "expiring-soon" ||
        value === "expiringsoon" ||
        value === "expiring"
      )
        return !isExpired && expiringSoon(n, wfDevice);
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
      if (
        prop === "expiring-soon" ||
        prop === "expiringsoon" ||
        prop === "expiring"
      )
        return !isExpired && expiringSoon(n, wfDevice);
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
function machineHaystack(n, approval, wfDevice = workflowDeviceFor(n)) {
  return [
    ...ASSET_FIELDS.flatMap(({ key }) => {
      const value = assetValue(n, key);
      return [value, assetLabel(value)];
    }),
    n.environment,
    n.environment ? assetLabel(n.environment) : "",
    ...(n.projects || []).flatMap((p) => [p, assetLabel(p)]),
    ...(workflowDeviceFor(n)?.dynamic_groups || []),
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
    wfDevice?.email,
    ...(n.tags || []),
    ...approvedRoutes(n),
    ...availableRoutes(n),
    approval?.label,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
}
function matchesMachineQuery(
  n,
  parsed,
  approval,
  haystack,
  isExpired = expired(n),
  wfDevice = workflowDeviceFor(n),
) {
  for (const q of parsed.qualifiers) {
    if (!matchesMachineQualifier(n, q, approval, isExpired, wfDevice))
      return false;
  }
  if (!parsed.terms.length) return true;
  const text = haystack ?? machineHaystack(n, approval, wfDevice);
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
  const wfDevice = workflowDeviceFor(n, approvalById);
  if (noExpiry(n)) values.push(el("span", { class: "badge" }, "No expiry"));
  else if (isExpired) values.push(el("span", { class: "badge" }, "Expired"));
  if (!isExpired && expiringSoon(n, wfDevice)) {
    const days = effectiveExpiryDays(n, wfDevice);
    values.push(el("span", { class: "badge amber" }, `Expires in ${days}d`));
  }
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
  modal.classList.remove("wide");
  if (modal.open) modal.close();
}
function showDialog(title, ...content) {
  if (typeof onModalCleanup === "function") {
    const fn = onModalCleanup;
    onModalCleanup = null;
    fn();
  }
  modal.classList.remove("wide");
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
function canEditKeyExpiry() {
  return Boolean(
    data?.writes &&
      (!data.workflow ||
        (data.workflow.writes &&
          !data.workflow.blocked &&
          !data.workflow.writes_paused)),
  );
}
function actions(n, wfDevice) {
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
    const items = [["Rename…", "rename"]];
    const receipt = wfDevice ?? workflowDeviceFor(n);
    const isWorkload = receipt?.device_class === "workload";
    if (canEditKeyExpiry() && !expired(n) && !(noExpiry(n) && isWorkload)) {
      items.push(
        noExpiry(n)
          ? ["Enable key expiry…", "enable-expiry"]
          : ["Disable key expiry…", "disable-expiry"],
      );
    }
    items.push(["Expire access…", "expire"], ["Remove…", "delete"]);
    for (const [title, action] of items)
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

function editDeviceTaxonomy(n, receipt) {
  const isWorkload = receipt?.device_class === "workload";
  const current = receipt?.taxonomy || {
    asset_type: n.assetType || "unknown",
    asset_role: n.assetRole || "unknown",
    hosting: n.location || "unknown",
    country: n.country || "unknown",
    environment: n.environment || "",
    projects: n.projects || [],
  };
  const allowedTypes = isWorkload
    ? ["server", "unknown"]
    : ["personal-device", "shared-device", "server", "unknown"];
  const typeSelect = el("select", { id: "taxonomy-type" },
    ...allowedTypes.map((opt) => el("option", { value: opt, selected: (current.asset_type || "unknown") === opt }, assetLabel(opt))));
  typeSelect.value = allowedTypes.includes(current.asset_type) ? current.asset_type : "unknown";
  const roleInput = el("input", { id: "taxonomy-role", type: "text", maxlength: 48, value: current.asset_role || "unknown", placeholder: "e.g. laptop, kiosk, uat-server, unknown" });
  const hostingInput = el("input", { id: "taxonomy-hosting", type: "text", maxlength: 48, value: current.hosting || "unknown", placeholder: "e.g. hetzner, on-prem, mobile, unknown" });
  const countryInput = el("input", { id: "taxonomy-country", type: "text", maxlength: 48, value: current.country || "unknown", placeholder: "e.g. germany, japan, pakistan, unknown" });
  const envInput = el("input", { id: "taxonomy-env", type: "text", maxlength: 48, value: current.environment || "", placeholder: "Optional: prod, uat, staging, lab" });
  const projectsInput = el("input", { id: "taxonomy-projects", type: "text", maxlength: 200, value: (current.projects || []).join(", "), placeholder: "Optional comma-separated: alpha, beta" });
  const commentInput = el("input", { id: "taxonomy-comment", type: "text", maxlength: 512, placeholder: "Reason for classification update" });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button("Propose classification", "primary", () => {
    const wf = data?.workflow;
    if (!wf) return;
    const projects = projectsInput.value
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    workflowAction("taxonomy-propose", {
      revision: wf.revision,
      inventory: wf.inventory,
      comment: commentInput.value.trim(),
      taxonomy_changes: [{
        device_id: n.id,
        taxonomy: {
          asset_type: typeSelect.value,
          asset_role: roleInput.value.trim().toLowerCase() || "unknown",
          hosting: hostingInput.value.trim().toLowerCase() || "unknown",
          country: countryInput.value.trim().toLowerCase() || "unknown",
          environment: envInput.value.trim().toLowerCase(),
          projects,
        },
      }],
    }, { errorEl: error, submitBtn: submit });
  });
  const fleetOpts = collectFleetTaxonomyOptions(data?.workflow);
  showDialog("Edit classification for " + deviceName(n),
    el("p", { class: "secondary-text" }, "Submits a reviewable proposal to Access controls. Changing between personal and shared/server previews exact connection changes before approval. Unknown values are always excluded from dynamic groups."),
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "taxonomy-type" }, "Asset type"), typeSelect),
      el("div", { class: "form-field" }, el("label", { for: "taxonomy-role" }, "Role"), roleInput, quickPickChipsRow(roleInput, fleetOpts.roles, { single: true })),
      el("div", { class: "form-field" }, el("label", { for: "taxonomy-hosting" }, "Hosting"), hostingInput, quickPickChipsRow(hostingInput, fleetOpts.hostings, { single: true })),
      el("div", { class: "form-field" }, el("label", { for: "taxonomy-country" }, "Country"), countryInput, quickPickChipsRow(countryInput, fleetOpts.countries, { single: true })),
      el("div", { class: "form-field" }, el("label", { for: "taxonomy-env" }, "Environment"), envInput, quickPickChipsRow(envInput, fleetOpts.environments, { single: true })),
      el("div", { class: "form-field" }, el("label", { for: "taxonomy-projects" }, "Projects"), projectsInput, quickPickChipsRow(projectsInput, fleetOpts.projects)),
    ),
    el("div", { class: "form-field" }, el("label", { for: "taxonomy-comment" }, "Review note"), commentInput),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function toggleDevicePrivileged(n, receipt) {
  const granting = !receipt?.privileged_approved;
  const action = granting ? "Grant privileged access" : "Revoke privileged access";
  const commentInput = el("input", { id: "privileged-comment", type: "text", maxlength: 512, placeholder: granting ? "Reason for authorizing privileged access" : "Reason for revoking privileged access" });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button("Propose " + (granting ? "privileged access" : "revocation"), granting ? "primary" : "danger", () => {
    const wf = data?.workflow;
    if (!wf) return;
    workflowAction("privileged-propose", {
      revision: wf.revision,
      inventory: wf.inventory,
      comment: commentInput.value.trim(),
      taxonomy_changes: [{
        device_id: n.id,
        privileged_approved: granting,
      }],
    }, { errorEl: error, submitBtn: submit });
  });
  showDialog(action + " for " + deviceName(n),
    el("p", {}, granting
      ? "Creates a separate privileged access proposal authorizing this personal device as a source for privileged dynamic rules (such as SSH). Review and approve in Access controls."
      : "Creates a proposal removing privileged dynamic access authorization from this device while keeping standard personal access."),
    el("div", { class: "form-field" }, el("label", { for: "privileged-comment" }, "Review note"), commentInput),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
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
  const expiryDays = expiryDaysRemaining(n);
  const keyExpiresValue = noExpiry(n)
    ? "No expiry"
    : !expired(n) && expiryDays !== null && expiryDays <= 30
      ? [
          humanDate(n.expiry),
          " ",
          el(
            "span",
            { class: "expiry-soon-text" },
            `(in ${expiryDays} ${expiryDays === 1 ? "day" : "days"})`,
          ),
        ]
      : humanDate(n.expiry);
  const detailRows = [
    ...ASSET_FIELDS.map(({ key, title }) => [title, assetLabel(assetValue(n, key))]),
    ...(n.environment ? [["Environment", assetLabel(n.environment)]] : []),
    ...(n.projects?.length ? [["Projects", n.projects.map(assetLabel).join(", ")]] : []),
    ...(n.taxonomySource
      ? [[
          "Classification source",
          n.taxonomySource === "ledger"
            ? (n.taxonomyDrift ? "Approval ledger (differs from inventory file)" : "Approval ledger (authoritative)")
            : "Inventory file (descriptive only)",
        ]]
      : []),
    ...(receipt?.approved && receipt?.device_class !== "workload"
      ? [["Privileged dynamic access", receipt.privileged_approved ? "Authorized" : "Standard only (not authorized)"]]
      : []),
    ...(receipt?.dynamic_groups?.length
      ? [["Dynamic groups", el("div", { class: "drawer-chip-list" },
          ...receipt.dynamic_groups.map((grp) =>
            button(grp, "pill blue drawer-group-chip", () => {
              closeDrawer({ restoreFocus: false });
              query = `group:${grp}`;
              location.hash = "#machines";
              render();
            }, { title: `Filter Machines by group:${grp}` })))]]
      : []),
    ["Reported hostname", n.name || "Not reported"],
    ["Model", n.model || "Not reported"],
    ["Operating system", [n.os, n.osVersion].filter(Boolean).join(" ") || "Not reported"],
    ["Architecture", n.architecture || "Not reported"],
    ["Metadata collected", n.metadataCollectedAt ? humanDate(n.metadataCollectedAt) : "Not reported"],
    ["Client version", n.version || "Not reported"],
    ["Created", humanDate(n.createdAt)],
    ["Last seen", n.online ? "Connected" : humanDate(n.lastSeen)],
    ["Key expires", keyExpiresValue],
  ];
  if (receipt?.approval_expiry) {
    const approvalDays = receipt.expiry_disabled
      ? null
      : daysUntil(receipt.approval_expiry);
    const approvalExpiresValue = receipt.expiry_disabled
      ? "Disabled"
      : approvalDays !== null && approvalDays > 0 && approvalDays <= 30
        ? [
            humanDate(receipt.approval_expiry),
            " ",
            el(
              "span",
              { class: "expiry-soon-text" },
              `(in ${approvalDays} ${approvalDays === 1 ? "day" : "days"})`,
            ),
          ]
        : humanDate(receipt.approval_expiry);
    detailRows.push(["Approval expires", approvalExpiresValue]);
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

  const isWorkload = receipt?.device_class === "workload";
  const keyExpirySection =
    canEditKeyExpiry() && !expired(n) && !(noExpiry(n) && isWorkload)
      ? el(
        "section",
        { class: "drawer-key-expiry-section" },
        el("h3", {}, "Key expiry"),
        el(
          "div",
          { class: "drawer-key-expiry-row" },
          el(
            "p",
            { class: "drawer-key-expiry-desc" },
            noExpiry(n)
              ? "Key expiry is disabled. Re-enable 90-day key expiry to require periodic re-authentication."
              : "Exempt servers, exit nodes, or routers from 90-day key expiry.",
          ),
          button(
            noExpiry(n) ? "Enable key expiry…" : "Disable key expiry…",
            "secondary",
            (e) =>
              changeDevice(
                n,
                noExpiry(n) ? "enable-expiry" : "disable-expiry",
                e?.currentTarget || e?.target,
              ),
          ),
        ),
      )
    : null;

  const accessActions = [
    workflow?.writes && receipt?.can_edit_taxonomy
      ? button("Edit classification…", "secondary", () => editDeviceTaxonomy(n, receipt))
      : null,
    workflow?.writes && receipt?.can_set_privileged
      ? button(receipt.privileged_approved ? "Revoke privileged access…" : "Grant privileged access…",
          "secondary", () => toggleDevicePrivileged(n, receipt))
      : null,
    workflow?.writes && receipt?.can_set_device_class
      ? button(receipt.exclude_user_grants ? "Mark as personal device…" : "Mark as shared device…",
          "secondary", () => changeDeviceClass(n, receipt, workflow))
      : null,
    workflow?.writes && receipt?.can_toggle_expiry
      ? button(receipt.expiry_disabled ? "Enable approval expiry…" : "Disable approval expiry…",
          "secondary", () => changeApprovalExpiry(n, receipt, workflow))
      : null,
    workflow?.writes && receipt?.transfer_to
      ? button("Transfer shared login…", "secondary", () => transferSharedLogin(receipt, workflow))
      : null,
  ].filter(Boolean);
  const accessSection = workflow && (accessActions.length || receipt)
    ? el("section", { class: "drawer-access-section" },
        el("div", { class: "drawer-section-head" },
          el("h3", {}, "Access & classification"),
          el("a", {
            href: "#access",
            class: "drawer-access-link",
            onclick: (e) => {
              e.preventDefault();
              closeDrawer({ restoreFocus: false });
              accessDeviceQuery = deviceName(n);
              accessDeviceFilter = "all";
              accessActiveTab = "devices";
              location.hash = "#access";
              render();
            },
          }, "Open in Access controls")),
        accessActions.length ? el("div", { class: "drawer-action-stack" }, ...accessActions) : null)
    : null;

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
      keyExpirySection,
      copyRow,
      accessSection,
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
    isExpiryToggle = action === "disable-expiry" || action === "enable-expiry",
    title = {
      rename: "Rename device",
      expire: "Expire device access",
      "disable-expiry": "Disable key expiry",
      "enable-expiry": "Enable key expiry",
      delete: "Remove device",
    }[action];
  const explanation = {
    rename:
      "Use a short, descriptive name. This also changes its private DNS name.",
    expire: "The device will need to authenticate again to regain access.",
    "disable-expiry": data.workflow
      ? "This device's Headscale node key will not expire automatically. Tailgate approval expiry and workload pin deadlines still remain enforced."
      : "This device's Headscale node key will not expire automatically.",
    "enable-expiry":
      "This device's Headscale node key will expire in 90 days and require re-authentication.",
    delete:
      "Remove this device from the network. It must enroll again to reconnect.",
  }[action];
  const saveLabel = {
    rename: "Save name",
    expire: "Expire access",
    "disable-expiry": "Disable key expiry",
    "enable-expiry": "Enable key expiry",
    delete: "Remove device",
  }[action];
  const saveVariant =
    action === "rename" || action === "enable-expiry" ? "primary" : "danger";
  const save = button(
    saveLabel,
    saveVariant,
    async () => {
      const epoch = authEpoch;
      save.disabled = true;
      error.textContent = "";
      try {
        const endpoint = isExpiryToggle
          ? `/api/machines/${n.id}/expiry`
          : `/api/machines/${n.id}/${action}`;
        const payload =
          action === "rename"
            ? { name: input.value }
            : isExpiryToggle
              ? {
                  mode: action === "disable-expiry" ? "disable" : "enable",
                  confirmation: input.value,
                }
              : { confirmation: input.value };
        await request(endpoint, payload);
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
    keyWrites: Boolean(data.keyWrites),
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
    placeholder: "Search machines, IPs, tags or labels…",
    "aria-label": "Search machines",
    maxlength: 200,
    value: query,
  });
  const state = el("select", { "aria-label": "Connection status" });
  for (const [v, t] of [
    ["all", "All statuses"],
    ["online", "Connected"],
    ["offline", "Not connected"],
    ["expiring-soon", "Expiring soon"],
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
  const assetControls = ASSET_FIELDS.map(({ key, title }) => {
    const values = new Set(data.nodes.map(n => assetValue(n, key)));
    // Keep an active filter on refresh even if the last matching device disappears.
    if (assetFilters[key]) values.add(assetFilters[key]);
    const select = el("select", { "aria-label": title },
      el("option", { value: "" }, "All"),
      ...[...values].sort().map(value => el("option", { value }, assetLabel(value))),
    );
    select.value = assetFilters[key] || "";
    select.addEventListener("change", () => {
      assetFilters[key] = select.value;
      selectedDevices.clear();
      fill({ announce: true, debounce: false });
    });
    return el("label", {}, title, select);
  });
  const hasActiveFilters = () =>
    Boolean(
      query.trim() ||
        filter !== "all" ||
        owner !== "all" ||
        osFilter !== "all" ||
        inventoryTag !== "" ||
        Object.values(assetFilters).some(Boolean) ||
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
    assetFilters = {};
    for (const control of assetControls) control.querySelector("select").value = "";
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
    const isExpiringSoon = !isExpired && expiringSoon(n, wfDevice);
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
            assetBadges(n),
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
      el("td", {}, actions(n, wfDevice)),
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
      expiringSoon: isExpiringSoon,
      pendingRoutes,
      approval,
      wfDevice,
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
          item.wfDevice,
        ) &&
        (owner === "all" || item.ownerId === owner) &&
        (osFilter === "all" || item.os === osFilter) &&
        ASSET_FIELDS.every(({ key }) => !assetFilters[key] || assetValue(item.node, key) === assetFilters[key]) &&
        (!inventoryTag || (tags[item.node.id] || []).includes(inventoryTag)) &&
        (!data.workflow ||
          approvalFilter === "all" ||
          item.approval?.status === approvalFilter) &&
        (filter === "all" ||
          (filter === "online" && item.online && !item.expired) ||
          (filter === "offline" && !item.online) ||
          (filter === "expiring-soon" && item.expiringSoon) ||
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
      ...(options.length ? [tagSelect] : []),
    ),
    el("div", { class: "asset-filters", role: "group", "aria-label": "Inventory filters" },
      ...assetControls,
      clearBtn,
    ),
    el("p", { class: "asset-note" }, "Inventory labels describe machines. They do not grant access."),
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
function userRoleValue(u) {
  return u.role === "admin" ? "admin" : "member";
}
function userRoleBadge(role) {
  return el("span", { class: "pill muted" }, role === "admin" ? "Admin" : "Member");
}
function userAdmissionStatus(u) {
  if (u.status === "approved" || u.status === "invited" || u.status === "revoked" || u.status === "legacy") return u.status;
  if (u.invite_id) return "invited";
  return u.request_id ? "approved" : "legacy";
}
function userStatusBadge(st) {
  const label = { approved: "Approved", invited: "Invited", revoked: "Revoked", legacy: "Legacy" }[st] || "Legacy";
  const cls = st === "approved" ? "pill" : st === "invited" ? "pill blue" : "pill muted";
  return el("span", { class: cls }, label);
}
function userReviewMeta(u) {
  const st = userAdmissionStatus(u);
  if (st === "legacy") return "Device or legacy access (no company request)";
  if (st === "invited") {
    const parts = ["Invited"];
    if (u.invited_at) parts.push(humanDate(u.invited_at));
    if (u.invited_by) parts.push("by " + u.invited_by);
    if (u.expires_at) parts.push("· expires " + humanDate(u.expires_at));
    return parts.join(" ");
  }
  const parts = [st === "approved" ? "Approved" : "Revoked"];
  if (u.reviewed_at) parts.push(humanDate(u.reviewed_at));
  if (u.reviewer) parts.push("by " + u.reviewer);
  return parts.join(" ");
}
function canRevokeUser(u) {
  return Boolean(data.workflow?.writes && !data.workflow.blocked && !data.workflow.writes_paused && userAdmissionStatus(u) === "approved" && u.request_id);
}
function canReapproveUser(u) {
  return Boolean(data.workflow?.writes && !data.workflow.blocked && !data.workflow.writes_paused && userAdmissionStatus(u) === "revoked" && u.request_id);
}
function canCancelInvite(u) {
  return Boolean(data.workflow?.writes && !data.workflow.blocked && !data.workflow.writes_paused && userAdmissionStatus(u) === "invited" && u.invite_id);
}
function inviteStartURL(explicitURL) {
  if (explicitURL) return explicitURL;
  const origin = typeof location !== "undefined" && location.origin && location.origin !== "null" ? location.origin : "";
  return origin ? origin.replace(/\/+$/, "") + "/start" : "/start";
}
function reviewCompanyRequest(entry, decision) {
  const w = data.workflow;
  const note = el("textarea", {rows:"3", maxlength:"1000", placeholder:"Optional note for the requester"});
  // Automatic access is limited to the saved service catalog; the server enforces the same rule.
  const approvedDevices = new Map((w.devices || []).filter(n => n.approved).map(n => [String(n.id), n]));
  const catalog = (w.services || []).filter(s => !s.privileged && approvedDevices.has(String(s.destination_id)));
  const destination = el("select", {}, el("option", {value:""}, "No service grant"), ...catalog.map((s, i) => el("option", {value:String(i)}, s.name + " · " + approvedDevices.get(String(s.destination_id)).name + " (#" + s.destination_id + ") " + s.port)));
  destination.value = "";
  const error = el("p", {class:"error", role:"alert"});
  error.hidden = true;
  const submit = button(decision === "approved" ? "Approve company access" : decision === "revoked" ? "Revoke company access" : "Decline request", decision === "approved" ? "primary" : "danger", async () => {
    const epoch = authEpoch;
    submit.disabled = true;
    error.hidden = true;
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
function reapproveUser(u) {
  const entry = (data.workflow?.requests || []).find(r => r.id === u.request_id) || { id: u.request_id, email: u.email || personName(u), reason: "" };
  reviewCompanyRequest(entry, "approved");
}
function cancelUserInvite(u) {
  const error = el("p", { class: "error", role: "alert" });
  error.hidden = true;
  const submit = button("Cancel invite", "danger", async () => {
    const epoch = authEpoch;
    submit.disabled = true;
    error.hidden = true;
    try {
      await request("/api/requests/invite/cancel", { id: u.invite_id });
      if (epoch !== authEpoch) return;
      closeOverlaysForRefresh();
      await refresh();
      if (epoch === authEpoch) toast("Invitation cancelled");
    } catch (e) {
      if (epoch === authEpoch && !(e instanceof StaleRequest)) {
        error.hidden = false;
        error.textContent = e.message;
        submit.disabled = false;
      }
    }
  });
  showDialog(
    "Cancel invitation",
    el("p", {}, u.email || personName(u)),
    el("p", {}, "This removes the pending invitation so the link will no longer activate automatic company access."),
    error,
    el("div", { class: "dialog-actions" }, button("Keep invite", "secondary", () => modal.close()), submit),
  );
}
function inviteUserDialog(returnFocusTarget) {
  const w = data.workflow;
  if (!w || !w.writes || w.blocked || w.writes_paused || authMode !== "google") return;
  const emailInput = el("input", {
    type: "email",
    placeholder: "name@example.com",
    maxlength: "254",
    autocomplete: "off",
  });
  const approvedDevices = new Map((w.devices || []).filter(n => n.approved).map(n => [String(n.id), n]));
  const catalog = (w.services || []).filter(s => !s.privileged && approvedDevices.has(String(s.destination_id)));
  const destination = el(
    "select",
    {},
    el("option", { value: "" }, "No service grant"),
    ...catalog.map((s, i) =>
      el(
        "option",
        { value: String(i) },
        s.name + " · " + approvedDevices.get(String(s.destination_id)).name + " (#" + s.destination_id + ") " + s.port,
      ),
    ),
  );
  destination.value = "";
  const note = el("textarea", {
    rows: "3",
    maxlength: "1000",
    placeholder: "Optional onboarding note",
  });
  const error = el("p", { class: "error", role: "alert" });
  error.hidden = true;
  const submit = button("Invite user", "primary", async () => {
    const email = emailInput.value.trim();
    if (!email) {
      error.hidden = false;
      error.textContent = "Enter a company email address";
      emailInput.focus();
      return;
    }
    const epoch = authEpoch;
    submit.disabled = true;
    error.hidden = true;
    try {
      const chosen = destination.value ? catalog[Number(destination.value)] : undefined;
      const auto_access = chosen
        ? { service: chosen.name.slice(0, 64), destination_id: chosen.destination_id, port: chosen.port }
        : undefined;
      const res = await request("/api/requests/invite", { email, note: note.value, auto_access });
      if (epoch !== authEpoch) return;
      const startURL = inviteStartURL(res.start_url);
      await refresh();
      if (epoch !== authEpoch) return;
      showDialog(
        "Invitation created",
        el("p", {}, `Share this sign-in link with ${res.email || email}. Company access activates once they sign in with Google at /start.`),
        el(
          "div",
          { class: "invite-link-box" },
          el("code", { class: "mono invite-link-url" }, startURL),
          button("Copy link", "secondary", () => copy(startURL)),
        ),
        el("p", { class: "secondary-text" }, res.expires_at ? `Expires ${humanDate(res.expires_at)}.` : "Expires in 7 days."),
        el("div", { class: "dialog-actions" }, button("Done", "primary", () => modal.close())),
        { returnFocusTarget },
      );
      toast("Invitation created");
    } catch (e) {
      if (epoch === authEpoch && !(e instanceof StaleRequest)) {
        error.hidden = false;
        error.textContent = e.message;
        submit.disabled = false;
      }
    }
  });
  showDialog(
    "Invite user",
    el("p", {}, "Pre-approve a company team member before they enroll a device. Access binds to their verified Google account when they sign in at /start."),
    labeledField("invite-user-email", "Company email", emailInput),
    labeledField("invite-user-service", "Service (optional)", destination),
    labeledField("invite-user-note", "Note (optional)", note),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit),
    { returnFocusTarget },
  );
  emailInput.focus();
}
function openUserMachines(u) {
  const token = String(u.email || personName(u) || "").trim();
  const formatted = /\s/.test(token) ? `"${token.replace(/"/g, "")}"` : token;
  query = formatted ? `owner:${formatted}` : "";
  filter = "all";
  owner = "all";
  osFilter = "all";
  approvalFilter = "all";
  inventoryTag = "";
  assetFilters = {};
  closeDrawer({ restoreFocus: false });
  if (location.hash !== "#machines") {
    location.hash = "#machines";
  }
  render();
}
function showUser(u, returnFocusTarget) {
  const permissions = u.services || [];
  const devices = (u.device_ids || []).map(id => data.nodes.find(n => String(n.id) === String(id))).filter(Boolean);
  const st = data.workflow ? userAdmissionStatus(u) : null;
  const role = userRoleValue(u);
  const startURL = inviteStartURL();
  openDrawer([closeButton("Close user details", () => closeDrawer()),
    el("h2", {id:"drawer-title"}, personName(u)), el("p", {class:"secondary-text"}, u.email || "Email not reported"),
    el("div", {class:"drawer-status"},
      userRoleBadge(role),
      st ? userStatusBadge(st) : null,
      st ? el("span", {class:"secondary-text"}, userReviewMeta(u)) : null),
    st === "invited" ? el("div", {class:"invite-link-box"},
      el("div", {class:"secondary-text"}, "Share this sign-in link to activate access:"),
      el("code", {class:"mono invite-link-url"}, startURL),
      button("Copy link", "secondary", () => copy(startURL))) : null,
    el("h3", {}, "Service permissions"),
    el("p", {class:"secondary-text"}, st === "invited" ? "Pre-assigned service grant activated after sign-in." : "Assigned access through this person’s approved devices."),
    ...permissions.map(service => el("div", {class:"permission-item"}, el("strong", {}, service.name),
      el("p", {}, serviceDevice(service.destination_id)), el("span", {class:"badge blue"}, service.port.toUpperCase().replace(":", " ")))),
    !permissions.length ? el("p", {class:"permission-empty"}, data.workflow ? "No service permissions assigned." : "Service permissions are managed by your network policy.") : null,
    data.workflow ? el("a", {href:"#services", onclick:() => closeDrawer({ restoreFocus: false })}, "Manage permissions in Services") : null,
    (() => {
      const idGroups = (data.workflow?.dynamic_policy?.identity_groups || [])
        .filter((g) => (g.user_ids || []).includes(u.id));
      if (!data.workflow) return null;
      return el("section", { class: "drawer-access-section" },
        el("div", { class: "drawer-section-head" },
          el("h3", {}, "Identity groups"),
          el("a", {
            href: "#access",
            class: "drawer-access-link",
            onclick: (e) => {
              e.preventDefault();
              closeDrawer({ restoreFocus: false });
              dynamicActiveTab = "identities";
              accessActiveTab = "autogroups";
              location.hash = "#access";
              render();
            },
          }, "Manage in Access controls")),
        idGroups.length
          ? el("div", { class: "drawer-chip-list" }, ...idGroups.map((g) => el("span", { class: "pill blue" }, g.name)))
          : el("p", { class: "secondary-text" }, "Not assigned to any dynamic identity groups."));
    })(),
    el("div", {class:"drawer-section-head"},
      el("h3", {}, "Devices"),
      el("a", {
        href: "#machines",
        class: "drawer-machines-link",
        onclick: (e) => {
          e.preventDefault();
          openUserMachines(u);
        },
      }, "View in Machines")),
    ...devices.map(n => {
      const online = Boolean(n.online) && !expired(n);
      const primaryIP = (n.ipAddresses || [])[0] || "";
      return el("div", {class:"drawer-device-card"},
        el("div", {class:"drawer-device-top"},
          button(
            deviceName(n),
            "device-link",
            (e) => showDevice(n, e?.currentTarget || e?.target),
            { "data-focus-key": `user-device-open:${n.id}` },
          ),
          el("span", {class:"pill" + (online ? "" : " muted")}, online ? "Online" : "Offline")),
        primaryIP
          ? button(
              [
                el("span", { class: "mono" }, primaryIP),
                el("span", { class: "copy-mark", "aria-hidden": "true" }, "⧉"),
              ],
              "copy-ip",
              () => copy(primaryIP),
              { "aria-label": `Copy IP address ${primaryIP}` },
            )
          : el("div", {class:"secondary-text"}, "No IP reported"));
    }),
    !devices.length ? el("p", {class:"secondary-text"}, "No enrolled devices.") : null,
    canRevokeUser(u) ? el("div", {class:"drawer-offboard"},
      el("p", {class:"secondary-text"}, "Stops future automatic device admission and withdraws all approved devices and service grants."),
      button("Revoke company access", "danger", () => revokeUser(u))) : null,
    canReapproveUser(u) ? el("div", {class:"drawer-offboard"},
      button("Re-approve company access", "primary", () => reapproveUser(u)),
      el("p", {class:"secondary-text"}, "Restores automatic device admission and allows assigning service grants.")) : null,
    canCancelInvite(u) ? el("div", {class:"drawer-offboard"},
      button("Cancel invite", "danger", () => cancelUserInvite(u)),
      el("p", {class:"secondary-text"}, "Cancels this pending invitation before the user signs in.")) : null], returnFocusTarget);
}
function sortUserItems(items) {
  const dir = userSortDir === "asc" ? 1 : -1;
  const statusRank = { approved: 0, invited: 1, revoked: 2, legacy: 3 };
  return [...items].sort((a, b) => {
    let cmp = 0;
    if (userSortBy === "name") {
      cmp = a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    } else if (userSortBy === "role") {
      cmp = (a.role === "admin" ? 0 : 1) - (b.role === "admin" ? 0 : 1);
    } else if (userSortBy === "status") {
      cmp = (statusRank[a.status] ?? 9) - (statusRank[b.status] ?? 9);
    } else if (userSortBy === "devices") {
      cmp = a.deviceCount - b.deviceCount;
    } else if (userSortBy === "services") {
      cmp = a.serviceCount - b.serviceCount;
    }
    if (cmp !== 0) return cmp * dir;
    return (
      a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) ||
      a.email.localeCompare(b.email, undefined, { sensitivity: "base" })
    );
  });
}
function users() {
  const workflow = !!data.workflow;
  const people = workflow ? permissionUsers() : (data.users || []);
  const canInvite = Boolean(data.workflow?.writes && !data.workflow.blocked && !data.workflow.writes_paused && authMode === "google");
  const inviteAction = canInvite
    ? button("Invite user", "primary", (e) => inviteUserDialog(e?.currentTarget || e?.target), {
        "data-focus-key": "users-invite",
      })
    : null;
  const section = el(
    "section",
    {},
    preview(),
    heading(
      "Users",
      workflow
        ? "See each person’s devices, admission status, and assigned service permissions."
        : "See each person’s devices and assigned service permissions.",
      inviteAction,
    ),
  );
  if (!people.length) {
    section.append(
      el(
        "div",
        { class: "empty" },
        el("h2", {}, "No users yet"),
        el("p", {}, canInvite ? "Approved or invited members appear here." : "Approved members appear here."),
      ),
    );
    return section;
  }
  const normalized = people.map(original => {
    const u = workflow ? original : { ...original, device_ids: data.nodes.filter(n => n.user?.id === original.id).map(n => n.id) };
    const st = workflow ? userAdmissionStatus(u) : null;
    const role = userRoleValue(u);
    const svcCount = (u.services || []).length;
    const devCount = (u.device_ids || []).length;
    const row = el(
      "tr",
      {},
      el("td", {}, personButton(u), el("div", { class: "secondary-text" }, u.email || "Email not reported")),
      el("td", {}, userRoleBadge(role)),
      workflow ? el("td", {}, userStatusBadge(st)) : null,
      el("td", {}, String(devCount)),
      el("td", {}, workflow ? `${svcCount} ${svcCount === 1 ? "service" : "services"}` : "Policy managed separately"),
      workflow
        ? el(
            "td",
            { class: "actions-col" },
            canRevokeUser(u)
              ? button("Revoke", "secondary", () => revokeUser(u), { "data-focus-key": `user-revoke:${u.id || u.request_id}` })
              : canReapproveUser(u)
                ? button("Re-approve", "secondary", () => reapproveUser(u), { "data-focus-key": `user-reapprove:${u.id || u.request_id}` })
                : canCancelInvite(u)
                  ? button("Cancel invite", "secondary", () => cancelUserInvite(u), { "data-focus-key": `user-cancel-invite:${u.invite_id}` })
                  : el("span", { class: "secondary-text" }, "—"),
          )
        : null,
    );
    return {
      user: u,
      name: personName(u),
      email: u.email || "",
      role,
      status: st,
      deviceCount: devCount,
      serviceCount: svcCount,
      haystack: [personName(u), u.email, ...(u.services || []).map(s => s.name)].join(" ").toLowerCase(),
      row,
    };
  });
  const search = el("input", {
    type: "search",
    placeholder: workflow ? "Search by name, email, or service…" : "Search by name or email…",
    "aria-label": "Search users",
    maxlength: 200,
    value: userQuery,
  });
  const roleSelect = el("select", { "aria-label": "Filter by role" });
  for (const [v, t] of [["all", "All roles"], ["admin", "Admin"], ["member", "Member"]])
    roleSelect.append(el("option", { value: v }, t));
  roleSelect.value = userRole;
  let statusSelect = null;
  if (workflow) {
    statusSelect = el("select", { "aria-label": "Filter by status" });
    for (const [v, t] of [["all", "All statuses"], ["approved", "Approved"], ["invited", "Invited"], ["revoked", "Revoked"], ["legacy", "Legacy"]])
      statusSelect.append(el("option", { value: v }, t));
    statusSelect.value = userStatus;
  }
  const hasActiveFilters = () =>
    Boolean(userQuery.trim() || userRole !== "all" || (workflow && userStatus !== "all"));
  const resetFilters = () => {
    userQuery = "";
    userRole = "all";
    userStatus = "all";
    search.value = "";
    roleSelect.value = "all";
    if (statusSelect) statusSelect.value = "all";
    fill({ announce: true, debounce: false });
    search.focus();
  };
  const clearBtn = button("Clear filters", "secondary clear-filters", resetFilters);
  const counts = liveStatus({ className: "counts" }),
    list = el("div", { class: "table-scroll" });
  const columns = workflow
    ? [
        { key: "name", label: "User" },
        { key: "role", label: "Role" },
        { key: "status", label: "Status" },
        { key: "devices", label: "Devices" },
        { key: "services", label: "Service permissions" },
      ]
    : [
        { key: "name", label: "User" },
        { key: "role", label: "Role" },
        { key: "devices", label: "Devices" },
        { key: "services", label: "Service permissions" },
      ];
  if (!columns.some(c => c.key === userSortBy)) {
    userSortBy = "name";
    userSortDir = "asc";
  }
  const headerControls = new Map();
  const table = dataTable([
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
            if (userSortBy === col.key) userSortDir = userSortDir === "asc" ? "desc" : "asc";
            else {
              userSortBy = col.key;
              userSortDir = "asc";
            }
            fill({ focusSortKey: col.key });
          },
        },
        col.label,
        indicator,
      );
      headerControls.set(col.key, { sortBtn, indicator });
      return { label: sortBtn };
    }),
    ...(workflow ? [{ label: "Actions", class: "actions-col" }] : []),
  ]);
  const headerThs = table.querySelectorAll("thead th");
  columns.forEach((col, index) => {
    headerControls.get(col.key).th = headerThs[index];
  });
  const updateSortHeaders = () => {
    for (const [key, ctrl] of headerControls) {
      const active = userSortBy === key;
      ctrl.th.setAttribute(
        "aria-sort",
        active ? (userSortDir === "asc" ? "ascending" : "descending") : "none",
      );
      ctrl.sortBtn.className = "sort-btn" + (active ? " active" : "");
      ctrl.indicator.textContent = active
        ? userSortDir === "asc"
          ? "↑"
          : "↓"
        : "⇅";
    }
  };
  const body = table.querySelector("tbody");
  const emptyTitle = el("h2", {}, "No matching users");
  const emptyText = el("p", {}, "Try another search or clear the filters.");
  const emptyResetBtn = button("Clear filters", "secondary empty-reset", resetFilters);
  const emptyState = el("div", { class: "empty" }, emptyTitle, emptyText);
  let showingTable = false;
  const fill = ({ announce = false, debounce = false, focusSortKey = null } = {}) => {
    const q = userQuery.trim().toLowerCase();
    const matching = normalized.filter(item => {
      if (q && !item.haystack.includes(q)) return false;
      if (userRole !== "all" && item.role !== userRole) return false;
      if (workflow && userStatus !== "all" && item.status !== userStatus) return false;
      return true;
    });
    const activeFilters = hasActiveFilters();
    clearBtn.hidden = !activeFilters;
    const parts = [`${matching.length} ${matching.length === 1 ? "user" : "users"}`];
    if (workflow) {
      const approved = matching.filter(item => item.status === "approved").length;
      const invited = matching.filter(item => item.status === "invited").length;
      const revoked = matching.filter(item => item.status === "revoked").length;
      const legacy = matching.filter(item => item.status === "legacy").length;
      if (approved) parts.push(`${approved} approved`);
      if (invited) parts.push(`${invited} invited`);
      if (revoked) parts.push(`${revoked} revoked`);
      if (legacy) parts.push(`${legacy} legacy`);
    }
    const summary = parts.join(" · ");
    counts.update([summary], summary, { announce, debounce });
    if (!matching.length) {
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
    const sortedRows = sortUserItems(matching).map(item => item.row);
    body.replaceChildren(...sortedRows);
    if (!showingTable) {
      list.replaceChildren(table);
      showingTable = true;
    }
    if (focusSortKey) headerControls.get(focusSortKey)?.sortBtn.focus();
  };
  search.addEventListener("input", () => {
    userQuery = search.value;
    fill({ announce: true, debounce: true });
  });
  roleSelect.addEventListener("change", () => {
    userRole = roleSelect.value;
    fill({ announce: true, debounce: false });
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
      statusSelect,
      roleSelect,
      clearBtn),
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
    const teams = state.teams
      .map((t) => ({
        name: t.name,
        device_ids: t.device_ids.filter((id) => approved.has(id)),
      }))
      .filter((t) => t.device_ids.length > 0);
    const keptTeams = new Set(teams.map((t) => t.name));
    const grants = state.grants
      .filter((g) => keptTeams.has(g.team))
      .map((g) => ({
        team: g.team,
        destination_ids: g.destination_ids.filter((id) => approved.has(id)),
        ports: [...g.ports],
      }))
      .filter((g) => g.destination_ids.length > 0);
    const out = {
      device_ids: [...state.device_ids],
      teams,
      grants,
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
    const noticesHost = el("div", { class: "plan-device-notices" });
    const updateDeviceWarnings = () => {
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
      const notices = [];
      if (planState.device_ids.length > 512) {
        notices.push(
          el("div", { class: "inline-field-error", role: "alert" }, "Plan exceeds the 512 approved devices limit."),
        );
      } else if (newCount > 16) {
        notices.push(
          el("div", { class: "inline-field-error", role: "alert" }, `Approve at most 16 new devices per proposal (${newCount} selected).`),
        );
      }
      if (unapprovedReferenced.size) {
        notices.push(
          el(
            "div",
            { class: "notice notice-warning", role: "status" },
            `${unapprovedReferenced.size} unchecked ${unapprovedReferenced.size === 1 ? "device is" : "devices are"} still referenced by teams or grants and will be pruned on submit unless re-selected.`,
          ),
        );
      }
      noticesHost.replaceChildren(...notices);
      noticesHost.hidden = notices.length === 0;
    };

    const rowsWrap = el("div", { class: "plan-checklist-items" });
    const renderRows = () => {
      const selectedSet = new Set(planState.device_ids);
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
              updateDeviceWarnings();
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
    updateDeviceWarnings();

    const loadLastPlan = w.last_plan
      ? button(
          "Load last approved plan",
          "secondary",
          () => {
            planState = clonePlanState(w.last_plan);
            editingTeamIdx = null;
            editingGrantIdx = null;
            syncDraftFromState();
            setError("");
            renderPanel(["plan-load-last"]);
          },
          { "data-focus-key": "plan-load-last" },
        )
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
      noticesHost,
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
      "data-focus-key": "plan-team-name",
      oninput: () => {
        draftName = nameInput.value.trim();
        titleSpan.textContent = draftName || "New team";
        const msg = validateTeamName(draftName);
        setCardErr(msg);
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

    const cancelTeam = () => {
      editingTeamIdx = null;
      setError("");
      renderPanel(isNew ? ["plan-team-add"] : [`plan-team-edit:${idx}`, "plan-team-add"]);
    };

    const deleteTeam = () => {
      let nextIdx = -1;
      if (!isNew) {
        const removedName = planState.teams[idx].name;
        planState.teams.splice(idx, 1);
        planState.grants = planState.grants.filter((g) => g.team !== removedName);
        syncDraftFromState();
        nextIdx = Math.min(idx, planState.teams.length - 1);
      }
      editingTeamIdx = null;
      setError("");
      renderPanel(nextIdx >= 0 ? [`plan-team-edit:${nextIdx}`, "plan-team-add"] : ["plan-team-add"]);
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
      let savedIdx = idx;
      if (isNew) {
        if (planState.teams.length >= 64) {
          setCardErr("Maximum of 64 teams reached.");
          return;
        }
        planState.teams.push({ name: trimmed, device_ids: Array.from(memberSet) });
        savedIdx = planState.teams.length - 1;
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
      renderPanel([`plan-team-edit:${savedIdx}`, "plan-team-add"]);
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
          ...(isNew
            ? [button("Cancel", "secondary", cancelTeam)]
            : [button("Delete team", "secondary danger-outline", deleteTeam), button("Cancel", "secondary", cancelTeam)]),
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
          button(
            "Edit",
            "secondary",
            () => {
              editingTeamIdx = idx;
              teamMemberQuery = "";
              renderPanel(["plan-team-name"]);
            },
            { "data-focus-key": `plan-team-edit:${idx}` },
          ),
          button("Delete", "secondary danger-outline", () => {
            const removedName = planState.teams[idx].name;
            planState.teams.splice(idx, 1);
            planState.grants = planState.grants.filter((g) => g.team !== removedName);
            if (editingTeamIdx === idx) editingTeamIdx = null;
            else if (editingTeamIdx !== null && editingTeamIdx > idx) editingTeamIdx--;
            syncDraftFromState();
            const nextIdx = Math.min(idx, planState.teams.length - 1);
            renderPanel(nextIdx >= 0 ? [`plan-team-edit:${nextIdx}`, "plan-team-add"] : ["plan-team-add"]);
          }),
        ),
      );
    });

    if (editingTeamIdx === -1) {
      items.push(renderTeamCard(-1, { name: "", device_ids: [] }));
    }

    const addBtn = button(
      "+ Add team",
      "secondary",
      () => {
        editingTeamIdx = -1;
        teamMemberQuery = "";
        renderPanel(["plan-team-name"]);
      },
      { "data-focus-key": "plan-team-add" },
    );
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

    const titleSpan = el("span", { class: "plan-card-title" }, isNew ? "New grant" : `grant:${draftTeam}`);

    const teamSelect = el(
      "select",
      {
        "data-focus-key": "plan-grant-team",
        onchange: () => {
          draftTeam = teamSelect.value;
          titleSpan.textContent = isNew ? "New grant" : `grant:${draftTeam}`;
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
              if (destSet.size > 0 && cardErr.textContent.includes("at least one destination")) {
                setCardErr("");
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

    const portInput = el("input", {
      type: "text",
      placeholder: "tcp:443 or udp:53",
      maxlength: "16",
    });

    const chipsWrap = el("div", { class: "port-chips" });
    const renderChips = ({ focusIndex = null } = {}) => {
      if (!portsList.length) {
        chipsWrap.replaceChildren(el("span", { class: "secondary-text" }, "No ports added yet."));
        if (focusIndex !== null) portInput.focus();
        return;
      }
      const removeButtons = [];
      chipsWrap.replaceChildren(
        ...portsList.map((port, chipIdx) => {
          const removeBtn = el(
            "button",
            {
              type: "button",
              class: "chip-remove",
              "aria-label": `Remove port ${port}`,
              onclick: () => {
                portsList = portsList.filter((p) => p !== port);
                renderChips({ focusIndex: chipIdx });
              },
            },
            "×",
          );
          removeButtons.push(removeBtn);
          return el("span", { class: "port-chip" }, el("span", {}, port), removeBtn);
        }),
      );
      if (focusIndex !== null) {
        const nextBtn = removeButtons[Math.min(focusIndex, removeButtons.length - 1)];
        (nextBtn || portInput).focus();
      }
    };
    renderChips();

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
      renderChips();
    };
    portInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        addPortValue();
      }
    });

    const cancelGrant = () => {
      editingGrantIdx = null;
      setError("");
      renderPanel(isNew ? ["plan-grant-add"] : [`plan-grant-edit:${idx}`, "plan-grant-add"]);
    };

    const deleteGrant = () => {
      let nextIdx = -1;
      if (!isNew) {
        planState.grants.splice(idx, 1);
        syncDraftFromState();
        nextIdx = Math.min(idx, planState.grants.length - 1);
      }
      editingGrantIdx = null;
      setError("");
      renderPanel(nextIdx >= 0 ? [`plan-grant-edit:${nextIdx}`, "plan-grant-add"] : ["plan-grant-add"]);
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
      let savedIdx = idx;
      if (isNew) {
        if (planState.grants.length >= 128) {
          setCardErr("Maximum of 128 grants reached.");
          return;
        }
        planState.grants.push(nextGrant);
        savedIdx = planState.grants.length - 1;
      } else {
        planState.grants[idx] = nextGrant;
      }
      editingGrantIdx = null;
      setError("");
      syncDraftFromState();
      renderPanel([`plan-grant-edit:${savedIdx}`, "plan-grant-add"]);
    };

    return el(
      "div",
      { class: "plan-item-card plan-item-editing" },
      el("div", { class: "plan-card-head" }, titleSpan),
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
          ...(isNew
            ? [button("Cancel", "secondary", cancelGrant)]
            : [button("Delete grant", "secondary danger-outline", deleteGrant), button("Cancel", "secondary", cancelGrant)]),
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
          button(
            "Edit",
            "secondary",
            () => {
              editingGrantIdx = idx;
              grantDestQuery = "";
              renderPanel(["plan-grant-team"]);
            },
            { "data-focus-key": `plan-grant-edit:${idx}` },
          ),
          button("Delete", "secondary danger-outline", () => {
            planState.grants.splice(idx, 1);
            if (editingGrantIdx === idx) editingGrantIdx = null;
            else if (editingGrantIdx !== null && editingGrantIdx > idx) editingGrantIdx--;
            syncDraftFromState();
            const nextIdx = Math.min(idx, planState.grants.length - 1);
            renderPanel(nextIdx >= 0 ? [`plan-grant-edit:${nextIdx}`, "plan-grant-add"] : ["plan-grant-add"]);
          }),
        ),
      );
    });

    if (editingGrantIdx === -1) {
      items.push(renderGrantCard(-1, { team: planState.teams[0]?.name || "", destination_ids: [], ports: [] }));
    }

    const addBtn = button(
      "+ Add grant",
      "secondary",
      () => {
        editingGrantIdx = -1;
        grantDestQuery = "";
        renderPanel(["plan-grant-team"]);
      },
      { "data-focus-key": "plan-grant-add" },
    );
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

  const renderPanel = (focusTargets = []) => {
    const active = document.activeElement;
    const shouldRestoreFocus = Boolean(active && panelHost.contains?.(active));
    const fallbackKey = shouldRestoreFocus ? focusKeyOf(active) : null;
    updateTabCounts();
    if (activeTab === "devices") panelHost.replaceChildren(renderDevicesTab());
    else if (activeTab === "teams") panelHost.replaceChildren(renderTeamsTab());
    else panelHost.replaceChildren(renderGrantsTab());
    if (!shouldRestoreFocus) return;
    const keys = [...focusTargets];
    if (fallbackKey && !keys.includes(fallbackKey)) keys.push(fallbackKey);
    for (const key of keys) {
      const target = findFocusTarget(key, panelHost);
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
    const fallback = firstFocusable(panelHost) || tabButtons[activeTab];
    if (fallback?.isConnected && typeof fallback.focus === "function") {
      fallback.focus();
    }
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
    if (editingTeamIdx !== null) {
      setError(
        editingTeamIdx === -1
          ? "Save or cancel the unsaved new team in the Teams tab before submitting for review."
          : "Save or cancel the open team editor in the Teams tab before submitting for review.",
      );
      return;
    }
    if (editingGrantIdx !== null) {
      setError(
        editingGrantIdx === -1
          ? "Save or cancel the unsaved new grant in the Grants tab before submitting for review."
          : "Save or cancel the open grant editor in the Grants tab before submitting for review.",
      );
      return;
    }
    let plan;
    try {
      plan = JSON.parse(draft.value);
    } catch {
      setError("The draft must be valid JSON");
      return;
    }
    if (!plan || typeof plan !== "object" || Array.isArray(plan)) {
      setError("The draft must be a JSON object.");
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
function formatSSHRuleSummary(rule, names) {
  const devLabel = id => (names[id] || "device") + " (#" + id + ")";
  const src = rule.type === "identity" ? (rule.source_email || "user") : devLabel(rule.source_id);
  const dst = devLabel(rule.destination_id);
  const act = (rule.action || "accept") + (rule.check_period ? " every " + rule.check_period : "");
  return `${src} -> ${dst} as ${rule.user} · ${act}`;
}
function planGrantsTCP22(plan, sourceDeviceIDs, dstID) {
  if (!plan || !dstID || !sourceDeviceIDs.length) return false;
  const approved = new Set(plan.device_ids || []);
  if (!approved.has(dstID)) return false;
  const validSources = sourceDeviceIDs.filter(id => id !== dstID && approved.has(id));
  if (!validSources.length) return false;
  const teamDevices = new Map();
  for (const t of plan.teams || []) teamDevices.set(t.name, new Set(t.device_ids || []));
  for (const g of plan.grants || []) {
    if (!(g.ports || []).includes("tcp:22") || !(g.destination_ids || []).includes(dstID)) continue;
    const members = teamDevices.get(g.team);
    if (members && validSources.some(id => members.has(id))) return true;
  }
  for (const dg of plan.device_grants || []) {
    if (dg.port === "tcp:22" && dg.destination_id === dstID && validSources.some(id => (dg.device_ids || []).includes(id))) return true;
  }
  return false;
}
function openSSHProposalReview(title, summaryText, proposalID, projectedSSH, names) {
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const cancelProposal = button("Cancel proposal", "secondary", () =>
    workflowAction("reject", { id: proposalID }, { errorEl: error, submitBtn: cancelProposal }));
  const applyProposal = button("Approve and apply", "primary", () =>
    workflowAction("approve", { id: proposalID }, { errorEl: error, submitBtn: applyProposal }));
  showDialog(title,
    el("p", {}, summaryText),
    sshAccessCard("SSH logins after approval", projectedSSH, names),
    el("p", { class: "secondary-text" }, "Headscale policy is verified by readback before updating the ledger. Active admin sessions remain valid."),
    error,
    el("div", { class: "dialog-actions" }, cancelProposal, applyProposal));
}
function openSSHRuleDialog(existing) {
  const w = data.workflow;
  const names = Object.fromEntries((w.devices || []).map(n => [n.id, n.name]));
  const approvedDevices = (w.devices || []).filter(n => n.approved);
  const users = (w.users || []).filter(
    u => (u.status !== "revoked" && u.status !== "invited") || (existing?.source_user_id && u.id === existing.source_user_id),
  );
  let ruleType = existing ? existing.type : (users.length ? "identity" : "device");

  const tabIdentity = el("button", { type: "button", role: "tab", "aria-selected": ruleType === "identity" ? "true" : "false" }, "Verified user (identity)");
  const tabDevice = el("button", { type: "button", role: "tab", "aria-selected": ruleType === "device" ? "true" : "false" }, "Approved device");
  const tablist = el("div", { class: "ssh-segmented", role: "tablist", "aria-label": "Source type" }, tabIdentity, tabDevice);

  const sourceUserSelect = el("select", {}, ...users.map(u => {
    const count = (u.device_ids || []).length;
    return el("option", { value: u.id }, `${u.email} (${count} approved ${count === 1 ? "device" : "devices"})`);
  }));
  if (existing?.source_user_id) sourceUserSelect.value = existing.source_user_id;
  else if (users.length) sourceUserSelect.value = users[0].id;
  const sourceUserField = labeledField("ssh-source-user", "Source user", sourceUserSelect);

  const sourceDeviceSelect = el("select", {}, ...approvedDevices.map(d => el("option", { value: d.id }, `${d.name} (#${d.id})`)));
  if (existing?.source_id) sourceDeviceSelect.value = existing.source_id;
  else if (approvedDevices.length) sourceDeviceSelect.value = approvedDevices[0].id;
  const sourceDeviceField = labeledField("ssh-source-device", "Source device", sourceDeviceSelect);

  const destSelect = el("select", {}, ...approvedDevices.map(d => el("option", { value: d.id }, `${d.name} (#${d.id})`)));
  if (existing?.destination_id) destSelect.value = existing.destination_id;
  else if (approvedDevices.length > 1) destSelect.value = approvedDevices[1].id;
  else if (approvedDevices.length) destSelect.value = approvedDevices[0].id;

  const hostAccount = el("input", { type: "text", maxlength: 32, value: existing?.user || "", placeholder: "deploy" });

  const actionSelect = el("select", {});
  const optAccept = el("option", { value: "accept" }, "accept — allow without re-auth");
  const optCheck = el("option", { value: "check", disabled: true }, "check — unsupported on tagged sources");
  actionSelect.append(optAccept, optCheck);
  actionSelect.value = "accept";

  const checkPeriod = el("input", { type: "text", maxlength: 16, value: "", placeholder: "N/A", disabled: true });
  const actionRow = el("div", { class: "ssh-grid-2" },
    labeledField("ssh-action", "Action", actionSelect, "Tailgate-approved sources are tagged nodes; Headscale 0.29.x requires accept."),
    labeledField("ssh-check-period", "Check period", checkPeriod));

  const previewLine = el("div", { class: "ssh-preview-line" });
  const previewBox = el("div", { class: "ssh-preview-box" },
    el("div", { class: "ssh-preview-label" }, "Projected SSH login"),
    previewLine);

  const availabilityNotice = el("p", { class: "secondary-text ssh-availability-notice", role: "status" });
  availabilityNotice.hidden = true;

  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;

  const missingSelectionReason = () => {
    if (approvedDevices.length === 0) return "Approve at least one device before creating an SSH rule.";
    if (ruleType === "identity" && users.length === 0) return "No verified users are available for an identity rule; switch to Approved device or approve a user first.";
    return "";
  };

  let submit;
  const syncMode = () => {
    tabIdentity.setAttribute("aria-selected", ruleType === "identity" ? "true" : "false");
    tabDevice.setAttribute("aria-selected", ruleType === "device" ? "true" : "false");
    sourceUserField.hidden = ruleType !== "identity";
    sourceDeviceField.hidden = ruleType !== "device";
    optCheck.disabled = true;
    actionSelect.value = "accept";
    checkPeriod.disabled = true;
    const missingReason = missingSelectionReason();
    availabilityNotice.textContent = missingReason;
    availabilityNotice.hidden = !missingReason;
    if (submit) submit.disabled = Boolean(missingReason);
    updatePreview();
  };

  const updatePreview = () => {
    const dstID = destSelect.value;
    const dstText = dstID ? `${names[dstID] || "device"} (#${dstID})` : "destination";
    const acct = hostAccount.value.trim() || "account";
    const act = "accept";
    let srcText = "";
    let srcDevices = [];
    if (ruleType === "identity") {
      const u = users.find(x => x.id === sourceUserSelect.value);
      srcText = u ? u.email : "user";
      srcDevices = u ? (u.device_ids || []) : [];
    } else {
      const sid = sourceDeviceSelect.value;
      srcText = sid ? `${names[sid] || "device"} (#${sid})` : "device";
      srcDevices = sid ? [sid] : [];
    }
    const granted = planGrantsTCP22(w.effective_plan || w.plan, srcDevices, dstID);
    const statusText = granted ? "Active (tcp:22 granted)" : "Inactive (no tcp:22 grant in current plan)";
    previewLine.textContent = `${srcText} -> ${dstText} as ${acct} · ${act} · ${statusText}`;
  };

  tabIdentity.addEventListener("click", () => { ruleType = "identity"; syncMode(); });
  tabDevice.addEventListener("click", () => { ruleType = "device"; syncMode(); });
  sourceUserSelect.addEventListener("change", updatePreview);
  sourceDeviceSelect.addEventListener("change", updatePreview);
  destSelect.addEventListener("change", updatePreview);
  hostAccount.addEventListener("input", updatePreview);
  actionSelect.addEventListener("change", syncMode);
  checkPeriod.addEventListener("input", updatePreview);

  submit = button("Create proposal", "primary", async () => {
    const epoch = authEpoch;
    const missingReason = missingSelectionReason();
    if (missingReason) { error.textContent = missingReason; error.hidden = false; return; }
    const acct = hostAccount.value.trim();
    if (!acct) { error.textContent = "Enter a non-root host account name."; error.hidden = false; return; }
    const act = "accept";
    const rule = {
      type: ruleType,
      source_id: ruleType === "device" ? sourceDeviceSelect.value : undefined,
      source_user_id: ruleType === "identity" ? sourceUserSelect.value : undefined,
      destination_id: destSelect.value,
      user: acct,
      action: act,
      check_period: "",
    };
    const payload = {
      ssh_operation: existing ? "edit" : "add",
      ssh_rule: rule,
      revision: (data.workflow || w).revision,
      inventory: (data.workflow || w).inventory,
      comment: `${existing ? "Update" : "Add"} SSH rule: ${previewLine.textContent}`,
    };
    if (existing) {
      payload.ssh_target = {
        type: existing.type,
        source_id: existing.source_id,
        source_user_id: existing.source_user_id,
        destination_id: existing.destination_id,
        user: existing.user,
      };
    }
    submit.disabled = true;
    error.hidden = true;
    try {
      const result = await request("/api/workflow/ssh-propose", payload);
      if (epoch !== authEpoch) return;
      await refresh();
      if (epoch !== authEpoch || !data) return;
      const reviewNames = Object.fromEntries(((data.workflow || w).devices || []).map(n => [n.id, n.name]));
      openSSHProposalReview(
        existing ? "Review SSH rule update" : "Review SSH rule proposal",
        `Review the projected SSH logins below before applying this ${existing ? "update" : "new rule"}.`,
        result.proposal_id,
        result.projected_ssh || ((data.workflow?.proposal_ssh_access || {})[result.proposal_id]),
        reviewNames,
      );
    } catch (e) {
      if (epoch !== authEpoch || e instanceof StaleRequest) return;
      error.textContent = e.message;
      error.hidden = false;
      await refresh();
      if (epoch === authEpoch) submit.disabled = Boolean(missingSelectionReason());
    }
  });

  syncMode();
  showDialog(existing ? "Edit SSH rule" : "Add SSH rule",
    el("p", {}, `Create a reviewed proposal to ${existing ? "update" : "add"} an SSH login rule. Device fingerprints and Google subjects are resolved automatically.`),
    tablist,
    sourceUserField,
    sourceDeviceField,
    labeledField("ssh-destination-device", "Destination device", destSelect),
    labeledField("ssh-host-account", "Host account", hostAccount, "Non-root Linux account name."),
    actionRow,
    previewBox,
    availabilityNotice,
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}
function revokeSSHRuleDialog(rule, names) {
  const w = data.workflow;
  const summary = formatSSHRuleSummary(rule, names);
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button("Create revoke proposal", "danger", async () => {
    const epoch = authEpoch;
    submit.disabled = true;
    error.hidden = true;
    try {
      const current = data.workflow || w;
      const result = await request("/api/workflow/ssh-propose", {
        ssh_operation: "revoke",
        ssh_rule: {
          type: rule.type,
          source_id: rule.source_id,
          source_user_id: rule.source_user_id,
          destination_id: rule.destination_id,
          user: rule.user,
        },
        revision: current.revision,
        inventory: current.inventory,
        comment: `Revoke SSH rule: ${summary}`,
      });
      if (epoch !== authEpoch) return;
      await refresh();
      if (epoch !== authEpoch || !data) return;
      const reviewNames = Object.fromEntries(((data.workflow || w).devices || []).map(n => [n.id, n.name]));
      openSSHProposalReview(
        "Review SSH rule revocation",
        `Confirm removal of ${summary}. Unrelated network grants and active admin sessions remain intact.`,
        result.proposal_id,
        result.projected_ssh || ((data.workflow?.proposal_ssh_access || {})[result.proposal_id]),
        reviewNames,
      );
    } catch (e) {
      if (epoch !== authEpoch || e instanceof StaleRequest) return;
      error.textContent = e.message;
      error.hidden = false;
      await refresh();
      if (epoch === authEpoch) submit.disabled = false;
    }
  });
  showDialog("Revoke SSH rule",
    el("p", {}, "Create a reviewed proposal to remove this SSH login rule without disrupting unrelated network grants or active admin sessions."),
    el("div", { class: "ssh-diff-removed" }, "− " + summary),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}
function sshAccessCard(title, rows, names, options = {}) {
  const { rules, canManage } = options;
  const label = id => (names[id] || "device") + " (#" + id + ")";
  if (rules !== undefined) {
    const head = el("div", { class: "ssh-card-head" },
      el("div", {},
        el("h2", {}, title),
        el("p", {}, "Active SSH login rules enforced across approved devices.")),
      canManage ? button("Add SSH rule", "primary", () => openSSHRuleDialog(null), { "data-focus-key": "ssh-rule-add" }) : null);
    const items = (rules || []).map(rule => {
      const ruleKey = `${rule.type}:${rule.source_user_id || rule.source_id}:${rule.destination_id}:${rule.user}`;
      return el("div", { class: "ssh-rule-row" },
        el("div", { class: "ssh-rule-main" },
          el("span", { class: "ssh-rule-summary" }, formatSSHRuleSummary(rule, names)),
          el("span", { class: rule.active ? "pill" : "pill muted", title: rule.active ? "Active" : (rule.reason || "Inactive") }, rule.active ? "Active" : "Inactive"),
          !rule.active && rule.reason ? el("span", { class: "ssh-rule-reason" }, rule.reason) : null),
        rule.origin === "config"
          ? el("span", { class: "ssh-origin-label", title: "Pinned in workflow.json (read-only)" }, "Config-pinned")
          : (canManage
            ? el("div", { class: "ssh-rule-actions" },
                button("Edit", "secondary", () => openSSHRuleDialog(rule), { "data-focus-key": `ssh-rule-edit:${ruleKey}` }),
                el("button", { type: "button", class: "ssh-revoke-btn", onclick: () => revokeSSHRuleDialog(rule, names), "data-focus-key": `ssh-rule-revoke:${ruleKey}` }, "Revoke"))
            : el("span", { class: "ssh-origin-label" }, "Ledger-managed")));
    });
    return el("div", { class: "card" }, head, ...(items.length ? items : [el("p", { class: "secondary-text" }, "No SSH login rules configured.")]));
  }
  const lines = (rows || []).map(s => el("div", {class:"rule-line"},
    el("span", {}, label(s.source_id) + " → " + label(s.destination_id) + " as " + s.user + " · " + s.action + (s.check_period ? " every " + s.check_period : "")),
    el("span", {}, s.active ? "Active" : "Inactive: " + s.reason)));
  return card(title, el("p", {}, "SSH login rules activate whenever the plan grants tcp:22 from a source to the destination."), ...(lines.length ? lines : [el("p", {}, "No SSH login pins configured.")]));
}
function formatDurationShort(totalSeconds) {
  const s = Math.max(0, Math.round(totalSeconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return remM ? `${h}h ${remM}m` : `${h}h`;
}
function formatAgeShort(iso) {
  if (!iso) return "";
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  if (ms < 0) return "in the future";
  return `${formatDurationShort(ms / 1000)} ago`;
}
function shortFingerprint(fp) {
  if (!fp) return "—";
  return fp.length > 14 ? `${fp.slice(0, 12)}…` : fp;
}
function parseTimestampMs(raw) {
  if (!raw) return Number.NEGATIVE_INFINITY;
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? Number.NEGATIVE_INFINITY : ms;
}
function latestCompanyRequestsBySubject(w) {
  const latest = new Map();
  for (const r of w.requests || []) {
    if (!r.subject || !["approved", "revoked", "rejected"].includes(r.status)) continue;
    const prev = latest.get(r.subject);
    if (prev) {
      const tCur = parseTimestampMs(r.reviewed_at);
      const tPrev = parseTimestampMs(prev.reviewed_at);
      if (tCur < tPrev || (tCur === tPrev && prev.status !== "approved")) continue;
    }
    latest.set(r.subject, r);
  }
  return latest;
}
function verifiedCompanyMembers(w) {
  return [...latestCompanyRequestsBySubject(w).values()]
    .filter((r) => r.status === "approved")
    .sort((a, b) => (a.email || "").localeCompare(b.email || ""));
}
function currentInventoryPolicy(w) {
  const groups = {};
  for (const [name, subjects] of Object.entries(w.inventory_groups || {})) {
    groups[name] = [...(subjects || [])];
  }
  const bindings = {};
  for (const b of w.inventory_bindings || []) {
    bindings[b.external_id] = {
      node_id: b.node_id,
      fingerprint: b.fingerprint,
      external_fingerprint: b.external_fingerprint,
    };
  }
  const rules = (w.inventory_rules || []).map((r) => ({
    group: r.group,
    tag: r.tag,
    ports: [...(r.ports || [])],
  }));
  return { groups, bindings, rules };
}
function bindingStatusMeta(status) {
  switch (status) {
    case "matched":
      return { label: "Matched", cls: "badge green" };
    case "external_mismatch":
      return { label: "External mismatch", cls: "badge pending" };
    case "missing_external":
      return { label: "Missing from snapshot", cls: "badge pending" };
    case "node_mismatch":
      return { label: "Node mismatch", cls: "badge pending" };
    case "node_unapproved":
      return { label: "Node unapproved", cls: "badge amber" };
    case "node_expired":
      return { label: "Node expired", cls: "badge pending" };
    case "node_quarantined":
      return { label: "Node quarantined", cls: "badge amber" };
    case "missing_receipt":
      return { label: "Missing receipt", cls: "badge pending" };
    case "snapshot_unavailable":
      return { label: "Snapshot unavailable", cls: "badge amber" };
    default:
      return { label: status || "Unknown", cls: "badge muted" };
  }
}
function inventoryErrorLabel(category) {
  switch (category) {
    case "expired":
      return "Snapshot expired";
    case "missing":
      return "Snapshot missing";
    case "untrusted":
      return "Untrusted snapshot";
    case "invalid":
      return "Invalid snapshot";
    case "rollback":
      return "Snapshot rollback";
    case "conflict":
      return "Snapshot conflict";
    case "guard_unready":
      return "Guard heartbeat unready";
    case "capacity":
      return "Ledger capacity exceeded";
    default:
      return "Inventory sync error";
  }
}
async function proposeInventoryPolicy(policy, comment, summaryNodes, { errorEl, submitBtn } = {}) {
  const epoch = authEpoch;
  if (submitBtn) submitBtn.disabled = true;
  if (errorEl) {
    errorEl.textContent = "";
    errorEl.hidden = true;
  }
  try {
    const current = data.workflow;
    const result = await request("/api/workflow/inventory-propose", {
      revision: current.revision,
      inventory: current.inventory,
      inventory_policy: policy,
      comment: comment || "Update inventory access policy",
    });
    if (epoch !== authEpoch) return;
    await refresh();
    if (epoch !== authEpoch || !data) return;
    const reviewError = el("div", { class: "modal-error", role: "alert" });
    reviewError.hidden = true;
    const cancelProposal = button("Cancel proposal", "secondary", () =>
      workflowAction("reject", { id: result.proposal_id }, { errorEl: reviewError, submitBtn: cancelProposal }),
    );
    const applyPolicy = button("Approve and apply", "primary", () =>
      workflowAction("approve", { id: result.proposal_id }, { errorEl: reviewError, submitBtn: applyPolicy }),
    );
    showDialog(
      "Review inventory policy change",
      ...summaryNodes,
      el("pre", { class: "code" }, JSON.stringify(policy, null, 2)),
      el("p", {}, "Approving commits this policy to the approval ledger and syncs Headscale grants immediately without restarting the console."),
      reviewError,
      el("div", { class: "dialog-actions" }, cancelProposal, applyPolicy),
    );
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
function inventoryRuleDialog(existingIndex = -1) {
  const w = data.workflow;
  const policy = currentInventoryPolicy(w);
  const groupNames = Object.keys(policy.groups).sort();
  const existing = existingIndex >= 0 ? policy.rules[existingIndex] : null;
  const groupSelect = el(
    "select",
    {},
    ...groupNames.map((g) => el("option", { value: g }, g)),
  );
  if (existing && groupNames.includes(existing.group)) groupSelect.value = existing.group;
  else if (groupNames.length) groupSelect.value = groupNames[0];
  const tagInput = el("input", {
    type: "text",
    placeholder: "folder:west",
    maxlength: "256",
    value: existing?.tag || "",
  });
  const knownTags = Object.keys(w.inventory_counts || {});
  const tagHint = knownTags.length
    ? "Known snapshot tags: " + knownTags.slice(0, 8).join(", ")
    : "Enter an external inventory tag selector (for example folder:west or device:kiosk-17).";
  const isWildcard = existing ? existing.ports.includes("*") : false;
  const portsInput = el("input", {
    type: "text",
    placeholder: "tcp:22, tcp:443",
    value: existing && !isWildcard ? existing.ports.join(", ") : "",
  });
  portsInput.disabled = isWildcard;
  const fullAccess = el("input", { type: "checkbox" });
  fullAccess.checked = isWildcard;
  fullAccess.addEventListener("change", () => {
    portsInput.disabled = fullAccess.checked;
  });
  const comment = el("input", {
    type: "text",
    placeholder: "Reason for this rule change",
    maxlength: "512",
    value: existing ? `Update inventory rule for ${existing.group}` : "",
  });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const setError = (msg) => {
    error.textContent = msg;
    error.hidden = !msg;
  };
  const submit = button("Review changes", "primary", () => {
    const group = groupSelect.value;
    const tag = tagInput.value.trim();
    const ports = fullAccess.checked
      ? ["*"]
      : portsInput.value.split(",").map((p) => p.trim()).filter(Boolean);
    if (!group) { setError("Create an inventory group before adding a rule."); return; }
    if (!tag) { setError("Enter an inventory tag."); return; }
    if (!ports.length) { setError("Enter at least one port (e.g. tcp:22, tcp:443) or select full network access."); return; }
    const next = currentInventoryPolicy(data.workflow || w);
    const rule = { group, tag, ports };
    if (existing) {
      const origKey = JSON.stringify([existing.group, existing.tag, [...(existing.ports || [])].sort()]);
      let targetIdx = next.rules.findIndex(
        (r) => JSON.stringify([r.group, r.tag, [...(r.ports || [])].sort()]) === origKey,
      );
      if (targetIdx < 0) {
        setError("This inventory rule changed or was removed; close this dialog and review the updated rules.");
        return;
      }
      next.rules[targetIdx] = rule;
    } else {
      next.rules.push(rule);
    }
    const reason = comment.value.trim() || `${existing ? "Update" : "Add"} inventory rule: ${group} → ${tag}`;
    return proposeInventoryPolicy(
      next,
      reason,
      [el("p", {}, `${existing ? "Updating" : "Adding"} rule: `, el("strong", {}, group), ` → ${tag} (${ports.includes("*") ? "Full network access" : ports.join(", ")})`)],
      { errorEl: error, submitBtn: submit },
    );
  });
  submit.disabled = !groupNames.length;
  showDialog(
    existing ? "Edit inventory rule" : "Add inventory rule",
    el("p", {}, "Grant an inventory group access to devices carrying a verified snapshot tag."),
    !groupNames.length ? el("p", { class: "error" }, "Add at least one inventory group on the Groups tab before creating a rule.") : null,
    labeledField("inv-rule-group", "Group", groupSelect),
    labeledField("inv-rule-tag", "Inventory tag", tagInput, tagHint),
    el("label", { class: "checkbox-row" }, fullAccess, el("span", {}, "Full network access (*)")),
    labeledField("inv-rule-ports", "Allowed ports", portsInput, "Comma-separated concrete ports such as tcp:22, tcp:443, udp:53."),
    labeledField("inv-rule-comment", "Change reason", comment),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit),
  );
}
function inventoryGroupDialog(existingName = "") {
  const w = data.workflow;
  const policy = currentInventoryPolicy(w);
  const existingSubjects = new Set(existingName ? (policy.groups[existingName] || []) : []);
  const members = verifiedCompanyMembers(w);
  const selected = new Set(existingSubjects);
  const nameInput = el("input", {
    type: "text",
    placeholder: "support",
    maxlength: "32",
    value: existingName || "",
  });
  if (existingName) nameInput.disabled = true;
  const list = el("div", { class: "approval-picker service-picker" });
  const count = el("p", { class: "selection-count", role: "status" });
  const updateCount = () => {
    count.textContent = `${selected.size} ${selected.size === 1 ? "member" : "members"} selected`;
  };
  const latestBySubject = latestCompanyRequestsBySubject(w);
  const verifiedSubjects = new Set(members.map((m) => m.subject));
  const nonVerifiedExisting = [...existingSubjects]
    .filter((s) => !verifiedSubjects.has(s))
    .sort()
    .map((subject) => {
      const req = latestBySubject.get(subject);
      const statusLabel = req?.status === "revoked" ? "Revoked" : req?.status === "rejected" ? "Rejected" : "Unverified";
      return { subject, email: req?.email || "", statusLabel };
    });
  const rows = [
    ...nonVerifiedExisting.map((m) => {
      const label = m.email ? `${m.email} (${m.statusLabel})` : `${m.subject} (${m.statusLabel})`;
      const input = el("input", {
        type: "checkbox",
        value: m.subject,
        "aria-label": "Include " + label,
        onchange: () => {
          if (input.checked) selected.add(m.subject);
          else selected.delete(m.subject);
          updateCount();
        },
      });
      input.checked = selected.has(m.subject);
      const row = el(
        "label",
        {},
        input,
        el(
          "span",
          {},
          el("strong", {}, m.email || m.subject),
          " ",
          el("span", { class: "badge pending" }, m.statusLabel),
          el("small", { class: "mono" }, m.subject),
        ),
      );
      list.append(row);
      return { row, text: `${m.email} ${m.subject} ${m.statusLabel}`.toLowerCase() };
    }),
    ...members.map((m) => {
      const input = el("input", {
        type: "checkbox",
        value: m.subject,
        "aria-label": "Include " + m.email,
        onchange: () => {
          if (input.checked) selected.add(m.subject);
          else selected.delete(m.subject);
          updateCount();
        },
      });
      input.checked = selected.has(m.subject);
      const row = el("label", {}, input, el("span", {}, el("strong", {}, m.email), el("small", { class: "mono" }, m.subject)));
      list.append(row);
      return { row, text: `${m.email} ${m.subject}`.toLowerCase() };
    }),
  ];
  const search = el("input", {
    type: "search",
    placeholder: "Filter verified users by email…",
    "aria-label": "Filter verified users",
    oninput: () => {
      const q = search.value.trim().toLowerCase();
      rows.forEach((r) => { r.row.hidden = !r.text.includes(q); });
    },
  });
  updateCount();
  const comment = el("input", {
    type: "text",
    placeholder: "Reason for this group change",
    maxlength: "512",
    value: existingName ? `Update inventory group ${existingName}` : "",
  });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const setError = (msg) => {
    error.textContent = msg;
    error.hidden = !msg;
  };
  const submit = button("Review changes", "primary", () => {
    const groupName = (existingName || nameInput.value).trim();
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(groupName)) {
      setError("Group name must be lowercase letters, numbers, or hyphens starting with a letter.");
      return;
    }
    const next = currentInventoryPolicy(data.workflow || w);
    if (!existingName && Object.prototype.hasOwnProperty.call(next.groups, groupName)) {
      setError(`Group "${groupName}" already exists.`);
      return;
    }
    next.groups[groupName] = [...selected].sort();
    const reason = comment.value.trim() || `${existingName ? "Update" : "Create"} inventory group: ${groupName}`;
    return proposeInventoryPolicy(
      next,
      reason,
      [el("p", {}, `${existingName ? "Updating" : "Creating"} group `, el("strong", {}, groupName), ` with ${selected.size} verified ${selected.size === 1 ? "member" : "members"}.`)],
      { errorEl: error, submitBtn: submit },
    );
  });
  showDialog(
    existingName ? `Edit group ${existingName}` : "Add inventory group",
    el("p", {}, "Select verified company Google members for this inventory group."),
    labeledField("inv-group-name", "Group name", nameInput, "Lowercase identifier such as support or operators."),
    rows.length ? search : el("p", { class: "secondary-text" }, "Approve a company access request before adding members."),
    count,
    rows.length ? list : null,
    labeledField("inv-group-comment", "Change reason", comment),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit),
  );
}
function inventoryBindingDialog(existingExternalID = "") {
  const w = data.workflow;
  const status = w.inventory_status || {};
  const approvedNodes = status.approved_nodes || [];
  const snapDevices = status.snapshot_devices || [];
  const existing = existingExternalID
    ? (w.inventory_bindings || []).find((b) => b.external_id === existingExternalID)
    : null;

  const nodeSelect = el(
    "select",
    {},
    ...approvedNodes.map((n) => el("option", { value: n.node_id }, `${n.name} (#${n.node_id})`)),
  );
  if (existing && approvedNodes.some((n) => n.node_id === existing.node_id)) {
    nodeSelect.value = existing.node_id;
  } else if (approvedNodes.length) {
    nodeSelect.value = approvedNodes[0].node_id;
  }
  const extMissing = Boolean(
    existingExternalID && !snapDevices.some((d) => d.external_id === existingExternalID),
  );
  const extSelect = el(
    "select",
    {},
    ...(extMissing
      ? [el("option", { value: existingExternalID }, `${existingExternalID} (missing from snapshot)`)]
      : []),
    ...snapDevices.map((d) =>
      el("option", { value: d.external_id }, d.tags?.length ? `${d.external_id} (${d.tags.join(", ")})` : d.external_id),
    ),
  );
  if (existingExternalID && extMissing) {
    extSelect.value = existingExternalID;
  } else if (existing && snapDevices.some((d) => d.external_id === existing.external_id)) {
    extSelect.value = existing.external_id;
  } else if (snapDevices.length) {
    extSelect.value = snapDevices[0].external_id;
  }
  if (existingExternalID) extSelect.disabled = true;

  const nodeFpBox = el("div", { class: "fp-box" }, "");
  const extFpBox = el("div", { class: "fp-box" }, "");
  const updateFingerprints = () => {
    const nodeObj = approvedNodes.find((n) => n.node_id === nodeSelect.value);
    const extObj = snapDevices.find((d) => d.external_id === extSelect.value);
    nodeFpBox.textContent = nodeObj ? nodeObj.fingerprint : "No approved node selected";
    extFpBox.textContent = extObj
      ? extObj.external_fingerprint
      : extMissing
        ? `${existingExternalID} is missing from the live snapshot; wait for it to reappear or remove the binding.`
        : "No snapshot device selected";
  };
  nodeSelect.addEventListener("change", updateFingerprints);
  extSelect.addEventListener("change", updateFingerprints);
  updateFingerprints();

  const verifiedCheck = el("input", { type: "checkbox" });
  const comment = el("input", {
    type: "text",
    placeholder: "Reason for this device binding",
    maxlength: "512",
    value: existingExternalID ? `Update binding for ${existingExternalID}` : "",
  });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = !extMissing;
  if (extMissing) {
    error.textContent = `External device ${existingExternalID} is not present in the live snapshot and cannot be re-bound until it reappears. Remove the binding if the device was retired.`;
  }
  const setError = (msg) => {
    error.textContent = msg;
    error.hidden = !msg;
  };
  const submit = button("Review changes", "primary", () => {
    if (extMissing) {
      setError(`External device ${existingExternalID} is missing from the live snapshot.`);
      return;
    }
    const nodeObj = approvedNodes.find((n) => n.node_id === nodeSelect.value);
    const extObj = snapDevices.find((d) => d.external_id === extSelect.value);
    if (!nodeObj || !extObj) {
      setError("Select both an approved Tailgate node and an external snapshot device.");
      return;
    }
    if (existingExternalID && extObj.external_id !== existingExternalID) {
      setError(`Selected external device does not match ${existingExternalID}.`);
      return;
    }
    if (!verifiedCheck.checked) {
      setError("Confirm that you verified both SHA-256 fingerprints out of band.");
      return;
    }
    const next = currentInventoryPolicy(data.workflow || w);
    next.bindings[extObj.external_id] = {
      node_id: nodeObj.node_id,
      fingerprint: nodeObj.fingerprint,
      external_fingerprint: extObj.external_fingerprint,
    };
    const reason = comment.value.trim() || `Bind ${extObj.external_id} to ${nodeObj.name} (#${nodeObj.node_id})`;
    return proposeInventoryPolicy(
      next,
      reason,
      [
        el("p", {}, "Binding external device ", el("strong", {}, extObj.external_id), ` to approved node ${nodeObj.name} (#${nodeObj.node_id}).`),
        el("p", { class: "secondary-text mono" }, `Node fingerprint: ${nodeObj.fingerprint}`),
        el("p", { class: "secondary-text mono" }, `External fingerprint: ${extObj.external_fingerprint}`),
      ],
      { errorEl: error, submitBtn: submit },
    );
  });
  submit.disabled = extMissing || !approvedNodes.length || !snapDevices.length;
  showDialog(
    existingExternalID ? `Edit binding ${existingExternalID}` : "Bind external device",
    el("p", {}, "Link an approved Tailgate node to an external inventory device from the latest snapshot. Verify both SHA-256 fingerprints out of band before submitting."),
    !snapDevices.length ? el("p", { class: "error" }, "No live snapshot devices are available. Resolve snapshot health before creating a binding.") : null,
    !approvedNodes.length ? el("p", { class: "error" }, "Approve at least one Tailgate device before creating a binding.") : null,
    labeledField("inv-bind-node", "Approved Tailgate node", nodeSelect),
    el("div", { class: "secondary-text" }, "Approved node receipt SHA-256 fingerprint"),
    nodeFpBox,
    labeledField("inv-bind-external", "External inventory device", extSelect),
    el("div", { class: "secondary-text" }, "Snapshot external SHA-256 fingerprint"),
    extFpBox,
    el("label", { class: "checkbox-row" }, verifiedCheck, el("span", {}, "I verified both SHA-256 fingerprints out of band")),
    labeledField("inv-bind-comment", "Change reason", comment),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit),
  );
}
function inventoryRemoveDialog(title, description, buildNextPolicy, defaultComment) {
  const comment = el("input", {
    type: "text",
    placeholder: "Reason for removal",
    maxlength: "512",
    value: defaultComment,
  });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const setError = (msg) => {
    error.textContent = msg;
    error.hidden = !msg;
  };
  const submit = button("Review removal", "danger", () => {
    const res = buildNextPolicy(currentInventoryPolicy(data.workflow));
    if (res.error) {
      setError(res.error);
      return;
    }
    return proposeInventoryPolicy(
      res.policy,
      comment.value.trim() || defaultComment,
      [el("p", {}, description)],
      { errorEl: error, submitBtn: submit },
    );
  });
  showDialog(
    title,
    el("p", {}, description),
    labeledField("inv-remove-comment", "Change reason", comment),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit),
  );
}
function inventoryAccessCard(w) {
  const status = w.inventory_status;
  const configured = Boolean(status?.configured || w.inventory_rules?.length || w.inventory_unavailable);
  if (!configured) return null;

  const canWrite = Boolean(w.writes && !w.blocked && !w.writes_paused && status?.configured);
  const rules = w.inventory_rules || [];
  const groupsMap = w.inventory_groups || {};
  const groupNames = Object.keys(groupsMap).sort();
  const bindings = w.inventory_bindings || status?.bindings || [];
  const labels = w.inventory_labels || {};
  const memberEmails = new Map(verifiedCompanyMembers(w).map((m) => [m.subject, m.email]));
  for (const r of w.requests || []) {
    if (r.subject && !memberEmails.has(r.subject)) memberEmails.set(r.subject, r.email);
  }

  const cardEl = el("section", { class: "card inventory-card", id: "inventory-access" });
  const primaryActionBtn = canWrite
    ? button(
        inventoryTab === "groups" ? "Add group" : inventoryTab === "bindings" ? "Bind device" : "Add rule",
        "primary",
        () => {
          if (inventoryTab === "groups") inventoryGroupDialog("");
          else if (inventoryTab === "bindings") inventoryBindingDialog("");
          else inventoryRuleDialog(-1);
        },
        { "data-focus-key": "inventory-primary-action" },
      )
    : null;
  const syncBtn = canWrite
    ? button(
        "Sync now",
        "secondary",
        () => workflowAction("inventory-sync", {}, { submitBtn: syncBtn }),
        { "data-focus-key": "inventory-sync-now" },
      )
    : null;

  cardEl.append(
    el(
      "div",
      { class: "inventory-card-head" },
      el("h2", {}, "Inventory access"),
      canWrite ? el("div", { class: "inventory-card-actions" }, syncBtn, primaryActionBtn) : null,
    ),
  );

  // Sync Health Strip
  const lastError = status?.last_error || null;
  const mismatchedBindings = bindings.filter((b) => b.status && b.status !== "matched");
  const isDegraded = Boolean(w.inventory_unavailable || lastError || (status && !status.guard_ready));

  const snapAgeText = status?.generated_at
    ? `Updated ${formatAgeShort(status.generated_at)}${status.max_age_seconds ? ` (max age ${formatDurationShort(status.max_age_seconds)})` : ""}`
    : "Snapshot unavailable";
  const snapBadge = w.inventory_unavailable
    ? el("span", { class: "badge pending" }, lastError?.category === "expired" ? "Expired" : lastError?.category === "conflict" ? "Conflict" : lastError?.category === "rollback" ? "Rollback" : "Unavailable")
    : el("span", { class: "badge green" }, "Fresh");

  const guardReady = status ? Boolean(status.guard_ready) : !w.inventory_unavailable;
  const guardText = guardReady
    ? `Guard active${status?.guard_heartbeat_at ? ` (${formatAgeShort(status.guard_heartbeat_at)})` : ""}`
    : "Guard heartbeat missing or stale";
  const guardBadge = guardReady
    ? el("span", { class: "badge green" }, "Healthy")
    : el("span", { class: "badge pending" }, "Unready");

  let leaseText = "No active lease";
  if (status?.expires_at) {
    const remSec = (Date.parse(status.expires_at) - Date.now()) / 1000;
    leaseText = Number.isFinite(remSec) && remSec > 0 ? `Expires in ${formatDurationShort(remSec)}` : "Expired";
  }

  cardEl.append(
    el(
      "div",
      { class: "inventory-health-strip" + (isDegraded ? " degraded" : "") },
      el("div", { class: "inventory-health-item" }, el("span", { class: "inventory-health-label" }, "Snapshot:"), el("span", {}, snapAgeText), snapBadge),
      el("span", { class: "inventory-health-sep", "aria-hidden": "true" }, "|"),
      el("div", { class: "inventory-health-item" }, el("span", { class: "inventory-health-label" }, "Guard heartbeat:"), el("span", {}, guardText), guardBadge),
      el("span", { class: "inventory-health-sep", "aria-hidden": "true" }, "|"),
      el("div", { class: "inventory-health-item" }, el("span", { class: "inventory-health-label" }, "Lease:"), el("span", {}, leaseText)),
    ),
  );

  // Diagnostic Alert for exact error cause & affected bindings
  if (lastError || w.inventory_unavailable || mismatchedBindings.length) {
    const diag = el("div", { class: "inventory-diagnostics", role: "alert" });
    if (lastError) {
      diag.append(el("p", {}, el("strong", {}, inventoryErrorLabel(lastError.category) + ": "), lastError.message));
    } else if (w.inventory_unavailable) {
      diag.append(el("p", {}, el("strong", {}, "Snapshot unavailable: "), "The inventory snapshot is unavailable or expired."));
    }
    if (mismatchedBindings.length) {
      diag.append(
        el("p", {}, el("strong", {}, `${mismatchedBindings.length} affected ${mismatchedBindings.length === 1 ? "binding" : "bindings"}:`)),
        el(
          "ul",
          {},
          ...mismatchedBindings.map((b) =>
            el("li", {}, `${b.external_id} → ${b.node_name || "device"} (#${b.node_id}): ${b.detail || bindingStatusMeta(b.status).label}`),
          ),
        ),
      );
    }
    cardEl.append(diag);
  }

  // 3-Tab Bar
  const panelContainer = el("div", { class: "inventory-panel" });
  const renderTabPanel = () => {
    if (primaryActionBtn) {
      primaryActionBtn.textContent =
        inventoryTab === "groups" ? "Add group" : inventoryTab === "bindings" ? "Bind device" : "Add rule";
    }
    if (inventoryTab === "rules") {
      if (!rules.length) {
        panelContainer.replaceChildren(el("p", { class: "inventory-empty" }, "No inventory rules configured."));
        return;
      }
      const rows = rules.map((rule, idx) => {
        const audience = (w.inherited_access || []).find(
          (a) =>
            a.rule?.group === rule.group &&
            a.rule?.tag === rule.tag &&
            JSON.stringify(a.rule?.ports || []) === JSON.stringify(rule.ports || []),
        );
        const uCount = audience?.users?.length || 0;
        const dCount = audience?.destinations?.length || 0;
        const reachText = `${uCount} ${uCount === 1 ? "user" : "users"} → ${dCount} ${dCount === 1 ? "device" : "devices"}`;
        const humanLabel = labels[rule.tag];
        const portsCell = rule.ports.includes("*")
          ? el("span", {}, "Full network access")
          : el("span", { class: "port-chip" }, rule.ports.join(", "));
        return el(
          "tr",
          {},
          el("td", {}, el("strong", {}, rule.group)),
          el(
            "td",
            {},
            humanLabel ? el("div", {}, humanLabel) : null,
            el("div", { class: "mono secondary-text" }, rule.tag),
          ),
          el("td", {}, portsCell),
          el("td", { class: "secondary-text" }, reachText),
          canWrite
            ? el(
                "td",
                { class: "inventory-actions-col" },
                el(
                  "div",
                  { class: "inventory-row-actions" },
                  button("Edit", "secondary inventory-edit-btn", () => inventoryRuleDialog(idx), { "data-focus-key": `inv-rule-edit:${idx}` }),
                  el(
                    "button",
                    {
                      type: "button",
                      class: "inventory-remove-btn",
                      "data-focus-key": `inv-rule-remove:${idx}`,
                      onclick: () =>
                        inventoryRemoveDialog(
                          "Remove inventory rule",
                          `Remove rule granting ${rule.group} access to ${rule.tag}?`,
                          (next) => {
                            const origKey = JSON.stringify([rule.group, rule.tag, [...(rule.ports || [])].sort()]);
                            const matchIdx = next.rules.findIndex(
                              (r) => JSON.stringify([r.group, r.tag, [...(r.ports || [])].sort()]) === origKey,
                            );
                            if (matchIdx < 0) {
                              return { error: "This inventory rule changed or was removed; refresh and try again." };
                            }
                            next.rules.splice(matchIdx, 1);
                            return { policy: next };
                          },
                          `Remove inventory rule: ${rule.group} → ${rule.tag}`,
                        ),
                    },
                    "Remove",
                  ),
                ),
              )
            : null,
        );
      });
      panelContainer.replaceChildren(
        el(
          "div",
          { class: "table-scroll" },
          el(
            "table",
            {},
            el(
              "thead",
              {},
              el(
                "tr",
                {},
                el("th", { scope: "col" }, "Group"),
                el("th", { scope: "col" }, "Inventory tag"),
                el("th", { scope: "col" }, "Allowed ports"),
                el("th", { scope: "col" }, "Active reach"),
                canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null,
              ),
            ),
            el("tbody", {}, ...rows),
          ),
        ),
      );
      return;
    }

    if (inventoryTab === "groups") {
      if (!groupNames.length) {
        panelContainer.replaceChildren(el("p", { class: "inventory-empty" }, "No inventory groups configured."));
        return;
      }
      const rows = groupNames.map((name) => {
        const subjects = groupsMap[name] || [];
        const emails = subjects.map((s) => memberEmails.get(s) || s);
        const ruleCount = rules.filter((r) => r.group === name).length;
        return el(
          "tr",
          {},
          el("td", {}, el("strong", {}, name)),
          el(
            "td",
            {},
            el("div", {}, emails.length ? emails.join(", ") : "No members"),
            el("div", { class: "secondary-text" }, `${subjects.length} ${subjects.length === 1 ? "member" : "members"}`),
          ),
          el("td", { class: "secondary-text" }, `${ruleCount} ${ruleCount === 1 ? "rule" : "rules"}`),
          canWrite
            ? el(
                "td",
                { class: "inventory-actions-col" },
                el(
                  "div",
                  { class: "inventory-row-actions" },
                  button("Edit", "secondary inventory-edit-btn", () => inventoryGroupDialog(name), { "data-focus-key": `inv-group-edit:${name}` }),
                  el(
                    "button",
                    {
                      type: "button",
                      class: "inventory-remove-btn",
                      "data-focus-key": `inv-group-remove:${name}`,
                      onclick: () =>
                        inventoryRemoveDialog(
                          `Remove group ${name}`,
                          `Remove inventory group ${name}?`,
                          (next) => {
                            const refs = next.rules.filter((r) => r.group === name);
                            if (refs.length) {
                              return { error: `Remove ${refs.length} rule(s) referencing "${name}" before deleting this group.` };
                            }
                            delete next.groups[name];
                            return { policy: next };
                          },
                          `Remove inventory group: ${name}`,
                        ),
                    },
                    "Remove",
                  ),
                ),
              )
            : null,
        );
      });
      panelContainer.replaceChildren(
        el(
          "div",
          { class: "table-scroll" },
          el(
            "table",
            {},
            el(
              "thead",
              {},
              el(
                "tr",
                {},
                el("th", { scope: "col" }, "Group"),
                el("th", { scope: "col" }, "Members"),
                el("th", { scope: "col" }, "Rules"),
                canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null,
              ),
            ),
            el("tbody", {}, ...rows),
          ),
        ),
      );
      return;
    }

    // Bindings tab
    if (!bindings.length) {
      panelContainer.replaceChildren(el("p", { class: "inventory-empty" }, "No device bindings configured."));
      return;
    }
    const rows = bindings.map((b) => {
      const meta = bindingStatusMeta(b.status);
      return el(
        "tr",
        {},
        el(
          "td",
          {},
          el("strong", {}, b.external_id),
          el("div", { class: "mono secondary-text", title: b.external_fingerprint }, shortFingerprint(b.external_fingerprint)),
        ),
        el(
          "td",
          {},
          el("div", {}, `${b.node_name || "device"} (#${b.node_id})`),
          el("div", { class: "mono secondary-text", title: b.fingerprint }, shortFingerprint(b.fingerprint)),
        ),
        el("td", {}, b.tags?.length ? el("span", { class: "port-chip" }, b.tags.join(", ")) : el("span", { class: "secondary-text" }, "—")),
        el(
          "td",
          {},
          el("span", { class: meta.cls }, meta.label),
          b.detail ? el("div", { class: "secondary-text" }, b.detail) : null,
        ),
        canWrite
          ? el(
              "td",
              { class: "inventory-actions-col" },
              el(
                "div",
                { class: "inventory-row-actions" },
                button("Edit", "secondary inventory-edit-btn", () => inventoryBindingDialog(b.external_id), { "data-focus-key": `inv-bind-edit:${b.external_id}` }),
                el(
                  "button",
                  {
                    type: "button",
                    class: "inventory-remove-btn",
                    "data-focus-key": `inv-bind-remove:${b.external_id}`,
                    onclick: () =>
                      inventoryRemoveDialog(
                        `Remove binding ${b.external_id}`,
                        `Unbind external device ${b.external_id} from ${b.node_name || "device"} (#${b.node_id})?`,
                        (next) => {
                          delete next.bindings[b.external_id];
                          return { policy: next };
                        },
                        `Remove device binding: ${b.external_id}`,
                      ),
                  },
                  "Remove",
                ),
              ),
            )
          : null,
      );
    });
    panelContainer.replaceChildren(
      el(
        "div",
        { class: "table-scroll" },
        el(
          "table",
          {},
          el(
            "thead",
            {},
            el(
              "tr",
              {},
              el("th", { scope: "col" }, "External device"),
              el("th", { scope: "col" }, "Approved node"),
              el("th", { scope: "col" }, "Tags"),
              el("th", { scope: "col" }, "Status"),
              canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null,
            ),
          ),
          el("tbody", {}, ...rows),
        ),
      ),
    );
  };

  const tabDefs = [
    { id: "rules", label: `Rules (${rules.length})` },
    { id: "groups", label: `Groups (${groupNames.length})` },
    { id: "bindings", label: `Device bindings (${bindings.length})` },
  ];
  const tabButtons = tabDefs.map((t) =>
    el(
      "button",
      {
        type: "button",
        role: "tab",
        class: "inventory-tab",
        "data-tab": t.id,
        "aria-selected": inventoryTab === t.id ? "true" : "false",
        onclick: () => {
          inventoryTab = t.id;
          for (const btn of tabButtons) {
            btn.setAttribute("aria-selected", btn.getAttribute("data-tab") === inventoryTab ? "true" : "false");
          }
          renderTabPanel();
        },
      },
      t.label,
    ),
  );
  cardEl.append(
    el("div", { class: "inventory-tabs", role: "tablist", "aria-label": "Inventory access sections" }, ...tabButtons),
    panelContainer,
    el("p", { class: "inventory-footer-note" }, "Changes create a pending proposal and apply immediately after approval without restarting the console."),
  );
  renderTabPanel();
  return cardEl;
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
let dynamicActiveTab = "rules";

function cloneDynamicPolicyState(w) {
  const src = w?.dynamic_policy || {};
  return {
    identity_groups: (src.identity_groups || []).map((g) => ({
      name: g.name,
      description: g.description || "",
      user_ids: [...(g.user_ids || [])],
    })),
    dynamic_groups: (src.dynamic_groups || []).map((g) => ({
      name: g.name,
      description: g.description || "",
      match: {
        asset_types: [...(g.match?.asset_types || [])],
        asset_roles: [...(g.match?.asset_roles || [])],
        hostings: [...(g.match?.hostings || [])],
        countries: [...(g.match?.countries || [])],
        environments: [...(g.match?.environments || [])],
        projects: [...(g.match?.projects || [])],
      },
    })),
    port_profiles: (src.port_profiles || []).map((pp) => ({
      name: pp.name,
      description: pp.description || "",
      ports: [...(pp.ports || [])],
    })),
    rules: (src.rules || []).map((r) => ({
      id: r.id,
      kind: r.kind || "app",
      name: r.name,
      source: { kind: r.source?.kind || "", name: r.source?.name || "" },
      destination: { kind: r.destination?.kind || "", name: r.destination?.name || "" },
      port_profiles: [...(r.port_profiles || [])],
      ports: [...(r.ports || [])],
      ssh_users: [...(r.ssh_users || [])],
      privileged: Boolean(r.privileged),
      enabled: Boolean(r.enabled),
      description: r.description || "",
    })),
  };
}

function formatDynamicMatchSummary(match) {
  if (!match) return "None";
  const parts = [];
  if (match.asset_types?.length) parts.push("Type = " + match.asset_types.map(assetLabel).join(" | "));
  if (match.asset_roles?.length) parts.push("Role = " + match.asset_roles.map(assetLabel).join(" | "));
  if (match.hostings?.length) parts.push("Hosting = " + match.hostings.map(assetLabel).join(" | "));
  if (match.countries?.length) parts.push("Country = " + match.countries.map(assetLabel).join(" | "));
  if (match.environments?.length) parts.push("Env = " + match.environments.map(assetLabel).join(" | "));
  if (match.projects?.length) parts.push("Project = " + match.projects.map(assetLabel).join(" | "));
  return parts.join(" AND ") || "None";
}

function submitDynamicPolicyChange(mutator, defaultComment, { errorEl, submitBtn, comment, privilegedOnly = false } = {}) {
  const wf = data?.workflow;
  if (!wf) return;
  const next = cloneDynamicPolicyState(wf);
  mutator(next);
  workflowAction(privilegedOnly ? "privileged-dynamic-propose" : "dynamic-propose", {
    revision: wf.revision,
    inventory: wf.inventory,
    comment: (comment || defaultComment || "").trim(),
    dynamic_policy: next,
  }, { errorEl, submitBtn });
}

function isEntityReferencedByPrivilegedRule(pol, kind, name) {
  if (!name || !pol?.rules?.length) return false;
  return pol.rules.some((r) => {
    if (!r.privileged && r.kind !== "ssh") return false;
    if (kind === "identity_group" || kind === "dynamic_group") {
      return (r.source?.kind === kind && r.source?.name === name) ||
        (r.destination?.kind === kind && r.destination?.name === name);
    }
    if (kind === "port_profile") {
      return (r.port_profiles || []).includes(name);
    }
    return false;
  });
}

const SENSITIVE_DYNAMIC_ROLES = new Set(["control-plane", "database", "migration-gateway"]);

function splitDynamicSlugs(val) {
  return String(val || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function slugifyDynamic(str) {
  return String(str || "")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 32);
}

function collectFleetTaxonomyOptions(w) {
  const roles = new Set();
  const hostings = new Set();
  const countries = new Set();
  const environments = new Set();
  const projects = new Set();
  const add = (set, v) => {
    const clean = String(v || "").trim().toLowerCase();
    if (clean && clean !== "unknown") set.add(clean);
  };
  for (const d of (w?.devices || [])) {
    const t = d.taxonomy;
    if (!t) continue;
    add(roles, t.asset_role);
    add(hostings, t.hosting);
    add(countries, t.country);
    add(environments, t.environment);
    for (const p of (t.projects || [])) add(projects, p);
  }
  for (const n of (data?.nodes || [])) {
    add(roles, n.assetRole);
    add(hostings, n.location);
    add(countries, n.country);
    add(environments, n.environment);
    for (const p of (n.projects || [])) add(projects, p);
  }
  const sort = (s) => [...s].sort();
  return {
    roles: sort(roles),
    hostings: sort(hostings),
    countries: sort(countries),
    environments: sort(environments),
    projects: sort(projects),
  };
}

function quickPickChipsRow(input, options, { single = false, onChange = null } = {}) {
  if (!options?.length) return null;
  const chips = options.slice(0, 12).map((opt) => {
    const chip = el("button", {
      type: "button",
      class: "quick-pick-chip",
      onclick: () => {
        if (single) {
          input.value = opt;
        } else {
          const cur = splitDynamicSlugs(input.value);
          const idx = cur.indexOf(opt);
          if (idx >= 0) cur.splice(idx, 1);
          else cur.push(opt);
          input.value = cur.join(", ");
        }
        syncChipStates();
        if (onChange) onChange();
      },
    }, assetLabel(opt));
    chip.dataset.slug = opt;
    return chip;
  });
  const syncChipStates = () => {
    const active = single
      ? new Set([String(input.value || "").trim().toLowerCase()])
      : new Set(splitDynamicSlugs(input.value));
    for (const chip of chips) {
      const selected = active.has(chip.dataset.slug);
      chip.classList.toggle("active", selected);
      chip.setAttribute("aria-pressed", selected ? "true" : "false");
    }
  };
  input.addEventListener("input", () => {
    syncChipStates();
    if (onChange) onChange();
  });
  syncChipStates();
  return el("div", { class: "quick-pick-chips" }, ...chips);
}

function matchesDynamicGroupPreview(d, match) {
  const t = d?.taxonomy;
  if (!t) return false;
  if (match.asset_types?.length) {
    if (!t.asset_type || t.asset_type === "unknown" || !match.asset_types.includes(t.asset_type)) return false;
    if (t.asset_type === "personal-device" && (d.device_class === "workload" || d.exclude_user_grants)) return false;
  }
  if (match.asset_roles?.length) {
    if (!t.asset_role || t.asset_role === "unknown" || !match.asset_roles.includes(t.asset_role)) return false;
  }
  if (match.hostings?.length) {
    if (!t.hosting || t.hosting === "unknown" || !match.hostings.includes(t.hosting)) return false;
  }
  if (match.countries?.length) {
    if (!t.country || t.country === "unknown" || !match.countries.includes(t.country)) return false;
  }
  if (match.environments?.length) {
    if (!t.environment || t.environment === "unknown" || !match.environments.includes(t.environment)) return false;
  }
  if (match.projects?.length) {
    const projs = (t.projects || []).filter((p) => p && p !== "unknown");
    if (!projs.some((p) => match.projects.includes(p))) return false;
  }
  return true;
}

function evaluateDynamicGroupPreview(w, match) {
  const hasPredicate = Boolean(
    match?.asset_types?.length || match?.asset_roles?.length || match?.hostings?.length ||
    match?.countries?.length || match?.environments?.length || match?.projects?.length,
  );
  const effectiveIDs = w?.effective_plan?.device_ids ? new Set(w.effective_plan.device_ids) : null;
  const approvedDevices = (w?.devices || []).filter((d) =>
    effectiveIDs ? effectiveIDs.has(d.id) : Boolean(d.approved && !d.quarantined),
  );
  if (!hasPredicate) {
    return { valid: false, matched: [], totalApproved: approvedDevices.length, sensitiveRolesFound: [] };
  }
  const matched = approvedDevices.filter((d) => matchesDynamicGroupPreview(d, match));
  const sensitiveSet = new Set();
  for (const r of (match.asset_roles || [])) {
    if (SENSITIVE_DYNAMIC_ROLES.has(r)) sensitiveSet.add(r);
  }
  for (const d of matched) {
    if (d.taxonomy?.asset_role && SENSITIVE_DYNAMIC_ROLES.has(d.taxonomy.asset_role)) {
      sensitiveSet.add(d.taxonomy.asset_role);
    }
  }
  return {
    valid: true,
    matched,
    totalApproved: approvedDevices.length,
    sensitiveRolesFound: [...sensitiveSet].sort(),
  };
}

function evaluateIdentityGroupPreview(w, userIDs) {
  const idSet = new Set(userIDs || []);
  const users = (w?.users || []).filter((u) => u.status === "approved" && idSet.has(u.id));
  const devByID = Object.fromEntries((w?.devices || []).map((d) => [d.id, d]));
  const seen = new Set();
  const personalDevices = [];
  for (const u of users) {
    for (const did of (u.device_ids || [])) {
      if (seen.has(did)) continue;
      seen.add(did);
      const d = devByID[did];
      if (!d || !d.approved || d.quarantined) continue;
      if (d.device_class === "workload" || d.exclude_user_grants || d.device_class === "shared") continue;
      if (d.taxonomy && d.taxonomy.asset_type && d.taxonomy.asset_type !== "personal-device") continue;
      personalDevices.push(d);
    }
  }
  const privilegedReady = personalDevices.filter((d) => d.privileged_approved).length;
  return {
    memberCount: users.length,
    personalDevices,
    privilegedReadyCount: privilegedReady,
    awaitingPrivilegedCount: personalDevices.length - privilegedReady,
  };
}

function hasWidePortSpecPreview(specs) {
  let total = 0;
  for (const spec of (specs || [])) {
    const colon = spec.indexOf(":");
    if (colon <= 0) continue;
    const proto = spec.slice(0, colon);
    const rest = spec.slice(colon + 1);
    if (proto !== "tcp" && proto !== "udp") continue;
    if (rest === "*") return true;
    const dash = rest.indexOf("-");
    if (dash > 0) {
      const start = Number(rest.slice(0, dash));
      const end = Number(rest.slice(dash + 1));
      if (!Number.isInteger(start) || !Number.isInteger(end) || end < start) return true;
      const span = end - start + 1;
      if (span > 32) return true;
      total += span;
    } else {
      total += 1;
    }
    if (total > 64) return true;
  }
  return false;
}

function portListOverlapsExactPreview(specs, exact) {
  const idx = String(exact || "").indexOf(":");
  if (idx <= 0) return false;
  const proto = exact.slice(0, idx);
  const portNum = Number(exact.slice(idx + 1));
  if (!Number.isInteger(portNum)) return false;
  for (const spec of (specs || [])) {
    if (spec === exact) return true;
    const c = spec.indexOf(":");
    if (c <= 0 || spec.slice(0, c) !== proto) continue;
    const rest = spec.slice(c + 1);
    if (rest === "*") return true;
    const d = rest.indexOf("-");
    if (d <= 0) continue;
    const start = Number(rest.slice(0, d));
    const end = Number(rest.slice(d + 1));
    if (Number.isInteger(start) && Number.isInteger(end) && portNum >= start && portNum <= end) return true;
  }
  return false;
}

function evaluateRulePrivilegePreview(rule, pol, w, inlineDstGroup = null, inlinePortProfile = null) {
  const reasons = [];
  if (rule.kind === "ssh" || (rule.ssh_users || []).length > 0) {
    reasons.push("Explicit SSH (TCP 22) requires separate privileged review");
  }
  if (rule.privileged && rule.kind !== "ssh") {
    reasons.push("Rule is marked privileged");
  }
  const allProfiles = [...(pol?.port_profiles || [])];
  if (inlinePortProfile) allProfiles.push(inlinePortProfile);
  const profileMap = Object.fromEntries(allProfiles.map((pp) => [pp.name, pp]));
  const hasAllNonSSH = (rule.port_profiles || []).includes("all-non-ssh");
  if (rule.kind !== "ssh" && rule.source?.kind !== "builtin_my_devices" && hasAllNonSSH) {
    reasons.push("all-non-ssh on group rules requires separate privileged review");
  }
  const resolvedPorts = [];
  if (rule.kind === "ssh") {
    resolvedPorts.push("tcp:22");
  } else if (hasAllNonSSH) {
    resolvedPorts.push("tcp:1-21", "tcp:23-65535", "udp:1-65535");
  } else {
    for (const pn of (rule.port_profiles || [])) {
      if (profileMap[pn]) resolvedPorts.push(...(profileMap[pn].ports || []));
    }
    resolvedPorts.push(...(rule.ports || []));
  }
  if (rule.kind !== "ssh" && rule.source?.kind !== "builtin_my_devices" && !hasAllNonSSH && hasWidePortSpecPreview(resolvedPorts)) {
    reasons.push("Wide port range (>32 ports per range or >64 total ports) requires separate privileged review");
  }
  let dstDevices = [];
  if (rule.destination?.kind === "dynamic_group") {
    const dg = (inlineDstGroup && inlineDstGroup.name === rule.destination.name)
      ? inlineDstGroup
      : (pol?.dynamic_groups || []).find((g) => g.name === rule.destination.name);
    if (dg) {
      const preview = evaluateDynamicGroupPreview(w, dg.match);
      dstDevices = preview.matched;
      for (const role of preview.sensitiveRolesFound) {
        reasons.push(`Targets sensitive role "${role}"`);
      }
    }
  }
  for (const d of dstDevices) {
    for (const svc of (w?.services || [])) {
      if (svc.privileged && svc.destination_id === d.id && portListOverlapsExactPreview(resolvedPorts, svc.port)) {
        reasons.push(`Overlaps privileged service "${svc.name}" on ${d.name}`);
      }
    }
  }
  return { privileged: reasons.length > 0, reasons: [...new Set(reasons)] };
}

function confirmDynamicRemove(title, message, mutator, defaultComment, privilegedOnly = false) {
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const confirm = button("Propose removal", "danger", () =>
    submitDynamicPolicyChange(mutator, defaultComment, { errorEl: error, submitBtn: confirm, privilegedOnly }));
  showDialog(title,
    el("p", {}, message),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), confirm));
}

function confirmDynamicRuleToggle(r, isPriv) {
  const nextEnabled = !r.enabled;
  // Disabling any rule (including privileged/SSH) uses the standard lane safely;
  // re-enabling a privileged/SSH rule requires separate privileged review.
  const privilegedOnly = Boolean(nextEnabled && isPriv);
  const verb = nextEnabled ? "Enable" : "Disable";
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const commentInput = el("input", {
    id: "dyn-toggle-comment",
    type: "text",
    maxlength: 512,
    placeholder: `${verb} dynamic rule ${r.id}`,
  });
  const confirm = button(
    nextEnabled ? (privilegedOnly ? "Propose privileged enable" : "Propose enable") : "Propose disable",
    nextEnabled ? "primary" : "danger",
    () =>
      submitDynamicPolicyChange(
        (next) => {
          const item = next.rules.find((entry) => entry.id === r.id);
          if (item) item.enabled = nextEnabled;
        },
        `${verb} dynamic rule: ${r.id}`,
        { errorEl: error, submitBtn: confirm, comment: commentInput.value.trim(), privilegedOnly },
      ),
  );
  showDialog(
    `${verb} dynamic rule ${r.id}`,
    el("p", {}, nextEnabled
      ? (privilegedOnly
        ? `Re-enabling "${r.name}" (${r.id}) restores privileged / SSH access and will be submitted through the separate privileged review lane.`
        : `Create a reviewable proposal re-enabling "${r.name}" (${r.id})?`)
      : `Create a reviewable proposal disabling "${r.name}" (${r.id})? Its definition stays saved so you can re-enable it later, and all compiled grants from this rule are withdrawn upon approval.`),
    el("div", { class: "form-field" }, el("label", { for: "dyn-toggle-comment" }, "Review note"), commentInput),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), confirm),
  );
}

function dynamicIdentityGroupDialog(existingName) {
  const wf = data?.workflow;
  if (!wf) return;
  const pol = cloneDynamicPolicyState(wf);
  const existing = existingName ? pol.identity_groups.find((g) => g.name === existingName) : null;
  const nameInput = el("input", { id: "dyn-ig-name", type: "text", maxlength: 32, value: existing?.name || "", placeholder: "e.g. new-stack-dev", disabled: Boolean(existing) });
  const descInput = el("input", { id: "dyn-ig-desc", type: "text", maxlength: 256, value: existing?.description || "", placeholder: "Optional description" });
  const eligibleUsers = (wf.users || []).filter((u) => u.status === "approved");
  const eligibleIDs = new Set(eligibleUsers.map((u) => u.id));
  const rawExistingIDs = existing?.user_ids || [];
  const droppedRevokedCount = rawExistingIDs.filter((id) => !eligibleIDs.has(id)).length;
  const selected = new Set(rawExistingIDs.filter((id) => eligibleIDs.has(id)));
  const privRef = existing ? isEntityReferencedByPrivilegedRule(pol, "identity_group", existing.name) : false;
  const privLaneCheck = el("input", { id: "dyn-ig-priv-lane", type: "checkbox", checked: privRef });
  const previewBox = el("div", { class: "wizard-preview-box" });
  const updatePreview = () => {
    const info = evaluateIdentityGroupPreview(wf, selected);
    const names = info.personalDevices.slice(0, 6).map((d) => d.name).join(", ");
    const extra = info.personalDevices.length > 6 ? ` +${info.personalDevices.length - 6} more` : "";
    previewBox.replaceChildren(
      el("strong", {}, `${info.memberCount} verified ${info.memberCount === 1 ? "member" : "members"} · ${info.personalDevices.length} eligible personal ${info.personalDevices.length === 1 ? "device" : "devices"}`),
      info.personalDevices.length
        ? el("div", { class: "secondary-text" }, `${names}${extra}${info.privilegedReadyCount ? ` · ${info.privilegedReadyCount} privileged-authorized` : ""}`)
        : el("div", { class: "secondary-text" }, "Select verified members to see their eligible personal devices."),
    );
  };
  const userChecks = el("div", { class: "permission-list" },
    ...(eligibleUsers.length
      ? eligibleUsers.map((u) => {
          const cb = el("input", {
            type: "checkbox",
            checked: selected.has(u.id),
            onchange: () => {
              if (cb.checked) selected.add(u.id);
              else selected.delete(u.id);
              updatePreview();
            },
          });
          return el("label", { class: "route-item" }, cb, el("span", {}, `${u.name || u.email} (${u.email})`));
        })
      : [el("p", { class: "secondary-text" }, "No approved company members found.")]));
  updatePreview();
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button("Propose identity group", "primary", () => {
    const name = nameInput.value.trim().toLowerCase();
    submitDynamicPolicyChange((next) => {
      const entry = { name, description: descInput.value.trim(), user_ids: [...selected] };
      const idx = next.identity_groups.findIndex((g) => g.name === name);
      if (idx >= 0) next.identity_groups[idx] = entry;
      else next.identity_groups.push(entry);
    }, `${existing ? "Update" : "Add"} identity group: ${name}`, { errorEl: error, submitBtn: submit, privilegedOnly: privLaneCheck.checked });
  });
  showDialog(existing ? `Edit identity group ${existing.name}` : "Add identity group",
    el("p", { class: "secondary-text" }, "Identity groups expand at compile time only to approved, non-excluded personal devices owned by verified members."),
    droppedRevokedCount > 0
      ? el("p", {}, el("span", { class: "pill amber" }, `${droppedRevokedCount} revoked or unverified member${droppedRevokedCount === 1 ? "" : "s"} will be removed when proposed`))
      : null,
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "dyn-ig-name" }, "Group slug"), nameInput),
      el("div", { class: "form-field" }, el("label", { for: "dyn-ig-desc" }, "Description"), descInput)),
    el("div", { class: "form-field" }, el("label", {}, "Verified members"), userChecks),
    previewBox,
    el("label", { class: "route-item" }, privLaneCheck, el("span", {}, "Submit via separate privileged review lane" + (privRef ? " (referenced by a privileged / SSH rule)" : ""))),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function renderDynamicMatchPreviewBox(container, wf, match) {
  const preview = evaluateDynamicGroupPreview(wf, match);
  if (!preview.valid) {
    container.replaceChildren(
      el("strong", {}, "Live match preview"),
      el("div", { class: "secondary-text" }, "Select at least one attribute above to preview matching approved devices."),
    );
    return preview;
  }
  const names = preview.matched.slice(0, 8).map((d) => d.name).join(", ");
  const extra = preview.matched.length > 8 ? ` +${preview.matched.length - 8} more` : "";
  container.replaceChildren(
    el("div", { class: "wizard-preview-head" },
      el("strong", {}, `Matches ${preview.matched.length} approved ${preview.matched.length === 1 ? "device" : "devices"}`),
      el("span", { class: preview.matched.length ? "pill" : "pill muted" }, `${preview.matched.length} of ${preview.totalApproved}`)),
    preview.matched.length
      ? el("div", { class: "secondary-text" }, names + extra)
      : el("div", { class: "secondary-text" }, "No approved devices currently have all selected ledger classifications. Matching devices will join automatically once classified."),
    preview.sensitiveRolesFound.length
      ? el("div", { class: "wizard-preview-warn" },
          el("span", { class: "pill amber" }, `Sensitive role: ${preview.sensitiveRolesFound.join(", ")}`),
          el("span", { class: "secondary-text" }, " Rules targeting this group will require separate privileged review."))
      : null,
  );
  return preview;
}

function dynamicGroupDialog(existingName) {
  const wf = data?.workflow;
  if (!wf) return;
  const pol = cloneDynamicPolicyState(wf);
  const existing = existingName ? pol.dynamic_groups.find((g) => g.name === existingName) : null;
  const m = existing?.match || {};
  const fleetOpts = collectFleetTaxonomyOptions(wf);
  const nameInput = el("input", { id: "dyn-dg-name", type: "text", maxlength: 32, value: existing?.name || "", placeholder: "e.g. alpha-uat-servers", disabled: Boolean(existing) });
  const descInput = el("input", { id: "dyn-dg-desc", type: "text", maxlength: 256, value: existing?.description || "", placeholder: "Optional description" });
  const typeSet = new Set(m.asset_types || []);
  const previewBox = el("div", { class: "wizard-preview-box" });
  const rolesInput = el("input", { id: "dyn-dg-roles", type: "text", value: (m.asset_roles || []).join(", "), placeholder: "e.g. uat-server, kiosk" });
  const hostingsInput = el("input", { id: "dyn-dg-hostings", type: "text", value: (m.hostings || []).join(", "), placeholder: "e.g. hetzner, on-prem" });
  const countriesInput = el("input", { id: "dyn-dg-countries", type: "text", value: (m.countries || []).join(", "), placeholder: "e.g. germany, japan" });
  const envsInput = el("input", { id: "dyn-dg-envs", type: "text", value: (m.environments || []).join(", "), placeholder: "e.g. uat, prod" });
  const projectsInput = el("input", { id: "dyn-dg-projects", type: "text", value: (m.projects || []).join(", "), placeholder: "e.g. alpha, beta" });
  const currentMatch = () => ({
    asset_types: [...typeSet],
    asset_roles: splitDynamicSlugs(rolesInput.value),
    hostings: splitDynamicSlugs(hostingsInput.value),
    countries: splitDynamicSlugs(countriesInput.value),
    environments: splitDynamicSlugs(envsInput.value),
    projects: splitDynamicSlugs(projectsInput.value),
  });
  const updatePreview = () => renderDynamicMatchPreviewBox(previewBox, wf, currentMatch());
  const typeChecks = el("div", { class: "asset-badges" }, ...["personal-device", "shared-device", "server"].map((t) => {
    const cb = el("input", {
      type: "checkbox",
      id: `dyn-dg-type-${t}`,
      checked: typeSet.has(t),
      onchange: () => {
        if (cb.checked) typeSet.add(t);
        else typeSet.delete(t);
        updatePreview();
      },
    });
    return el("label", { class: "route-item" }, cb, el("span", {}, assetLabel(t)));
  }));
  for (const inp of [rolesInput, hostingsInput, countriesInput, envsInput, projectsInput]) {
    inp.addEventListener("input", updatePreview);
  }
  const privRef = existing ? isEntityReferencedByPrivilegedRule(pol, "dynamic_group", existing.name) : false;
  const privLaneCheck = el("input", { id: "dyn-dg-priv-lane", type: "checkbox", checked: privRef });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button("Propose dynamic group", "primary", () => {
    const name = nameInput.value.trim().toLowerCase();
    submitDynamicPolicyChange((next) => {
      const entry = {
        name,
        description: descInput.value.trim(),
        match: currentMatch(),
      };
      const idx = next.dynamic_groups.findIndex((g) => g.name === name);
      if (idx >= 0) next.dynamic_groups[idx] = entry;
      else next.dynamic_groups.push(entry);
    }, `${existing ? "Update" : "Add"} dynamic group: ${name}`, { errorEl: error, submitBtn: submit, privilegedOnly: privLaneCheck.checked });
  });
  updatePreview();
  showDialog(existing ? `Edit dynamic group ${existing.name}` : "Add dynamic group",
    el("p", { class: "secondary-text" }, "All populated fields are combined with AND. Unknown or unclassified devices are always excluded."),
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-name" }, "Group slug"), nameInput),
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-desc" }, "Description"), descInput)),
    el("div", { class: "form-field" }, el("label", {}, "Asset types"), typeChecks),
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-roles" }, "Roles (comma-separated)"), rolesInput, quickPickChipsRow(rolesInput, fleetOpts.roles, { onChange: updatePreview })),
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-hostings" }, "Hostings"), hostingsInput, quickPickChipsRow(hostingsInput, fleetOpts.hostings, { onChange: updatePreview })),
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-countries" }, "Countries"), countriesInput, quickPickChipsRow(countriesInput, fleetOpts.countries, { onChange: updatePreview })),
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-envs" }, "Environments"), envsInput, quickPickChipsRow(envsInput, fleetOpts.environments, { onChange: updatePreview })),
      el("div", { class: "form-field" }, el("label", { for: "dyn-dg-projects" }, "Projects"), projectsInput, quickPickChipsRow(projectsInput, fleetOpts.projects, { onChange: updatePreview }))),
    previewBox,
    el("label", { class: "route-item" }, privLaneCheck, el("span", {}, "Submit via separate privileged review lane" + (privRef ? " (referenced by a privileged / SSH rule)" : ""))),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function portProfileDialog(existingName) {
  const wf = data?.workflow;
  if (!wf) return;
  const pol = cloneDynamicPolicyState(wf);
  const existing = existingName ? pol.port_profiles.find((p) => p.name === existingName) : null;
  const nameInput = el("input", { id: "dyn-pp-name", type: "text", maxlength: 32, value: existing?.name || "", placeholder: "e.g. alpha-uat", disabled: Boolean(existing) });
  const descInput = el("input", { id: "dyn-pp-desc", type: "text", maxlength: 256, value: existing?.description || "", placeholder: "Optional description" });
  const portsInput = el("input", { id: "dyn-pp-ports", type: "text", value: (existing?.ports || []).join(", "), placeholder: "e.g. tcp:8443, tcp:19100-19102" });
  const privRef = existing ? isEntityReferencedByPrivilegedRule(pol, "port_profile", existing.name) : false;
  const privLaneCheck = el("input", { id: "dyn-pp-priv-lane", type: "checkbox", checked: privRef });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button("Propose port profile", "primary", () => {
    const name = nameInput.value.trim().toLowerCase();
    const ports = portsInput.value.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    submitDynamicPolicyChange((next) => {
      const entry = { name, description: descInput.value.trim(), ports };
      const idx = next.port_profiles.findIndex((p) => p.name === name);
      if (idx >= 0) next.port_profiles[idx] = entry;
      else next.port_profiles.push(entry);
    }, `${existing ? "Update" : "Add"} port profile: ${name}`, { errorEl: error, submitBtn: submit, privilegedOnly: privLaneCheck.checked });
  });
  showDialog(existing ? `Edit port profile ${existing.name}` : "Add port profile",
    el("p", { class: "secondary-text" }, "Reusable port bundles support exact ports and bounded ranges (e.g. tcp:19100-19102). TCP port 22 (SSH) and raw * are forbidden here."),
    el("div", { class: "form-field" }, el("label", { for: "dyn-pp-name" }, "Profile slug"), nameInput),
    el("div", { class: "form-field" }, el("label", { for: "dyn-pp-desc" }, "Description"), descInput),
    el("div", { class: "form-field" }, el("label", { for: "dyn-pp-ports" }, "Ports & ranges (comma-separated)"), portsInput),
    el("label", { class: "route-item" }, privLaneCheck, el("span", {}, "Submit via separate privileged review lane" + (privRef ? " (referenced by a privileged / SSH rule)" : ""))),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function dynamicRuleDialog(existingID) {
  const wf = data?.workflow;
  if (!wf) return;
  const pol = cloneDynamicPolicyState(wf);
  const existing = existingID ? pol.rules.find((r) => r.id === existingID) : null;
  const idInput = el("input", { id: "dyn-rule-id", type: "text", maxlength: 32, value: existing?.id || "", placeholder: "e.g. dev-to-uat", disabled: Boolean(existing) });
  const nameInput = el("input", { id: "dyn-rule-name", type: "text", maxlength: 80, value: existing?.name || "", placeholder: "e.g. New stack dev to Alpha UAT" });
  const selectorOptions = [
    ...pol.identity_groups.map((g) => ({ value: `identity_group:${g.name}`, label: `Identity group · ${g.name}` })),
    ...pol.dynamic_groups.map((g) => ({ value: `dynamic_group:${g.name}`, label: `Dynamic group · ${g.name}` })),
    { value: "builtin_my_devices:my-devices", label: "Built-in · my-devices (owner-scoped)" },
  ];
  const curSrc = existing ? `${existing.source.kind}:${existing.source.name}` : (selectorOptions[0]?.value || "");
  const curDst = existing ? `${existing.destination.kind}:${existing.destination.name}` : (selectorOptions[0]?.value || "");
  const srcSelect = el("select", { id: "dyn-rule-src" },
    ...selectorOptions.map((o) => el("option", { value: o.value, selected: o.value === curSrc }, o.label)));
  srcSelect.value = curSrc;
  const dstSelect = el("select", { id: "dyn-rule-dst" },
    ...selectorOptions.map((o) => el("option", { value: o.value, selected: o.value === curDst }, o.label)));
  dstSelect.value = curDst;
  const selectedProfiles = new Set(existing?.port_profiles || []);
  const profileChoices = [
    { name: "all-non-ssh", label: "all-non-ssh (my-devices standard; excludes TCP 22)" },
    ...pol.port_profiles.map((pp) => ({ name: pp.name, label: `${pp.name} (${pp.ports.join(", ")})` })),
  ];
  const profileChecks = el("div", { class: "permission-list" }, ...profileChoices.map((p) => {
    const cb = el("input", { type: "checkbox", id: `dyn-rule-prof-${p.name}`, checked: selectedProfiles.has(p.name) });
    cb.onchange = () => { if (cb.checked) selectedProfiles.add(p.name); else selectedProfiles.delete(p.name); };
    return el("label", { class: "route-item" }, cb, el("span", {}, p.label));
  }));
  const portsInput = el("input", { id: "dyn-rule-ports", type: "text", value: (existing?.ports || []).join(", "), placeholder: "Optional inline ports/ranges: tcp:443, tcp:19100-19102" });
  const enabledCheck = el("input", { id: "dyn-rule-enabled", type: "checkbox", checked: existing ? existing.enabled : true });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const parseSel = (val) => {
    const idx = val.indexOf(":");
    return idx > 0 ? { kind: val.slice(0, idx), name: val.slice(idx + 1) } : { kind: "", name: "" };
  };
  const submit = button("Propose rule", "primary", () => {
    const id = idInput.value.trim().toLowerCase();
    const ports = portsInput.value.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    submitDynamicPolicyChange((next) => {
      const entry = {
        id,
        kind: "app",
        name: nameInput.value.trim(),
        description: existing?.description || "",
        source: parseSel(srcSelect.value),
        destination: parseSel(dstSelect.value),
        port_profiles: [...selectedProfiles],
        ports,
        enabled: enabledCheck.checked,
      };
      const idx = next.rules.findIndex((r) => r.id === id);
      if (idx >= 0) next.rules[idx] = entry;
      else next.rules.push(entry);
    }, `${existing ? "Update" : "Add"} dynamic rule: ${id}`, { errorEl: error, submitBtn: submit });
  });
  showDialog(existing ? `Edit dynamic rule ${existing.id}` : "Add dynamic access rule",
    el("p", { class: "secondary-text" }, "Non-privileged application rules compile strictly to protected device tags. TCP port 22 (SSH) is always excluded and managed separately."),
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "dyn-rule-id" }, "Rule slug"), idInput),
      el("div", { class: "form-field" }, el("label", { for: "dyn-rule-name" }, "Display name"), nameInput),
      el("div", { class: "form-field" }, el("label", { for: "dyn-rule-src" }, "Source"), srcSelect),
      el("div", { class: "form-field" }, el("label", { for: "dyn-rule-dst" }, "Destination"), dstSelect)),
    el("div", { class: "form-field" }, el("label", {}, "Port profiles"), profileChecks),
    el("div", { class: "form-field" }, el("label", { for: "dyn-rule-ports" }, "Inline ports (optional)"), portsInput),
    el("label", { class: "route-item" }, enabledCheck, el("span", {}, "Rule enabled")),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function privilegedDynamicRuleDialog(existingID) {
  const wf = data?.workflow;
  if (!wf) return;
  const pol = cloneDynamicPolicyState(wf);
  const existing = existingID ? pol.rules.find((r) => r.id === existingID) : null;
  const idInput = el("input", { id: "priv-rule-id", type: "text", maxlength: 32, value: existing?.id || "", placeholder: "e.g. devops-germany-ssh", disabled: Boolean(existing) });
  const nameInput = el("input", { id: "priv-rule-name", type: "text", maxlength: 80, value: existing?.name || "", placeholder: "e.g. DevOps SSH to Germany servers" });
  const kindSelect = el("select", { id: "priv-rule-kind" },
    el("option", { value: "ssh", selected: !existing || existing.kind === "ssh" }, "Explicit SSH (TCP 22 + optional Tailscale SSH)"),
    el("option", { value: "app", selected: existing?.kind === "app" }, "Privileged app rule (databases, control-plane, all-non-ssh)"));
  kindSelect.value = existing?.kind || "ssh";
  const selectorOptions = [
    ...pol.identity_groups.map((g) => ({ value: `identity_group:${g.name}`, label: `Identity group · ${g.name}` })),
    ...pol.dynamic_groups.map((g) => ({ value: `dynamic_group:${g.name}`, label: `Dynamic group · ${g.name}` })),
    { value: "builtin_my_devices:my-devices", label: "Built-in · my-devices (owner-scoped)" },
  ];
  const curSrc = existing ? `${existing.source.kind}:${existing.source.name}` : (selectorOptions[0]?.value || "");
  const curDst = existing ? `${existing.destination.kind}:${existing.destination.name}` : (selectorOptions[0]?.value || "");
  const srcSelect = el("select", { id: "priv-rule-src" },
    ...selectorOptions.map((o) => el("option", { value: o.value, selected: o.value === curSrc }, o.label)));
  srcSelect.value = curSrc;
  const dstSelect = el("select", { id: "priv-rule-dst" },
    ...selectorOptions.map((o) => el("option", { value: o.value, selected: o.value === curDst }, o.label)));
  dstSelect.value = curDst;
  const sshUsersInput = el("input", { id: "priv-rule-ssh-users", type: "text", value: (existing?.ssh_users || []).join(", "), placeholder: "Optional non-root Tailscale SSH accounts (e.g. devops). Blank = OpenSSH TCP 22 only." });
  const selectedProfiles = new Set(existing?.port_profiles || []);
  const profileChoices = [
    { name: "all-non-ssh", label: "all-non-ssh (all app ports, TCP 22 excluded)" },
    ...pol.port_profiles.map((pp) => ({ name: pp.name, label: `${pp.name} (${pp.ports.join(", ")})` })),
  ];
  const profileChecks = el("div", { class: "permission-list" }, ...profileChoices.map((p) => {
    const cb = el("input", { type: "checkbox", id: `priv-rule-prof-${p.name}`, checked: selectedProfiles.has(p.name) });
    cb.onchange = () => { if (cb.checked) selectedProfiles.add(p.name); else selectedProfiles.delete(p.name); };
    return el("label", { class: "route-item" }, cb, el("span", {}, p.label));
  }));
  const portsInput = el("input", { id: "priv-rule-ports", type: "text", value: (existing?.ports || []).join(", "), placeholder: "Optional inline ports/ranges (no TCP 22)" });
  const commentInput = el("input", { id: "priv-rule-comment", type: "text", maxlength: 512, placeholder: "Reason for privileged access rule" });
  const enabledCheck = el("input", { id: "priv-rule-enabled", type: "checkbox", checked: existing ? existing.enabled : true });
  const sshSection = el("div", { class: "form-field" }, el("label", { for: "priv-rule-ssh-users" }, "Tailscale SSH accounts (non-root)"), sshUsersInput);
  const appSection = el("div", {},
    el("div", { class: "form-field" }, el("label", {}, "Port profiles"), profileChecks),
    el("div", { class: "form-field" }, el("label", { for: "priv-rule-ports" }, "Inline ports (optional)"), portsInput));
  const syncKindVisibility = () => {
    const isSSH = kindSelect.value === "ssh";
    sshSection.hidden = !isSSH;
    appSection.hidden = isSSH;
  };
  kindSelect.onchange = syncKindVisibility;
  syncKindVisibility();
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const parseSel = (val) => {
    const idx = val.indexOf(":");
    return idx > 0 ? { kind: val.slice(0, idx), name: val.slice(idx + 1) } : { kind: "", name: "" };
  };
  const submit = button("Propose privileged rule", "primary", () => {
    const id = idInput.value.trim().toLowerCase();
    const isSSH = kindSelect.value === "ssh";
    const sshUsers = isSSH ? sshUsersInput.value.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const ports = isSSH ? [] : portsInput.value.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    submitDynamicPolicyChange((next) => {
      const entry = {
        id,
        kind: isSSH ? "ssh" : "app",
        name: nameInput.value.trim(),
        description: existing?.description || "",
        source: parseSel(srcSelect.value),
        destination: parseSel(dstSelect.value),
        port_profiles: isSSH ? [] : [...selectedProfiles],
        ports,
        ssh_users: sshUsers,
        privileged: true,
        enabled: enabledCheck.checked,
      };
      const idx = next.rules.findIndex((r) => r.id === id);
      if (idx >= 0) next.rules[idx] = entry;
      else next.rules.push(entry);
    }, `${existing ? "Update" : "Add"} privileged dynamic rule: ${id}`, {
      errorEl: error,
      submitBtn: submit,
      comment: commentInput.value.trim(),
      privilegedOnly: true,
    });
  });
  showDialog(existing ? `Edit privileged rule ${existing.id}` : "Add privileged / SSH dynamic rule",
    el("p", {}, "Submitted as a separate privileged proposal. Human/personal source devices only receive access after an administrator explicitly authorizes privileged access for each device."),
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "priv-rule-id" }, "Rule slug"), idInput),
      el("div", { class: "form-field" }, el("label", { for: "priv-rule-name" }, "Display name"), nameInput)),
    el("div", { class: "form-field" }, el("label", { for: "priv-rule-kind" }, "Rule type"), kindSelect),
    el("div", { class: "ssh-grid-2" },
      el("div", { class: "form-field" }, el("label", { for: "priv-rule-src" }, "Source"), srcSelect),
      el("div", { class: "form-field" }, el("label", { for: "priv-rule-dst" }, "Destination"), dstSelect)),
    sshSection,
    appSection,
    el("div", { class: "form-field" }, el("label", { for: "priv-rule-comment" }, "Review note"), commentInput),
    el("label", { class: "route-item" }, enabledCheck, el("span", {}, "Rule enabled")),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function proposeRollbackDialog(cp) {
  const commentInput = el("input", { id: "rollback-comment", type: "text", maxlength: 512, placeholder: `Reason for rolling back to revision ${cp.revision}` });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const submit = button(`Propose rollback to rev ${cp.revision}`, "primary", () => {
    const wf = data?.workflow;
    if (!wf) return;
    workflowAction("rollback-propose", {
      revision: wf.revision,
      inventory: wf.inventory,
      rollback_revision: cp.revision,
      comment: commentInput.value.trim(),
    }, { errorEl: error, submitBtn: submit });
  });
  showDialog(`Propose rollback to revision ${cp.revision}`,
    el("p", {}, `Creates a reviewable rollback proposal restoring dynamic groups, rules, and eligible device classifications from revision ${cp.revision} (${cp.action}). Revoked, expired, quarantined, or key-rotated devices and revoked users are never resurrected.`),
    el("div", { class: "form-field" }, el("label", { for: "rollback-comment" }, "Review note"), commentInput),
    error,
    el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), submit));
}

function dynamicAutogroupWizard() {
  const wf = data?.workflow;
  if (!wf) return;
  const pol = cloneDynamicPolicyState(wf);
  const fleetOpts = collectFleetTaxonomyOptions(wf);
  const eligibleUsers = (wf.users || []).filter((u) => u.status === "approved");
  const existingSources = [
    ...pol.identity_groups.map((g) => ({ value: `identity_group:${g.name}`, label: `Identity group · ${g.name}` })),
    ...pol.dynamic_groups.map((g) => ({ value: `dynamic_group:${g.name}`, label: `Dynamic group · ${g.name}` })),
  ];
  const existingDGs = pol.dynamic_groups.map((g) => ({ value: g.name, label: g.name }));
  const existingIGNames = new Set(pol.identity_groups.map((g) => g.name));
  const existingDGNames = new Set(pol.dynamic_groups.map((g) => g.name));
  const existingPPNames = new Set(pol.port_profiles.map((p) => p.name));
  const existingRuleIDs = new Set(pol.rules.map((r) => r.id));

  let step = 1;
  let sourceMode = existingSources.length ? "existing" : "new_identity";
  let existingSrcVal = existingSources[0]?.value || "";
  const newIGSelected = new Set();
  let destMode = existingDGs.length ? "existing_dg" : "new_dg";
  let existingDGVal = existingDGs[0]?.value || "";
  const newDGTypes = new Set(["server"]);
  let accessKind = "app";
  const selectedProfiles = new Set();
  let createNewPP = false;
  let ruleIDEdited = false;
  let ruleNameEdited = false;

  // Step 1 controls
  const srcSelect = el("select", {
    id: "wiz-src-existing",
    onchange: () => {
      existingSrcVal = srcSelect.value;
      updateSrcExistingPreview();
      syncSuggestions();
      updateReviewSummary();
    },
  }, ...existingSources.map((o) => el("option", { value: o.value, selected: o.value === existingSrcVal }, o.label)));
  srcSelect.value = existingSrcVal;
  const srcExistingPreview = el("div", { class: "wizard-preview-box" });

  const igNameInput = el("input", {
    id: "wiz-ig-name",
    type: "text",
    maxlength: 32,
    placeholder: "e.g. backend-devs",
    oninput: () => { syncSuggestions(); updateReviewSummary(); },
  });
  const igDescInput = el("input", { id: "wiz-ig-desc", type: "text", maxlength: 256, placeholder: "Optional description" });
  const igPreviewBox = el("div", { class: "wizard-preview-box" });
  const updateIGPreview = () => {
    const info = evaluateIdentityGroupPreview(wf, newIGSelected);
    const names = info.personalDevices.slice(0, 6).map((d) => d.name).join(", ");
    const extra = info.personalDevices.length > 6 ? ` +${info.personalDevices.length - 6} more` : "";
    igPreviewBox.replaceChildren(
      el("strong", {}, `${info.memberCount} verified ${info.memberCount === 1 ? "member" : "members"} · ${info.personalDevices.length} eligible personal ${info.personalDevices.length === 1 ? "device" : "devices"}`),
      info.personalDevices.length
        ? el("div", { class: "secondary-text" }, `${names}${extra}${info.privilegedReadyCount ? ` · ${info.privilegedReadyCount} privileged-authorized` : ""}`)
        : el("div", { class: "secondary-text" }, "Choose verified company members whose approved personal devices will belong to this group."),
    );
  };
  const igUserList = el("div", { class: "permission-list" },
    ...(eligibleUsers.length
      ? eligibleUsers.map((u) => {
          const cb = el("input", {
            type: "checkbox",
            value: u.id,
            onchange: () => {
              if (cb.checked) newIGSelected.add(u.id);
              else newIGSelected.delete(u.id);
              updateIGPreview();
              updateReviewSummary();
            },
          });
          return el("label", { class: "route-item" }, cb, el("span", {}, `${u.name || u.email} (${u.email})`));
        })
      : [el("p", { class: "secondary-text" }, "No approved company members found.")]));
  updateIGPreview();

  const updateSrcExistingPreview = () => {
    if (!existingSrcVal) {
      srcExistingPreview.replaceChildren(el("div", { class: "secondary-text" }, "No existing groups yet — create a new identity group instead."));
      return;
    }
    const idx = existingSrcVal.indexOf(":");
    const kind = existingSrcVal.slice(0, idx);
    const name = existingSrcVal.slice(idx + 1);
    if (kind === "identity_group") {
      const grp = pol.identity_groups.find((g) => g.name === name);
      const info = evaluateIdentityGroupPreview(wf, grp?.user_ids || []);
      srcExistingPreview.replaceChildren(
        el("strong", {}, `Identity group "${name}"`),
        el("div", { class: "secondary-text" }, `${info.memberCount} verified members · ${info.personalDevices.length} eligible personal devices${info.privilegedReadyCount ? ` (${info.privilegedReadyCount} privileged-authorized)` : ""}`),
      );
    } else {
      const grp = pol.dynamic_groups.find((g) => g.name === name);
      renderDynamicMatchPreviewBox(srcExistingPreview, wf, grp?.match || {});
    }
  };
  updateSrcExistingPreview();

  // Step 2 controls
  const dgSelect = el("select", {
    id: "wiz-dst-existing",
    onchange: () => {
      existingDGVal = dgSelect.value;
      updateDstExistingPreview();
      syncSuggestions();
      updateReviewSummary();
    },
  }, ...existingDGs.map((o) => el("option", { value: o.value, selected: o.value === existingDGVal }, `Dynamic group · ${o.label}`)));
  dgSelect.value = existingDGVal;
  const dstExistingPreview = el("div", { class: "wizard-preview-box" });
  const updateDstExistingPreview = () => {
    const grp = pol.dynamic_groups.find((g) => g.name === existingDGVal);
    if (!grp) {
      dstExistingPreview.replaceChildren(el("div", { class: "secondary-text" }, "No existing dynamic groups yet — create a new dynamic group below."));
      return;
    }
    renderDynamicMatchPreviewBox(dstExistingPreview, wf, grp.match);
  };
  updateDstExistingPreview();

  const dgNameInput = el("input", {
    id: "wiz-dg-name",
    type: "text",
    maxlength: 32,
    placeholder: "e.g. germany-uat-servers",
    oninput: () => { syncSuggestions(); updateReviewSummary(); },
  });
  const dgDescInput = el("input", { id: "wiz-dg-desc", type: "text", maxlength: 256, placeholder: "Optional description" });
  const dgRolesInput = el("input", { id: "wiz-dg-roles", type: "text", placeholder: "e.g. uat-server, kiosk, database" });
  const dgHostingsInput = el("input", { id: "wiz-dg-hostings", type: "text", placeholder: "e.g. hetzner, on-prem" });
  const dgCountriesInput = el("input", { id: "wiz-dg-countries", type: "text", placeholder: "e.g. germany, japan" });
  const dgEnvsInput = el("input", { id: "wiz-dg-envs", type: "text", placeholder: "e.g. uat, prod" });
  const dgProjectsInput = el("input", { id: "wiz-dg-projects", type: "text", placeholder: "e.g. alpha, beta" });
  const dgPreviewBox = el("div", { class: "wizard-preview-box" });
  const currentNewDGMatch = () => ({
    asset_types: [...newDGTypes],
    asset_roles: splitDynamicSlugs(dgRolesInput.value),
    hostings: splitDynamicSlugs(dgHostingsInput.value),
    countries: splitDynamicSlugs(dgCountriesInput.value),
    environments: splitDynamicSlugs(dgEnvsInput.value),
    projects: splitDynamicSlugs(dgProjectsInput.value),
  });
  const updateNewDGPreview = (refreshReview = true) => {
    renderDynamicMatchPreviewBox(dgPreviewBox, wf, currentNewDGMatch());
    if (refreshReview) updateReviewSummary();
  };
  const dgTypeChecks = el("div", { class: "asset-badges" }, ...["personal-device", "shared-device", "server"].map((t) => {
    const cb = el("input", {
      type: "checkbox",
      id: `wiz-dg-type-${t}`,
      checked: newDGTypes.has(t),
      onchange: () => {
        if (cb.checked) newDGTypes.add(t);
        else newDGTypes.delete(t);
        updateNewDGPreview();
      },
    });
    return el("label", { class: "route-item" }, cb, el("span", {}, assetLabel(t)));
  }));
  for (const inp of [dgRolesInput, dgHostingsInput, dgCountriesInput, dgEnvsInput, dgProjectsInput]) {
    inp.addEventListener("input", () => updateNewDGPreview());
  }
  updateNewDGPreview(false);

  // Step 3 controls
  const ruleIDInput = el("input", {
    id: "wiz-rule-id",
    type: "text",
    maxlength: 32,
    placeholder: "e.g. devs-to-uat",
    oninput: () => { ruleIDEdited = true; updateReviewSummary(); },
  });
  const ruleNameInput = el("input", {
    id: "wiz-rule-name",
    type: "text",
    maxlength: 80,
    placeholder: "e.g. Backend devs to Germany UAT",
    oninput: () => { ruleNameEdited = true; },
  });
  const profileChoices = [
    { name: "all-non-ssh", label: "all-non-ssh (all non-SSH ports; privileged for group rules)" },
    ...pol.port_profiles.map((pp) => ({ name: pp.name, label: `${pp.name} (${pp.ports.join(", ")})` })),
  ];
  const profileChecks = el("div", { class: "permission-list" }, ...profileChoices.map((p) => {
    const cb = el("input", {
      type: "checkbox",
      id: `wiz-prof-${p.name}`,
      checked: selectedProfiles.has(p.name),
      onchange: () => {
        if (cb.checked) selectedProfiles.add(p.name);
        else selectedProfiles.delete(p.name);
        updateReviewSummary();
      },
    });
    return el("label", { class: "route-item" }, cb, el("span", {}, p.label));
  }));
  const portsInput = el("input", {
    id: "wiz-ports",
    type: "text",
    placeholder: "e.g. tcp:443, tcp:8443, tcp:19100-19102",
    oninput: () => updateReviewSummary(),
  });
  const newPPNameInput = el("input", {
    id: "wiz-pp-name",
    type: "text",
    maxlength: 32,
    placeholder: "e.g. web-https",
    oninput: () => updateReviewSummary(),
  });
  const newPPPortsInput = el("input", {
    id: "wiz-pp-ports",
    type: "text",
    placeholder: "e.g. tcp:443, tcp:8443",
    oninput: () => updateReviewSummary(),
  });
  const newPPFields = el("div", { class: "ssh-grid-2 wizard-inline-subbox", hidden: true },
    el("div", { class: "form-field" }, el("label", { for: "wiz-pp-name" }, "New profile slug"), newPPNameInput),
    el("div", { class: "form-field" }, el("label", { for: "wiz-pp-ports" }, "Profile ports & ranges"), newPPPortsInput));
  const newPPToggle = el("input", {
    id: "wiz-new-pp-toggle",
    type: "checkbox",
    checked: false,
    onchange: () => {
      createNewPP = newPPToggle.checked;
      newPPFields.hidden = !createNewPP;
      updateReviewSummary();
    },
  });
  const sshUsersInput = el("input", {
    id: "wiz-ssh-users",
    type: "text",
    placeholder: "Optional non-root Tailscale SSH accounts (e.g. devops). Blank = OpenSSH TCP 22 only.",
    oninput: () => updateReviewSummary(),
  });
  const commentInput = el("input", {
    id: "wiz-comment",
    type: "text",
    maxlength: 512,
    placeholder: "Optional review note explaining why this access is needed",
  });

  const resolvedSource = () => {
    if (sourceMode === "my_devices") return { kind: "builtin_my_devices", name: "my-devices" };
    if (sourceMode === "new_identity") return { kind: "identity_group", name: igNameInput.value.trim().toLowerCase() };
    const idx = existingSrcVal.indexOf(":");
    return idx > 0 ? { kind: existingSrcVal.slice(0, idx), name: existingSrcVal.slice(idx + 1) } : { kind: "", name: "" };
  };
  const resolvedDest = () => {
    if (sourceMode === "my_devices") return { kind: "builtin_my_devices", name: "my-devices" };
    if (destMode === "new_dg") return { kind: "dynamic_group", name: dgNameInput.value.trim().toLowerCase() };
    return { kind: "dynamic_group", name: existingDGVal };
  };
  const syncSuggestions = () => {
    const src = resolvedSource();
    const dst = resolvedDest();
    if (!ruleIDEdited) {
      if (src.kind === "builtin_my_devices") {
        ruleIDInput.value = "my-devices";
      } else if (src.name && dst.name) {
        ruleIDInput.value = slugifyDynamic(`${src.name}-to-${dst.name}${accessKind === "ssh" ? "-ssh" : ""}`);
      }
    }
    if (!ruleNameEdited) {
      if (src.kind === "builtin_my_devices") {
        ruleNameInput.value = accessKind === "ssh" ? "My personal devices (SSH)" : "My personal devices (non-SSH)";
      } else if (src.name && dst.name) {
        ruleNameInput.value = `${src.name} to ${dst.name}${accessKind === "ssh" ? " (SSH)" : ""}`;
      }
    }
  };

  const reviewBox = el("div", { class: "wizard-review-summary" });
  const error = el("div", { class: "modal-error", role: "alert" });
  error.hidden = true;
  const setError = (msg) => {
    error.textContent = msg || "";
    error.hidden = !msg;
  };

  let submitBtn = null;
  const buildDraftBundle = () => {
    const src = resolvedSource();
    const dst = resolvedDest();
    const inlineIG = sourceMode === "new_identity"
      ? { name: igNameInput.value.trim().toLowerCase(), description: igDescInput.value.trim(), user_ids: [...newIGSelected] }
      : null;
    const inlineDG = sourceMode !== "my_devices" && destMode === "new_dg"
      ? { name: dgNameInput.value.trim().toLowerCase(), description: dgDescInput.value.trim(), match: currentNewDGMatch() }
      : null;
    const inlinePP = accessKind === "app" && createNewPP
      ? { name: newPPNameInput.value.trim().toLowerCase(), description: "", ports: splitDynamicSlugs(newPPPortsInput.value) }
      : null;
    const portProfiles = accessKind === "app"
      ? [...selectedProfiles, ...(inlinePP?.name ? [inlinePP.name] : [])]
      : [];
    const inlinePorts = accessKind === "app" ? splitDynamicSlugs(portsInput.value) : [];
    const sshUsers = accessKind === "ssh"
      ? sshUsersInput.value.split(",").map((s) => s.trim()).filter(Boolean)
      : [];
    const rule = {
      id: ruleIDInput.value.trim().toLowerCase(),
      kind: accessKind,
      name: ruleNameInput.value.trim(),
      description: "",
      source: src,
      destination: dst,
      port_profiles: portProfiles,
      ports: inlinePorts,
      ssh_users: sshUsers,
      privileged: accessKind === "ssh",
      enabled: true,
    };
    const lane = evaluateRulePrivilegePreview(rule, pol, wf, inlineDG, inlinePP);
    if (lane.privileged) rule.privileged = true;
    return { inlineIG, inlineDG, inlinePP, rule, lane };
  };

  const updateReviewSummary = () => {
    const { inlineIG, inlineDG, inlinePP, rule, lane } = buildDraftBundle();
    const bundleItems = [];
    if (inlineIG) bundleItems.push(`New identity group: ${inlineIG.name || "(enter slug)"} (${inlineIG.user_ids.length} members)`);
    if (inlineDG) bundleItems.push(`New dynamic group: ${inlineDG.name || "(enter slug)"} (${formatDynamicMatchSummary(inlineDG.match)})`);
    if (inlinePP) bundleItems.push(`New port profile: ${inlinePP.name || "(enter slug)"} (${inlinePP.ports.join(", ") || "no ports yet"})`);
    bundleItems.push(`New ${rule.kind === "ssh" ? "SSH" : "app"} rule: ${rule.id || "(enter slug)"} · ${rule.source.name || "?"} → ${rule.destination.name || "?"}`);

    // Estimate source / destination reach + unprivileged opt-in warnings
    let srcCountText = "";
    let unprivWarning = 0;
    if (rule.source.kind === "builtin_my_devices") {
      srcCountText = "Owner-scoped personal mesh";
    } else if (rule.source.kind === "identity_group") {
      const userIDs = inlineIG
        ? inlineIG.user_ids
        : (pol.identity_groups.find((g) => g.name === rule.source.name)?.user_ids || []);
      const info = evaluateIdentityGroupPreview(wf, userIDs);
      srcCountText = `${info.personalDevices.length} eligible personal ${info.personalDevices.length === 1 ? "device" : "devices"}`;
      if (lane.privileged) unprivWarning = info.awaitingPrivilegedCount;
    } else if (rule.source.kind === "dynamic_group") {
      const grp = pol.dynamic_groups.find((g) => g.name === rule.source.name);
      const info = evaluateDynamicGroupPreview(wf, grp?.match || {});
      srcCountText = `${info.matched.length} source ${info.matched.length === 1 ? "device" : "devices"}`;
      if (lane.privileged) {
        unprivWarning = info.matched.filter((d) => d.device_class !== "workload" && !d.exclude_user_grants && !d.privileged_approved).length;
      }
    }
    let dstCountText = "";
    if (rule.destination.kind === "builtin_my_devices") {
      dstCountText = "Same owner's personal devices";
    } else if (rule.destination.kind === "dynamic_group") {
      const dg = inlineDG || pol.dynamic_groups.find((g) => g.name === rule.destination.name);
      const info = evaluateDynamicGroupPreview(wf, dg?.match || {});
      dstCountText = `${info.matched.length} destination ${info.matched.length === 1 ? "device" : "devices"}`;
    }

    reviewBox.replaceChildren(
      el("div", { class: "wizard-lane-banner" + (lane.privileged ? " privileged" : " standard") },
        el("strong", {}, lane.privileged ? "Separate privileged review lane" : "Standard review lane"),
        el("p", {}, lane.privileged
          ? `Routed to privileged review because: ${lane.reasons.join("; ")}.`
          : "Submits one reviewable dynamic access proposal. All created groups, profiles, and the rule are reviewed and applied together.")),
      el("div", { class: "wizard-bundle-meta" },
        el("span", { class: "secondary-text" }, `Projected reach: ${srcCountText || "—"} → ${dstCountText || "—"}`),
        unprivWarning > 0
          ? el("div", { class: "wizard-preview-warn" },
              el("span", { class: "pill amber" }, `${unprivWarning} source personal ${unprivWarning === 1 ? "device needs" : "devices need"} privileged opt-in`),
              el("span", { class: "secondary-text" }, " Authorize them in Access controls → Devices before privileged traffic activates."))
          : null),
      el("ul", { class: "wizard-bundle-list" }, ...bundleItems.map((line) => el("li", {}, line))),
    );
    if (submitBtn) {
      submitBtn.textContent = lane.privileged ? "Propose privileged rule" : "Propose autogroup rule";
    }
  };

  // Mode toggle helpers
  const makeChoiceBtn = (label, desc, active, onClick, id) => el("button", {
    type: "button",
    id,
    class: "wizard-choice" + (active ? " active" : ""),
    "aria-pressed": active ? "true" : "false",
    onclick: onClick,
  }, el("strong", {}, label), el("span", { class: "secondary-text" }, desc));

  const stepBody = el("div", { class: "wizard-step-body" });
  const stepper = el("div", { class: "wizard-stepper", role: "tablist", "aria-label": "Guided autogroup setup steps" });
  const footer = el("div", { class: "dialog-actions wizard-footer" });

  const validateStep = (s) => {
    setError("");
    if (s === 1) {
      if (sourceMode === "existing" && !existingSrcVal) {
        setError("Select an existing group or switch to creating a new identity group.");
        return false;
      }
      if (sourceMode === "new_identity") {
        const slug = igNameInput.value.trim().toLowerCase();
        if (!slug) { setError("Enter a slug for the new identity group."); return false; }
        if (existingIGNames.has(slug)) { setError(`Identity group "${slug}" already exists. Choose a different slug or select it from Existing group.`); return false; }
        if (!newIGSelected.size) { setError("Select at least one verified member for the new identity group."); return false; }
      }
    }
    if (s === 2 && sourceMode !== "my_devices") {
      if (destMode === "existing_dg" && !existingDGVal) {
        setError("Select an existing dynamic group or create a new one.");
        return false;
      }
      if (destMode === "new_dg") {
        const slug = dgNameInput.value.trim().toLowerCase();
        if (!slug) { setError("Enter a slug for the new dynamic group."); return false; }
        if (existingDGNames.has(slug)) { setError(`Dynamic group "${slug}" already exists. Choose a different slug or select it from Existing group.`); return false; }
        const m = currentNewDGMatch();
        if (!m.asset_types.length && !m.asset_roles.length && !m.hostings.length && !m.countries.length && !m.environments.length && !m.projects.length) {
          setError("Choose at least one classification attribute for the new dynamic group.");
          return false;
        }
      }
    }
    if (s === 3) {
      const { inlinePP, rule } = buildDraftBundle();
      if (!rule.id) { setError("Enter a slug for the access rule."); return false; }
      if (existingRuleIDs.has(rule.id)) { setError(`A dynamic rule with slug "${rule.id}" already exists.`); return false; }
      if (!rule.name) { setError("Enter a display name for the access rule."); return false; }
      if (accessKind === "app") {
        if (inlinePP) {
          if (!inlinePP.name) { setError("Enter a slug for the new port profile."); return false; }
          if (existingPPNames.has(inlinePP.name) || inlinePP.name === "all-non-ssh") {
            setError(`Port profile "${inlinePP.name}" already exists.`);
            return false;
          }
          if (!inlinePP.ports.length) { setError("Enter at least one port or range for the new port profile."); return false; }
        }
        if (!rule.port_profiles.length && !rule.ports.length) {
          setError("Select a port profile, enter inline ports, or create a new port profile.");
          return false;
        }
      }
    }
    return true;
  };

  const renderStep = () => {
    setError("");
    stepper.replaceChildren(
      ...[
        { n: 1, title: "1. Who (Source)" },
        { n: 2, title: "2. Targets (Destination)" },
        { n: 3, title: "3. Access & Review" },
      ].map((item) => el("button", {
        type: "button",
        class: "wizard-step" + (step === item.n ? " active" : step > item.n ? " done" : ""),
        "aria-selected": step === item.n ? "true" : "false",
        onclick: () => {
          if (item.n < step || validateStep(step)) {
            step = item.n;
            if (step === 3) syncSuggestions();
            renderStep();
          }
        },
      }, item.title)),
    );

    if (step === 1) {
      const choices = el("div", { class: "wizard-choice-grid" },
        makeChoiceBtn("Existing group", "Reuse a configured identity or dynamic group", sourceMode === "existing", () => { sourceMode = "existing"; renderStep(); }, "wiz-src-mode-existing"),
        makeChoiceBtn("New identity group", "Pick verified people right here", sourceMode === "new_identity", () => { sourceMode = "new_identity"; renderStep(); }, "wiz-src-mode-new"),
        makeChoiceBtn("my-devices mesh", "Each member's own personal devices", sourceMode === "my_devices", () => { sourceMode = "my_devices"; renderStep(); }, "wiz-src-mode-my"));
      const detail = sourceMode === "existing"
        ? el("div", {},
            el("div", { class: "form-field" }, el("label", { for: "wiz-src-existing" }, "Source group"), srcSelect),
            srcExistingPreview)
        : sourceMode === "new_identity"
          ? el("div", {},
              el("div", { class: "ssh-grid-2" },
                el("div", { class: "form-field" }, el("label", { for: "wiz-ig-name" }, "Identity group slug"), igNameInput),
                el("div", { class: "form-field" }, el("label", { for: "wiz-ig-desc" }, "Description"), igDescInput)),
              el("div", { class: "form-field" }, el("label", {}, "Verified members"), igUserList),
              igPreviewBox)
          : el("div", { class: "wizard-preview-box" },
              el("strong", {}, "Owner-scoped personal mesh (my-devices)"),
              el("div", { class: "secondary-text" }, "Each verified user's approved personal devices can reach only that same user's other personal devices. Shared and server devices are always isolated."));
      stepBody.replaceChildren(
        el("p", { class: "secondary-text" }, "Choose who can initiate connections under this autogroup rule."),
        choices,
        detail,
      );
    } else if (step === 2) {
      if (sourceMode === "my_devices") {
        stepBody.replaceChildren(
          el("div", { class: "wizard-preview-box" },
            el("strong", {}, "Destination locked to my-devices"),
            el("div", { class: "secondary-text" }, "Owner-scoped my-devices rules always connect each member's personal devices to their own personal devices. Continue to Step 3 to pick ports or SSH.")),
        );
      } else {
        const choices = el("div", { class: "wizard-choice-grid two-col" },
          makeChoiceBtn("Existing dynamic group", "Target a group you already defined", destMode === "existing_dg", () => { destMode = "existing_dg"; renderStep(); }, "wiz-dst-mode-existing"),
          makeChoiceBtn("New dynamic group", "Match devices automatically by attributes", destMode === "new_dg", () => { destMode = "new_dg"; renderStep(); }, "wiz-dst-mode-new"));
        const detail = destMode === "existing_dg"
          ? el("div", {},
              el("div", { class: "form-field" }, el("label", { for: "wiz-dst-existing" }, "Destination dynamic group"), dgSelect),
              dstExistingPreview)
          : el("div", {},
              el("div", { class: "ssh-grid-2" },
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-name" }, "Dynamic group slug"), dgNameInput),
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-desc" }, "Description"), dgDescInput)),
              el("div", { class: "form-field" }, el("label", {}, "Asset types"), dgTypeChecks),
              el("div", { class: "ssh-grid-2" },
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-roles" }, "Roles"), dgRolesInput, quickPickChipsRow(dgRolesInput, fleetOpts.roles, { onChange: updateNewDGPreview })),
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-hostings" }, "Hostings"), dgHostingsInput, quickPickChipsRow(dgHostingsInput, fleetOpts.hostings, { onChange: updateNewDGPreview })),
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-countries" }, "Countries"), dgCountriesInput, quickPickChipsRow(dgCountriesInput, fleetOpts.countries, { onChange: updateNewDGPreview })),
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-envs" }, "Environments"), dgEnvsInput, quickPickChipsRow(dgEnvsInput, fleetOpts.environments, { onChange: updateNewDGPreview })),
                el("div", { class: "form-field" }, el("label", { for: "wiz-dg-projects" }, "Projects"), dgProjectsInput, quickPickChipsRow(dgProjectsInput, fleetOpts.projects, { onChange: updateNewDGPreview }))),
              dgPreviewBox);
        stepBody.replaceChildren(
          el("p", { class: "secondary-text" }, "Choose which destination devices this rule grants access to. New devices matching the group join automatically."),
          choices,
          detail,
        );
      }
    } else {
      syncSuggestions();
      const kindChoices = el("div", { class: "wizard-choice-grid two-col" },
        makeChoiceBtn("Application ports", "Specific TCP/UDP ports or reusable port profiles (excludes SSH)", accessKind === "app", () => { accessKind = "app"; syncSuggestions(); renderStep(); }, "wiz-kind-app"),
        makeChoiceBtn("Explicit SSH (TCP 22)", "Separate privileged lane · OpenSSH or Tailscale SSH accounts", accessKind === "ssh", () => { accessKind = "ssh"; syncSuggestions(); renderStep(); }, "wiz-kind-ssh"));
      const accessDetails = accessKind === "app"
        ? el("div", {},
            el("div", { class: "form-field" }, el("label", {}, "Port profiles"), profileChecks),
            el("div", { class: "form-field" }, el("label", { for: "wiz-ports" }, "Inline ports (optional)"), portsInput),
            el("label", { class: "route-item" }, newPPToggle, el("span", {}, "Create a new reusable port profile in this same proposal")),
            newPPFields)
        : el("div", { class: "form-field" }, el("label", { for: "wiz-ssh-users" }, "Tailscale SSH accounts (optional, non-root)"), sshUsersInput);
      updateReviewSummary();
      stepBody.replaceChildren(
        el("div", { class: "ssh-grid-2" },
          el("div", { class: "form-field" }, el("label", { for: "wiz-rule-id" }, "Rule slug"), ruleIDInput),
          el("div", { class: "form-field" }, el("label", { for: "wiz-rule-name" }, "Display name"), ruleNameInput)),
        el("div", { class: "form-field" }, el("label", {}, "Access type"), kindChoices),
        accessDetails,
        el("div", { class: "form-field" }, el("label", { for: "wiz-comment" }, "Review note"), commentInput),
        reviewBox,
      );
    }

    const cancelBtn = button("Cancel", "secondary", () => modal.close());
    const backBtn = step > 1 ? button("Back", "secondary", () => { step -= 1; renderStep(); }) : null;
    if (step < 3) {
      submitBtn = null;
      const nextBtn = button("Next", "primary", () => {
        if (!validateStep(step)) return;
        step += 1;
        if (step === 3) syncSuggestions();
        renderStep();
      });
      footer.replaceChildren(cancelBtn, backBtn, nextBtn);
    } else {
      const { lane } = buildDraftBundle();
      submitBtn = button(lane.privileged ? "Propose privileged rule" : "Propose autogroup rule", "primary", () => {
        if (!validateStep(1) || !validateStep(2) || !validateStep(3)) return;
        const bundle = buildDraftBundle();
        submitDynamicPolicyChange(
          (next) => {
            if (bundle.inlineIG) next.identity_groups.push(bundle.inlineIG);
            if (bundle.inlineDG) next.dynamic_groups.push(bundle.inlineDG);
            if (bundle.inlinePP) next.port_profiles.push(bundle.inlinePP);
            next.rules.push(bundle.rule);
          },
          `Guided autogroup rule: ${bundle.rule.id}`,
          {
            errorEl: error,
            submitBtn,
            comment: commentInput.value.trim(),
            privilegedOnly: bundle.lane.privileged,
          },
        );
      });
      footer.replaceChildren(cancelBtn, backBtn, submitBtn);
    }
  };

  renderStep();
  showDialog("Guided autogroup setup",
    stepper,
    stepBody,
    error,
    footer);
  modal.classList.add("wide");
  onModalCleanup = () => modal.classList.remove("wide");
}

function dynamicAccessCard(w, { onJumpUnprivileged = null } = {}) {
  const pol = cloneDynamicPolicyState(w);
  const canWrite = Boolean(w.writes && !w.blocked && !w.writes_paused);
  const deviceNames = Object.fromEntries((w.devices || []).map((d) => [d.id, d.name]));
  const matchByRule = Object.fromEntries((w.dynamic_rule_matches || []).map((m) => [m.rule_id, m]));
  const dgMembers = Object.fromEntries((w.dynamic_group_members || []).map((m) => [m.name, m]));
  const igMembers = Object.fromEntries((w.identity_group_members || []).map((m) => [m.name, m]));

  const hasMyDevicesRule = pol.rules.some((r) => r.source.kind === "builtin_my_devices" && r.destination.kind === "builtin_my_devices");
  const isPrivRule = (r) => Boolean(r.privileged || r.kind === "ssh" || matchByRule[r.id]?.privileged);
  const stdRules = pol.rules.filter((r) => !isPrivRule(r));
  const privRules = pol.rules.filter((r) => isPrivRule(r));
  const activeRuleCount = pol.rules.filter((r) => r.enabled).length;
  const disabledRuleCount = pol.rules.length - activeRuleCount;

  const primaryActions = canWrite
    ? el("div", { class: "dynamic-primary-actions" },
        button("Guided setup…", "primary", () => dynamicAutogroupWizard(), { "data-focus-key": "dynamic-guided-setup" }),
        !hasMyDevicesRule
          ? button("Enable my-devices", "secondary", () => {
              const error = el("div", { class: "modal-error", role: "alert" });
              error.hidden = true;
              const confirm = button("Propose my-devices rule", "primary", () =>
                submitDynamicPolicyChange((next) => {
                  next.rules.push({
                    id: "my-devices",
                    kind: "app",
                    name: "My personal devices (non-SSH)",
                    source: { kind: "builtin_my_devices", name: "my-devices" },
                    destination: { kind: "builtin_my_devices", name: "my-devices" },
                    port_profiles: ["all-non-ssh"],
                    ports: [],
                    enabled: true,
                  });
                }, "Enable owner-scoped my-devices non-SSH mesh", { errorEl: error, submitBtn: confirm }));
              showDialog("Enable my-devices mesh",
                el("p", {}, "Allows each verified member's own approved personal devices to reach each other across all non-SSH ports (TCP 22 excluded). Shared devices and other users' devices are strictly isolated."),
                error,
                el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), confirm));
            })
          : null)
    : null;

  const quickButtons = canWrite
    ? [
        { tab: "rules", btn: button("Add rule", "secondary btn-sm", () => dynamicRuleDialog(null)) },
        { tab: "privileged", btn: button("Add privileged / SSH rule", "secondary btn-sm", () => privilegedDynamicRuleDialog(null)) },
        { tab: "groups", btn: button("Add group", "secondary btn-sm", () => dynamicGroupDialog(null)) },
        { tab: "identities", btn: button("Add identity group", "secondary btn-sm", () => dynamicIdentityGroupDialog(null)) },
        { tab: "profiles", btn: button("Add port profile", "secondary btn-sm", () => portProfileDialog(null)) },
      ]
    : [];
  const quickActionStrip = quickButtons.length
    ? el("div", { class: "dynamic-quick-actions" },
        el("span", { class: "dynamic-quick-label" }, "Quick add:"),
        ...quickButtons.map((q) => q.btn))
    : null;

  const checkpoints = w.checkpoints || [];
  const panel = el("div", { class: "inventory-panel" });
  const tabs = [
    { id: "rules", label: `Standard rules (${stdRules.length})` },
    { id: "privileged", label: `Privileged & SSH (${privRules.length})` },
    { id: "groups", label: `Dynamic groups (${pol.dynamic_groups.length})` },
    { id: "identities", label: `Identity groups (${pol.identity_groups.length})` },
    { id: "profiles", label: `Port profiles (${pol.port_profiles.length + 1})` },
    { id: "history", label: `History & rollback (${checkpoints.length})` },
  ];
  const renderTab = (tabId) => {
    dynamicActiveTab = tabId;
    for (const btn of tabButtons) btn.setAttribute("aria-selected", btn.dataset.tab === tabId ? "true" : "false");
    for (const q of quickButtons) q.btn.classList.toggle("is-contextual", q.tab === tabId);
    if (tabId === "rules") {
      if (!stdRules.length) {
        panel.replaceChildren(el("div", { class: "access-empty-inline" },
          el("p", {}, "No standard dynamic rules configured. Start with Guided setup or enable my-devices to grant access dynamically.")));
        return;
      }
      panel.replaceChildren(el("div", { class: "table-scroll" }, el("table", { class: "inventory-table" },
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, "Rule"), el("th", { scope: "col" }, "Source → Destination"), el("th", { scope: "col" }, "Ports / Profiles"), el("th", { scope: "col" }, "Live matches"),
          canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null)),
        el("tbody", {}, ...stdRules.map((r) => {
          const m = matchByRule[r.id];
          const portText = [...(r.port_profiles || []), ...(r.ports || [])].join(", ");
          const matchText = !r.enabled
            ? "Disabled"
            : r.source.kind === "builtin_my_devices"
              ? `${m?.owner_count || 0} owners · ${m?.compiled_grants || 0} grants`
              : `${m?.source_devices || 0} src → ${m?.destination_devices || 0} dst`;
          return el("tr", { class: r.enabled ? "" : "row-disabled" },
            el("td", {}, el("strong", {}, r.name), el("div", { class: "mono secondary-text" }, r.id)),
            el("td", {}, `${r.source.name} → ${r.destination.name}`),
            el("td", {}, el("span", { class: "port-chip" }, portText || "—")),
            el("td", {}, el("span", { class: r.enabled ? "pill" : "pill muted" }, matchText)),
            canWrite
              ? el("td", { class: "inventory-actions-col" }, el("div", { class: "inventory-row-actions" },
                  button(r.enabled ? "Disable" : "Enable", "secondary inventory-edit-btn", () => confirmDynamicRuleToggle(r, false), {
                    "data-focus-key": `dynamic-rule-toggle:${r.id}`,
                  }),
                  button("Edit", "secondary inventory-edit-btn", () => dynamicRuleDialog(r.id)),
                  el("button", {
                    type: "button",
                    class: "inventory-remove-btn",
                    onclick: () => confirmDynamicRemove(
                      `Remove dynamic rule ${r.id}`,
                      `Create a reviewable proposal removing dynamic rule "${r.name}" (${r.id})?`,
                      (next) => { next.rules = next.rules.filter((item) => item.id !== r.id); },
                      `Remove dynamic rule: ${r.id}`,
                    ),
                  }, "Remove")))
              : null);
        })))));
      return;
    }
    if (tabId === "privileged") {
      if (!privRules.length) {
        panel.replaceChildren(el("div", { class: "access-empty-inline" },
          el("p", {}, "No privileged or dynamic SSH rules configured. SSH (TCP 22) and sensitive-role rules are reviewed separately here.")));
        return;
      }
      panel.replaceChildren(el("div", { class: "table-scroll" }, el("table", { class: "inventory-table" },
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, "Privileged rule"), el("th", { scope: "col" }, "Source → Destination"), el("th", { scope: "col" }, "Access scope"), el("th", { scope: "col" }, "Authorized matches"),
          canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null)),
        el("tbody", {}, ...privRules.map((r) => {
          const m = matchByRule[r.id];
          const scopeText = r.kind === "ssh"
            ? (r.ssh_users?.length ? `SSH tcp:22 · users: ${r.ssh_users.join(", ")}` : "OpenSSH tcp:22 only")
            : [...(r.port_profiles || []), ...(r.ports || [])].join(", ");
          const matchText = !r.enabled
            ? "Disabled"
            : `${m?.source_devices || 0} authorized src → ${m?.destination_devices || 0} dst`;
          return el("tr", { class: r.enabled ? "" : "row-disabled" },
            el("td", {},
              el("strong", {}, r.name),
              el("div", { class: "rule-meta-pills" },
                el("span", { class: "pill amber" }, r.kind === "ssh" ? "Explicit SSH" : "Privileged"),
                el("span", { class: "mono secondary-text" }, r.id))),
            el("td", {}, `${r.source.name} → ${r.destination.name}`),
            el("td", {}, el("span", { class: "port-chip" }, scopeText || "—")),
            el("td", {},
              el("span", { class: r.enabled ? "pill" : "pill muted" }, matchText),
              m?.blocked_unprivileged_sources
                ? el("div", { class: "rule-meta-pills" },
                    onJumpUnprivileged
                      ? button(`${m.blocked_unprivileged_sources} awaiting privileged opt-in`, "pill amber pill-action", onJumpUnprivileged, {
                          title: "Filter Devices to personal devices awaiting privileged authorization",
                        })
                      : el("span", { class: "pill amber" }, `${m.blocked_unprivileged_sources} awaiting privileged opt-in`))
                : null),
            canWrite
              ? el("td", { class: "inventory-actions-col" }, el("div", { class: "inventory-row-actions" },
                  button(r.enabled ? "Disable" : "Enable", "secondary inventory-edit-btn", () => confirmDynamicRuleToggle(r, true), {
                    "data-focus-key": `dynamic-rule-toggle:${r.id}`,
                  }),
                  button("Edit", "secondary inventory-edit-btn", () => privilegedDynamicRuleDialog(r.id)),
                  el("button", {
                    type: "button",
                    class: "inventory-remove-btn",
                    onclick: () => confirmDynamicRemove(
                      `Remove privileged rule ${r.id}`,
                      `Create a separate privileged proposal removing "${r.name}" (${r.id})?`,
                      (next) => { next.rules = next.rules.filter((item) => item.id !== r.id); },
                      `Remove privileged dynamic rule: ${r.id}`,
                      true,
                    ),
                  }, "Remove")))
              : null);
        })))));
      return;
    }
    if (tabId === "groups") {
      if (!pol.dynamic_groups.length) {
        panel.replaceChildren(el("div", { class: "access-empty-inline" }, el("p", {}, "No dynamic device groups configured yet.")));
        return;
      }
      panel.replaceChildren(el("div", { class: "table-scroll" }, el("table", { class: "inventory-table" },
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, "Group"), el("th", { scope: "col" }, "Membership rule"), el("th", { scope: "col" }, "Approved devices"),
          canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null)),
        el("tbody", {}, ...pol.dynamic_groups.map((g) => {
          const mem = dgMembers[g.name] || { device_ids: [], excluded_count: 0 };
          const names = (mem.device_ids || []).map((id) => deviceNames[id] || `#${id}`).join(", ");
          return el("tr", {},
            el("td", {}, el("strong", {}, g.name), g.description ? el("div", { class: "secondary-text" }, g.description) : null),
            el("td", {}, formatDynamicMatchSummary(g.match)),
            el("td", {},
              el("span", { class: "pill" }, `${mem.device_ids.length} matching`),
              names ? el("div", { class: "secondary-text" }, names) : null),
            canWrite
              ? el("td", { class: "inventory-actions-col" }, el("div", { class: "inventory-row-actions" },
                  button("Edit", "secondary inventory-edit-btn", () => dynamicGroupDialog(g.name)),
                  el("button", {
                    type: "button",
                    class: "inventory-remove-btn",
                    onclick: () => confirmDynamicRemove(
                      `Remove dynamic group ${g.name}`,
                      `Create a reviewable proposal removing dynamic group "${g.name}"?`,
                      (next) => { next.dynamic_groups = next.dynamic_groups.filter((item) => item.name !== g.name); },
                      `Remove dynamic group: ${g.name}`,
                      isEntityReferencedByPrivilegedRule(pol, "dynamic_group", g.name),
                    ),
                  }, "Remove")))
              : null);
        })))));
      return;
    }
    if (tabId === "identities") {
      if (!pol.identity_groups.length) {
        panel.replaceChildren(el("div", { class: "access-empty-inline" }, el("p", {}, "No identity groups configured yet.")));
        return;
      }
      panel.replaceChildren(el("div", { class: "table-scroll" }, el("table", { class: "inventory-table" },
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, "Identity group"), el("th", { scope: "col" }, "Members"), el("th", { scope: "col" }, "Personal devices"),
          canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null)),
        el("tbody", {}, ...pol.identity_groups.map((g) => {
          const mem = igMembers[g.name] || { device_ids: [] };
          return el("tr", {},
            el("td", {}, el("strong", {}, g.name), g.description ? el("div", { class: "secondary-text" }, g.description) : null),
            el("td", {}, `${g.user_ids.length} verified`),
            el("td", {}, `${mem.device_ids.length} eligible personal`),
            canWrite
              ? el("td", { class: "inventory-actions-col" }, el("div", { class: "inventory-row-actions" },
                  button("Edit", "secondary inventory-edit-btn", () => dynamicIdentityGroupDialog(g.name)),
                  el("button", {
                    type: "button",
                    class: "inventory-remove-btn",
                    onclick: () => confirmDynamicRemove(
                      `Remove identity group ${g.name}`,
                      `Create a reviewable proposal removing identity group "${g.name}"?`,
                      (next) => { next.identity_groups = next.identity_groups.filter((item) => item.name !== g.name); },
                      `Remove identity group: ${g.name}`,
                      isEntityReferencedByPrivilegedRule(pol, "identity_group", g.name),
                    ),
                  }, "Remove")))
              : null);
        })))));
      return;
    }
    if (tabId === "history") {
      if (!checkpoints.length) {
        panel.replaceChildren(el("div", { class: "access-empty-inline" }, el("p", {}, "No policy checkpoints recorded yet. Checkpoints are captured automatically after each applied revision.")));
        return;
      }
      panel.replaceChildren(el("div", { class: "table-scroll" }, el("table", { class: "inventory-table" },
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, "Revision"), el("th", { scope: "col" }, "Applied"), el("th", { scope: "col" }, "Actor & action"), el("th", { scope: "col" }, "Snapshot summary"),
          canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Rollback") : null)),
        el("tbody", {}, ...checkpoints.map((cp) => {
          const isCurrent = cp.revision === w.revision;
          const summary = `${cp.dynamic_rules || 0} rules · ${cp.dynamic_groups || 0} groups · ${cp.identity_groups || 0} teams · ${cp.classified_devices || 0} classified`;
          return el("tr", {},
            el("td", {},
              el("strong", {}, `Rev ${cp.revision}`),
              isCurrent ? el("div", {}, el("span", { class: "pill" }, "Current")) : null),
            el("td", {}, humanDate(cp.applied_at)),
            el("td", {},
              el("div", {}, cp.action || "applied"),
              el("div", { class: "secondary-text" }, cp.actor + (cp.comment ? " · " + cp.comment : ""))),
            el("td", {}, summary),
            canWrite
              ? el("td", { class: "inventory-actions-col" },
                  isCurrent
                    ? el("span", { class: "secondary-text" }, "Active")
                    : button("Propose rollback…", "secondary inventory-edit-btn", () => proposeRollbackDialog(cp)))
              : null);
        })))));
      return;
    }
    // Port profiles tab
    panel.replaceChildren(el("div", { class: "table-scroll" }, el("table", { class: "inventory-table" },
      el("thead", {}, el("tr", {},
        el("th", { scope: "col" }, "Profile"), el("th", { scope: "col" }, "Ports & ranges"),
        canWrite ? el("th", { scope: "col", class: "inventory-actions-col" }, "Actions") : null)),
      el("tbody", {},
        el("tr", {},
          el("td", {}, el("strong", {}, "all-non-ssh"), el("div", { class: "secondary-text" }, "Built-in · All app ports, TCP 22 (SSH) strictly excluded")),
          el("td", {}, el("span", { class: "port-chip" }, "tcp:1-21, tcp:23-65535, udp:1-65535, icmp:*, ipv6-icmp:*")),
          canWrite ? el("td", { class: "inventory-actions-col" }, el("span", { class: "pill muted" }, "Built-in")) : null),
        ...pol.port_profiles.map((pp) => el("tr", {},
          el("td", {}, el("strong", {}, pp.name), pp.description ? el("div", { class: "secondary-text" }, pp.description) : null),
          el("td", {}, el("span", { class: "port-chip" }, pp.ports.join(", "))),
          canWrite
            ? el("td", { class: "inventory-actions-col" }, el("div", { class: "inventory-row-actions" },
                button("Edit", "secondary inventory-edit-btn", () => portProfileDialog(pp.name)),
                el("button", {
                  type: "button",
                  class: "inventory-remove-btn",
                  onclick: () => confirmDynamicRemove(
                    `Remove port profile ${pp.name}`,
                    `Create a reviewable proposal removing port profile "${pp.name}"?`,
                    (next) => { next.port_profiles = next.port_profiles.filter((item) => item.name !== pp.name); },
                    `Remove port profile: ${pp.name}`,
                    isEntityReferencedByPrivilegedRule(pol, "port_profile", pp.name),
                  ),
                }, "Remove")))
            : null))))));
  };
  const tabButtons = tabs.map((t) => el("button", {
    type: "button",
    role: "tab",
    class: "dynamic-tab",
    "data-tab": t.id,
    "aria-selected": dynamicActiveTab === t.id ? "true" : "false",
    onclick: () => renderTab(t.id),
  }, t.label));
  renderTab(dynamicActiveTab);

  const cardEl = el("div", { id: "access-dynamic", class: "card inventory-card dynamic-card" },
    el("div", { class: "dynamic-header" },
      el("div", { class: "dynamic-header-copy" },
        el("div", { class: "dynamic-title-row" },
          el("h2", {}, "Dynamic groups & rules"),
          el("span", { class: activeRuleCount ? "pill" : "pill muted" }, `${activeRuleCount} active`),
          disabledRuleCount ? el("span", { class: "pill muted" }, `${disabledRuleCount} disabled`) : null,
          privRules.length ? el("span", { class: "pill amber" }, `${privRules.length} privileged`) : null),
        el("p", { class: "secondary-text" }, "Taxonomy-driven groups, verified identity teams, reusable port profiles, and owner-scoped my-devices access compiled to protected device tags.")),
      primaryActions),
    quickActionStrip,
    el("div", { class: "dynamic-tabs", role: "tablist", "aria-label": "Dynamic groups and rules sections" }, ...tabButtons),
    panel);
  cardEl._switchTab = renderTab;
  return cardEl;
}

function dynamicDiffCard(diff, privilegedOnly = false, nextPolicy = null) {
  if (!diff) return null;
  const lines = [];
  const push = (label, arr) => { if (arr?.length) lines.push(`${label}: ${arr.join(", ")}`); };
  push("Added identity groups", diff.added_identity_groups);
  push("Updated identity groups", diff.updated_identity_groups);
  push("Removed identity groups", diff.removed_identity_groups);
  push("Added dynamic groups", diff.added_dynamic_groups);
  push("Updated dynamic groups", diff.updated_dynamic_groups);
  push("Removed dynamic groups", diff.removed_dynamic_groups);
  push("Added port profiles", diff.added_port_profiles);
  push("Updated port profiles", diff.updated_port_profiles);
  push("Removed port profiles", diff.removed_port_profiles);
  push("Added dynamic rules", diff.added_rules);
  push("Updated dynamic rules", diff.updated_rules);
  push("Removed dynamic rules", diff.removed_rules);
  const rulesByID = Object.fromEntries((nextPolicy?.rules || []).map((r) => [r.id, r]));
  for (const ruleID of [...(diff.added_rules || []), ...(diff.updated_rules || [])]) {
    const r = rulesByID[ruleID];
    if (!r) continue;
    const scope = r.kind === "ssh"
      ? (r.ssh_users?.length ? `SSH tcp:22 (${r.ssh_users.join(", ")})` : "OpenSSH tcp:22")
      : [...(r.port_profiles || []), ...(r.ports || [])].join(", ") || "—";
    const flags = [r.kind || "app"];
    if (r.privileged || r.kind === "ssh") flags.push("privileged");
    if (!r.enabled) flags.push("disabled");
    lines.push(`Rule ${r.id} [${flags.join(", ")}]: ${r.source?.name || "?"} → ${r.destination?.name || "?"} · ${scope}`);
  }
  if (!lines.length) return null;
  return el("div", { class: "taxonomy-diff-box" + (privilegedOnly ? " privileged" : "") },
    el("div", { class: "taxonomy-diff-header" },
      el("strong", {}, privilegedOnly ? "Privileged dynamic rules & SSH changes" : "Dynamic groups & rules changes"),
      privilegedOnly ? el("span", { class: "pill amber" }, "Separate privileged review") : null),
    ...lines.map((line) => el("p", { class: "taxonomy-diff-line" }, line)));
}

function rollbackSkippedCard(p, deviceNames) {
  const skippedDevices = p?.rollback_skipped_devices || [];
  const skippedUsers = p?.rollback_skipped_users || 0;
  if (!skippedDevices.length && !skippedUsers) return null;
  const lines = [];
  if (skippedUsers > 0) {
    lines.push(`Skipped ${skippedUsers} revoked or unverified user${skippedUsers === 1 ? "" : "s"} from restored identity groups`);
  }
  for (const item of skippedDevices) {
    const name = deviceNames[item.device_id] || `Device #${item.device_id}`;
    lines.push(`${name} (#${item.device_id}): ${item.reason}`);
  }
  return el("div", { class: "taxonomy-diff-box privileged" },
    el("div", { class: "taxonomy-diff-header" },
      el("strong", {}, "Revocation-safety exclusions"),
      el("span", { class: "pill amber" }, "Not restored")),
    ...lines.map((line) => el("p", { class: "taxonomy-diff-line" }, line)));
}

function hasPlanDiffEntries(diff) {
  if (!diff) return false;
  return Object.values(diff).some((v) => Array.isArray(v) && v.length > 0);
}

function assessProposalRisk(p, w) {
  const isPriv = Boolean(p.privileged_only || p.privileged_impact);
  const edges = (w.proposal_edges || {})[p.id] || {};
  const addedEdges = (edges.added_edges || []).length;
  const removedEdges = (edges.removed_edges || []).length;
  const sshRows = (w.proposal_ssh_access || {})[p.id] || [];
  const activeSSH = sshRows.filter((s) => s.active).length;
  const taxDiffs = (w.proposal_taxonomy || {})[p.id] || [];
  const privElevations = taxDiffs.filter((t) => !t.before_privileged && t.after_privileged).length;
  const classChanges = taxDiffs.filter((t) => t.before_class !== t.after_class).length;
  const dynDiff = (w.proposal_dynamic_diffs || {})[p.id] || {};
  const skippedCount = (p.rollback_skipped_devices || []).length + (p.rollback_skipped_users || 0);

  let tier = "low";
  let label = "LOW RISK";
  let reason = "Scoped non-SSH change";

  if (isPriv || privElevations > 0) {
    tier = "high";
    label = "HIGH RISK";
    if (p.rollback_from_revision) {
      reason = "Privileged rollback — restores or changes SSH / privileged access";
    } else if (privElevations > 0) {
      reason = activeSSH > 0
        ? `Authorizes privileged device access & activates ${activeSSH} SSH login${activeSSH === 1 ? "" : "s"}`
        : "Authorizes device for privileged rules & SSH";
    } else if (activeSSH > 0) {
      reason = `Modifies SSH / privileged policy (${activeSSH} active SSH login${activeSSH === 1 ? "" : "s"})`;
    } else {
      reason = "Modifies privileged dynamic rules or sensitive-role scope";
    }
  } else if (p.rollback_from_revision || removedEdges > 0 || classChanges > 0 || p.inventory_policy || (dynDiff.removed_rules || []).length > 0) {
    tier = "medium";
    label = "MEDIUM RISK";
    if (p.rollback_from_revision) {
      reason = `Reverts policy to revision ${p.rollback_from_revision}` + (removedEdges ? ` (−${removedEdges} connections)` : "");
    } else if (classChanges > 0) {
      reason = "Changes personal/shared device trust boundary";
    } else if (removedEdges > 0) {
      reason = `Withdraws ${removedEdges} active connection${removedEdges === 1 ? "" : "s"}`;
    } else if (p.inventory_policy) {
      reason = "Updates automated inventory-driven access grants";
    } else {
      reason = "Removes or alters existing dynamic rules";
    }
  } else if (addedEdges > 0) {
    reason = `Adds ${addedEdges} scoped non-SSH connection${addedEdges === 1 ? "" : "s"}`;
  } else if (taxDiffs.length > 0) {
    reason = "Metadata classification update (no connection expansion)";
  }

  return { tier, label, reason, addedEdges, removedEdges, activeSSH, skippedCount };
}

function proposalRiskBar(risk) {
  const chips = [];
  if (risk.addedEdges > 0) chips.push(el("span", { class: "risk-chip risk-chip-add" }, `+${risk.addedEdges} added`));
  if (risk.removedEdges > 0) chips.push(el("span", { class: "risk-chip risk-chip-rem" }, `−${risk.removedEdges} removed`));
  if (risk.addedEdges === 0 && risk.removedEdges === 0) chips.push(el("span", { class: "risk-chip risk-chip-muted" }, "0 edge changes"));
  chips.push(risk.activeSSH > 0
    ? el("span", { class: "risk-chip risk-chip-ssh" }, `SSH: ${risk.activeSSH} active`)
    : el("span", { class: "risk-chip risk-chip-muted" }, "No SSH"));
  if (risk.skippedCount > 0) {
    chips.push(el("span", { class: "risk-chip risk-chip-skip" }, `${risk.skippedCount} excluded`));
  }
  return el("div", { class: `proposal-risk-bar risk-bar-${risk.tier}` },
    el("div", { class: "proposal-risk-main" },
      el("span", { class: `risk-badge risk-${risk.tier}` }, risk.label),
      el("span", { class: "proposal-risk-reason" }, risk.reason)),
    el("div", { class: "proposal-risk-chips" }, ...chips));
}

function approvals() {
  const w = data.workflow;
  const canMutate = Boolean(w.writes && !w.blocked && !w.writes_paused);
  const section = el("section", { class: "access-console" },
    heading("Access approvals", "Review pending proposals, manage autogroups, and authorize devices · Revision " + w.revision,
      w.writes && !w.blocked ? button("Propose changes", "primary", planEditor, { "data-focus-key": "access-propose-changes" }) : null));

  // Safety & status banners first (always unmissable)
  if (w.blocked) {
    const blockedActions = [];
    if (w.writes) {
      blockedActions.push(
        button("Reconcile to deny-all", "danger", () => {
          const error = el("div", { class: "modal-error", role: "alert" });
          error.hidden = true;
          const confirm = button("Verify deny-all and reconcile", "danger", () =>
            workflowAction("reconcile", {}, { errorEl: error, submitBtn: confirm }));
          showDialog("Reconcile access",
            el("p", {}, "This withdraws all network grants. It does not restore personal ownership of tagged devices."),
            error,
            el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), confirm));
        }, { "data-focus-key": "access-reconcile" }),
      );
    }
    if (w.last_plan) {
      blockedActions.push(
        button("Preview last approved plan", "secondary", () =>
          showDialog("Last approved plan",
            el("p", {}, "Saved before access was withdrawn. Reconcile to deny-all first, then open Propose changes to load and review this plan."),
            el("pre", { class: "code" }, JSON.stringify(w.last_plan, null, 2)),
            el("div", { class: "dialog-actions" }, button("Close", "secondary", () => modal.close())))),
      );
    }
    section.append(card("Access changes blocked",
      el("p", { class: "error" }, w.blocked),
      w.blocked_detail
        ? el("div", { class: "drift-detail" }, el("code", { class: "mono" }, "Drift cause: " + w.blocked_detail))
        : null,
      el("div", { class: "recovery-checklist" },
        el("p", { class: "recovery-title" }, "Recovery checklist"),
        el("ol", { class: "recovery-steps" },
          el("li", {}, "Verify deny-all and reconcile to clear the block."),
          el("li", {}, w.last_plan
            ? "Open Propose changes and load the last approved plan to review and re-apply."
            : "Open Propose changes to recreate and review a fresh plan before restoring access."))),
      blockedActions.length ? el("div", { class: "blocked-actions" }, ...blockedActions) : null));
  } else if (w.degraded || w.writes_paused) {
    const degradedActions = [];
    if (w.writes) {
      degradedActions.push(
        button("Retry reconcile", "primary", () => {
          const error = el("div", { class: "modal-error", role: "alert" });
          error.hidden = true;
          const confirm = button("Reconcile now", "primary", () =>
            workflowAction("reconcile", {}, { errorEl: error, submitBtn: confirm }));
          showDialog("Retry workflow reconciliation",
            el("p", {}, "Checks Headscale policy and inventory health and resumes access writes if the controller has recovered."),
            error,
            el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), confirm));
        }, { "data-focus-key": "access-degraded-reconcile" }),
      );
    }
    section.append(card("Access writes paused",
      el("div", { class: "notice notice-warning", role: "alert" },
        el("div", {},
          el("strong", {}, "Transient controller error — live access remains intact"),
          el("p", {}, "New access mutations are paused until Headscale recovers. Existing approved connectivity has not been withdrawn."))),
      w.degraded
        ? el("div", { class: "drift-detail" }, el("code", { class: "mono" }, "Detail: " + w.degraded))
        : null,
      degradedActions.length ? el("div", { class: "blocked-actions" }, ...degradedActions) : null));
  }
  const quarantinedList = Object.values(w.quarantined || {});
  if (quarantinedList.length) {
    section.append(el("div", { class: "notice notice-warning access-banner", role: "status" },
      el("div", {},
        el("strong", {}, `${quarantinedList.length} ${quarantinedList.length === 1 ? "device" : "devices"} quarantined`),
        el("p", {}, "Quarantined devices are temporarily excluded from live grants until their identity or expiry is restored. Healthy devices remain unaffected."))));
  }

  // Gather summary metrics for executive KPI triage strip
  const devicesList = w.devices || [];
  const pendingProposals = (w.proposals || []).filter((p) => p.status === "pending");
  const company = w.requests || [];
  const pendingRequests = company.filter((r) => r.status === "pending");
  const reviewed = company.filter((r) => r.status !== "pending").slice().reverse();
  const pendingDevices = devicesList.filter((d) => !d.approved && d.eligible);
  const approvedDevices = devicesList.filter((d) => d.approved);
  const dynRules = w.dynamic_policy?.rules || [];
  const activeDynRules = dynRules.filter((r) => r.enabled).length;
  const disabledDynRules = dynRules.length - activeDynRules;
  const checkpoints = w.checkpoints || [];
  const deviceNames = Object.fromEntries(devicesList.map((n) => [n.id, n.name]));
  const nodeByID = Object.fromEntries((data.nodes || []).map((n) => [String(n.id), n]));

  const scrollToEl = (target) => {
    if (!target) return;
    target.scrollIntoView?.({ behavior: "smooth", block: "start" });
  };

  let proposalsCardEl, requestsCardEl, dynamicCardEl, devicesCardEl;
  let applyDeviceFilterAndScroll = null;
  let switchAccessTab = null;

  const totalQueueCount = pendingProposals.length + pendingRequests.length;
  const activeTabInitial = accessActiveTab || (totalQueueCount > 0 ? "queue" : "autogroups");
  const sshRuleCount = (w.ssh_rules !== undefined ? w.ssh_rules : (w.ssh_access || [])).length;

  const kpiStrip = el("div", { class: "access-kpi-strip", role: "navigation", "aria-label": "Access overview quick jump" },
    el("button", {
      type: "button",
      class: "access-kpi" + (pendingProposals.length ? " kpi-attention" : ""),
      "data-kpi": "proposals",
      onclick: () => {
        switchAccessTab?.("queue");
        scrollToEl(proposalsCardEl);
      },
    },
      el("span", { class: "access-kpi-label" }, "Pending proposals"),
      el("strong", { class: "access-kpi-value" }, String(pendingProposals.length)),
      el("span", { class: "access-kpi-sub" }, pendingProposals.length ? "Needs review" : "All applied")),
    el("button", {
      type: "button",
      class: "access-kpi" + (pendingRequests.length ? " kpi-attention" : ""),
      "data-kpi": "requests",
      onclick: () => {
        switchAccessTab?.("queue");
        scrollToEl(requestsCardEl);
      },
    },
      el("span", { class: "access-kpi-label" }, "Company requests"),
      el("strong", { class: "access-kpi-value" }, String(pendingRequests.length)),
      el("span", { class: "access-kpi-sub" }, `${reviewed.length} reviewed`)),
    el("button", {
      type: "button",
      class: "access-kpi" + (pendingDevices.length ? " kpi-attention" : ""),
      "data-kpi": "devices",
      onclick: () => {
        switchAccessTab?.("devices");
        if (applyDeviceFilterAndScroll) {
          applyDeviceFilterAndScroll(pendingDevices.length ? "pending" : "all");
        } else {
          scrollToEl(devicesCardEl);
        }
      },
    },
      el("span", { class: "access-kpi-label" }, "Devices"),
      el("strong", { class: "access-kpi-value" }, String(pendingDevices.length)),
      el("span", { class: "access-kpi-sub" }, `awaiting · ${approvedDevices.length} approved`)),
    el("button", {
      type: "button",
      class: "access-kpi",
      "data-kpi": "dynamic",
      onclick: () => {
        switchAccessTab?.("autogroups");
        scrollToEl(dynamicCardEl);
      },
    },
      el("span", { class: "access-kpi-label" }, "Dynamic rules"),
      el("strong", { class: "access-kpi-value" }, String(activeDynRules)),
      el("span", { class: "access-kpi-sub" }, disabledDynRules ? `${disabledDynRules} disabled` : `${(w.dynamic_policy?.dynamic_groups || []).length} groups`)),
    el("button", {
      type: "button",
      class: "access-kpi",
      "data-kpi": "checkpoints",
      onclick: () => {
        switchAccessTab?.("autogroups");
        dynamicCardEl?._switchTab?.("history");
        scrollToEl(dynamicCardEl);
      },
    },
      el("span", { class: "access-kpi-label" }, "Checkpoints"),
      el("strong", { class: "access-kpi-value" }, String(checkpoints.length)),
      el("span", { class: "access-kpi-sub" }, `Rev ${w.revision}`)));
  section.append(kpiStrip);

  // Top-level workspace tabs to keep #access focused and compact
  const workspaceTabDefs = [
    { id: "queue", label: "Review queue", count: totalQueueCount, attention: totalQueueCount > 0 },
    { id: "autogroups", label: "Autogroups & rules", count: activeDynRules, attention: false },
    { id: "devices", label: "Devices", count: devicesList.length, attention: pendingDevices.length > 0 },
    { id: "policy", label: "Policy & SSH", count: sshRuleCount, attention: false },
  ];
  const workspaceTabButtons = [];
  const workspaceTabBar = el("div", { class: "access-workspace-tabs", role: "tablist", "aria-label": "Access workspace sections" });
  section.append(workspaceTabBar);

  // 1. Pending proposals FIRST (Action Queue)
  const formatTaxSummary = (t) => {
    if (!t) return "Unclassified";
    const parts = [
      assetLabel(t.asset_type || "unknown"),
      assetLabel(t.asset_role || "unknown"),
      assetLabel(t.hosting || "unknown"),
      assetLabel(t.country || "unknown"),
    ];
    if (t.environment) parts.push("Env: " + assetLabel(t.environment));
    if (t.projects?.length) parts.push("Projects: " + t.projects.map(assetLabel).join(", "));
    return parts.join(" · ");
  };
  const taxonomyDiffCard = (entries, privilegedOnly) => {
    if (!entries?.length) return null;
    return el("div", { class: "taxonomy-diff-box" + (privilegedOnly ? " privileged" : "") },
      el("div", { class: "taxonomy-diff-header" },
        el("strong", {}, privilegedOnly ? "Privileged access authorization changes" : "Classification changes"),
        privilegedOnly ? el("span", { class: "pill amber" }, "Separate privileged review") : null),
      ...entries.map((entry) => {
        const name = deviceNames[entry.device_id] || ("Device #" + entry.device_id);
        const lines = [];
        if (JSON.stringify(entry.before || null) !== JSON.stringify(entry.after || null)) {
          lines.push(`${formatTaxSummary(entry.before)} → ${formatTaxSummary(entry.after)}`);
        }
        if (entry.before_class !== entry.after_class) {
          lines.push(`Class: ${entry.before_class || "personal"} → ${entry.after_class || "personal"}`);
        }
        if (entry.before_privileged !== entry.after_privileged) {
          lines.push(`Privileged access: ${entry.before_privileged ? "Authorized" : "Standard"} → ${entry.after_privileged ? "Authorized" : "Standard"}`);
        }
        return el("p", { class: "taxonomy-diff-line" }, `${name} (#${entry.device_id}): ${lines.join(" · ") || "Updated"}`);
      }));
  };

  proposalsCardEl = el("div", { id: "access-proposals", class: "card access-section-card" },
    el("div", { class: "card-header" },
      el("div", { class: "section-title-group" },
        el("h2", {}, "Pending proposals"),
        el("span", { class: pendingProposals.length ? "pill amber" : "pill" },
          pendingProposals.length ? `${pendingProposals.length} awaiting review` : "All clear")),
      el("p", { class: "secondary-text section-header-note" }, "Review exact connection changes and apply or cancel proposals.")),
    ...(pendingProposals.length
      ? pendingProposals.map((p) => {
          const isPrivProposal = Boolean(p.privileged_only || p.privileged_impact);
          const risk = assessProposalRisk(p, w);
          const pDiff = (w.proposal_diffs || {})[p.id];
          const showPlanDiff = !p.inventory_policy && (!p.dynamic_policy || hasPlanDiffEntries(pDiff));
          const titleText = p.comment || (
            p.rollback_from_revision ? `Rollback to revision ${p.rollback_from_revision}`
              : p.inventory_policy ? "Inventory access policy change"
              : p.dynamic_policy ? "Dynamic groups and rules change"
              : p.privileged_only ? "Privileged access authorization change"
              : p.taxonomy_changes?.length ? "Device classification change"
              : "Access change"
          );
          const typePills = [];
          if (p.rollback_from_revision) typePills.push(el("span", { class: "pill purple" }, `Rollback to revision ${p.rollback_from_revision}`));
          if (isPrivProposal) typePills.push(el("span", { class: "pill red" }, "Separate privileged review"));
          if (p.dynamic_policy) typePills.push(el("span", { class: "pill blue" }, "Dynamic rules"));
          if (p.taxonomy_changes?.length) typePills.push(el("span", { class: "pill teal" }, "Classification"));
          if (p.inventory_policy) typePills.push(el("span", { class: "pill blue" }, "Inventory policy"));
          if (!p.dynamic_policy && !p.taxonomy_changes?.length && !p.inventory_policy && !p.rollback_from_revision) {
            typePills.push(el("span", { class: "pill" }, "Access plan"));
          }
          const cardToneClass = p.rollback_from_revision
            ? ("proposal-card-rollback" + (isPrivProposal ? " proposal-card-privileged" : ""))
            : isPrivProposal
              ? "proposal-card-privileged"
              : (p.dynamic_policy || p.inventory_policy)
                ? "proposal-card-dynamic"
                : p.taxonomy_changes?.length
                  ? "proposal-card-taxonomy"
                  : "proposal-card-plan";
          const modalTitle = p.inventory_policy
            ? "Approve inventory access policy"
            : p.rollback_from_revision && isPrivProposal
              ? "Approve privileged policy rollback"
              : p.rollback_from_revision
                ? "Approve policy rollback"
                : p.dynamic_policy && isPrivProposal
                  ? "Approve privileged dynamic / SSH rule"
                  : p.dynamic_policy
                    ? "Approve dynamic groups & rules"
                    : isPrivProposal
                      ? "Approve privileged access change"
                      : "Approve complete access plan";
          const modalDesc = p.inventory_policy
            ? "Approval commits this inventory policy to the approval ledger and syncs Headscale grants immediately without restarting the console."
            : p.rollback_from_revision && isPrivProposal
              ? `This rollback to revision ${p.rollback_from_revision} restores or modifies privileged dynamic access or SSH rules. Revoked users/devices, shared devices, and unapproved privileged elevations are excluded. Review skipped devices, projected edges, and SSH logins before applying.`
              : p.rollback_from_revision
                ? `Approval rolls back dynamic groups, rules, and eligible device classifications to revision ${p.rollback_from_revision}. Revoked, expired, quarantined, or key-rotated devices and revoked users are excluded.`
                : p.dynamic_policy && isPrivProposal
                  ? "This separate privileged proposal updates privileged dynamic rules or explicit SSH access. Only explicitly authorized personal devices (and pinned server workloads) will receive source access."
                  : p.dynamic_policy
                    ? "Approval commits these dynamic groups, identity groups, port profiles, and non-SSH rules to the approval ledger and compiles matching Headscale device-tag grants immediately."
                    : isPrivProposal
                      ? "This proposal grants or expands privileged dynamic access or SSH. Verify the device identity, projected edges, and SSH logins before applying."
                      : "Approval applies exactly this plan after checking the current device keys, owners, tags and revision. New approvals convert personal devices to protected tagged nodes: personal Taildrop and upstream ownership semantics change. Tailgate preserves their original Google identity.";

          const reviewBtn = canMutate
            ? button("Review and approve", "primary btn-sm", () => {
                const error = el("div", { class: "modal-error", role: "alert" });
                error.hidden = true;
                const approve = button("Approve and apply", "primary", () =>
                  workflowAction("approve", { id: p.id }, { errorEl: error, submitBtn: approve }));
                let confirmBox = null;
                if (isPrivProposal) {
                  approve.disabled = true;
                  const privConfirm = el("input", {
                    id: "privileged-approve-confirm",
                    type: "checkbox",
                    onchange: () => { approve.disabled = !privConfirm.checked; },
                  });
                  confirmBox = el("label", { class: "route-item priv-confirm-box" }, privConfirm, el("span", {}, "I have verified the privileged scope, authorized devices, and projected SSH / connection changes."));
                }
                showDialog(modalTitle,
                  proposalRiskBar(risk),
                  el("p", { class: "proposal-modal-desc" }, modalDesc),
                  el("div", { class: "proposal-body" },
                    taxonomyDiffCard((w.proposal_taxonomy || {})[p.id], isPrivProposal),
                    dynamicDiffCard((w.proposal_dynamic_diffs || {})[p.id], isPrivProposal, p.dynamic_policy),
                    rollbackSkippedCard(p, deviceNames),
                    showPlanDiff ? planDiffCard("Proposed changes", pDiff, deviceNames) : null,
                    p.inventory_policy
                      ? el("pre", { class: "code" }, JSON.stringify(p.inventory_policy, null, 2))
                      : el("div", { class: "proposal-impact-grid" },
                          edgeDiffCard("Connection changes (exact device edges)", (w.proposal_edges || {})[p.id], deviceNames),
                          sshAccessCard("SSH logins after approval", (w.proposal_ssh_access || {})[p.id], deviceNames)),
                    p.inventory_policy ? null : (p.dynamic_policy ? rawJsonDisclosure(p.dynamic_policy) : rawJsonDisclosure(p.plan))),
                  confirmBox,
                  error,
                  el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), approve));
              }, { "data-focus-key": `proposal-approve:${p.id}` })
            : null;
          let rejectBtn = null;
          if (w.writes && !w.writes_paused) {
            rejectBtn = button("Reject", "secondary danger-outline btn-sm", () =>
              workflowAction("reject", { id: p.id }, { submitBtn: rejectBtn }), { "data-focus-key": `proposal-reject:${p.id}` });
          }

          let detailsPanel = null;
          if (p.inventory_policy) {
            detailsPanel = el("pre", { class: "code" }, JSON.stringify(p.inventory_policy, null, 2));
          } else {
            let detailsOpen = pendingProposals.length === 1;
            const impactGrid = el("div", { class: "proposal-impact-grid", hidden: !detailsOpen },
              edgeDiffCard("Connection changes (exact device edges)", (w.proposal_edges || {})[p.id], deviceNames),
              sshAccessCard("SSH logins after approval", (w.proposal_ssh_access || {})[p.id], deviceNames));
            const toggleDetailsBtn = el("button", {
              type: "button",
              class: "proposal-details-btn",
              "aria-expanded": detailsOpen ? "true" : "false",
              onclick: () => {
                detailsOpen = !detailsOpen;
                impactGrid.hidden = !detailsOpen;
                toggleDetailsBtn.setAttribute("aria-expanded", detailsOpen ? "true" : "false");
                toggleDetailsBtn.textContent = detailsOpen
                  ? `Hide connection & SSH breakdown`
                  : `Show connection & SSH breakdown (+${risk.addedEdges} / −${risk.removedEdges} edges · ${risk.activeSSH ? `${risk.activeSSH} SSH` : "no SSH"})`;
              },
            }, detailsOpen
              ? `Hide connection & SSH breakdown`
              : `Show connection & SSH breakdown (+${risk.addedEdges} / −${risk.removedEdges} edges · ${risk.activeSSH ? `${risk.activeSSH} SSH` : "no SSH"})`);
            detailsPanel = el("div", { class: "proposal-details-wrap" },
              el("div", { class: "proposal-details-bar" },
                toggleDetailsBtn,
                p.dynamic_policy ? rawJsonDisclosure(p.dynamic_policy) : rawJsonDisclosure(p.plan)),
              impactGrid);
          }

          return el("article", { class: `proposal-card ${cardToneClass} proposal-risk-${risk.tier}` },
            el("div", { class: "proposal-head" },
              el("div", { class: "proposal-title-block" },
                el("div", { class: "proposal-title-row" },
                  el("h3", { class: "proposal-title" }, titleText),
                  el("div", { class: "proposal-pills" }, ...typePills)),
                el("p", { class: "proposal-meta" }, "Proposed by " + p.actor + " · revision " + p.revision + " · " + humanDate(p.created_at))),
              (reviewBtn || rejectBtn) ? el("div", { class: "proposal-actions" }, reviewBtn, rejectBtn) : null),
            proposalRiskBar(risk),
            el("div", { class: "proposal-body" },
              taxonomyDiffCard((w.proposal_taxonomy || {})[p.id], isPrivProposal),
              dynamicDiffCard((w.proposal_dynamic_diffs || {})[p.id], isPrivProposal, p.dynamic_policy),
              rollbackSkippedCard(p, deviceNames),
              showPlanDiff ? planDiffCard("Proposed changes", pDiff, deviceNames) : null,
              detailsPanel));
        })
      : [el("div", { class: "access-empty-inline" }, el("p", {}, "No pending proposals — all changes are applied."))]));

  // 2. Company access requests SECOND
  requestsCardEl = el("div", { id: "access-requests", class: "card access-section-card" },
    el("div", { class: "card-header" },
      el("div", { class: "section-title-group" },
        el("h2", {}, "Company access requests"),
        pendingRequests.length
          ? el("span", { class: "pill amber" }, `${pendingRequests.length} awaiting review`)
          : el("span", { class: "pill muted" }, "None pending"),
        reviewed.length ? el("span", { class: "pill muted" }, `${reviewed.length} reviewed`) : null),
      el("p", { class: "secondary-text section-header-note" }, "Review new users before they begin device setup.")),
    ...(pendingRequests.length
      ? pendingRequests.map((r) => el("div", { class: "request-pending-row" },
          el("div", { class: "request-pending-info" },
            el("strong", {}, r.email),
            r.reason ? el("p", { class: "request-pending-reason" }, r.reason) : null,
            el("span", { class: "secondary-text" }, humanDate(r.created_at))),
          w.writes
            ? el("div", { class: "request-pending-actions" },
                button("Review request", "primary", () => reviewCompanyRequest(r, "approved"), { "data-focus-key": `company-request-approve:${r.id}` }),
                button("Decline", "secondary", () => reviewCompanyRequest(r, "rejected"), { "data-focus-key": `company-request-decline:${r.id}` }))
            : null))
      : [el("p", { class: "secondary-text" }, "No requests awaiting review.")]));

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
            ? button("Revoke", "secondary btn-sm", () => reviewCompanyRequest(r, "revoked"), {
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
    requestsCardEl.append(
      el("div", { class: "reviewed-toolbar" }, el("div", { class: "search" }, el("span", { "aria-hidden": "true" }, "⌕"), reqSearch)),
      reviewedStatus.element,
      reviewedList,
    );
  }

  // 3. Dynamic groups & rules THIRD
  dynamicCardEl = dynamicAccessCard(w, {
    onJumpUnprivileged: () => {
      switchAccessTab?.("devices");
      if (applyDeviceFilterAndScroll) applyDeviceFilterAndScroll("unprivileged");
    },
  });

  // 4. Redesigned Devices panel FOURTH (with inline search, filter pills, classification & privileged actions)
  const deviceSearch = el("input", {
    type: "search",
    placeholder: "Search devices by name, email, ID, or role…",
    "aria-label": "Filter approval devices",
    maxlength: 200,
    value: accessDeviceQuery,
  });
  const devicesListEl = el("div", { class: "access-devices-list" });
  const deviceCountLabel = el("span", { class: "secondary-text access-device-count" });
  const deviceFilterDefs = [
    { id: "all", label: "All", fn: () => true },
    { id: "pending", label: "Pending", fn: (n) => !n.approved && n.eligible },
    { id: "approved", label: "Approved", fn: (n) => Boolean(n.approved) },
    { id: "privileged", label: "Privileged", fn: (n) => Boolean(n.privileged_approved) },
    { id: "unprivileged", label: "Needs opt-in", fn: (n) => Boolean(n.approved && n.device_class !== "workload" && !n.exclude_user_grants && !n.privileged_approved) },
    { id: "shared", label: "Shared", fn: (n) => Boolean(n.exclude_user_grants || n.device_class === "shared") },
    { id: "quarantined", label: "Quarantined", fn: (n) => Boolean(n.quarantined) },
  ];
  const filterButtons = [];

  const renderDeviceRow = (n) => {
    const nodeObj = nodeByID[String(n.id)] || { id: n.id, name: n.name, givenName: n.name };
    const taxChips = [];
    if (n.taxonomy) {
      for (const val of [n.taxonomy.asset_type, n.taxonomy.asset_role, n.taxonomy.environment, n.taxonomy.country]) {
        if (val && val !== "unknown") taxChips.push(el("span", { class: "badge" }, assetLabel(val)));
      }
    }
    const statusEl = n.quarantined
      ? el("span", { class: "quarantine-status" },
          el("span", { class: "pill amber", title: n.quarantine_reason || n.reason || "Device quarantined" }, "Quarantined"),
          n.quarantine_reason || n.reason
            ? el("span", { class: "quarantine-reason" }, n.quarantine_reason || n.reason)
            : null)
      : el("span", { class: n.approved ? "pill" : n.eligible ? "pill amber" : "pill muted" },
          n.approved ? "Approved" : n.eligible ? "Pending approval" : n.reason);

    const rowActions = el("div", { class: "access-device-actions" },
      !n.approved && n.eligible && canMutate
        ? (() => {
            const approveBtn = button(
              "Approve device",
              "primary btn-sm",
              () => approveSingleDevice(n, approveBtn),
              { "data-focus-key": `approval-device-approve:${n.id}` },
            );
            return approveBtn;
          })()
        : null,
      n.can_edit_taxonomy && canMutate
        ? button("Edit classification…", "secondary btn-sm", () => editDeviceTaxonomy(nodeObj, n), {
            "data-focus-key": `approval-device-taxonomy:${n.id}`,
          })
        : null,
      n.can_set_privileged && canMutate
        ? button(n.privileged_approved ? "Revoke privileged…" : "Grant privileged…", "secondary btn-sm", () => toggleDevicePrivileged(nodeObj, n), {
            "data-focus-key": `approval-device-privileged:${n.id}`,
          })
        : null,
      n.transfer_to && w.writes
        ? button("Transfer shared login…", "secondary btn-sm", () => transferSharedLogin(n, w))
        : null,
      n.can_set_device_class && w.writes
        ? button(n.exclude_user_grants ? "Set personal" : "Set shared", "secondary btn-sm", () => changeDeviceClass(n, n, w), {
            "data-focus-key": `approval-device-class:${n.id}`,
          })
        : null,
      n.approved && w.writes
        ? button("Revoke access", "secondary btn-sm danger-outline", () => {
            const error = el("div", { class: "modal-error", role: "alert" });
            error.hidden = true;
            const confirm = button("Revoke access", "danger", () =>
              workflowAction("revoke", { id: n.id }, { errorEl: error, submitBtn: confirm }));
            showDialog("Revoke " + n.name,
              el("p", {}, "Remove this device from every source team and destination grant. Its protected tag and original identity receipt are retained. Delete and re-enroll to restore personal-device ownership."),
              error,
              el("div", { class: "dialog-actions" }, button("Cancel", "secondary", () => modal.close()), confirm));
          }, { "data-focus-key": `approval-device-revoke:${n.id}` })
        : null);

    return el("div", { class: "rule-line access-device-row" + (n.quarantined ? " device-quarantined" : "") },
      el("div", { class: "access-device-main" },
        el("div", { class: "access-device-title" },
          el("span", { class: "access-device-name" }, n.name + " · " + (n.email || "No original owner") + " (#" + n.id + ")")),
        el("div", { class: "access-device-pills" },
          statusEl,
          n.approved && n.device_class && n.device_class !== "workload"
            ? el("span", {
                class: n.exclude_user_grants ? "pill amber" : "pill blue",
                title: n.exclude_user_grants ? "Shared device: excluded from user-wide grants, identity SSH pins, and group inventory rules" : "Personal device: inherits user-wide grants",
              }, n.exclude_user_grants ? "Shared (no user inheritance)" : "Personal")
            : null,
          n.privileged_approved ? el("span", { class: "pill amber" }, "Privileged") : null,
          duplicateHostnamePill(n),
          staleDevicePill(n),
          ...taxChips),
        readinessRow(n, { compact: true })),
      rowActions);
  };

  const renderFilteredDevices = () => {
    const q = accessDeviceQuery.trim().toLowerCase();
    const def = deviceFilterDefs.find((d) => d.id === accessDeviceFilter) || deviceFilterDefs[0];
    for (const btn of filterButtons) {
      const active = btn.dataset.filter === def.id;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    }
    const filtered = devicesList.filter((n) => {
      if (!def.fn(n)) return false;
      if (!q) return true;
      const hay = [
        n.name, n.email, n.id, n.device_class, n.reason,
        n.taxonomy?.asset_type, n.taxonomy?.asset_role, n.taxonomy?.hosting,
        n.taxonomy?.country, n.taxonomy?.environment, ...(n.taxonomy?.projects || []),
      ].filter(Boolean).join(" ").toLowerCase();
      return hay.includes(q);
    });
    deviceCountLabel.textContent = filtered.length === devicesList.length
      ? `${devicesList.length} ${devicesList.length === 1 ? "device" : "devices"}`
      : `Showing ${filtered.length} of ${devicesList.length}`;
    replacePreservingFocus(devicesListEl, () => {
      if (!filtered.length) {
        devicesListEl.replaceChildren(el("div", { class: "access-empty-inline" },
          el("p", {}, devicesList.length ? "No devices match this filter." : "No devices enrolled yet.")));
        return;
      }
      devicesListEl.replaceChildren(...filtered.map(renderDeviceRow));
    });
  };

  for (const def of deviceFilterDefs) {
    const count = devicesList.filter(def.fn).length;
    const btn = el("button", {
      type: "button",
      class: "filter-pill" + (accessDeviceFilter === def.id ? " active" : ""),
      "data-filter": def.id,
      "aria-pressed": accessDeviceFilter === def.id ? "true" : "false",
      onclick: () => {
        accessDeviceFilter = def.id;
        renderFilteredDevices();
      },
    }, `${def.label} (${count})`);
    filterButtons.push(btn);
  }
  deviceSearch.addEventListener("input", () => {
    accessDeviceQuery = deviceSearch.value;
    renderFilteredDevices();
  });
  applyDeviceFilterAndScroll = (filterId) => {
    accessDeviceFilter = filterId;
    renderFilteredDevices();
    scrollToEl(devicesCardEl);
  };
  renderFilteredDevices();

  devicesCardEl = el("div", { id: "access-devices", class: "card access-section-card" },
    el("div", { class: "card-header" },
      el("div", { class: "section-title-group" },
        el("h2", {}, "Devices"),
        el("span", { class: "pill" }, `${approvedDevices.length} approved`),
        pendingDevices.length ? el("span", { class: "pill amber" }, `${pendingDevices.length} pending`) : null,
        quarantinedList.length
          ? el("span", { class: "pill amber", title: `${quarantinedList.length} quarantined ${quarantinedList.length === 1 ? "device" : "devices"}` }, `${quarantinedList.length} quarantined`)
          : null),
      deviceCountLabel),
    el("p", { class: "secondary-text" }, "Devices of approved company members are admitted after their verified Google identity is matched. Existing tagged servers still need a separate administrator enrollment process."),
    el("div", { class: "access-device-toolbar" },
      el("div", { class: "search" }, el("span", { "aria-hidden": "true" }, "⌕"), deviceSearch),
      el("div", { class: "filter-pills", role: "group", "aria-label": "Filter approval devices by status" }, ...filterButtons)),
    devicesListEl);

  // 5. Policy & SSH tab contents
  const invCard = inventoryAccessCard(w);
  const planDeviceCount = (w.plan?.device_ids || []).length;
  const planTeamCount = (w.plan?.teams || []).length;
  const planGrantCount = (w.plan?.grants || []).length;
  const planDeviceGrantCount = (w.plan?.device_grants || []).length;
  const appliedPlanDisclosure = el("details", { class: "raw-json-disclosure" },
    el("summary", {}, "View applied plan JSON"),
    el("pre", { class: "code" }, JSON.stringify(w.plan, null, 2)));
  const appliedPlanCard = card("Applied plan",
    el("div", { class: "applied-plan-summary" },
      el("div", { class: "applied-metric" }, el("span", { class: "applied-metric-label" }, "Approved devices"), el("strong", {}, String(planDeviceCount))),
      el("div", { class: "applied-metric" }, el("span", { class: "applied-metric-label" }, "Teams"), el("strong", {}, String(planTeamCount))),
      el("div", { class: "applied-metric" }, el("span", { class: "applied-metric-label" }, "Team grants"), el("strong", {}, String(planGrantCount))),
      el("div", { class: "applied-metric" }, el("span", { class: "applied-metric-label" }, "Device grants"), el("strong", {}, String(planDeviceGrantCount)))),
    el("p", { class: "secondary-text" }, "Only enrolled destination devices and concrete ports are supported. Subnet, exit-node and server-key provisioning remain separate administrator operations."),
    appliedPlanDisclosure);

  const sshAppliedCard = sshAccessCard("SSH logins (applied plan)", w.ssh_access, deviceNames, {
    rules: w.ssh_rules !== undefined ? w.ssh_rules : (w.ssh_access || []).map((s) => ({ ...s, type: "device", origin: "config" })),
    canManage: canMutate,
  });

  const recentAudit = (w.audit || []).slice(-12).reverse();
  const journalCard = card("Recent approval journal",
    el("div", { class: "card-header" },
      el("p", { class: "subtitle" }, "Latest 12 policy and membership decisions."),
      el("a", { href: "#audit?category=access", class: "audit-view-all" }, "View all in Audit logs")),
    recentAudit.length
      ? el("div", { class: "journal-list" },
          ...recentAudit.map((a) => el("div", { class: "journal-row" },
            el("span", { class: "journal-time" }, humanDate(a.at)),
            el("span", { class: "journal-actor" }, a.actor),
            el("span", { class: "badge" }, a.action),
            el("span", { class: "mono secondary-text journal-rev" }, "revision " + a.revision))))
      : el("p", { class: "secondary-text" }, "No approval decisions recorded yet."));

  // Assemble the 4 focused workspace tab panels
  const panels = {
    queue: el("div", { class: "access-tab-panel", role: "tabpanel", "data-access-panel": "queue" }, proposalsCardEl, requestsCardEl),
    autogroups: el("div", { class: "access-tab-panel", role: "tabpanel", "data-access-panel": "autogroups" }, dynamicCardEl),
    devices: el("div", { class: "access-tab-panel", role: "tabpanel", "data-access-panel": "devices" }, devicesCardEl),
    policy: el("div", { class: "access-tab-panel", role: "tabpanel", "data-access-panel": "policy" }, invCard, sshAppliedCard, appliedPlanCard, journalCard),
  };

  switchAccessTab = (tabId) => {
    if (!panels[tabId]) return;
    accessActiveTab = tabId;
    for (const btn of workspaceTabButtons) {
      btn.setAttribute("aria-selected", btn.dataset.accessTab === tabId ? "true" : "false");
    }
    for (const [id, panelEl] of Object.entries(panels)) {
      panelEl.hidden = id !== tabId;
    }
  };

  for (const def of workspaceTabDefs) {
    const btn = el("button", {
      type: "button",
      role: "tab",
      class: "access-workspace-tab",
      "data-access-tab": def.id,
      "aria-selected": activeTabInitial === def.id ? "true" : "false",
      onclick: () => switchAccessTab(def.id),
    },
      el("span", {}, def.label),
      el("span", { class: "access-tab-count" + (def.attention ? " attention" : "") }, String(def.count)));
    workspaceTabButtons.push(btn);
    workspaceTabBar.append(btn);
  }
  switchAccessTab(activeTabInitial);
  section.append(panels.queue, panels.autogroups, panels.devices, panels.policy);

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
      privileged: privileged.checked,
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
  const candidates = permissionUsers().filter(u => (u.status !== "revoked" && u.status !== "invited") || before.includes(u.id));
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
    el("p", {}, "Select people for direct access. Group access is managed by ",
      el("a", {
        href: "#access",
        class: "inline-link",
        onclick: (e) => {
          e.preventDefault();
          modal.close();
          location.hash = "#access";
          render();
          document.querySelector("#inventory-access")?.scrollIntoView?.({ behavior: "smooth", block: "start" });
        },
      }, "Inventory access rules"),
      "."), ...inheritanceDetails(service), search, searchStatus.element, count, list, noMatches,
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
    if (onModalCleanup === clearSecret) onModalCleanup = null;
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
    el(
      "p",
      { class: "preauth-footer-note" },
      "On shared hosts, store the key in a 0600 file and pass --auth-key=file:/path/to/key instead of exposing it in shell history or process lists.",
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
  onModalCleanup = clearSecret;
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
  if (
    typeof latest.revision === "number" &&
    typeof data.bridge.revision === "number" &&
    latest.revision < data.bridge.revision
  ) {
    return;
  }
  if (latest.telemetry) {
    data.bridge.telemetry = latest.telemetry;
  }
  const revisionChanged =
    typeof latest.revision === "number" && latest.revision > data.bridge.revision;
  if (revisionChanged) {
    const hasDraft =
      Boolean(main.querySelector(".bridge-diff-pill")) ||
      [...main.querySelectorAll(".bridge-picker-input")].some((el) => el.value.trim() !== "");
    if (!hasDraft && !inFlightRefreshes && !pollDeferred) {
      if (isUserBusy()) {
        pollDeferred = true;
      } else {
        void refresh({ background: true });
      }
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
  const seq = ++bridgeTelemetrySeq;
  bridgeTelemetryTimer = setTimeout(async () => {
    bridgeTelemetryTimer = undefined;
    if (epoch !== authEpoch || seq !== bridgeTelemetrySeq || !data || document.hidden || parseRoute().page !== "bridge") return;
    try {
      const latest = await request("/api/bridge-config");
      if (epoch !== authEpoch || seq !== bridgeTelemetrySeq || !data || parseRoute().page !== "bridge") return;
      updateBridgeTelemetryDOM(latest);
    } catch {
      // Ignore transient telemetry poll errors; next tick will retry.
    }
    if (epoch === authEpoch && seq === bridgeTelemetrySeq && data && !document.hidden && parseRoute().page === "bridge") {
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
              tabindex: "-1",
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
            tabindex: "-1",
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
        bridgeTelemetrySeq++;
        await request("/api/bridge-config", {
          id, revision: config.revision, enabled: enabled.checked,
          allowed_users: allowedUsers,
        });
        if (epoch !== authEpoch) return;
        bridgeTelemetrySeq++;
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
function activityPage() {
  const commands = location.hash === "#activity?view=commands";
  const view = (name, hash, active) => el("a", {
    href: hash, "aria-current": active ? "page" : null,
  }, name);
  const views = el("nav", { class: "tabs activity-views", "aria-label": "Activity type" },
    view("Network flows", "#activity", !commands),
    view("SSH programs", "#activity?view=commands", commands));
  const search = el("input", {type:"search", "aria-label":"Search activity",
    placeholder: commands ? "Account, program or session" : "Address, port or protocol"});
  const summary = el("p", {class:"activity-summary", role:"status"});
  const body = el("tbody");
  const columns = commands
    ? ["Time", "SSH account", "Session", "Program", "UID"]
    : ["Window end", "Local endpoint", "Peer endpoint", "Protocol", "Sent (B)", "Received (B)"];
  const table = el("table", {class:"audit-table"},
    el("thead", {}, el("tr", {}, columns.map(name => el("th", {scope:"col"}, name)))), body);
  let feed;
  const draw = () => {
    if (!feed) return;
    const q = search.value.trim().toLowerCase();
    const rows = (commands ? feed.commands : feed.flows).map(row => [
      new Date(row.at).toLocaleString(),
      ...(commands ? [row.account, row.session, row.program, row.uid]
        : [row.local, row.peer, row.protocol, row.sent.toLocaleString(), row.received.toLocaleString()]),
    ]).filter(row => row.join(" ").toLowerCase().includes(q));
    summary.textContent = [feed.running ? feed.host : feed.host + " · Monitoring interrupted", rows.length + " records", "Updated " +
      new Date(feed.updated).toLocaleTimeString()].join(" · ");
    body.replaceChildren(...rows.map(row => el("tr", {}, row.map(value => el("td", {}, value)))));
    if (!rows.length) body.append(el("tr", {}, el("td", {colspan:columns.length},
      q ? "No matching records." : "No recent records for this view.")));
  };
  const load = async () => {
    refresh.disabled = true;
    summary.textContent = "Loading activity…";
    try {
      feed = await request("/api/activity");
      draw();
    } catch (error) {
      feed = null;
      body.replaceChildren();
      summary.textContent = error.message || "Activity unavailable";
    } finally {
      refresh.disabled = false;
    }
  };
  const refresh = button("Refresh", "secondary", load);
  search.addEventListener("input", draw);
  load();
  return el("section", {class:"audit-page"}, preview(),
    heading("Activity", "Up to 300 recent records per view from the past hour. Times use your local time zone.", refresh),
    el("section", {class:"audit-card"}, views,
      el("div", {class:"audit-toolbar"},
        el("div", {class:"audit-toolbar-primary"},
          el("div", {class:"search audit-search"}, search), summary),
        el("p", {class:"activity-note"}, commands
          ? "Programs launched in Tailgate SSH sessions. Names may be shortened. Arguments, shell built-ins and terminal output are excluded. The proxy hides the original device."
          : "IPv4 TCP and UDP counters for each five-second window. Local and peer identify endpoints, not which side opened the connection.")),
      el("div", {class:"table-scroll audit-table-scroll"}, table)));
}

function auditPage() {
  const hasInvalidDateRange = () =>
    auditRange === "custom" && Boolean(auditFrom && auditTo && auditFrom > auditTo);

  const exportCSV = button("Export CSV", "secondary", () => {
    if (hasInvalidDateRange()) return;
    location.assign("/api/audit/export?" + buildAuditParams({ includePagination: false, format: "csv" }));
  });
  const exportJSON = button("Export JSON", "secondary", () => {
    if (hasInvalidDateRange()) return;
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
    const invalidRange = hasInvalidDateRange();
    dateRangeRow.hidden = !isCustom;
    clearBtn.hidden = !active;
    secondaryRow.hidden = !isCustom && !active;
    exportCSV.disabled = invalidRange;
    exportJSON.disabled = invalidRange;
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
    if (hasInvalidDateRange()) {
      body.replaceChildren();
      statusContainer.replaceChildren(
        el("div", { class: "error", role: "alert" }, "From date must not be after To date."),
      );
      summary.textContent = "Invalid date range";
      prevBtn.disabled = true;
      nextBtn.disabled = true;
      return;
    }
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
  const page = ["machines", "users", "services", "access", "bridge", "dns", "settings", "activity", "audit"].includes(name)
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
  updateUpdatedTimestamp(data.updatedAt);
  updateFreshnessLabel();
  const alerts = operationalAlerts();
  const pending = pendingFocusRestore;
  pendingFocusRestore = null;
  replacePreservingFocus(
    main,
    () => {
      main.replaceChildren(
        ...(alerts ? [alerts] : []),
        { machines, users, services, access, bridge, dns, settings, activity: activityPage, audit: auditPage }[page](),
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
    const useETag = background && Boolean(data && snapshotETag);
    const result = await request("/api/snapshot", undefined, {
      ifNoneMatch: useETag ? snapshotETag : "",
      returnMeta: true,
    });
    if (epoch !== authEpoch || currentRefresh !== refreshID) return;
    if (background && isUserBusy()) {
      pollDeferred = true;
      return;
    }
    if (result.notModified) {
      if (result.etag) snapshotETag = result.etag;
      lastUpdatedAt = Date.now();
      if (data) data.updatedAt = new Date(lastUpdatedAt).toISOString();
      lastRefreshFailed = false;
      pollDeferred = false;
      clearRefreshBanner();
      updateUpdatedTimestamp(lastUpdatedAt);
      updateFreshnessLabel();
      if (!document.hidden) {
        schedulePoll();
        scheduleFreshnessTimer();
      }
      return;
    }
    data = result.value;
    snapshotETag = result.etag;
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
