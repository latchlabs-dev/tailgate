"use strict";
const headerHost = document.querySelector("#member-header");
const main = document.querySelector("#member-main");
let csrf = "", publicSite = "", epoch = 0, refreshID = 0, timer, toastTimer, signedIn = false;
let lastData = null;
let editingRequestId = null;
let confirmingDeviceId = null;
let openDrawer = null;
let flashMessage = "";
const pending = new Set();

const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "disabled" || key === "required") { if (value) node.setAttribute(key, ""); }
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) if (child != null) node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  return node;
};
const button = (label, cls, action, attrs = {}) => el("button", {type: "button", class: cls, onclick: action, ...attrs}, label);
const brand = () => el("div", {class: "brand login-brand"}, el("img", {src: "/favicon.svg", alt: "", width: "32", height: "32"}), "tailgate");
const info = () => publicSite ? el("nav", {class: "information-links", "aria-label": "Tailgate information"}, ...[["Home", "/"], ["Privacy", "/privacy"], ["Terms", "/terms"], ["Support", "/support"]].map(([label, path]) => el("a", {href: publicSite + path}, label))) : null;
const shell = (...children) => {
  headerHost.replaceChildren();
  main.className = "wrap login-shell";
  main.replaceChildren(el("section", {class: "login member-panel"}, brand(), ...children, info()));
};

function hideToast() {
  clearTimeout(toastTimer);
  const notice = document.querySelector("#toast");
  if (!notice) return;
  if (typeof notice.hidePopover === "function") {
    try {
      if (notice.matches?.(":popover-open")) notice.hidePopover();
    } catch {}
  }
  notice.hidden = true;
}

function showToast(message) {
  const notice = document.querySelector("#toast");
  if (!notice) return;
  notice.textContent = message;
  notice.hidden = false;
  if (typeof notice.showPopover === "function") {
    try {
      if (notice.matches?.(":popover-open")) notice.hidePopover();
      notice.showPopover();
    } catch {}
  }
  clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, 3000);
}
class StaleRequest extends Error {}

async function api(path, payload, logout = false) {
  const generation = epoch, controller = new AbortController();
  if (!logout) pending.add(controller);
  try {
    const response = await fetch(path, {
      method: payload === undefined ? "GET" : "POST",
      credentials: "same-origin",
      headers: payload === undefined ? {} : {"Content-Type": "application/json", "X-CSRF-Token": csrf},
      body: payload === undefined ? undefined : JSON.stringify(payload),
      signal: controller.signal
    });
    if (!logout && generation !== epoch) throw new StaleRequest();
    if (response.status === 401) {
      signedIn = false; csrf = ""; lastData = null; flashMessage = ""; epoch++; clearTimeout(timer); hideToast();
      const notice = document.querySelector("#toast");
      if (notice) notice.textContent = "";
      editingRequestId = null; confirmingDeviceId = null; closeDrawer();
      for (const request of pending) request.abort();
      pending.clear(); showLogin(); throw new StaleRequest();
    }
    const contentType = response.headers?.get?.("Content-Type") || "";
    const expectsJSON = !contentType || /\bjson\b/i.test(contentType);
    let result = null;
    let parsedJSON = false;
    if (expectsJSON) {
      try {
        result = await response.json();
        parsedJSON = true;
      } catch {
        result = null;
      }
    }
    if (!logout && generation !== epoch) throw new StaleRequest();
    if (!response.ok) {
      const serverError =
        result && typeof result === "object" && typeof result.error === "string"
          ? result.error
          : "";
      throw new Error(serverError || `Request failed (HTTP ${response.status})`);
    }
    if (!parsedJSON) {
      throw new Error(`Unexpected response from server (HTTP ${response.status})`);
    }
    return result;
  } finally { pending.delete(controller); }
}

function isInteractiveOpen() {
  return Boolean(editingRequestId || confirmingDeviceId || openDrawer);
}

function scheduleRefresh() {
  clearTimeout(timer);
  if (!signedIn || isInteractiveOpen()) return;
  timer = setTimeout(refresh, 30000);
}

function closeDrawer() {
  if (openDrawer) {
    const drawer = openDrawer;
    openDrawer = null;
    drawer.close();
    drawer.remove();
  }
}

function formatRelativeAgo(iso) {
  if (!iso || iso.startsWith("0001-")) return "";
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms) || ms < 0) return "";
  const mins = Math.floor(ms / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return mins + "m ago";
  const hours = Math.floor(mins / 60);
  if (hours < 24) return hours + "h ago";
  const days = Math.floor(hours / 24);
  return days + "d ago";
}

function formatExpiry(iso) {
  if (!iso || iso.startsWith("0001-")) return null;
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return null;
  const diffDays = Math.ceil((ts - Date.now()) / 86400000);
  if (diffDays <= 0) return {text: "Key expired", soon: true, expired: true};
  return {text: "Expires in " + diffDays + (diffDays === 1 ? " day" : " days"), soon: diffDays <= 30, expired: false};
}

function formatPlatform(device) {
  return [device.os, device.osVersion, device.version].filter(Boolean).join(" ");
}

function showLogin() {
  document.title = "Get started · Tailgate";
  const signin = el("a", {class: "primary google-signin", href: "/auth/google/member/start", "aria-label": "Sign in with Google"}, el("img", {src: "/google-sign-in.png", alt: "Sign in with Google", width: "177", height: "40"}));
  shell(el("h1", {}, "Get started"), el("p", {}, "Sign in with your company Google account to request access. An administrator will review your request."), signin, el("p", {}, el("a", {href: "/"}, "Admin login")));
}

async function signout() {
  const token = csrf;
  signedIn = false; lastData = null; flashMessage = ""; epoch++; clearTimeout(timer); hideToast();
  const notice = document.querySelector("#toast");
  if (notice) notice.textContent = "";
  editingRequestId = null; confirmingDeviceId = null; closeDrawer();
  for (const request of pending) request.abort();
  pending.clear(); csrf = token;
  shell(el("h1", {}, "Signing out…"));
  try { await api("/api/logout", {}, true); csrf = ""; showLogin(); }
  catch { shell(el("h1", {}, "Sign-out could not be completed"), el("p", {role: "alert"}, "Try again to end your session."), button("Retry sign out", "secondary", signout)); }
}
function openSetupDrawer(data) {
  closeDrawer();
  const body = [];
  if (data.controlURL) {
    const onboarding = TailgateOnboarding.renderOnboardingPanel({
      controlURL: data.controlURL,
      onStatus: showToast,
    });
    body.push(
      el("p", {}, "Install Tailscale on your work device and connect it to the company control server. Repeat these steps on each device you want to use."),
      el("ol", {class: "member-steps"},
        el("li", {}, el("strong", {}, "Install and open Tailscale."), el("p", {}, el("a", {href: "https://tailscale.com/download", target: "_blank", rel: "noopener noreferrer"}, "Download Tailscale"), " on your work device. If it's already installed, open it and continue.")),
        el("li", {}, el("strong", {}, "Choose the company server."), onboarding),
        el("li", {}, el("strong", {}, "Sign in with your company Google account."), el("p", {}, "Follow the sign-in link opened or shown by Tailscale. In the browser, choose ", el("strong", {}, data.email), ". If Google selects a personal account, choose Use another account. Finish the browser confirmation and any device or VPN permission prompts.")),
        el("li", {}, el("strong", {}, "Check your device, then open your work tools."), el("p", {}, "Return to this page and select Check device status. Once your device shows Approved, keep Tailscale connected and open or copy your service links and SSH commands from the Active services card."))),
      el("p", {class: "member-help-note"}, "Device missing? Check that Tailscale is using the company server above and the same Google account shown on this page.")
    );
  } else {
    body.push(el("p", {role: "status"}, "Your setup address is currently unavailable. Contact your administrator for the company server address before signing in through Tailscale."));
  }
  showMemberDrawer("Connect another device", body);
}

function openReauthDrawer(device, data) {
  closeDrawer();
  const deviceLabel = device?.name || "device";
  const body = [];
  if (data.controlURL) {
    const onboarding = TailgateOnboarding.renderOnboardingPanel({
      controlURL: data.controlURL,
      mode: "reauth",
      initialPlatform: TailgateOnboarding.platformForDevice(device?.os),
      onStatus: showToast,
    });
    const signInHeading = data.email
      ? "Sign in with " + data.email + "."
      : "Sign in with your company Google account.";
    const autoRestorePaused = Boolean(data.blocked || data.writes === false);
    if (autoRestorePaused) {
      body.push(
        el("div", {class: "member-notice-warn", role: "status"}, "Automatic approval restoration is currently paused while access changes are read-only or blocked. You can still renew this device's key now, but an administrator will need to restore your approval and service access after you sign in.")
      );
    }
    const introCopy = autoRestorePaused
      ? "Renew this device's key without removing it."
      : "Renew this device's key without removing it. After you sign in with Google, Tailgate restores your approval and service access automatically.";
    const confirmCopy = autoRestorePaused
      ? "After you sign in, contact an administrator to restore approval and service access, then select Check device status to confirm your device shows Approved and Online."
      : "After sign-in finishes, it may take up to ~30 seconds for Tailgate to restore approval and renew your device receipt before Check device status reflects Approved and Online.";
    body.push(
      el("p", {}, introCopy),
      el("ol", {class: "member-steps"},
        el("li", {}, el("strong", {}, "Run the re-authentication command."), onboarding),
        el("li", {}, el("strong", {}, signInHeading), el("p", {}, "Complete the browser sign-in flow using your company Google account.")),
        el("li", {}, el("strong", {}, "Confirm updated status."), el("p", {}, confirmCopy), button("Check device status", "secondary member-btn-sm", () => { closeDrawer(); void refresh(); }))
      )
    );
  } else {
    body.push(el("p", {role: "status"}, "Your setup address is currently unavailable. Contact your administrator for the company server address before signing in through Tailscale."));
  }
  showMemberDrawer("Re-authenticate " + deviceLabel, body);
}

function openRequestDrawer(data, pendingReq) {
  closeDrawer();
  const body = [];
  if (pendingReq) {
    body.push(
      el("p", {}, "You already have a pending request awaiting administrator review. You can edit its reason or cancel it from the Pending request card."),
      el("div", {class: "member-drawer-quote"}, el("strong", {}, "Current pending request"), el("p", {}, pendingReq.reason)),
      button("Close", "secondary", () => { closeDrawer(); scheduleRefresh(); })
    );
  } else if (data.writes === false) {
    body.push(el("p", {role: "status"}, "Service requests are temporarily unavailable. Contact your company administrator."));
  } else if (data.blocked) {
    body.push(el("p", {role: "status"}, "Access changes are temporarily paused while an administrator reconciles the workflow."));
  } else {
    const error = el("p", {class: "login-error", role: "alert"});
    const reason = el("textarea", {id: "followup-reason", name: "reason", rows: "4", maxlength: "1000", required: true, placeholder: "Which service do you need, and what will you use it for?"});
    const submit = el("button", {type: "submit", class: "primary"}, "Submit request");
    const cancel = button("Cancel", "secondary", () => { closeDrawer(); scheduleRefresh(); });
    const generation = epoch;
    const form = el("form", {class: "member-drawer-form", onsubmit: async event => {
      event.preventDefault();
      if (submit.disabled) return;
      submit.disabled = true; error.textContent = "";
      try {
        await api("/api/member/request", {reason: reason.value});
        if (generation === epoch) {
          closeDrawer();
          flashMessage = "Service request submitted for administrator review.";
          await refresh();
        }
      } catch (e) {
        if (generation === epoch && !(e instanceof StaleRequest) && e.name !== "AbortError") {
          error.textContent = e.message;
          submit.disabled = false;
        }
      }
    }},
      el("p", {}, "Request access to an additional internal service. Your existing approved services and devices remain active while an administrator reviews this request."),
      el("label", {for: "followup-reason", class: "member-field-label"}, "Service and justification"),
      reason,
      el("div", {class: "member-form-actions"}, submit, cancel),
      error
    );
    body.push(form);
  }
  showMemberDrawer("Request another service", body);
}

function showMemberDrawer(title, bodyNodes) {
  const close = el("button", {type: "button", class: "close", "aria-label": "Close", onclick: () => { closeDrawer(); scheduleRefresh(); }}, "×");
  const dialog = el("dialog", {class: "drawer member-drawer", "aria-label": title},
    close,
    el("h2", {}, title),
    ...bodyNodes
  );
  dialog.addEventListener("close", () => {
    if (openDrawer === dialog) {
      openDrawer = null;
      dialog.remove();
      scheduleRefresh();
    }
  });
  dialog.addEventListener("click", event => {
    if (event.target === dialog) {
      closeDrawer();
      scheduleRefresh();
    }
  });
  document.body.append(dialog);
  openDrawer = dialog;
  clearTimeout(timer);
  dialog.showModal();
}

function renderTopHeader(email) {
  headerHost.replaceChildren(
    el("header", {class: "member-topbar"},
      el("div", {class: "member-topbar-inner"},
        el("a", {class: "member-brand", href: "/start"},
          el("img", {src: "/favicon.svg", alt: "", width: "22", height: "22"}),
          el("span", {}, "tailgate")
        ),
        el("div", {class: "member-topbar-right"},
          el("span", {class: "member-topbar-email"}, email),
          el("span", {class: "member-topbar-sep", "aria-hidden": "true"}),
          button("Sign out", "member-topbar-signout", signout)
        )
      )
    )
  );
}

function safeServiceURL(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!/^https?:\/\/[^/\s?#]+(?:\/[^\s]*)?$/i.test(trimmed)) return "";
  if (typeof URL === "function") {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      return parsed.href;
    } catch {
      return "";
    }
  }
  return trimmed;
}

function formatServiceTarget(svc) {
  if (svc.ssh?.command) return svc.ssh.command;
  const host = typeof svc.host === "string" ? svc.host.trim() : "";
  if (!host) return "";
  if (svc.port === "tcp:443" || svc.port === "tcp:80") return host;
  const match = /^(?:tcp|udp):(\d+)$/.exec(svc.port || "");
  if (!match) return host;
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return `${formattedHost}:${match[1]}`;
}

function renderServiceRow(svc) {
  const isSSH = Boolean(svc.ssh?.command);
  const targetText = formatServiceTarget(svc);
  const openURL = svc.online === false ? "" : safeServiceURL(svc.url);

  const targetChildren = [];
  let targetEl = null;
  if (targetText) {
    targetEl = isSSH
      ? el("code", {class: "member-service-command"}, targetText)
      : el("span", {class: "member-service-host"}, targetText);
    targetChildren.push(targetEl);
    if (svc.online === false) {
      targetChildren.push(el("span", {class: "member-badge member-badge-neutral"}, "Offline"));
    }
    if (isSSH && svc.ssh.checkPeriod) {
      targetChildren.push(el("span", {class: "member-badge member-badge-neutral"}, "Check " + svc.ssh.checkPeriod));
    }
  } else {
    targetChildren.push(el("span", {class: "member-service-unavailable", role: "status"}, "Address unavailable"));
  }

  const actions = [];
  if (openURL) {
    actions.push(el("a", {
      class: "secondary member-service-action",
      href: openURL,
      target: "_blank",
      rel: "noopener noreferrer",
      "aria-label": "Open " + svc.name
    }, "Open"));
  }
  if (targetText) {
    actions.push(button("Copy", "secondary member-service-action", () => TailgateOnboarding.copyText(targetText, {
      targetElement: targetEl,
      onStatus: showToast,
      label: isSSH ? "SSH command" : svc.name
    }), {"aria-label": isSSH ? "Copy SSH command for " + svc.name : "Copy address for " + svc.name}));
  }

  return el("div", {class: "member-service-row"},
    el("div", {class: "member-service-top"},
      el("span", {class: "member-service-name"}, svc.name),
      el("span", {class: "member-port-pill"}, svc.port)
    ),
    el("div", {class: "member-service-connect"},
      el("div", {class: "member-service-target"}, ...targetChildren),
      actions.length ? el("div", {class: "member-service-actions"}, ...actions) : null
    )
  );
}

function renderServicesCard(services) {
  const count = services.length;
  const countText = count + (count === 1 ? " grant" : " grants");
  const list = count
    ? el("div", {class: "member-list"}, ...services.map(renderServiceRow))
    : el("div", {class: "member-empty"}, "No active service grants yet. Use Request another service to ask an administrator for access.");
  return el("section", {class: "member-card"},
    el("div", {class: "member-card-head"},
      el("h2", {}, "Active services"),
      el("span", {class: "member-count"}, countText)
    ),
    list
  );
}

function renderPendingRequestCard(req, data, standalone = false) {
  const isEditing = editingRequestId === req.id;
  const error = el("p", {class: "login-error", role: "alert"});
  const generation = epoch;
  const writesDisabled = data.writes === false || data.blocked;

  const cardBody = [
    el("div", {class: "member-pending-head"},
      el("h2", {}, "Pending request"),
      el("span", {class: "member-badge member-badge-pending"}, "Awaiting administrator review")
    )
  ];

  if (standalone) {
    cardBody.push(el("p", {class: "member-pending-sub", role: "status"}, "Your request has been sent. Once approved, you'll see active services and instructions to connect your devices here."));
  }

  if (isEditing) {
    const textarea = el("textarea", {id: "edit-request-reason", class: "member-edit-textarea", rows: "3", maxlength: "1000", required: true});
    textarea.value = req.reason;
    const saveBtn = el("button", {type: "submit", class: "primary member-btn-sm"}, "Save changes");
    const cancelEditBtn = button("Cancel", "secondary member-btn-sm", () => {
      editingRequestId = null;
      renderPortal(lastData);
      scheduleRefresh();
    });
    const form = el("form", {class: "member-edit-form", onsubmit: async event => {
      event.preventDefault();
      if (saveBtn.disabled) return;
      saveBtn.disabled = true; error.textContent = "";
      try {
        await api("/api/member/request/edit", {id: req.id, reason: textarea.value});
        if (generation === epoch) {
          editingRequestId = null;
          flashMessage = "Pending request reason updated.";
          await refresh();
        }
      } catch (e) {
        if (generation === epoch && !(e instanceof StaleRequest) && e.name !== "AbortError") {
          error.textContent = e.message;
          saveBtn.disabled = false;
        }
      }
    }},
      el("label", {for: "edit-request-reason", class: "member-field-label"}, "Edit request reason"),
      textarea,
      el("div", {class: "member-card-actions"}, saveBtn, cancelEditBtn),
      error
    );
    cardBody.push(form);
  } else {
    cardBody.push(el("p", {class: "member-request-reason"}, req.reason));
    const cancelBtn = button("Cancel request", "member-btn-danger-text", async () => {
      if (cancelBtn.disabled) return;
      cancelBtn.disabled = true; error.textContent = "";
      try {
        await api("/api/member/request/cancel", {id: req.id});
        if (generation === epoch) {
          editingRequestId = null;
          flashMessage = "Pending request cancelled.";
          await refresh();
        }
      } catch (e) {
        if (generation === epoch && !(e instanceof StaleRequest) && e.name !== "AbortError") {
          error.textContent = e.message;
          cancelBtn.disabled = false;
        }
      }
    }, {disabled: writesDisabled});
    const editBtn = button("Edit reason", "secondary member-btn-sm", () => {
      editingRequestId = req.id;
      clearTimeout(timer);
      renderPortal(lastData);
    }, {disabled: writesDisabled});
    const actions = [editBtn, cancelBtn];
    if (standalone) actions.push(button("Check status", "secondary member-btn-sm", refresh));
    cardBody.push(el("div", {class: "member-card-actions"}, ...actions), error);
  }

  return el("section", {class: "member-card member-card-pad"}, ...cardBody);
}

function renderDeviceRow(device, data) {
  const isConfirming = confirmingDeviceId === device.id;
  const writesDisabled = data.deviceWrites === false || data.writes === false || data.blocked;
  const expiry = formatExpiry(device.expiry);
  const isQuarantined = device.status === "quarantined";
  const statusBadge = device.status === "approved"
    ? el("span", {class: "member-badge member-badge-neutral"}, "Approved")
    : isQuarantined
      ? el("span", {class: "member-badge member-badge-expired"}, "Needs re-authentication")
      : el("span", {class: "member-badge member-badge-neutral"}, "Finishing setup");
  const badges = [statusBadge];
  if (device.online) {
    badges.push(el("span", {class: "member-badge member-badge-online"}, el("span", {class: "member-status-dot", "aria-hidden": "true"}), "Online"));
  } else if (device.lastSeen && !device.lastSeen.startsWith("0001-")) {
    const ago = formatRelativeAgo(device.lastSeen);
    badges.push(el("span", {class: "member-badge member-badge-neutral"}, ago ? "Offline (" + ago + ")" : "Offline"));
  }
  if (expiry?.expired) {
    badges.push(el("span", {class: "member-badge member-badge-expired"}, "Key expired"));
  }

  const metaParts = [];
  const ip = (device.ipAddresses || []).join(", ");
  if (ip) metaParts.push(el("span", {class: "member-device-ip"}, ip));
  const platform = formatPlatform(device);
  if (platform) {
    if (metaParts.length) metaParts.push(el("span", {class: "member-meta-sep", "aria-hidden": "true"}, "·"));
    metaParts.push(el("span", {}, platform));
  }
  if (expiry) {
    if (metaParts.length) metaParts.push(el("span", {class: "member-meta-sep", "aria-hidden": "true"}, "·"));
    metaParts.push(el("span", {class: expiry.soon ? "member-expiry-soon" : null}, expiry.text));
  }

  const removeToggle = button("Remove", isConfirming ? "member-remove-btn is-active" : "member-remove-btn", () => {
    confirmingDeviceId = isConfirming ? null : device.id;
    renderPortal(lastData);
    scheduleRefresh();
  }, {disabled: writesDisabled, "aria-expanded": isConfirming ? "true" : "false"});
  const actions = [];
  if (expiry?.soon || isQuarantined) {
    actions.push(button("Re-authenticate", "secondary member-btn-sm", () => openReauthDrawer(device, data)));
  }
  actions.push(removeToggle);

  const rowChildren = [
    el("div", {class: "member-device-top"},
      el("div", {class: "member-device-info"},
        el("div", {class: "member-device-title-row"},
          el("span", {class: "member-device-name"}, device.name),
          ...badges
        ),
        metaParts.length ? el("div", {class: "member-device-meta"}, ...metaParts) : null
      ),
      el("div", {class: "member-device-actions"}, ...actions)
    )
  ];

  if (isConfirming) {
    const error = el("p", {class: "login-error", role: "alert"});
    const input = el("input", {
      type: "text",
      class: "member-confirm-input",
      placeholder: "Type " + device.name + " to confirm",
      "aria-label": "Confirm device name " + device.name,
      autocomplete: "off",
      spellcheck: "false"
    });
    const confirmBtn = el("button", {type: "submit", class: "danger member-btn-sm"}, "Confirm remove");
    const cancelBtn = button("Cancel", "secondary member-btn-sm", () => {
      confirmingDeviceId = null;
      renderPortal(lastData);
      scheduleRefresh();
    });
    const generation = epoch;
    const confirmForm = el("form", {class: "member-confirm-panel", onsubmit: async event => {
      event.preventDefault();
      if (confirmBtn.disabled) return;
      if (input.value.trim() !== device.name) {
        error.textContent = "Type the exact device name (" + device.name + ") to confirm removal.";
        return;
      }
      confirmBtn.disabled = true; error.textContent = "";
      try {
        await api("/api/member/devices/remove", {id: device.id, confirmation: input.value.trim()});
        if (generation === epoch) {
          confirmingDeviceId = null;
          flashMessage = "Removed " + device.name + " and withdrew its access grants.";
          await refresh();
        }
      } catch (e) {
        if (generation === epoch && !(e instanceof StaleRequest) && e.name !== "AbortError") {
          error.textContent = e.message;
          confirmBtn.disabled = false;
        }
      }
    }},
      el("p", {class: "member-confirm-copy"}, "Confirm removal of ", el("code", {}, device.name), ". Access grants will be withdrawn before deletion."),
      el("div", {class: "member-confirm-controls"},
        input,
        el("div", {class: "member-confirm-buttons"}, confirmBtn, cancelBtn)
      ),
      error
    );
    rowChildren.push(confirmForm);
  }

  return el("div", {class: isConfirming ? "member-device-row is-confirming" : "member-device-row"}, ...rowChildren);
}

function renderDevicesCard(data) {
  let body;
  if (!data.devicesAvailable) {
    body = el("div", {class: "member-empty", role: "status"}, "Device status is temporarily unavailable. Try again shortly.");
  } else if (!(data.devices || []).length) {
    body = el("div", {class: "member-empty", role: "status"}, "No devices enrolled yet. Select Connect another device to enroll your first device with Tailscale.");
  } else {
    body = el("div", {class: "member-list"}, ...(data.devices || []).map(device => renderDeviceRow(device, data)));
  }
  return el("section", {class: "member-card"},
    el("div", {class: "member-card-head"},
      el("h2", {}, "Your devices"),
      button("Check device status", "secondary member-btn-sm", refresh)
    ),
    body
  );
}

function renderPortal(data) {
  if (!data) return;
  document.title = "Your company access · Tailgate";
  renderTopHeader(data.email);
  main.className = "member-portal-main";

  const requests = data.requests || [];
  const pendingReq = [...requests].reverse().find(r => r.status === "pending") || null;
  const latest = requests.at(-1) || null;
  const services = data.services || [];

  const nodes = [];

  if (data.approved) {
    nodes.push(
      el("div", {class: "member-page-head"},
        el("h1", {}, "Your company access"),
        el("div", {class: "member-head-actions"},
          button("Connect another device", "secondary", () => openSetupDrawer(data)),
          button("Request another service", "primary", () => openRequestDrawer(data, pendingReq))
        )
      )
    );
  } else {
    nodes.push(el("div", {class: "member-page-head"}, el("h1", {}, "Your company access")));
  }

  if (flashMessage) {
    const msg = flashMessage;
    nodes.push(el("div", {class: "member-flash", role: "status"},
      el("span", {}, msg),
      button("Dismiss", "quiet member-flash-close", () => { flashMessage = ""; renderPortal(lastData); })
    ));
  }

  if (data.blocked) {
    nodes.push(el("div", {class: "member-notice-warn", role: "status"}, "Access changes are temporarily paused while an administrator reconciles the workflow."));
  }

  if (data.approved) {
    const leftCol = [renderServicesCard(services)];
    if (pendingReq) {
      leftCol.push(renderPendingRequestCard(pendingReq, data, false));
    }
    const latestApproved = [...requests].reverse().find(r => r.status === "approved");
    if (latestApproved?.note) {
      leftCol.push(el("p", {class: "member-admin-note"}, "Administrator note: " + latestApproved.note));
    }
    nodes.push(
      el("div", {class: "member-grid"},
        el("div", {class: "member-col-left"}, ...leftCol),
        el("div", {class: "member-col-right"}, renderDevicesCard(data))
      )
    );
  } else if (pendingReq) {
    nodes.push(el("div", {class: "member-narrow"}, renderPendingRequestCard(pendingReq, data, true)));
  } else {
    const cardChildren = [];
    if (latest?.status === "rejected" || latest?.status === "revoked") {
      const statusCopy = latest.status === "revoked"
        ? "Your previous company access was withdrawn."
        : "Your previous request was declined.";
      cardChildren.push(el("p", {class: "member-status-note", role: "status"}, statusCopy));
      if (latest.note) cardChildren.push(el("p", {class: "member-admin-note"}, "Administrator note: " + latest.note));
    }
    const error = el("p", {class: "login-error", role: "alert"});
    const reason = el("textarea", {id: "request-reason", name: "reason", rows: "4", maxlength: "1000", required: true, placeholder: "Which tools do you need, and what will you use them for?"});
    const submit = el("button", {type: "submit", class: "primary", disabled: data.writes === false || data.blocked}, "Send request");
    const generation = epoch;
    const form = el("form", {class: "member-initial-form", onsubmit: async event => {
      event.preventDefault();
      if (submit.disabled) return;
      submit.disabled = true; error.textContent = "";
      try {
        await api("/api/member/request", {reason: reason.value});
        if (generation === epoch) {
          flashMessage = "Access request submitted for administrator review.";
          await refresh();
        }
      } catch (e) {
        if (generation === epoch && !(e instanceof StaleRequest) && e.name !== "AbortError") {
          error.textContent = e.message;
          submit.disabled = false;
        }
      }
    }},
      el("p", {}, "First, request access to the work tools you need. After your administrator approves the request, this page will show your active services and how to connect your device."),
      el("label", {for: "request-reason", class: "member-field-label"}, "What access do you need?"),
      reason,
      submit,
      error
    );
    cardChildren.push(form);
    nodes.push(el("div", {class: "member-narrow"}, el("section", {class: "member-card member-card-pad"}, el("h2", {}, "Request company access"), ...cardChildren)));
  }

  const infoNav = info();
  if (infoNav) nodes.push(el("footer", {class: "member-footer"}, infoNav));
  main.replaceChildren(...nodes);
}

async function refresh() {
  const generation = epoch, currentRefresh = ++refreshID;
  clearTimeout(timer);
  try {
    const data = await api("/api/member");
    if (generation !== epoch || currentRefresh !== refreshID || !signedIn) return;
    lastData = data;
    if (confirmingDeviceId && !(data.devices || []).some(d => d.id === confirmingDeviceId)) {
      confirmingDeviceId = null;
    }
    if (editingRequestId && !(data.requests || []).some(r => r.id === editingRequestId && r.status === "pending")) {
      editingRequestId = null;
    }
    renderPortal(data);
    scheduleRefresh();
  } catch (e) {
    if (generation !== epoch || e instanceof StaleRequest || e.name === "AbortError") return;
    shell(el("h1", {}, "Your company access"), el("p", {class: "login-error", role: "alert"}, e.message), button("Try again", "secondary", refresh), button("Sign out", "quiet", signout));
  }
}

(async () => {
  try {
    const session = await api("/api/session");
    publicSite = /^https:\/\/[a-z0-9.-]+$/.test(session.publicSiteURL || "") ? session.publicSiteURL : "";
    csrf = session.csrf;
    if (!session.authenticated) { showLogin(); return; }
    if (session.role !== "member" && session.role !== "admin") { showLogin(); return; }
    signedIn = true; await refresh();
  } catch { shell(el("h1", {}, "Sign-in is temporarily unavailable"), button("Try again", "primary", () => location.reload())); }
})();
