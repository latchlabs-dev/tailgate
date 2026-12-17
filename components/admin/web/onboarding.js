"use strict";
(() => {
  const PLATFORMS = ["macOS", "Windows", "Linux", "iOS", "Android"];
  const LINUX_SERVER_PLATFORM = "Linux server";
  let panelCounter = 0;

  const el = (tag, attrs = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === "class") node.className = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (typeof value === "boolean") {
        if (key in node || key === "disabled" || key === "hidden" || key === "checked" || key === "selected" || key === "required") {
          node[key] = value;
        }
        if (value) node.setAttribute(key, "");
        else node.removeAttribute?.(key);
      } else if (value !== null && value !== undefined) {
        node.setAttribute(key, value);
      }
    }
    for (const child of children.flat()) {
      if (child !== null && child !== undefined) {
        node.append(child instanceof Node ? child : document.createTextNode(String(child)));
      }
    }
    return node;
  };

  function detectPlatform(userAgent) {
    const ua =
      typeof userAgent === "string"
        ? userAgent
        : (typeof navigator !== "undefined" && navigator.userAgent) || "";
    if (/iPhone|iPad|iPod/i.test(ua)) return "iOS";
    if (/Android/i.test(ua)) return "Android";
    if (/Windows/i.test(ua)) return "Windows";
    if (/Macintosh|Mac OS X|MacPPC|Mac68K/i.test(ua)) return "macOS";
    if (/Linux|X11|CrOS/i.test(ua)) return "Linux";
    return "macOS";
  }

  function platformForDevice(os, userAgent) {
    const raw = typeof os === "string" ? os.trim() : "";
    if (!raw) return detectPlatform(userAgent);
    if (/^(ios|iphone|ipad|ipados|tvos)\b|iPhone|iPad|iPod|\biOS\b/i.test(raw)) return "iOS";
    if (/android/i.test(raw)) return "Android";
    if (/windows|\bwin(32|64)?\b/i.test(raw)) return "Windows";
    if (/macos|darwin|mac\s*os|osx/i.test(raw)) return "macOS";
    if (/linux|ubuntu|debian|fedora|centos|rhel|arch|alpine|nixos|chrome\s*os|cros/i.test(raw)) return "Linux";
    return detectPlatform(userAgent);
  }

  function selectElementText(targetElement) {
    if (
      !targetElement ||
      typeof document === "undefined" ||
      typeof document.createRange !== "function" ||
      typeof window === "undefined" ||
      typeof window.getSelection !== "function"
    ) {
      return false;
    }
    try {
      const range = document.createRange();
      range.selectNodeContents(targetElement);
      const selection = window.getSelection();
      if (!selection) return false;
      selection.removeAllRanges();
      selection.addRange(range);
      return true;
    } catch {
      return false;
    }
  }

  async function copyText(text, options = {}) {
    const { targetElement = null, onStatus = null, label = "" } = options;
    const announce = (message) => {
      if (typeof onStatus === "function") onStatus(message);
    };
    try {
      if (
        typeof navigator === "undefined" ||
        !navigator.clipboard ||
        typeof navigator.clipboard.writeText !== "function"
      ) {
        throw new Error("Clipboard API unavailable");
      }
      await navigator.clipboard.writeText(text);
      announce(label ? `${label} copied to clipboard` : "Copied to clipboard");
      return true;
    } catch {
      const selected = selectElementText(targetElement);
      announce(
        selected
          ? "Clipboard unavailable. Text selected — press Ctrl+C or Cmd+C to copy."
          : "Clipboard unavailable. Select and copy the text.",
      );
      return false;
    }
  }

  function platformSpec(platform, controlURL, mode = "setup") {
    if (mode === "reauth") {
      switch (platform) {
        case "Windows":
          return {
            guidance:
              "Open PowerShell or Command Prompt and run this command (if you use multiple Tailscale accounts, switch to your company profile first):",
            command: "tailscale up --force-reauth",
            copyLabel: "Copy command",
            copiedName: "Windows command",
            mobile: false,
          };
        case "Linux":
          return {
            guidance:
              "Open your terminal and run this command (if you use multiple Tailscale accounts, switch to your company profile first):",
            command: "sudo tailscale up --force-reauth",
            copyLabel: "Copy command",
            copiedName: "Linux command",
            mobile: false,
          };
        case "iOS":
          return {
            guidance: "Re-authenticate this device in the Tailscale app on your iPhone or iPad:",
            steps: [
              "Open Tailscale on your iPhone or iPad.",
              "Tap the expired-key prompt or open Settings → Accounts and select Re-authenticate (or Sign in again).",
              "Confirm the company server URL below and sign in with your company Google account.",
            ],
            command: controlURL,
            copyLabel: "Copy server URL",
            copiedName: "Server URL",
            mobile: true,
          };
        case "Android":
          return {
            guidance: "Re-authenticate this device in the Tailscale app on your Android device:",
            steps: [
              "Open Tailscale on your Android device.",
              "Tap the expired-key prompt or open Settings → Accounts and select Re-authenticate (or Sign in again).",
              "Confirm the company server URL below and sign in with your company Google account.",
            ],
            command: controlURL,
            copyLabel: "Copy server URL",
            copiedName: "Server URL",
            mobile: true,
          };
        case "macOS":
        default:
          return {
            guidance:
              "Open Terminal on your Mac and run this command (if you use multiple Tailscale accounts, switch to your company profile first):",
            command: "/Applications/Tailscale.app/Contents/MacOS/Tailscale up --force-reauth",
            copyLabel: "Copy command",
            copiedName: "macOS command",
            mobile: false,
          };
      }
    }
    switch (platform) {
      case "Windows":
        return {
          guidance:
            "Open PowerShell or Command Prompt and run the command below to connect your Windows device.",
          command: `tailscale login --login-server=${controlURL}`,
          copyLabel: "Copy command",
          copiedName: "Windows command",
          mobile: false,
        };
      case "Linux":
        return {
          guidance:
            "Run the following command in your terminal to authenticate your Linux workstation.",
          command: `sudo tailscale up --login-server=${controlURL}`,
          copyLabel: "Copy command",
          copiedName: "Linux command",
          mobile: false,
        };
      case "Linux server":
        return {
          guidance:
            "Enroll an unattended Linux server using a scoped pre-auth key from Settings.",
          command: `sudo tailscale up --login-server=${controlURL} --auth-key=<pre-auth-key>`,
          copyLabel: "Copy command",
          copiedName: "Linux server command",
          mobile: false,
          headless: true,
        };
      case "iOS":
        return {
          guidance: "Set the company server URL in the Tailscale app on your iPhone or iPad:",
          steps: [
            "Open Tailscale on your iPhone or iPad.",
            "Open Settings → Accounts and choose Use custom coordination server (or Add account → Use alternate server).",
            "Paste the company server URL below and sign in with your company Google account.",
          ],
          command: controlURL,
          copyLabel: "Copy server URL",
          copiedName: "Server URL",
          mobile: true,
        };
      case "Android":
        return {
          guidance: "Set the company server URL in the Tailscale app on your Android device:",
          steps: [
            "Open Tailscale on your Android device.",
            "Open the menu (or Accounts) and choose Change server (or Add account → Use alternate server).",
            "Enter the company server URL below and sign in with your company Google account.",
          ],
          command: controlURL,
          copyLabel: "Copy server URL",
          copiedName: "Server URL",
          mobile: true,
        };
      case "macOS":
      default:
        return {
          guidance:
            "Open Terminal and run the command below to point the macOS client at your company server.",
          command: `/Applications/Tailscale.app/Contents/MacOS/Tailscale login --login-server=${controlURL}`,
          copyLabel: "Copy command",
          copiedName: "macOS command",
          mobile: false,
        };
    }
  }

  function renderOnboardingPanel(options = {}) {
    const {
      controlURL = "",
      mode = "setup",
      onStatus = null,
      onPlatformChange = null,
      userAgent,
      initialPlatform,
      includeLinuxServer = false,
      workflowActive = false,
      keyWrites = true,
      onNavigateSettings = null,
    } = options;
    const panelMode = mode === "reauth" ? "reauth" : "setup";
    const availablePlatforms =
      includeLinuxServer && panelMode !== "reauth"
        ? [...PLATFORMS, LINUX_SERVER_PLATFORM]
        : PLATFORMS;
    const prefix = `onboarding-${++panelCounter}`;
    const panelId = `${prefix}-panel`;

    let liveRegion = null;
    const announce = (message) => {
      if (typeof onStatus === "function") {
        onStatus(message);
      } else if (liveRegion) {
        liveRegion.textContent = message;
      }
    };
    if (typeof onStatus !== "function") {
      liveRegion = el("p", {
        class: "sr-only",
        role: "status",
        "aria-live": "polite",
      });
    }

    const serverCode = el("code", { class: "onboarding-server-url" }, controlURL);
    const serverCopyButton = el(
      "button",
      {
        type: "button",
        class: "secondary onboarding-copy-btn",
        "aria-label": "Copy company server URL",
        onclick: () => {
          void copyText(controlURL, {
            targetElement: serverCode,
            onStatus: announce,
            label: "Server URL",
          });
        },
      },
      "Copy",
    );
    const serverRow = el(
      "div",
      { class: "onboarding-server-row" },
      el(
        "div",
        { class: "onboarding-server-meta" },
        el("span", { class: "onboarding-server-label" }, "Company server URL"),
        serverCode,
      ),
      serverCopyButton,
    );

    const tablist = el("div", {
      class: "onboarding-tabs",
      role: "tablist",
      "aria-label": "Platform selector",
    });

    const guidanceEl = el("p", { class: "onboarding-guidance" });
    const mobileStepsEl = el("ol", { class: "onboarding-mobile-steps" });
    const commandCode = el("code", { class: "onboarding-command" });
    let activeSpec = platformSpec("macOS", controlURL, panelMode);

    const copyCommandButton = el(
      "button",
      {
        type: "button",
        class: "primary onboarding-copy-command",
        onclick: () => {
          void copyText(activeSpec.command, {
            targetElement: commandCode,
            onStatus: announce,
            label: activeSpec.copiedName,
          });
        },
      },
      activeSpec.copyLabel,
    );

    const commandBox = el(
      "div",
      { class: "onboarding-command-box" },
      commandCode,
      el("div", { class: "onboarding-command-actions" }, copyCommandButton),
    );

    const settingsLink = el(
      "a",
      {
        href: "#settings",
        class: "onboarding-settings-link",
        onclick: (event) => {
          if (typeof onNavigateSettings === "function") {
            event.preventDefault();
            onNavigateSettings();
          }
        },
      },
      keyWrites
        ? "Generate a pre-auth key in Settings"
        : "View scoped pre-auth keys in Settings",
    );
    const serverNoteEl = el(
      "div",
      { class: "onboarding-server-note", hidden: true },
      el(
        "p",
        {},
        keyWrites
          ? "Need a scoped enrollment key? "
          : "Pre-auth key generation is read-only here. ",
        settingsLink,
        ".",
      ),
      el(
        "p",
        {},
        "On shared hosts, store the key in a 0600 file and pass --auth-key=file:/path/to/key instead of exposing it in shell history or process lists.",
      ),
      workflowActive
        ? el(
            "p",
            { class: "onboarding-workflow-note" },
            "Approval workflow is active: pre-tagged servers also require a workload pin before they can be reviewed and granted access.",
          )
        : null,
    );

    const tabpanel = el(
      "div",
      {
        class: "onboarding-tabpanel",
        role: "tabpanel",
        id: panelId,
      },
      guidanceEl,
      mobileStepsEl,
      commandBox,
      serverNoteEl,
    );

    const tabButtons = [];
    let activePlatform =
      initialPlatform && availablePlatforms.includes(initialPlatform)
        ? initialPlatform
        : detectPlatform(userAgent);

    const selectPlatform = (platform, { focus = false, notify = false } = {}) => {
      activePlatform = availablePlatforms.includes(platform) ? platform : "macOS";
      activeSpec = platformSpec(activePlatform, controlURL, panelMode);
      let activeTabId = "";
      for (const item of tabButtons) {
        const selected = item.platform === activePlatform;
        item.button.setAttribute("aria-selected", String(selected));
        item.button.setAttribute("tabindex", selected ? "0" : "-1");
        if (selected) {
          activeTabId = item.id;
          if (focus) item.button.focus();
        }
      }
      tabpanel.setAttribute("aria-labelledby", activeTabId);
      guidanceEl.textContent = activeSpec.guidance;
      if (activeSpec.mobile && activeSpec.steps?.length) {
        mobileStepsEl.hidden = false;
        mobileStepsEl.replaceChildren(
          ...activeSpec.steps.map((step) => el("li", {}, step)),
        );
      } else {
        mobileStepsEl.hidden = true;
        mobileStepsEl.replaceChildren();
      }
      serverNoteEl.hidden = !activeSpec.headless;
      commandCode.textContent = activeSpec.command;
      copyCommandButton.textContent = activeSpec.copyLabel;
      if (notify && typeof onPlatformChange === "function") {
        onPlatformChange(activePlatform, activeSpec);
      }
    };

    availablePlatforms.forEach((platform, index) => {
      const tabId = `${prefix}-tab-${platform.toLowerCase().replace(/\s+/g, "-")}`;
      const tabButton = el(
        "button",
        {
          type: "button",
          role: "tab",
          class: "onboarding-tab",
          id: tabId,
          "aria-controls": panelId,
          "aria-selected": "false",
          tabindex: "-1",
          "data-platform": platform,
          onclick: () => selectPlatform(platform, { notify: true }),
          onkeydown: (event) => {
            let nextIndex = null;
            if (event.key === "ArrowRight")
              nextIndex = (index + 1) % availablePlatforms.length;
            else if (event.key === "ArrowLeft")
              nextIndex =
                (index - 1 + availablePlatforms.length) %
                availablePlatforms.length;
            else if (event.key === "Home") nextIndex = 0;
            else if (event.key === "End")
              nextIndex = availablePlatforms.length - 1;
            if (nextIndex !== null) {
              event.preventDefault();
              selectPlatform(availablePlatforms[nextIndex], {
                focus: true,
                notify: true,
              });
            }
          },
        },
        platform,
      );
      tabButtons.push({ platform, id: tabId, button: tabButton });
      tablist.append(tabButton);
    });

    selectPlatform(activePlatform);

    return el(
      "div",
      { class: "onboarding-panel" },
      serverRow,
      tablist,
      tabpanel,
      liveRegion,
    );
  }

  globalThis.TailgateOnboarding = {
    PLATFORMS,
    detectPlatform,
    platformForDevice,
    copyText,
    renderOnboardingPanel,
  };
})();
