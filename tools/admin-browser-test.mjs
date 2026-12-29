#!/usr/bin/env node
// Execute the shipped browser script with a minimal DOM and controlled fetch.
// This deterministic lifecycle regression is not a replacement for browser QA.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createContext, runInContext } from "node:vm";

const onboardingSource = readFileSync(
  new URL("../components/admin/web/onboarding.js", import.meta.url),
  "utf8",
);
const memberSource = readFileSync(
  new URL("../components/admin/web/member.js", import.meta.url),
  "utf8",
);
const memberHtml = readFileSync(
  new URL("../components/admin/web/member.html", import.meta.url),
  "utf8",
);
const source = readFileSync(
  new URL("../components/admin/web/app.js", import.meta.url),
  "utf8",
);
const html = readFileSync(
  new URL("../components/admin/web/index.html", import.meta.url),
  "utf8",
);

class DOMNode {
  constructor() {
    this.children = [];
    this.parent = null;
    this.ownText = "";
  }
  append(...children) {
    for (let child of children) {
      if (!(child instanceof DOMNode)) {
        const text = new DOMNode();
        text.ownText = String(child);
        child = text;
      }
      child.parent = this;
      this.children.push(child);
    }
  }
  prepend(...children) {
    const normalized = children.map((child) => {
      if (!(child instanceof DOMNode)) {
        const text = new DOMNode();
        text.ownText = String(child);
        child = text;
      }
      child.parent = this;
      return child;
    });
    this.children.unshift(...normalized);
  }
  remove() {
    if (!this.parent) return;
    const index = this.parent.children.indexOf(this);
    if (index !== -1) this.parent.children.splice(index, 1);
    this.parent = null;
  }
  replaceChildren(...children) {
    const doc = this._doc;
    const resetFocus =
      doc &&
      doc.activeElement &&
      doc.activeElement !== this &&
      this.contains?.(doc.activeElement);
    for (const child of this.children) child.parent = null;
    this.children = [];
    this.ownText = "";
    if (resetFocus) doc.activeElement = doc.body;
    this.append(...children);
  }
  get textContent() {
    return this.ownText + this.children.map((child) => child.textContent).join("");
  }
  set textContent(value) {
    this.replaceChildren();
    this.ownText = String(value);
  }
}
class Element extends DOMNode {
  constructor(tag) {
    super();
    this.tagName = tag;
    this.attributes = new Map();
    this.dataset = {};
    this.events = new Map();
    this.hidden = false;
    this.open = false;
    this.disabled = false;
    this.value = "";
    this.className = "";
    this.classList = {
      add: (...names) => {
        this.className = [...new Set([...this.className.split(/\s+/).filter(Boolean), ...names])].join(" ");
      },
      remove: (...names) => {
        const drop = new Set(names);
        this.className = this.className.split(/\s+/).filter((n) => n && !drop.has(n)).join(" ");
      },
      toggle: (name, force) => {
        const has = this.className.split(/\s+/).filter(Boolean).includes(name);
        const next = force === undefined ? !has : Boolean(force);
        if (next) this.classList.add(name);
        else this.classList.remove(name);
        return next;
      },
      contains: (name) => this.className.split(/\s+/).filter(Boolean).includes(name),
    };
    const styleProps = new Map();
    this.style = {
      setProperty: (prop, val) => { styleProps.set(prop, String(val)); },
      removeProperty: (prop) => { styleProps.delete(prop); },
      getPropertyValue: (prop) => styleProps.get(prop) || "",
    };
    this.focusCount = 0;
  }
  getAttribute(key) {
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }
  setAttribute(key, value) {
    this.attributes.set(key, String(value));
    if (key === "value") this.value = String(value);
    if (key.startsWith("data-")) this.dataset[key.slice(5)] = String(value);
  }
  removeAttribute(key) {
    this.attributes.delete(key);
  }
  addEventListener(type, callback) {
    if (!this.events.has(type)) this.events.set(type, []);
    this.events.get(type).push(callback);
  }
  dispatch(type, event = {}) {
    return Promise.all(
      (this.events.get(type) || []).map((callback) =>
        callback({ target: this, preventDefault() {}, ...event }),
      ),
    );
  }
  focus() {
    this.focusCount++;
    if (this._doc) this._doc.activeElement = this;
  }
  get isConnected() {
    let node = this;
    while (node.parent) node = node.parent;
    return node.tagName === "body";
  }
  contains(other) {
    for (let node = other; node; node = node.parent) {
      if (node === this) return true;
    }
    return false;
  }
  closest(selector) {
    for (let node = this; node; node = node.parent) {
      if (node instanceof Element && matches(node, selector)) return node;
    }
    return null;
  }
  close() {
    const wasOpen = this.open;
    this.open = false;
    if (
      wasOpen &&
      this._doc?.activeElement &&
      this.contains(this._doc.activeElement)
    ) {
      this._doc.activeElement = this._doc.body;
    }
    if (wasOpen) this.dispatch("close");
  }
  showModal() {
    this.open = true;
  }
  remove() {
    if (!this.parent) return;
    const i = this.parent.children.indexOf(this);
    if (i !== -1) this.parent.children.splice(i, 1);
    this.parent = null;
  }
  querySelectorAll(selector) {
    const result = [];
    const visit = (parent) => {
      for (const child of parent.children) {
        if (!(child instanceof Element)) continue;
        if (matches(child, selector)) result.push(child);
        visit(child);
      }
    };
    visit(this);
    return result;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}
function matches(element, selector) {
  if (selector.includes(",")) {
    return selector.split(",").some((part) => matches(element, part.trim()));
  }
  const pieces = selector.trim().split(/\s+/);
  const last = pieces.pop();
  const simple = (node, pattern) => {
    const notMatches = [...pattern.matchAll(/:not\(([^)]+)\)/g)];
    const base = pattern.replace(/:not\([^)]+\)/g, "");
    for (const [, negated] of notMatches) {
      if (simple(node, negated)) return false;
    }
    const tag = base.match(/^[a-z]+/);
    if (tag && node.tagName !== tag[0]) return false;
    const id = base.match(/#([\w-]+)/);
    if (id && node.attributes.get("id") !== id[1]) return false;
    const cls = base.match(/\.([\w-]+)/);
    if (cls && !node.className.split(/\s+/).includes(cls[1])) return false;
    const attr = base.match(/\[([\w-]+)(?:=["']?([^"'\]]+)["']?)?\]/);
    if (attr) {
      if (attr[1] === "open") return node.open;
      if (attr[1] === "disabled") return node.disabled || node.attributes.has("disabled");
      if (!node.attributes.has(attr[1])) return false;
      if (attr[2] !== undefined && node.attributes.get(attr[1]) !== attr[2])
        return false;
    }
    return true;
  };
  if (!simple(element, last)) return false;
  for (const piece of pieces.reverse()) {
    do {
      element = element.parent;
    } while (element && !simple(element, piece));
    if (!element) return false;
  }
  return true;
}
const settle = () => new Promise((resolve) => setImmediate(resolve));
function harness({ fakeTimers = false } = {}) {
  const root = new Element("body");
  const docEvents = new Map();
  const document = {
    title: "Tailgate",
    body: root,
    activeElement: root,
    hidden: false,
    visibilityState: "visible",
    querySelector: (selector) => root.querySelector(selector),
    querySelectorAll: (selector) => root.querySelectorAll(selector),
    createElement: (tag) => {
      const el = new Element(tag);
      el._doc = document;
      return el;
    },
    createTextNode: (text) => {
      const node = new DOMNode();
      node.textContent = text;
      return node;
    },
    addEventListener(type, callback) {
      if (!docEvents.has(type)) docEvents.set(type, []);
      docEvents.get(type).push(callback);
    },
    dispatch(type, event = {}) {
      return Promise.all(
        (docEvents.get(type) || []).map((callback) =>
          callback({ target: root, preventDefault() {}, ...event }),
        ),
      );
    },
  };
  root._doc = document;
  const header = document.createElement("header"), footer = document.createElement("footer");
  const skip = document.createElement("a");
  skip.setAttribute("id", "skip-link");
  skip.setAttribute("href", "#main");
  header.setAttribute("id", "console-header");
  footer.setAttribute("id", "console-footer");
  // Model the hard-hidden attributes from the shipped document, before JS runs.
  for (const node of [skip, header, footer]) {
    const tag = html.match(new RegExp(`<${node.tagName}[^>]*id="${node.attributes.get("id")}"[^>]*>`))?.[0];
    node.hidden = !!tag && /\bhidden\b/.test(tag);
  }
  root.append(skip, header);
  for (const id of [
    "main", "modal", "drawer", "toast", "signout", "network-name",
    "freshness-label", "global-refresh", "mode-badge", "updated", "public-links",
  ]) {
    const tag = id === "modal" || id === "drawer"
      ? "dialog"
      : id === "global-refresh" || id === "signout"
        ? "button"
        : id === "freshness-label"
          ? "span"
          : "div";
    const element = document.createElement(tag);
    element.setAttribute("id", id);
    if (["signout", "network-name", "freshness-label", "global-refresh", "mode-badge"].includes(id)) header.append(element);
    else if (["updated", "public-links"].includes(id)) footer.append(element);
    else root.append(element);
  }
  root.append(footer);
  for (const page of ["machines", "users", "services", "access", "bridge", "dns", "settings", "audit"]) {
    const link = document.createElement("a");
    link.setAttribute("data-page", page);
    header.append(link);
  }
  let virtualNow = Date.parse("2026-01-01T12:00:00Z");
  let nextTimerID = 1;
  const scheduledTimers = new Map();
  const RealDate = Date;
  class FakeDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) super(virtualNow);
      else super(...args);
    }
    static now() {
      return virtualNow;
    }
  }
  const timerSetTimeout = fakeTimers
    ? (fn, delay = 0) => {
        const id = nextTimerID++;
        scheduledTimers.set(id, { fn, due: virtualNow + Math.max(0, Number(delay) || 0) });
        return id;
      }
    : (fn, delay) => {
        const handle = setTimeout(fn, delay);
        handle.unref?.();
        return handle;
      };
  const timerClearTimeout = fakeTimers
    ? (id) => {
        scheduledTimers.delete(id);
      }
    : (id) => clearTimeout(id);
  const requests = [];
  const navigations = [];
  const copied = [];
  let clipboardFail = false;
  let selectionCalls = 0;
  const rangeObj = { selectNodeContents() {} };
  const selectionObj = { removeAllRanges() {}, addRange() { selectionCalls++; } };
  document.createRange = () => rangeObj;
  const contextGlobals = {
    document,
    Node: DOMNode,
    window: { addEventListener() {}, getSelection: () => selectionObj },
    location: { hash: "#settings", assign(path) { navigations.push(path); }, reload() {} },
    navigator: {
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
      clipboard: {
        writeText: async (value) => {
          if (clipboardFail) throw new Error("Denied");
          copied.push(value);
        },
      },
    },
    AbortController,
    setTimeout: timerSetTimeout,
    clearTimeout: timerClearTimeout,
    innerWidth: 1200,
    innerHeight: 800,
    fetch: (path, options) => new Promise((resolve, reject) => {
      // Deliberately allow replies after abort: the epoch guard must still work.
      requests.push({
        path,
        options,
        fail: reject,
        reply: (value, status = 200, headers = null) => resolve({
          status,
          ok: status >= 200 && status < 300,
          ...(headers ? { headers: new Headers(headers) } : {}),
          json: async () => {
            if (status === 304) throw new Error("json() must not be called on 304 Not Modified");
            return value;
          },
        }),
        replyRaw: (body, status = 200, headers = null) => resolve({
          status,
          ok: status >= 200 && status < 300,
          ...(headers ? { headers: new Headers(headers) } : {}),
          json: async () => {
            if (status === 304) throw new Error("json() must not be called on 304 Not Modified");
            return JSON.parse(body);
          },
        }),
      });
    }),
  };
  if (fakeTimers) contextGlobals.Date = FakeDate;
  const context = createContext(contextGlobals);
  runInContext(onboardingSource, context, { filename: "onboarding.js" });
  runInContext(source, context, { filename: "app.js" });
  return {
    document,
    requests,
    navigations,
    copied,
    setClipboardFail(v) { clipboardFail = v; },
    getSelectionCalls: () => selectionCalls,
    element: (id) => document.querySelector(`#${id}`),
    run: (code) => runInContext(code, context),
    now: () => virtualNow,
    pendingTimers: () => scheduledTimers.size,
    async advanceTimers(ms) {
      assert.equal(fakeTimers, true, "advanceTimers requires harness({ fakeTimers: true })");
      const target = virtualNow + ms;
      while (true) {
        let nextEntry = null;
        let nextID = null;
        for (const [id, entry] of scheduledTimers.entries()) {
          if (entry.due <= target && (!nextEntry || entry.due < nextEntry.due)) {
            nextEntry = entry;
            nextID = id;
          }
        }
        if (!nextEntry) break;
        scheduledTimers.delete(nextID);
        virtualNow = nextEntry.due;
        nextEntry.fn();
        await settle();
      }
      virtualNow = target;
    },
    take(path) {
      const index = requests.findIndex((request) => request.path === path);
      assert.notEqual(index, -1, `Expected ${path} request`);
      return requests.splice(index, 1)[0];
    },
  };
}
const privateSnapshot = {
  demo: false,
  writes: true,
  nodes: [{
    id: "1", name: "private-device", givenName: "private-device",
    ipAddresses: ["100.64.0.2"], online: true,
    user: { id: "1", email: "alice@example.com" }, tags: [], approvedRoutes: [],
  }],
  users: [{ id: "1", name: "alice", email: "alice@example.com" }],
  settings: { deviceDomain: "private.mesh.example.com" },
  updatedAt: "2026-01-01T12:00:00Z",
};
function visible(element) {
  for (let node = element; node; node = node.parent) {
    if (node.hidden) return false;
  }
  return true;
}
function assertConsoleHidden(h) {
  assert.equal(visible(h.element("skip-link")), false);
  assert.equal(visible(h.element("console-header")), false);
  assert.equal(visible(h.element("console-footer")), false);
  for (const link of h.document.querySelectorAll("[data-page]"))
    assert.equal(visible(link), false, "Console navigation is hidden");
  for (const id of ["freshness-label", "global-refresh", "mode-badge", "network-name", "signout", "updated", "public-links"])
    assert.equal(visible(h.element(id)), false, `${id} is hidden`);
}
function assertConsoleVisible(h) {
  assert.equal(visible(h.element("skip-link")), true);
  assert.equal(visible(h.element("console-header")), true);
  assert.equal(visible(h.element("console-footer")), true);
  for (const link of h.document.querySelectorAll("[data-page]"))
    assert.equal(visible(link), true, "Authenticated navigation is visible");
}
async function signedIn(options = {}) {
  const h = harness(options);
  h.take("/api/session").reply({ authenticated: true, demo: false, csrf: "original-csrf", authMode: "token" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();
  h.take("/api/preauth-keys").reply({ preAuthKeys: [] });
  await settle();
  assert.ok(h.element("main").textContent.includes("Private administrator session"));
  assertConsoleVisible(h);
  return h;
}
function assertSignedOut(h) {
  assertConsoleHidden(h);
  assert.ok(h.document.querySelector(".login"));
  assert.equal(h.run("data"), null);
  assert.equal(h.run("snapshotETag"), "");
  assert.equal(h.run("csrf"), "");
  assert.equal(h.element("drawer").open, false);
  assert.equal(h.element("drawer").textContent, "");
  assert.equal(h.element("modal").open, false);
  assert.equal(h.element("modal").textContent, "");
  assert.equal(h.element("toast").hidden, true);
  assert.equal(h.element("toast").textContent, "");
  assert.equal(h.element("freshness-label").textContent, "");
  assert.equal(h.element("global-refresh").disabled, false);
  assert.equal(h.element("network-name").textContent, "Your network");
  assert.equal(h.element("updated").textContent, "");
  assert.equal(h.element("signout").hidden, true);
  assert.equal(h.document.title, "Sign in · Tailgate");
  assert.equal(h.document.querySelectorAll("[aria-current]").length, 0);
}

test("logout clears protected UI immediately and rejects a delayed snapshot", async () => {
  const h = await signedIn();
  h.run("showDevice(data.nodes[0]); showDialog('Private dialog', el('p', {}, 'private details'))");
  const pending = h.run("refresh()");
  const snapshot = h.take("/api/snapshot");
  const logout = h.element("signout").dispatch("click");
  assertSignedOut(h);
  assert.equal(snapshot.options.signal.aborted, true);
  const revocation = h.take("/api/logout");
  assert.equal(revocation.options.headers["X-CSRF-Token"], "original-csrf");
  assert.equal(revocation.options.signal.aborted, false);
  assert.equal(h.document.querySelector('.login button[type="submit"]').disabled, true);
  h.document.querySelector("#login-token").value = "fictitious-login-token";
  await h.document.querySelector(".login").dispatch("submit");
  assert.equal(h.requests.length, 0, "No new login while old logout is pending");
  snapshot.reply(privateSnapshot);
  await pending;
  assertSignedOut(h);
  revocation.reply({ ok: true });
  await logout;
  assertSignedOut(h);
  assert.equal(h.document.querySelector('.login button[type="submit"]').disabled, false);
});

test("logout rejects a snapshot whose body finishes after its headers", async () => {
  const h = await signedIn();
  const pending = h.run("refresh()");
  const snapshot = h.take("/api/snapshot");
  let finishBody;
  snapshot.reply(new Promise((resolve) => { finishBody = resolve; }));
  await settle();
  const logout = h.element("signout").dispatch("click");
  const revocation = h.take("/api/logout");
  finishBody(privateSnapshot);
  await pending;
  assertSignedOut(h);
  revocation.reply({ ok: true });
  await logout;
  assertSignedOut(h);
});

test("401 clears CSRF, private data and overlays", async () => {
  const h = await signedIn();
  h.run("showDevice(data.nodes[0]); showDialog('Private dialog', el('p', {}, 'private details'))");
  const pending = h.run("refresh()");
  h.take("/api/snapshot").reply({ error: "Sign in to continue" }, 401);
  await pending;
  assertSignedOut(h);
});

test("a late login result cannot restore a cleared session", async () => {
  const h = harness();
  h.take("/api/session").reply({ authenticated: false, demo: false, csrf: "", authMode: "token" });
  await settle();
  const form = h.document.querySelector(".login");
  h.document.querySelector("#login-token").value = "fictitious-login-token";
  const pending = form.dispatch("submit");
  const login = h.take("/api/login");
  await h.run("showLogin()");
  assert.equal(login.options.signal.aborted, true);
  login.reply({ csrf: "stale-login-csrf" });
  await pending;
  assertSignedOut(h);
  assert.equal(h.requests.length, 0);
});

test("a late initial session result cannot restore a cleared session", async () => {
  const h = harness();
  const session = h.take("/api/session");
  await h.run("showLogin()");
  session.reply({ authenticated: true, demo: false, csrf: "stale-session-csrf", authMode: "token" });
  await settle();
  assertSignedOut(h);
  assert.equal(h.requests.length, 0);
});

test("a late mutation result cannot reopen inventory or display a success notice", async () => {
  const h = await signedIn();
  h.run("changeDevice(data.nodes[0], 'rename')");
  h.document.querySelector("#device-change").value = "renamed-device";
  const save = h.element("modal").querySelectorAll("button")
    .find((button) => button.textContent === "Save name");
  const pending = save.dispatch("click");
  const mutation = h.take("/api/machines/1/rename");
  await h.run("showLogin()");
  assert.equal(mutation.options.signal.aborted, true);
  mutation.reply({ ok: true });
  await pending;
  assertSignedOut(h);
  assert.equal(h.requests.length, 0);
});

test("an old 401 cannot sign out a newer successful login", async () => {
  const h = await signedIn();
  const oldRefresh = h.run("refresh()");
  const oldSnapshot = h.take("/api/snapshot");
  await h.run("showLogin()");
  h.document.querySelector("#login-token").value = "fictitious-new-token";
  const newLogin = h.document.querySelector(".login").dispatch("submit");
  h.take("/api/login").reply({ csrf: "new-csrf" });
  await settle();
  h.take("/api/snapshot").reply(privateSnapshot);
  await newLogin;
  oldSnapshot.reply({ error: "old session expired" }, 401);
  await oldRefresh;
  assert.equal(h.run("csrf"), "new-csrf");
  assert.equal(h.document.querySelector(".login"), null);
  assert.equal(h.element("network-name").textContent, "private.mesh.example.com");
});

test("failed server logout clears private views and reports unconfirmed revocation", async () => {
  const h = await signedIn();
  const logout = h.element("signout").dispatch("click");
  h.take("/api/logout").reply({ error: "Temporary upstream failure" }, 502);
  await logout;
  assertSignedOut(h);
  assert.ok(h.document.querySelector(".login-error").textContent
    .includes("Server sign-out could not be confirmed"));
  assert.equal(h.document.querySelector('.login button[type="submit"]').disabled, false);
});

test("Google mode exposes only the Google sign-in flow, never a token form", async () => {
  const h = harness();
  h.take("/api/session").reply({ authenticated: false, demo: false, csrf: "", authMode: "google" });
  await settle();
  assertConsoleHidden(h);
  assert.equal(h.document.querySelector("#login-token"), null);
  assert.ok(h.document.querySelector(".login").textContent.includes("Sign in with Google"));
  await h.document.querySelector(".login .primary").dispatch("click");
  assert.equal(h.requests.length, 0, "Google navigation never uses token login API");
  assert.deepEqual(h.navigations, ["/auth/google/start"]);
  assertConsoleHidden(h);
});

test("missing authentication metadata does not offer token fallback", async () => {
  const h = harness();
  h.take("/api/session").reply({ authenticated: false, demo: false, csrf: "" });
  await settle();
  assert.equal(h.document.querySelector("#login-token"), null);
  assert.ok(h.element("main").textContent.includes("service is unavailable"));
  assertConsoleHidden(h);
});
test("Google sign-in uses the locally served official button with an accessible name", async () => {
  const h=harness();h.take("/api/session").reply({authenticated:false,authMode:"google",publicSiteURL:"https://control.example.com"});await settle();
  const button=h.document.querySelector('.google-signin'), image=h.document.querySelector('.google-signin img');
  assert.equal(button.attributes.get('aria-label'),'Sign in with Google');
  assert.equal(image.attributes.get('src'),'/google-sign-in.png');
  assert.equal(image.attributes.get('width'),'177');assert.equal(image.attributes.get('height'),'40');
  assert.ok(h.document.querySelector('.login').textContent.includes('Privacy'));
  assertConsoleHidden(h);
  assert.deepEqual(h.document.querySelector('.information-links').querySelectorAll('a').map(a=>a.textContent),['Privacy','Terms','Support']);
  const privacy=h.document.querySelector('.information-links').querySelectorAll('a').find(a=>a.textContent==='Privacy');
  assert.equal(privacy.attributes.get('href'),'https://control.example.com/privacy');
});
test("public policy links survive sign-out while protected inventory is cleared", async () => {
  const h=await signedIn();h.run("setInformationSite('https://control.example.com')");await h.run('showLogin()');assertSignedOut(h);
  assert.ok(h.element('public-links').textContent.includes('Privacy'));
  assert.equal(visible(h.element('public-links')),false);
  assert.ok(h.document.querySelector('.login').textContent.includes('Support'));
  h.run("setInformationSite('javascript:alert(1)')");assert.equal(h.element('public-links').hidden,true);
});

test("the served document hides console chrome before authentication JavaScript executes", () => {
  const h = harness();
  assertConsoleHidden(h);
  assert.equal(h.requests.length, 1, "Initial session request is still pending");
  const initialMain = html.match(/<main\b[^>]*>[\s\S]*?<\/main>/)?.[0];
  assert.ok(initialMain?.includes('class="wrap login-shell"'));
  assert.ok(initialMain?.includes('class="brand login-brand"'));
  assert.ok(initialMain?.includes("Checking sign-in…"));
  assert.ok(!initialMain?.includes("Loading your network"));
});

test("session failure retains a login-only screen and never reveals console navigation", async () => {
  for (const failure of ["http", "network"]) {
    const h = harness();
    assertConsoleHidden(h);
    const session = h.take("/api/session");
    if (failure === "http") session.reply({ error: "Temporarily unavailable" }, 503);
    else session.fail(new Error("Network unavailable"));
    await settle();
    assertSignedOut(h);
    assert.ok(h.document.querySelector(".login-brand"));
    assert.equal(h.document.querySelector("#login-token"), null);
    assert.ok(h.document.querySelector(".login").textContent.includes("Reload sign-in"));
    h.run("location.hash = '#machines'; render()");
    assertConsoleHidden(h);
  }
});

test("an authenticated session reveals chrome only after its current snapshot arrives", async () => {
  const h = harness();
  h.take("/api/session").reply({ authenticated: true, demo: false, csrf: "current-csrf", authMode: "google" });
  await settle();
  assertConsoleHidden(h);
  h.take("/api/snapshot").reply(privateSnapshot);
  await settle();
  assertConsoleVisible(h);
  const logout = h.element("signout").dispatch("click");
  assertSignedOut(h);
  h.take("/api/logout").reply({ ok: true });
  await logout;
  assertSignedOut(h);
});

test("a failed initial snapshot shows boot error recovery without exposing console chrome and supports retry and sign out", async () => {
  const h = harness();
  h.take("/api/session").reply({ authenticated: true, demo: false, csrf: "current-csrf", authMode: "google" });
  await settle();
  assertConsoleHidden(h);
  const epochBefore = h.run("authEpoch");
  h.take("/api/snapshot").reply({ error: "Network data is unavailable" }, 503);
  await settle();
  assertConsoleHidden(h);
  assert.ok(h.document.querySelector(".login"));
  assert.ok(h.document.querySelector(".login-error").textContent.includes("Network data is unavailable"));
  assert.equal(h.document.querySelector("#login-token"), null);
  assert.equal(h.run("csrf"), "current-csrf");
  assert.equal(h.run("authEpoch"), epochBefore);

  // Retry reloads /api/snapshot into the console
  const retryBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Retry");
  assert.ok(retryBtn, "expected Retry button on boot error card");
  retryBtn.dispatch("click");
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();
  h.take("/api/preauth-keys").reply({ preAuthKeys: [] });
  await settle();
  assertConsoleVisible(h);
  assert.equal(h.run("csrf"), "current-csrf");

  // Boot error Sign out returns to login and sends preserved CSRF to /api/logout
  const h2 = harness();
  h2.take("/api/session").reply({ authenticated: true, demo: false, csrf: "boot-csrf", authMode: "google" });
  await settle();
  h2.take("/api/snapshot").reply({ error: "Upstream unavailable" }, 503);
  await settle();
  assertConsoleHidden(h2);
  assert.equal(h2.run("csrf"), "boot-csrf");
  const signOutBtn = h2.element("main").querySelectorAll("button").find((b) => b.textContent === "Sign out");
  assert.ok(signOutBtn, "expected Sign out button on boot error card");
  const signingOut = signOutBtn.dispatch("click");
  assertSignedOut(h2);
  const logoutReq = h2.take("/api/logout");
  assert.equal(logoutReq.options.headers["X-CSRF-Token"], "boot-csrf");
  logoutReq.reply({ ok: true });
  await signingOut;
  assertSignedOut(h2);
});

test("a failed token sign-in leaves all console controls hidden", async () => {
  const h = harness();
  h.take("/api/session").reply({ authenticated: false, demo: false, authMode: "token" });
  await settle();
  assertSignedOut(h);
  h.document.querySelector("#login-token").value = "fictitious-invalid-token";
  const attempt = h.document.querySelector(".login").dispatch("submit");
  h.take("/api/login").reply({ error: "Sign-in was not accepted" }, 401);
  await attempt;
  assertSignedOut(h);
  assert.ok(h.document.querySelector(".login-error").textContent.includes("not accepted"));
});

const workflowFixture = {
  revision: 4, inventory: "test-only-inventory-fingerprint", writes: true,
  blocked: "", denial_verified: false,
  plan: { device_ids: ["1"], teams: [], grants: [] },
  devices: [{ id: "1", name: "private-device", email: "alice@example.com", eligible: true, approved: true }],
  proposals: [{ id: "test-only-proposal", revision: 4, actor: "alice@example.com", status: "pending", created_at: "2026-01-01T12:00:00Z", plan: { device_ids: ["1"], teams: [], grants: [] } }],
  audit: [], original_owners: {},
};
test("access proposals require a separate review before an approval request", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(workflowFixture)}; location.hash = '#access'; render();`);
  const review = h.element("main").querySelectorAll("button").find(b => b.textContent === "Review and approve");
  assert.ok(review, "pending proposal has a review action");
  await review.dispatch("click");
  assert.equal(h.requests.length, 0, "opening review never applies a policy");
  assert.ok(h.element("modal").textContent.includes("personal Taildrop"));
  const approve = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Approve and apply");
  const action = approve.dispatch("click");
  const request = h.take("/api/workflow/approve");
  assert.deepEqual(JSON.parse(request.options.body), { id: "test-only-proposal" });
  assert.equal(request.options.headers["X-CSRF-Token"], "original-csrf");
  request.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply(privateSnapshot);
  await action;
});
test("company requests reach the administrator and require explicit review", async () => {
  const h = await signedIn();
  const w = { ...workflowFixture, devices: [...(workflowFixture.devices || []), {id:"1",name:"work-server",approved:true}], services: [{name:"Work dashboard",destination_id:"1",port:"tcp:8443"}], requests: [{id:"company-request",email:"bob@example.com",reason:"Need work tools",status:"pending",created_at:"2026-01-01T12:00:00Z"}] };
  h.run(`data.workflow=${JSON.stringify(w)};location.hash='#access';render();`);
  assert.ok(h.element("main").textContent.includes("Company access requested"));
  await h.element("main").querySelectorAll("button").find(b=>b.textContent==="Review request").dispatch("click");
  assert.equal(h.requests.length,0);
  assert.ok(h.element("modal").textContent.includes("Devices enrolled with this verified Google account will be approved automatically"));
  h.element("modal").querySelector("#review-service-destination").value = "0";
  const action = h.element("modal").querySelectorAll("button").find(b=>b.textContent==="Approve company access").dispatch("click");
  const request = h.take("/api/requests/review");
  assert.deepEqual(JSON.parse(request.options.body),{id:"company-request",decision:"approved",note:"",auto_access:{service:"Work dashboard",destination_id:"1",port:"tcp:8443"}});
  assert.equal(request.options.headers["X-CSRF-Token"],"original-csrf");
  await h.run("showLogin()");
  request.reply({ok:true}); await action;
  assertSignedOut(h);assert.equal(h.requests.length,0);
});
test("a pending company request remains reviewable when proposal and audit lists are null", async () => {
  const h = await signedIn();
  const w = {...workflowFixture, proposals:null, audit:null, requests:[{id:"company-request",email:"bob@example.com",reason:"Need work tools",status:"pending",created_at:"2026-01-01T12:00:00Z"}], blocked:"An earlier access check needs reconciliation", denial_verified:true};
  h.run(`data.workflow=${JSON.stringify(w)};location.hash='#access';render();`);
  assertConsoleVisible(h);
  const review = h.element("main").querySelectorAll("button").find(b=>b.textContent==="Review request");
  assert.ok(review,"company requests remain reviewable while network grants are blocked");
  await review.dispatch("click");
  assert.equal(h.requests.length,0);
  const action = h.element("modal").querySelectorAll("button").find(b=>b.textContent==="Approve company access").dispatch("click");
  const request = h.take("/api/requests/review");
  assert.deepEqual(JSON.parse(request.options.body),{id:"company-request",decision:"approved",note:""});
  request.reply({ok:true});await settle();
  h.take("/api/snapshot").reply({...privateSnapshot, workflow:{...w,requests:[{...w.requests[0],status:"approved"}]}});
  await action;
  assert.ok(h.element("main").textContent.includes("approved"));
});
test("all console pages tolerate null or omitted empty approval collections", async () => {
  const h = await signedIn();
  for(const empty of [null,undefined]) {
    const w={...workflowFixture,proposals:empty,audit:empty,requests:empty};
    for(const page of ['machines','users','access','dns','settings']) {
      h.run(`data.workflow=${JSON.stringify(w)};location.hash='#${page}';render();`);
      assertConsoleVisible(h);
      assert.ok(!h.element("main").textContent.includes("Cannot read properties"));
    }
  }
});
test("a delayed access approval cannot restore protected views after logout", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(workflowFixture)}; location.hash = '#access'; render(); planEditor();`);
  const action = h.run("workflowAction('approve', {id:'test-only-proposal'})");
  const approval = h.take("/api/workflow/approve");
  await h.run("showLogin()");
  approval.reply({ ok: true });
  await action;
  assertSignedOut(h);
  assert.equal(h.requests.length, 0);
});
test("every administrator page distinguishes unverified denial from successful enforcement", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify({ ...workflowFixture, blocked: "Controller unavailable", denial_verified: false })}; data.operations = {checks:[{name:'Backup',status:'warning',message:'Recovery point old'}]}; location.hash='#settings'; render();`);
  assert.ok(h.element("main").textContent.includes("denial unverified; existing connectivity may remain"));
  assert.ok(h.element("main").textContent.includes("Recovery point old"));
  assert.ok(h.element("main").textContent.includes("Email alerts are not enabled"));
  h.run("data.workflow.denial_verified=true; render();");
  assert.ok(h.element("main").textContent.toLowerCase().includes("deny-all verified"));
  assert.ok(!h.element("main").textContent.includes("denial unverified"));
});
test("healthy checks stay out of the machine view and remain available in Settings", async () => {
  const h = await signedIn();
  h.run(`data.operations={checks:[{name:'controller_https',status:'pass',message:'Controller public HTTPS'},{name:'off_host_backup',status:'pass',message:'Verified encrypted backup'}]}; location.hash='#machines'; render();`);
  assert.equal(h.element("mode-badge").textContent, "System healthy");
  assert.equal(h.element("main").querySelector(".notices"), null);
  assert.ok(!h.element("main").textContent.includes("Controller public HTTPS"));
  h.run("location.hash='#settings'; render();");
  assert.ok(h.element("main").textContent.includes("2 of 2 checks passed"));
  assert.ok(h.element("main").textContent.includes("Verified encrypted backup"));
  assert.equal(h.element("main").querySelector(".health-details").open, false);
});
test("warnings and paused approvals stay actionable without claiming healthy status", async () => {
  const h = await signedIn();
  h.run(`data.workflow=${JSON.stringify({...workflowFixture,blocked:'Earlier inventory verification failed',denial_verified:true})}; data.operations={checks:[{name:'Status freshness',status:'warning',message:'Status is stale'}]}; location.hash='#machines'; render();`);
  assert.equal(h.element("mode-badge").textContent, "Access paused");
  const notices=h.element("main").querySelector(".notices");
  assert.ok(notices.textContent.includes("Access approvals paused"));
  assert.ok(notices.textContent.includes("System needs attention"));
  assert.deepEqual(notices.querySelectorAll("a").map(a=>a.attributes.get("href")),["#access","#settings","#access"]);
  assert.ok(notices.textContent.includes("Awaiting approval"));
  h.run("data.operations=null; data.workflow=null; render();");
  assert.equal(h.element("mode-badge").textContent,"Health unknown");
});
test("unverified denial overrides passing operations and never promises blocked access", async () => {
  const h=await signedIn();
  h.run(`data.nodes=[];data.users=[];data.workflow=${JSON.stringify({...workflowFixture,blocked:'Controller unavailable',denial_verified:false,devices:[],proposals:[]})};data.operations={checks:[{name:'controller_https',status:'pass',message:'Controller HTTPS'}]};location.hash='#machines';render();`);
  const link=h.element("mode-badge");
  assert.equal(link.textContent,"Access unverified");
  assert.ok(!link.className.split(/\s+/).includes("healthy"));
  assert.ok(link.attributes.get("aria-label").includes("Access unverified"));
  assert.equal(link.attributes.get("href"),"#access");
  assert.ok(h.element("main").textContent.includes("Access enforcement is unverified"));
  assert.ok(!h.element("main").textContent.includes("Devices of approved company members receive their assigned access after enrollment"));
});
test("DNS distinguishes public resolvers from automatic private search suffixes", async () => {
  const h=await signedIn();
  h.run("data.configAvailable=true;data.settings.magicDNS=true;data.settings.searchDomains=['corp.example.com'];location.hash='#dns';render();");
  const text=h.element("main").textContent;
  assert.ok(text.includes("Use device’s existing DNS for internet names"));
  assert.ok(text.includes("private.mesh.example.com, corp.example.com"));
  assert.ok(text.includes("private.mesh.example.com (MagicDNS)"));
  assert.ok(text.includes("machine → machine.private.mesh.example.com"));
  h.run("data.settings.magicDNS=false;render();");
  assert.ok(h.element("main").textContent.includes("MagicDNS short names are not enabled"));
  assert.ok(!h.element("main").textContent.includes("private.mesh.example.com (MagicDNS)"));
});
test("empty networks show enrollment guidance without irrelevant search controls", async () => {
  const h=await signedIn();
  h.run(`data.nodes=[]; data.users=[]; data.workflow=${JSON.stringify({...workflowFixture,blocked:'',devices:[],proposals:[]})}; location.hash='#machines'; render();`);
  assert.ok(h.element("main").textContent.includes("Connect your first device"));
  assert.ok(h.element("main").textContent.includes("Devices of approved company members receive their assigned access after enrollment"));
  assert.equal(h.element("main").querySelector(".toolbar"),null);
  const add=h.element("main").querySelectorAll("button").find(b=>b.textContent==="Add device");
  // No controller URL must still fail safely rather than issuing credentials.
  await add.dispatch("click");
  assert.ok(h.element("toast").textContent.includes("Controller configuration is unavailable"));
});

const bridgeFixture = {version:1,revision:7,writes:true,gateways:{migration:{enabled:false,allowed_users:[]}},audit:[]};
test("bridge changes send revision and exact accounts with CSRF, and preserve a conflict draft", async () => {
  const h=await signedIn();
  h.run(`data.bridge=${JSON.stringify(bridgeFixture)};location.hash='#bridge';render();`);
  h.element('bridge-users-migration').value='alice@example.com\nbob@example.com';
  h.element('bridge-enabled-migration').checked=true;
  const save=h.element('main').querySelectorAll('button').find(b=>b.textContent==='Save bridge rules');
  const action=save.dispatch('click');const req=h.take('/api/bridge-config');
  assert.deepEqual(JSON.parse(req.options.body),{id:'migration',revision:7,enabled:true,allowed_users:['alice@example.com','bob@example.com']});
  assert.equal(req.options.headers['X-CSRF-Token'],'original-csrf');
  req.reply({error:'Configuration changed; reload before saving'},409);await action;
  assert.match(h.element('main').textContent,/reload before saving/);
  assert.equal(h.element('bridge-users-migration').value,'alice@example.com\nbob@example.com');
});
test("late bridge saves cannot expose a success notification after logout", async () => {
  const h=await signedIn();
  h.run(`data.bridge=${JSON.stringify(bridgeFixture)};location.hash='#bridge';render();`);
  const save=h.element('main').querySelectorAll('button').find(b=>b.textContent==='Save bridge rules');
  const action=save.dispatch('click');const req=h.take('/api/bridge-config');
  h.run('clearProtectedState()');req.reply({saved:true,revision:8});await action;
  assertConsoleHidden(h);assert.equal(h.element('toast').hidden,true);assert.equal(h.run('data'),null);
});

test("machine metadata is visible, searchable and kept separate from its DNS name", async () => {
  const h = await signedIn();
  h.run(`data.nodes[0].givenName = "localhost"; data.nodes[0].name = "localhost";
    Object.assign(data.nodes[0], {model: "iPhone14,7", os: "iOS", osVersion: "18.0", architecture: "arm64", version: "1.0"});
    location.hash = "#machines"; render();`);
  assert.match(h.element("main").textContent, /iPhone14,7 · iOS 18.0/);
  h.run('query = "iphone14,7"; render();');
  assert.match(h.element("main").textContent, /1 device/);
  h.run('showDevice(data.nodes[0]);');
  assert.match(h.element("drawer").textContent, /localhost.private.mesh.example.com/);
  assert.match(h.element("drawer").textContent, /ModeliPhone14,7/);
  assert.match(h.element("drawer").textContent, /Architecturearm64/);
  h.run('data.nodes[0].model = "<img src=x onerror=alert(1)>"; showDevice(data.nodes[0]);');
  assert.equal(h.element("drawer").querySelectorAll("img").length, 0);
});

test("machines search reuses row elements, hides non-matching text, and closes open row actions", async () => {
  const h = await signedIn();
  h.run(`data.nodes = [
    {
      id: "1",
      givenName: "alpha-laptop",
      name: "alpha-host",
      os: "macOS",
      ipAddresses: ["100.64.0.10"],
      user: { id: "u1", name: "alice", displayName: "Alice Example", email: "alice@example.com" },
      online: true,
      lastSeen: new Date().toISOString(),
      expiry: new Date(Date.now() + 86400000).toISOString(),
      tags: [],
      approvedRoutes: [],
    },
    {
      id: "2",
      givenName: "beta-workstation",
      name: "beta-host",
      os: "Linux",
      ipAddresses: ["100.64.0.11"],
      user: { id: "u2", name: "bob", displayName: "Bob Example", email: "bob@example.com" },
      online: false,
      lastSeen: new Date().toISOString(),
      expiry: new Date(Date.now() - 86400000).toISOString(),
      tags: [],
      approvedRoutes: [],
    },
  ];
  data.users = [
    { id: "u1", name: "alice", displayName: "Alice Example", email: "alice@example.com" },
    { id: "u2", name: "bob", displayName: "Bob Example", email: "bob@example.com" },
  ];
  location.hash = "#machines"; render();`);

  const main = h.element("main");
  const search = main.querySelector("input");
  const initialRows = main.querySelectorAll("tbody tr");
  assert.equal(initialRows.length, 2);
  const [alphaRow, betaRow] = initialRows;

  // Open alpha's row action menu before filtering.
  const alphaMenu = alphaRow.querySelector(".row-action");
  alphaMenu.open = true;

  // Filter to alpha only: alpha row reference is reused, beta text disappears, open menu closes.
  search.value = "ALPHA";
  await search.dispatch("input");
  assert.equal(alphaMenu.open, false);
  assert.deepEqual(main.querySelectorAll("tbody tr"), [alphaRow]);
  assert.ok(main.textContent.includes("alpha-laptop"));
  assert.ok(!main.textContent.includes("beta-workstation"));
  assert.match(main.textContent, /1 device/);

  // Filter to no matches: table swaps to empty state and no device text remains.
  search.value = "no-such-device";
  await search.dispatch("input");
  assert.equal(main.querySelector("table"), null);
  assert.ok(main.textContent.includes("No matching devices"));
  assert.ok(!main.textContent.includes("alpha-laptop"));
  assert.ok(!main.textContent.includes("beta-workstation"));

  // Clear search: both original row references return and previously opened menu stays closed.
  search.value = "";
  await search.dispatch("input");
  assert.deepEqual(main.querySelectorAll("tbody tr"), [alphaRow, betaRow]);
  assert.equal(alphaMenu.open, false);
  assert.ok(main.textContent.includes("alpha-laptop"));
  assert.ok(main.textContent.includes("beta-workstation"));
});

const permissionsFixture = {
  ...workflowFixture,
  users: [
    {id:"person-alice", name:"Alice Example", email:"alice@example.com", device_ids:["1","2"], services:[{name:"Dashboard",destination_id:"3",port:"tcp:8443"}]},
    {id:"person-bob", name:"Bob Example", email:"bob@example.com", device_ids:[], services:[]},
  ],
  devices:[...workflowFixture.devices,{id:"3",name:"Service server",eligible:true,approved:true}],
  services:[{name:"Dashboard",destination_id:"3",port:"tcp:8443"}],
  service_access:[{destination_id:"3",port:"tcp:8443",user_ids:["person-alice"]}],
  // Machine-only infrastructure access must not be presented as a user grant.
  plan:{device_ids:["1","2","3"],teams:[{name:"infra",device_ids:["3"]}],grants:[{team:"infra",destination_ids:["3"],ports:["tcp:8443"]}]},
};
test("Services shows people and user detail shows their exact assigned services", async () => {
  const h=await signedIn();
  h.run(`data.workflow=${JSON.stringify(permissionsFixture)};location.hash="#services";render();`);
  assert.match(h.element("main").textContent,/1 person has access/);
  const person=h.element("main").querySelectorAll("button").find(b=>b.textContent==="Alice Example");
  await person.dispatch("click");
  assert.equal(h.element("drawer").open,true);
  assert.match(h.element("drawer").textContent,/Service permissions/);
  assert.match(h.element("drawer").textContent,/Dashboard/);
  assert.match(h.element("drawer").textContent,/TCP 8443/);
  h.run('location.hash="#users";render();');
  await h.element("main").querySelectorAll("button").find(b=>b.textContent==="Bob Example").dispatch("click");
  assert.match(h.element("drawer").textContent,/No service permissions assigned/);
  assert.match(h.element("drawer").textContent,/No enrolled devices/);
  h.run('data.workflow.service_access=[];location.hash="#services";render();');
  assert.match(h.element("main").textContent,/0 people have access/);
});
test("service changes submit user identities and require separate apply confirmation", async () => {
  const h=await signedIn();
  h.run(`data.workflow=${JSON.stringify(permissionsFixture)};manageService(data.workflow.services[0]);`);
  const checks=h.element("modal").querySelectorAll('input').filter(i=>i.attributes.get('type')==='checkbox');
  assert.equal(checks.length,2,"one choice per person, including a member without devices");
  checks[0].checked=false;await checks[0].dispatch('change');
  checks[1].checked=true;await checks[1].dispatch('change');
  const review=h.element("modal").querySelectorAll('button').find(b=>b.textContent==='Review changes');
  const action=review.dispatch('click'), req=h.take('/api/workflow/service-propose');
  assert.deepEqual(JSON.parse(req.options.body),{destination_id:'3',port:'tcp:8443',user_ids:['person-bob'],revision:4,inventory:'test-only-inventory-fingerprint',comment:'Service access: Dashboard (tcp:8443)'});
  assert.equal(req.options.headers['X-CSRF-Token'],'original-csrf');
  assert.equal(h.requests.length,0);
  req.reply({ok:true,proposal_id:'review-users'});await settle();
  h.take('/api/snapshot').reply({...privateSnapshot,workflow:permissionsFixture});await action;
  h.take('/api/preauth-keys').reply({preAuthKeys:[]});await settle();
  assert.match(h.element('modal').textContent,/Grant accessBob Example/);
  assert.match(h.element('modal').textContent,/Remove direct accessAlice Example/);
  assert.equal(h.requests.length,0,'proposal does not apply permissions');
  const apply=h.element('modal').querySelectorAll('button').find(b=>b.textContent==='Apply access').dispatch('click');
  const approval=h.take('/api/workflow/approve');assert.deepEqual(JSON.parse(approval.options.body),{id:'review-users'});
  approval.reply({ok:true});await settle();h.take('/api/snapshot').reply({...privateSnapshot,workflow:permissionsFixture});await apply;
});
test("service search, unchanged selections and conflict errors preserve a reviewable draft", async () => {
  const h=await signedIn();h.run(`data.workflow=${JSON.stringify(permissionsFixture)};manageService(data.workflow.services[0]);`);
  const review=h.element('modal').querySelectorAll('button').find(b=>b.textContent==='Review changes');
  await review.dispatch('click');assert.equal(h.requests.length,0);assert.match(h.element('modal').textContent,/Select a change/);
  const search=h.element('modal').querySelectorAll('input').find(i=>i.attributes.get('type')==='search');
  search.value='bob';await search.dispatch('input');
  const rows=h.element('modal').querySelector('.service-picker').querySelectorAll('label');
  assert.equal(rows[0].hidden,true);assert.equal(rows[1].hidden,false);
  const bob=rows[1].querySelector('input');bob.checked=true;await bob.dispatch('change');
  const action=review.dispatch('click');h.take('/api/workflow/service-propose').reply({error:'Inventory changed; refresh and review again'},409);await action;
  assert.match(h.element('modal').textContent,/Inventory changed/);assert.equal(bob.checked,true);assert.equal(review.disabled,false);
});
test("manageService() announces debounced recipient filter results via mounted sr-only status and cancels timers on close or step transition", async () => {
  const h = await signedIn();
  h.run(`data.workflow=${JSON.stringify(permissionsFixture)};manageService(data.workflow.services[0]);`);
  const modal = h.element("modal");
  const status = modal.querySelector(".sr-only[role='status']");
  assert.ok(status, "mounted sr-only status region exists inside #modal");
  assert.equal(status.attributes.get("aria-live"), "polite");
  assert.equal(status.attributes.get("aria-atomic"), "true");
  assert.equal(status.textContent, "", "silent on initial modal open");

  const count = modal.querySelector(".selection-count[role='status']");
  assert.ok(count, "selection count status exists independently");
  assert.equal(count.textContent, "1 person selected");

  const search = modal.querySelector('input[type="search"]');
  search.focus();
  search.value = "bob";
  await search.dispatch("input");
  assert.equal(h.document.activeElement, search);
  assert.equal(status.textContent, "", "search announcement is debounced");
  await wait(280);
  assert.equal(status.textContent, "1 of 2 users shown.");

  search.value = "no-such-user";
  await search.dispatch("input");
  await wait(280);
  assert.equal(status.textContent, "No matching users.");

  search.value = "";
  await search.dispatch("input");
  await wait(280);
  assert.equal(status.textContent, "2 users shown.");

  // Checkbox toggles update selection count independently of search status.
  const bob = modal.querySelectorAll("input").find((i) => i.value === "person-bob");
  bob.checked = true;
  await bob.dispatch("change");
  assert.equal(count.textContent, "2 people selected");
  assert.equal(status.textContent, "2 users shown.");

  // Closing the modal cancels pending search status timers.
  search.value = "alice";
  await search.dispatch("input");
  modal.close();
  await wait(280);
  assert.equal(status.textContent, "2 users shown.", "closing modal cancels pending live-status timer");

  // Transitioning to the review dialog cancels pending search status timers.
  h.run("manageService(data.workflow.services[0]);");
  const status2 = modal.querySelector(".sr-only[role='status']");
  const bob2 = modal.querySelectorAll("input").find((i) => i.value === "person-bob");
  bob2.checked = true;
  await bob2.dispatch("change");
  const search2 = modal.querySelector('input[type="search"]');
  search2.value = "bob";
  await search2.dispatch("input");
  const review = modal.querySelectorAll("button").find((b) => b.textContent === "Review changes");
  const action = review.dispatch("click");
  h.take("/api/workflow/service-propose").reply({ ok: true, proposal_id: "review-live-status" });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: permissionsFixture });
  await action;
  assert.match(modal.textContent, /Review service access/);
  await wait(280);
  assert.equal(status2.textContent, "", "transitioning to review dialog cancels pending live-status timer");

  // Zero candidates announce empty state without throwing or enabling review.
  const emptyWorkflow = { ...permissionsFixture, users: [], service_access: [] };
  h.run(`data.workflow=${JSON.stringify(emptyWorkflow)};manageService(data.workflow.services[0]);`);
  const emptyStatus = modal.querySelector(".sr-only[role='status']");
  const emptySearch = modal.querySelector('input[type="search"]');
  const emptyReview = modal.querySelectorAll("button").find((b) => b.textContent === "Review changes");
  assert.equal(emptyReview.disabled, true);
  emptySearch.value = "alice";
  await emptySearch.dispatch("input");
  await wait(280);
  assert.equal(emptyStatus.textContent, "No matching users.");
  assert.equal(emptyReview.disabled, true);
});
test("blocked services hide mutation controls and a delayed proposal cannot restore signed-out state", async () => {
  const h=await signedIn();h.run(`data.workflow=${JSON.stringify({...permissionsFixture,blocked:'Review required'})};location.hash='#services';render();`);
  assert.doesNotMatch(h.element('main').textContent,/Manage access|Add service/);
  h.run('data.workflow.blocked="";manageService(data.workflow.services[0]);');
  const bob=h.element('modal').querySelectorAll('input').find(i=>i.value==='person-bob');bob.checked=true;await bob.dispatch('change');
  const action=h.element('modal').querySelectorAll('button').find(b=>b.textContent==='Review changes').dispatch('click');
  const req=h.take('/api/workflow/service-propose');await h.run('showLogin()');req.reply({ok:true,proposal_id:'stale'});await action;
  assertSignedOut(h);assert.equal(h.requests.length,0);assert.equal(h.element('modal').open,false);
});

const directoryFixture = {
  ...permissionsFixture,
  users: [
    {id:"person-elena-v", name:"Elena Vance", email:"elena.vance@acme.com", status:"approved", request_id:"req-old-001", reviewed_at:"2026-03-14T15:00:00Z", reviewer:"alice@acme.com", device_ids:["1"], services:[{name:"Satellite",destination_id:"3",port:"tcp:8443"}]},
    {id:"person-elena-r", name:"Elena Rossi", email:"elena.rossi@acme.com", status:"revoked", request_id:"req-rev-002", reviewed_at:"2026-04-02T10:00:00Z", reviewer:"alice@acme.com", device_ids:[], services:[]},
    {id:"person-legacy", name:"Legacy Admin", email:"legacy@acme.com", status:"legacy", device_ids:[], services:[]},
  ],
  requests: [
    {id:"req-old-001", email:"elena.vance@acme.com", reason:"Initial onboarding", status:"approved", created_at:"2026-03-14T14:00:00Z", reviewed_at:"2026-03-14T15:00:00Z", reviewer:"alice@acme.com"},
    ...Array.from({length: 20}, (_, i) => ({
      id:`req-filler-${i+1}`, email:`member${i+1}@acme.com`, reason:`Access ${i+1}`, status:"rejected",
      created_at:"2026-04-01T10:00:00Z", reviewed_at:"2026-04-01T11:00:00Z", reviewer:"alice@acme.com",
    })),
  ],
};

test("Users supports search by name, email, or service and filters by admission status", async () => {
  const h = await signedIn();
  h.run(`data.workflow=${JSON.stringify(directoryFixture)};location.hash="#users";render();`);
  const counts = () => h.element("main").querySelector(".counts").textContent;
  assert.match(counts(), /3 users · 1 approved · 1 revoked · 1 legacy/);

  const search = h.element("main").querySelector('input[type="search"]');
  search.value = "satellite";
  await search.dispatch("input");
  assert.match(counts(), /1 user · 1 approved/);
  assert.match(h.element("main").textContent, /Elena Vance/);
  assert.doesNotMatch(h.element("main").textContent, /Elena Rossi/);

  search.value = "elena";
  await search.dispatch("input");
  assert.match(counts(), /2 users · 1 approved · 1 revoked/);

  const statusSelect = h.element("main").querySelector("select");
  statusSelect.value = "revoked";
  await statusSelect.dispatch("change");
  assert.match(counts(), /1 user · 1 revoked/);
  assert.match(h.element("main").textContent, /Elena Rossi/);
  assert.equal(h.element("main").querySelectorAll("button").filter(b => b.textContent === "Revoke").length, 0);

  // Revoked users are excluded from Manage access candidates in Services.
  h.run(`manageService(data.workflow.services[0]);`);
  const checks = h.element("modal").querySelectorAll("input").filter(i => i.attributes.get("type") === "checkbox");
  assert.equal(checks.some(i => i.value === "person-elena-r"), false);
});

test("long-tenured approved members can be revoked from Users table row and detail drawer", async () => {
  const h = await signedIn();
  h.run(`data.workflow=${JSON.stringify(directoryFixture)};location.hash="#users";render();`);

  // 1. Revoke from table row opens confirmation modal and posts /api/requests/review.
  const rowRevoke = h.element("main").querySelectorAll("button").find(b => b.textContent === "Revoke");
  assert.ok(rowRevoke, "approved user has row Revoke button");
  await rowRevoke.dispatch("click");
  assert.equal(h.requests.length, 0, "clicking Revoke opens confirmation dialog first");
  assert.match(h.element("modal").textContent, /Revoke company access/);
  h.element("modal").querySelector("textarea").value = "Departing employee";
  const confirmRow = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Revoke company access");
  const action1 = confirmRow.dispatch("click");
  const req1 = h.take("/api/requests/review");
  assert.deepEqual(JSON.parse(req1.options.body), {id:"req-old-001", decision:"revoked", note:"Departing employee"});
  assert.equal(req1.options.headers["X-CSRF-Token"], "original-csrf");
  req1.reply({ok:true});
  await settle();
  h.take("/api/snapshot").reply({...privateSnapshot, workflow: directoryFixture});
  await action1;

  // 2. Open user detail drawer, verify admission metadata, and revoke from drawer.
  await h.element("main").querySelectorAll("button").find(b => b.textContent === "Elena Vance").dispatch("click");
  assert.equal(h.element("drawer").open, true);
  assert.match(h.element("drawer").textContent, /Approved/);
  assert.match(h.element("drawer").textContent, /alice@acme.com/);
  const drawerRevoke = h.element("drawer").querySelectorAll("button").find(b => b.textContent === "Revoke company access");
  assert.ok(drawerRevoke, "approved user drawer has Revoke company access button");
  await drawerRevoke.dispatch("click");
  assert.equal(h.requests.length, 0);
  const confirmDrawer = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Revoke company access");
  const action2 = confirmDrawer.dispatch("click");
  const req2 = h.take("/api/requests/review");
  assert.deepEqual(JSON.parse(req2.options.body), {id:"req-old-001", decision:"revoked", note:""});
  req2.reply({ok:true});
  await settle();
  h.take("/api/snapshot").reply({...privateSnapshot, workflow: {...directoryFixture, users: [{...directoryFixture.users[0], status:"revoked", device_ids:[], services:[]}]}});
  await action2;
  assert.equal(h.element("drawer").open, false);
  assert.equal(h.element("main").querySelectorAll("button").filter(b => b.textContent === "Revoke").length, 0);
});

test("Access controls reviewed company requests are searchable and expandable beyond 5 entries", async () => {
  const h = await signedIn();
  h.run(`data.workflow=${JSON.stringify(directoryFixture)};location.hash="#access";render();`);
  // Initially only the 5 most recent reviewed entries are visible, hiding req-old-001 (elena.vance@acme.com).
  assert.doesNotMatch(h.element("main").textContent, /elena\.vance@acme\.com/);
  const showAll = h.element("main").querySelectorAll("button").find(b => b.textContent.startsWith("Show all"));
  assert.ok(showAll, "Show all control is shown when >5 reviewed requests exist");
  await showAll.dispatch("click");
  assert.match(h.element("main").textContent, /elena\.vance@acme\.com/);

  // Collapse again and verify search reveals older entries directly.
  const showFewer = h.element("main").querySelectorAll("button").find(b => b.textContent === "Show fewer");
  await showFewer.dispatch("click");
  assert.doesNotMatch(h.element("main").textContent, /elena\.vance@acme\.com/);
  const search = h.element("main").querySelectorAll("input").find(i => i.attributes.get("aria-label") === "Search reviewed company requests");
  search.value = "elena.vance";
  await search.dispatch("input");
  assert.match(h.element("main").textContent, /elena\.vance@acme\.com/);
});

test("Access controls reviewed company requests reuse row nodes across search inputs without leaking hidden rows", async () => {
  const h = await signedIn();
  h.run(`data.workflow=${JSON.stringify(directoryFixture)};location.hash="#access";render();`);
  const reviewedList = h.element("main").querySelector(".reviewed-requests");
  const search = h.element("main").querySelectorAll("input").find(i => i.attributes.get("aria-label") === "Search reviewed company requests");
  assert.ok(reviewedList, "reviewed requests container renders");
  assert.ok(search, "reviewed requests search input renders");

  const initialRows = reviewedList.querySelectorAll(".rule-line");
  assert.equal(initialRows.length, 5);
  const initialToggleRow = reviewedList.querySelector(".reviewed-toggle-row");
  assert.ok(initialToggleRow, "toggle row renders when >5 reviewed requests exist");
  assert.doesNotMatch(h.element("main").textContent, /elena\.vance@acme\.com/);

  // Broad search matching all reviewed requests should reuse the 5 initially rendered row nodes.
  search.value = "@acme.com";
  await search.dispatch("input");
  const allMatchedRows = reviewedList.querySelectorAll(".rule-line");
  assert.equal(allMatchedRows.length, 21);
  for (let i = 0; i < 5; i++) {
    assert.strictEqual(allMatchedRows[i], initialRows[i], `row ${i} should be reused on broad search`);
  }
  const elenaRow = allMatchedRows.find(r => r.textContent.includes("elena.vance@acme.com"));
  assert.ok(elenaRow, "older reviewed request row renders on search");

  // Narrowing search should reuse Elena's row node and detach non-matching rows from main.textContent.
  search.value = "elena.vance";
  await search.dispatch("input");
  const narrowedRows = reviewedList.querySelectorAll(".rule-line");
  assert.equal(narrowedRows.length, 1);
  assert.strictEqual(narrowedRows[0], elenaRow, "narrowed search reuses cached row node");
  assert.match(h.element("main").textContent, /elena\.vance@acme\.com/);
  assert.doesNotMatch(h.element("main").textContent, /member20@acme\.com/);

  // Empty search results should reuse the empty-state node and leak no reviewed rows into main.textContent.
  search.value = "no-such-request-xyz";
  await search.dispatch("input");
  const emptyNode1 = reviewedList.querySelector(".secondary-text");
  assert.ok(emptyNode1, "empty state renders when no reviewed requests match");
  assert.equal(reviewedList.querySelectorAll(".rule-line").length, 0);
  assert.doesNotMatch(h.element("main").textContent, /elena\.vance@acme\.com/);
  assert.doesNotMatch(h.element("main").textContent, /member20@acme\.com/);

  search.value = "still-no-match";
  await search.dispatch("input");
  assert.strictEqual(reviewedList.querySelector(".secondary-text"), emptyNode1, "empty-state node is reused");

  // Clearing search should restore the 5-row cap, reuse the initial rows and toggle row, and hide Elena again.
  search.value = "";
  await search.dispatch("input");
  const restoredRows = reviewedList.querySelectorAll(".rule-line");
  assert.equal(restoredRows.length, 5);
  for (let i = 0; i < 5; i++) {
    assert.strictEqual(restoredRows[i], initialRows[i], `row ${i} should be reused when clearing search`);
  }
  assert.strictEqual(reviewedList.querySelector(".reviewed-toggle-row"), initialToggleRow, "toggle row is reused");
  assert.doesNotMatch(h.element("main").textContent, /elena\.vance@acme\.com/);

  // Fresh approvals() render drops cached row nodes.
  h.run("render();");
  const freshRows = h.element("main").querySelector(".reviewed-requests").querySelectorAll(".rule-line");
  assert.equal(freshRows.length, 5);
  assert.notStrictEqual(freshRows[0], initialRows[0], "re-render from fresh snapshot drops cached row nodes");
});

test("Users falls back cleanly in non-workflow mode without status filters or revoke actions", async () => {
  const h = await signedIn();
  h.run(`data.workflow = null; location.hash = "#users"; render();`);
  assert.match(h.element("main").textContent, /alice@example\.com/);
  assert.equal(
    h.element("main").querySelectorAll("select").some(s => s.attributes.get("aria-label") === "Filter by status"),
    false,
  );
  assert.equal(h.element("main").querySelectorAll("button").filter(b => b.textContent === "Revoke").length, 0);
});
test("overlay close buttons expose accessible labels and hide decorative glyph", async () => {
  const h = await signedIn();
  h.run('location.hash = "#machines"; render();');
  const deviceBtn = h.element("main").querySelector(".device-link");
  deviceBtn.focus();
  await deviceBtn.dispatch("click");
  const drawerClose = h.element("drawer").querySelector(".close");
  assert.equal(h.element("drawer").open, true);
  assert.equal(drawerClose.attributes.get("aria-label"), "Close device details");
  assert.equal(drawerClose.querySelector("span").attributes.get("aria-hidden"), "true");
  assert.equal(drawerClose.querySelector("span").textContent, "×");
  assert.equal(h.document.activeElement, drawerClose);
  await drawerClose.dispatch("click");
  assert.equal(h.element("drawer").open, false);
  assert.equal(h.document.activeElement, deviceBtn);

  h.run('showDialog("Test modal", el("p", {}, "body"))');
  const modalClose = h.element("modal").querySelector(".close");
  assert.equal(modalClose.attributes.get("aria-label"), "Close dialog");
  assert.equal(modalClose.querySelector("span").attributes.get("aria-hidden"), "true");
  await modalClose.dispatch("click");
  assert.equal(h.element("modal").open, false);

  h.run(`data.workflow = ${JSON.stringify(permissionsFixture)}; location.hash = "#users"; render();`);
  const personBtn = h.element("main").querySelector(".person-link");
  personBtn.focus();
  await personBtn.dispatch("click");
  const userClose = h.element("drawer").querySelector(".close");
  assert.equal(userClose.attributes.get("aria-label"), "Close user details");
  assert.equal(userClose.querySelector("span").attributes.get("aria-hidden"), "true");
  await userClose.dispatch("click");
  assert.equal(h.element("drawer").open, false);
  assert.equal(h.document.activeElement, personBtn);
});

test("row-action menu restores focus to summary on Escape, outside click, drawer close, and modal close", async () => {
  const h = await signedIn();
  h.run('location.hash = "#machines"; render();');
  const rowAction = h.element("main").querySelector(".row-action");
  const summary = rowAction.querySelector("summary");
  const menuButtons = rowAction.querySelectorAll(".menu button");
  const viewDetails = menuButtons.find((b) => b.textContent === "View details");
  const renameBtn = menuButtons.find((b) => b.textContent === "Rename…");

  // Escape inside row menu returns focus to summary
  rowAction.open = true;
  viewDetails.focus();
  await h.document.dispatch("keydown", { key: "Escape" });
  assert.equal(rowAction.open, false);
  assert.equal(h.document.activeElement, summary);

  // Outside click while focus is inside row menu returns focus to summary
  rowAction.open = true;
  viewDetails.focus();
  await h.document.dispatch("pointerdown", { target: h.element("main") });
  h.document.activeElement = h.document.body;
  await h.document.dispatch("click", { target: h.element("main") });
  assert.equal(rowAction.open, false);
  assert.equal(h.document.activeElement, summary);

  // Opening drawer from row menu and closing restores focus to summary
  rowAction.open = true;
  viewDetails.focus();
  await viewDetails.dispatch("click");
  assert.equal(rowAction.open, false);
  assert.equal(h.element("drawer").open, true);
  h.element("drawer").close();
  assert.equal(h.document.activeElement, summary);

  // Opening modal from row menu and closing restores focus to summary
  rowAction.open = true;
  renameBtn.focus();
  await renameBtn.dispatch("click");
  assert.equal(rowAction.open, false);
  assert.equal(h.element("modal").open, true);
  h.element("modal").close();
  assert.equal(h.document.activeElement, summary);
});
test("skip link stays hidden on login and focuses main without changing the active route", async () => {
  const h = await signedIn();
  assert.ok(html.includes('<a class="skip-link" id="skip-link" href="#main" hidden>Skip to main content</a>'));
  assert.ok(html.includes('id="main" tabindex="-1"'));
  for (const page of ["users", "services", "access", "bridge", "dns", "settings"]) {
    h.run(`location.hash = '#${page}'; render();`);
    const beforeFocus = h.element("main").focusCount;
    let prevented = false;
    await h.element("skip-link").dispatch("click", {
      preventDefault() { prevented = true; },
    });
    assert.equal(prevented, true, `skip link prevents hash navigation on #${page}`);
    assert.equal(h.element("main").focusCount, beforeFocus + 1, `skip link focuses #main on #${page}`);
    assert.equal(h.run("location.hash"), `#${page}`, `skip link preserves #${page} route`);
  }
  await h.run("showLogin()");
  assertSignedOut(h);
});

test("refresh failure shows a dismissible top banner without wiping the active view or open modal", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(workflowFixture)}; location.hash = '#access'; render(); planEditor();`);
  assert.equal(h.element("modal").open, true);

  const failedRefresh = h.run("refresh()");
  h.take("/api/snapshot").reply({ error: "Coordinator temporarily unavailable" }, 502);
  await failedRefresh;

  const banner = h.document.querySelector("#refresh-banner");
  assert.ok(banner, "refresh failure shows top banner");
  assert.equal(banner.attributes.get("role"), "alert");
  assert.match(banner.textContent, /Coordinator temporarily unavailable/);
  assert.match(h.element("main").textContent, /Access approvals/, "active view stays intact");
  assert.equal(h.element("modal").open, true, "open modal stays intact");

  // Retry button calls refresh() and clears the banner on success.
  const retry = banner.querySelectorAll("button").find((b) => b.textContent === "Retry");
  const retryRun = retry.dispatch("click");
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: workflowFixture });
  await retryRun;
  assert.equal(h.document.querySelector("#refresh-banner"), null, "successful refresh clears banner");

  // Dismiss removes the banner, and clearProtectedState also clears it.
  const failedAgain = h.run("refresh()");
  h.take("/api/snapshot").reply({ error: "Transient 503" }, 503);
  await failedAgain;
  const dismiss = h.document.querySelector("#refresh-banner").querySelectorAll("button").find((b) => b.textContent === "Dismiss");
  await dismiss.dispatch("click");
  assert.equal(h.document.querySelector("#refresh-banner"), null, "Dismiss removes banner");

  const failedThird = h.run("refresh()");
  h.take("/api/snapshot").reply({ error: "Transient 503" }, 503);
  await failedThird;
  assert.ok(h.document.querySelector("#refresh-banner"));
  h.run("clearProtectedState()");
  assert.equal(h.document.querySelector("#refresh-banner"), null, "clearProtectedState clears banner");
});

test("error toasts use role=alert and persist until dismissed", async () => {
  const h = await signedIn();
  h.run(`toast("Action failed", { error: true });`);
  const toastEl = h.element("toast");
  assert.equal(toastEl.hidden, false);
  assert.equal(toastEl.attributes.get("role"), "alert");
  assert.ok(toastEl.className.split(/\s+/).includes("toast-error"));
  assert.match(toastEl.textContent, /Action failed/);
  const dismiss = toastEl.querySelector("button");
  assert.ok(dismiss, "error toast has a dismiss button");
  await dismiss.dispatch("click");
  assert.equal(toastEl.hidden, true);
  assert.equal(toastEl.attributes.get("role"), "status");
});

test("workflow modals show inline errors, disable submit while pending, and retry with live revision and inventory", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(workflowFixture)}; location.hash = '#access'; render(); planEditor();`);
  const modalEl = h.element("modal");
  const draft = modalEl.querySelector("textarea");
  const submit = modalEl.querySelectorAll("button").find((b) => b.textContent === "Submit for review");

  // Invalid JSON shows inline modal alert without issuing a request.
  draft.value = "{bad json";
  await submit.dispatch("click");
  assert.equal(h.requests.length, 0);
  const inlineErr = modalEl.querySelector(".modal-error");
  assert.equal(inlineErr.hidden, false);
  assert.equal(inlineErr.attributes.get("role"), "alert");
  assert.match(inlineErr.textContent, /valid JSON/);

  // Valid JSON conflict keeps modal open, displays inline error, refreshes tokens, and retries with live revision.
  draft.value = JSON.stringify(workflowFixture.plan, null, 2);
  const firstSubmit = submit.dispatch("click");
  assert.equal(submit.disabled, true, "submit button disabled while pending");
  const req1 = h.take("/api/workflow/propose");
  assert.equal(JSON.parse(req1.options.body).revision, 4);
  req1.reply({ error: "inventory or revision changed; refresh before proposing" }, 409);
  await settle();
  const updatedWorkflow = { ...workflowFixture, revision: 5, inventory: "updated-inventory-fingerprint" };
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: updatedWorkflow });
  await firstSubmit;

  assert.equal(modalEl.open, true, "modal stays open on error");
  assert.equal(submit.disabled, false, "submit button re-enabled after failure");
  assert.equal(inlineErr.hidden, false);
  assert.match(inlineErr.textContent, /revision changed/);

  // Second submit uses updated revision 5 and updated inventory.
  const secondSubmit = submit.dispatch("click");
  const req2 = h.take("/api/workflow/propose");
  assert.equal(JSON.parse(req2.options.body).revision, 5);
  assert.equal(JSON.parse(req2.options.body).inventory, "updated-inventory-fingerprint");
  req2.reply({ ok: true, proposal_id: "new-prop" });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: updatedWorkflow });
  await secondSubmit;
  assert.equal(modalEl.open, false);

  // editService() also shows inline errors and retries with live revision.
  h.run(`editService();`);
  const saveSvc = modalEl.querySelectorAll("button").find((b) => b.textContent === "Save service");
  modalEl.querySelector("#service-name").value = "Internal API";
  const svcAttempt1 = saveSvc.dispatch("click");
  const svcReq1 = h.take("/api/workflow/service-save");
  assert.equal(JSON.parse(svcReq1.options.body).revision, 5);
  svcReq1.reply({ error: "revision conflict" }, 409);
  await settle();
  const workflowRev6 = { ...updatedWorkflow, revision: 6, inventory: "rev6-inventory" };
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: workflowRev6 });
  await svcAttempt1;
  assert.equal(modalEl.open, true);
  assert.match(modalEl.querySelector(".modal-error").textContent, /revision conflict/);
  const svcAttempt2 = saveSvc.dispatch("click");
  const svcReq2 = h.take("/api/workflow/service-save");
  assert.equal(JSON.parse(svcReq2.options.body).revision, 6);
  assert.equal(JSON.parse(svcReq2.options.body).inventory, "rev6-inventory");
  svcReq2.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: workflowRev6 });
  await svcAttempt2;
  assert.equal(modalEl.open, false);
});

test("blocked workflow renders drift detail, recovery steps, and last approved plan recovery draft", async () => {
  const h = await signedIn();
  const savedPlan = {
    device_ids: ["1"],
    teams: [{ name: "developers", device_ids: ["1"] }],
    grants: [{ team: "developers", destination_ids: ["1"], ports: ["tcp:443"] }],
  };
  const blockedWorkflow = {
    ...workflowFixture,
    blocked: "Approved inventory changed or expired; access withdrawn",
    blocked_detail: "device 1: Approval or device has expired; delete and re-enroll",
    denial_verified: true,
    plan: { device_ids: [], teams: [], grants: [] },
    last_plan: savedPlan,
  };
  h.run(`data.workflow = ${JSON.stringify(blockedWorkflow)}; location.hash = '#access'; render();`);
  const mainText = h.element("main").textContent;
  assert.match(mainText, /Drift cause: device 1: Approval or device has expired/);
  assert.match(mainText, /Recovery checklist/);
  assert.match(mainText, /Verify deny-all and reconcile to clear the block/);

  // Preview last approved plan opens a read-only dialog with the saved plan.
  const previewBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Preview last approved plan");
  assert.ok(previewBtn, "Preview last approved plan button is rendered when last_plan is present");
  await previewBtn.dispatch("click");
  assert.equal(h.element("modal").open, true);
  assert.match(h.element("modal").textContent, /"developers"/);
  h.element("modal").close();

  // After reconciliation (unblocked with last_plan still present), planEditor offers Load last approved plan.
  const reconciledWorkflow = { ...blockedWorkflow, blocked: "", blocked_detail: "", denial_verified: false };
  h.run(`data.workflow = ${JSON.stringify(reconciledWorkflow)}; render(); planEditor();`);
  const loadBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Load last approved plan");
  assert.ok(loadBtn, "Load last approved plan button appears in planEditor when last_plan is present");
  await loadBtn.dispatch("click");
  const loaded = JSON.parse(h.element("modal").querySelector("textarea").value);
  assert.deepEqual(loaded, savedPlan);

  // Legacy workflow without last_plan omits recovery draft buttons.
  h.run(`data.workflow = ${JSON.stringify({ ...workflowFixture, blocked: "Blocked without last plan" })}; render();`);
  assert.equal(h.element("main").querySelectorAll("button").find((b) => b.textContent === "Preview last approved plan"), undefined);
  h.run(`data.workflow = ${JSON.stringify(workflowFixture)}; render(); planEditor();`);
  assert.equal(h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Load last approved plan"), undefined);
});

test("device drawer renders Copy DNS name and lifecycle actions according to settings and write mode", async () => {
  const h = await signedIn();
  h.run('location.hash = "#machines"; render(); showDevice(data.nodes[0]);');
  const drawerButtons = () => h.element("drawer").querySelectorAll("button").map((b) => b.textContent);
  assert.ok(drawerButtons().includes("Copy address"));
  assert.ok(drawerButtons().includes("Copy DNS name"));
  assert.ok(drawerButtons().includes("Rename…"));
  assert.ok(drawerButtons().includes("Expire access…"));
  assert.ok(drawerButtons().includes("Remove…"));

  // Clicking Rename… in the drawer opens the changeDevice modal.
  const renameBtn = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Rename…");
  await renameBtn.dispatch("click");
  assert.equal(h.element("modal").open, true);
  assert.match(h.element("modal").textContent, /Rename device/);
  h.element("modal").close();

  // Without deviceDomain, Copy DNS name is omitted.
  h.run('data.settings.deviceDomain = ""; showDevice(data.nodes[0]);');
  assert.ok(drawerButtons().includes("Copy address"));
  assert.ok(!drawerButtons().includes("Copy DNS name"));

  // In read-only mode, lifecycle buttons are hidden while copy actions remain.
  h.run('data.writes = false; data.settings.deviceDomain = "private.mesh.example.com"; showDevice(data.nodes[0]);');
  assert.ok(drawerButtons().includes("Copy address"));
  assert.ok(drawerButtons().includes("Copy DNS name"));
  assert.ok(!drawerButtons().includes("Rename…"));
  assert.ok(!drawerButtons().includes("Expire access…"));
  assert.ok(!drawerButtons().includes("Remove…"));
});

test("machines table selection, bulk bar, filter clearing, and partial failure reporting", async () => {
  const h = await signedIn();
  const multiNodes = [
    { id: "1", name: "alpha", givenName: "alpha", ipAddresses: ["100.64.0.2"], online: true, user: { id: "1", email: "alice@example.com" }, tags: [], approvedRoutes: [] },
    { id: "2", name: "beta", givenName: "beta", ipAddresses: ["100.64.0.3"], online: false, user: { id: "1", email: "alice@example.com" }, tags: [], approvedRoutes: [] },
  ];
  h.run(`data.nodes = ${JSON.stringify(multiNodes)}; location.hash = "#machines"; render();`);

  const bulkBar = () => h.element("main").querySelector(".bulk-bar");
  const checkboxes = () => h.element("main").querySelectorAll(".select-col input");
  assert.equal(bulkBar().hidden, true);
  assert.equal(checkboxes().length, 3, "select-all plus 2 row checkboxes");

  // Select first row -> indeterminate select-all and bulk bar visible with 1 selected.
  const [selectAll, cb1, cb2] = checkboxes();
  cb1.checked = true;
  await cb1.dispatch("change");
  assert.equal(bulkBar().hidden, false);
  assert.match(bulkBar().textContent, /1 selected/);
  assert.equal(selectAll.checked, false);
  assert.equal(selectAll.indeterminate, true);

  // Single-device bulk selection requires typing the exact device name.
  const singleRemoveBtn = bulkBar().querySelectorAll("button").find((b) => b.textContent === "Remove selected");
  await singleRemoveBtn.dispatch("click");
  assert.equal(h.element("modal").open, true);
  assert.match(h.element("modal").textContent, /Type alpha to confirm/);
  const singleConfirmBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Remove selected");
  h.document.querySelector("#bulk-device-change").value = "remove 1";
  await singleConfirmBtn.dispatch("click");
  assert.equal(h.requests.length, 0, "1-device bulk rejects count phrase");
  assert.match(h.element("modal").textContent, /Type "alpha" to confirm/);
  h.element("modal").close();

  // Changing filter clears stale selection.
  const search = h.element("main").querySelector('input[type="search"]');
  search.value = "alpha";
  await search.dispatch("input");
  assert.equal(bulkBar().hidden, true);
  search.value = "";
  await search.dispatch("input");

  // Select all visible devices.
  const allCb = checkboxes()[0];
  allCb.checked = true;
  await allCb.dispatch("change");
  assert.equal(bulkBar().hidden, false);
  assert.match(bulkBar().textContent, /2 selected/);

  // Open Remove selected modal and verify typed phrase guard.
  const removeBtn = bulkBar().querySelectorAll("button").find((b) => b.textContent === "Remove selected");
  await removeBtn.dispatch("click");
  assert.equal(h.element("modal").open, true);
  assert.match(h.element("modal").textContent, /alpha/);
  assert.match(h.element("modal").textContent, /beta/);

  const confirmBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Remove selected");
  h.document.querySelector("#bulk-device-change").value = "wrong phrase";
  await confirmBtn.dispatch("click");
  assert.equal(h.requests.length, 0, "mismatched phrase does not send request");
  assert.match(h.element("modal").textContent, /Type "remove 2" to confirm/);

  // Submit with exact phrase and simulate partial failure.
  h.document.querySelector("#bulk-device-change").value = "remove 2";
  const pending = confirmBtn.dispatch("click");
  const req = h.take("/api/machines/bulk");
  assert.equal(req.options.headers["X-CSRF-Token"], "original-csrf");
  assert.deepEqual(JSON.parse(req.options.body), {
    action: "delete",
    confirmation: "remove 2",
    devices: [{ id: "1", name: "alpha" }, { id: "2", name: "beta" }],
  });
  req.reply({
    succeeded: [{ id: "1", name: "alpha" }],
    failed: [{ id: "2", name: "beta", error: "Headscale rejected the request (500)" }],
  });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, nodes: [multiNodes[1]] });
  await pending;

  assert.equal(h.element("modal").open, true, "dialog stays open on partial failure");
  assert.match(h.element("modal").textContent, /1 of 2 devices updated/);
  assert.match(h.element("modal").textContent, /beta: Headscale rejected the request \(500\)/);
  h.element("modal").close();

  // Full-success bulk action closes overlays via closeOverlaysForRefresh and falls back focus to #main.
  const remainingCb = checkboxes()[1];
  remainingCb.checked = true;
  await remainingCb.dispatch("change");
  const expireBtn = bulkBar().querySelectorAll("button").find((b) => b.textContent === "Expire selected");
  expireBtn.focus();
  await expireBtn.dispatch("click");
  h.document.querySelector("#bulk-device-change").value = "beta";
  const expireConfirm = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Expire selected");
  const expirePending = expireConfirm.dispatch("click");
  h.take("/api/machines/bulk").reply({ succeeded: [{ id: "2", name: "beta" }], failed: [] });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, nodes: [multiNodes[1]] });
  await expirePending;
  assert.equal(h.element("modal").open, false);
  assert.equal(h.document.activeElement, h.element("main"));

  // Read-only mode hides checkboxes and bulk bar completely.
  h.run('data.writes = false; render();');
  assert.equal(h.element("main").querySelector(".bulk-bar"), null);
  assert.equal(h.element("main").querySelectorAll(".select-col").length, 0);
});

test("shared onboarding module detects OS with macOS fallback and wires admin addDevice modal", async () => {
  assert.ok(html.indexOf('/onboarding.js') < html.indexOf('/app.js'), "index.html loads onboarding.js before app.js");
  assert.ok(memberHtml.indexOf('/onboarding.js') < memberHtml.indexOf('/member.js'), "member.html loads onboarding.js before member.js");

  const h = await signedIn();
  assert.equal(h.run(`TailgateOnboarding.detectPlatform("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")`), "Windows");
  assert.equal(h.run(`TailgateOnboarding.detectPlatform("Mozilla/5.0 (X11; Linux x86_64)")`), "Linux");
  assert.equal(h.run(`TailgateOnboarding.detectPlatform("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")`), "iOS");
  assert.equal(h.run(`TailgateOnboarding.detectPlatform("Mozilla/5.0 (Linux; Android 14; Pixel 8)")`), "Android");
  assert.equal(h.run(`TailgateOnboarding.detectPlatform("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)")`), "macOS");
  assert.equal(h.run(`TailgateOnboarding.detectPlatform("CustomUnknownAgent/1.0")`), "macOS");

  h.run(`data.settings.controlURL = "https://control.example.com"; addDevice();`);
  const modal = h.element("modal");
  assert.equal(modal.open, true);
  const tablist = modal.querySelector('[role="tablist"]');
  assert.ok(tablist, "addDevice modal renders role=tablist");
  const tabs = tablist.querySelectorAll('[role="tab"]');
  assert.deepEqual(tabs.map((t) => t.textContent), ["macOS", "Windows", "Linux", "iOS", "Android", "Linux server"]);
  assert.equal(tabs[0].attributes.get("aria-selected"), "true");

  // Copy server URL
  await modal.querySelector(".onboarding-copy-btn").dispatch("click");
  await settle();
  assert.equal(h.copied.at(-1), "https://control.example.com");
  assert.ok(h.element("toast").textContent.includes("copied to clipboard"));

  // Switch to Linux via click and copy command
  await tabs[2].dispatch("click");
  assert.equal(tabs[2].attributes.get("aria-selected"), "true");
  assert.equal(tabs[0].attributes.get("aria-selected"), "false");
  assert.equal(modal.querySelector(".onboarding-command").textContent, "sudo tailscale up --login-server=https://control.example.com");
  await modal.querySelector(".onboarding-copy-command").dispatch("click");
  await settle();
  assert.equal(h.copied.at(-1), "sudo tailscale up --login-server=https://control.example.com");

  // Switch to iOS and verify inline steps without external docs link
  await tabs[3].dispatch("click");
  assert.equal(tabs[3].attributes.get("aria-selected"), "true");
  assert.equal(modal.querySelector(".onboarding-mobile-steps").hidden, false);
  assert.ok(!modal.textContent.includes("set-up-custom-control-server"));

  // Clipboard error falls back to selecting text and announces status without throwing
  h.setClipboardFail(true);
  const beforeSelect = h.getSelectionCalls();
  await modal.querySelector(".onboarding-copy-command").dispatch("click");
  await settle();
  assert.equal(h.getSelectionCalls(), beforeSelect + 1);
  assert.ok(h.element("toast").textContent.includes("Clipboard unavailable"));
});

test("approved member /start view renders shared 5-OS onboarding in setup drawer and enriched device status rows", async () => {
  const root = new Element("body");
  const document = {
    title: "Get started · Tailgate",
    body: root,
    activeElement: root,
    querySelector: (selector) => root.querySelector(selector),
    querySelectorAll: (selector) => root.querySelectorAll(selector),
    createElement: (tag) => {
      const node = new Element(tag);
      node._doc = document;
      return node;
    },
    createTextNode: (text) => {
      const node = new DOMNode();
      node.textContent = text;
      return node;
    },
    createRange: () => ({ selectNodeContents() {} }),
  };
  root._doc = document;
  const memberHeader = document.createElement("div");
  memberHeader.setAttribute("id", "member-header");
  const memberMain = document.createElement("main");
  memberMain.setAttribute("id", "member-main");
  const toastEl = document.createElement("div");
  toastEl.setAttribute("id", "toast");
  toastEl.setAttribute("role", "status");
  toastEl.hidden = true;
  root.append(memberHeader, memberMain, toastEl);

  const copied = [];
  const requests = [];
  const timers = new Set();
  const context = createContext({
    document,
    Node: DOMNode,
    window: { getSelection: () => ({ removeAllRanges() {}, addRange() {} }) },
    location: { reload() {} },
    navigator: {
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      clipboard: { writeText: async (value) => { copied.push(value); } },
    },
    AbortController,
    setTimeout: (fn, ms) => {
      const id = setTimeout(fn, ms);
      timers.add(id);
      return id;
    },
    clearTimeout: (id) => {
      timers.delete(id);
      clearTimeout(id);
    },
    fetch: (path, options) => new Promise((resolve, reject) => {
      requests.push({
        path,
        options,
        fail: reject,
        reply: (value, status = 200) => resolve({
          status,
          ok: status >= 200 && status < 300,
          json: async () => value,
        }),
      });
    }),
  });
  runInContext(onboardingSource, context, { filename: "onboarding.js" });
  runInContext(memberSource, context, { filename: "member.js" });

  const take = (path) => {
    const idx = requests.findIndex((r) => r.path === path);
    assert.notEqual(idx, -1, `Expected ${path}`);
    return requests.splice(idx, 1)[0];
  };
  take("/api/session").reply({ authenticated: true, role: "member", csrf: "member-csrf" });
  await settle();
  take("/api/member").reply({
    email: "alex@example.com",
    approved: true,
    controlURL: "https://control.example.com",
    requests: [{ id: "req-1", status: "approved", auto_access: { service: "Grafana" } }],
    services: [{ name: "Grafana", port: "tcp:3000" }],
    devicesAvailable: true,
    devices: [
      { id: "dev-1", name: "alex-macbook-pro", status: "approved", online: true, os: "macOS", ipAddresses: ["100.64.0.10"], lastSeen: "2026-12-11T19:00:00Z" },
      { id: "dev-2", name: "alex-iphone", status: "waiting", online: false, os: "iOS", ipAddresses: ["100.64.0.11"], lastSeen: new Date(Date.now() - 5 * 60000).toISOString() },
    ],
  });
  await settle();

  // Device rows render OS, online/offline status, and approval status
  const rows = memberMain.querySelectorAll(".member-device-row");
  assert.equal(rows.length, 2);
  assert.ok(rows[0].textContent.includes("alex-macbook-pro"));
  assert.ok(rows[0].textContent.includes("macOS"));
  assert.ok(rows[0].textContent.includes("Online"));
  assert.ok(rows[0].textContent.includes("Approved"));
  assert.ok(rows[1].textContent.includes("alex-iphone"));
  assert.ok(rows[1].textContent.includes("iOS"));
  assert.ok(rows[1].textContent.includes("Offline (5m ago)"));
  assert.ok(rows[1].textContent.includes("Finishing setup"));

  // Open Connect another device drawer and verify shared 5-OS onboarding panel
  const connectBtn = memberMain.querySelectorAll("button").find((b) => b.textContent === "Connect another device");
  assert.ok(connectBtn, "Connect another device button is rendered");
  await connectBtn.dispatch("click");
  const drawer = root.querySelector("dialog");
  assert.ok(drawer && drawer.open, "Setup drawer opens");

  // Auto-detected Windows from navigator.userAgent
  const tabs = drawer.querySelectorAll('[role="tab"]');
  assert.deepEqual(tabs.map((t) => t.textContent), ["macOS", "Windows", "Linux", "iOS", "Android"]);
  assert.equal(tabs[1].attributes.get("aria-selected"), "true");
  assert.equal(drawer.querySelector(".onboarding-command").textContent, "tailscale login --login-server=https://control.example.com");

  // No external custom control server docs link
  const links = drawer.querySelectorAll("a");
  assert.ok(links.every((a) => !String(a.attributes.get("href") || "").includes("set-up-custom-control-server")));

  // Copy command updates accessible toast
  await drawer.querySelector(".onboarding-copy-command").dispatch("click");
  await settle();
  assert.equal(copied.at(-1), "tailscale login --login-server=https://control.example.com");
  assert.equal(toastEl.hidden, false);
  assert.ok(toastEl.textContent.includes("copied to clipboard"));

  // Step 4 setup guidance points members to Active services instead of asking an administrator
  assert.ok(drawer.textContent.includes("Active services"));
  assert.ok(!drawer.textContent.includes("provided by your administrator"));
  for (const id of timers) clearTimeout(id);
});

test("member portal renders derived service hosts, Open/Copy actions, SSH commands, and offline/unavailable fallbacks", async () => {
  const root = new Element("body");
  const document = {
    title: "Get started · Tailgate",
    body: root,
    activeElement: root,
    querySelector: (selector) => root.querySelector(selector),
    querySelectorAll: (selector) => root.querySelectorAll(selector),
    createElement: (tag) => {
      const el = new Element(tag);
      el._doc = document;
      return el;
    },
    createTextNode: (text) => {
      const node = new DOMNode();
      node.textContent = text;
      return node;
    },
    createRange: () => ({ selectNodeContents() {} }),
  };
  root._doc = document;
  const memberHeader = document.createElement("div");
  memberHeader.setAttribute("id", "member-header");
  const memberMain = document.createElement("main");
  memberMain.setAttribute("id", "member-main");
  const toastEl = document.createElement("div");
  toastEl.setAttribute("id", "toast");
  toastEl.setAttribute("role", "status");
  toastEl.hidden = true;
  root.append(memberHeader, memberMain, toastEl);

  const copied = [];
  const requests = [];
  const timers = new Set();
  const context = createContext({
    document,
    Node: DOMNode,
    URL,
    window: { getSelection: () => ({ removeAllRanges() {}, addRange() {} }) },
    location: { reload() {} },
    navigator: {
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
      clipboard: { writeText: async (value) => { copied.push(value); } },
    },
    AbortController,
    setTimeout: (fn, ms) => {
      const id = setTimeout(fn, ms);
      timers.add(id);
      return id;
    },
    clearTimeout: (id) => {
      timers.delete(id);
      clearTimeout(id);
    },
    fetch: (path, options) => new Promise((resolve, reject) => {
      requests.push({
        path,
        options,
        fail: reject,
        reply: (value, status = 200) => resolve({
          status,
          ok: status >= 200 && status < 300,
          json: async () => value,
        }),
      });
    }),
  });
  runInContext(onboardingSource, context, { filename: "onboarding.js" });
  runInContext(memberSource, context, { filename: "member.js" });

  const take = (path) => {
    const idx = requests.findIndex((r) => r.path === path);
    assert.notEqual(idx, -1, `Expected ${path}`);
    return requests.splice(idx, 1)[0];
  };
  take("/api/session").reply({ authenticated: true, role: "member", csrf: "member-csrf" });
  await settle();
  take("/api/member").reply({
    email: "alice@example.com",
    approved: true,
    controlURL: "https://control.example.com",
    requests: [],
    services: [
      {
        name: "Internal dashboard",
        port: "tcp:443",
        host: "dashboard.apps.example.com",
        ip: "100.64.0.2",
        online: true,
        url: "https://dashboard.apps.example.com",
      },
      {
        name: "Grafana",
        port: "tcp:3000",
        host: "grafana.mesh.example.com",
        ip: "100.64.0.3",
        online: true,
      },
      {
        name: "Production SSH",
        port: "tcp:22",
        host: "bastion.mesh.example.com",
        ip: "100.64.0.4",
        online: true,
        ssh: { user: "deploy", command: "ssh deploy@bastion.mesh.example.com" },
      },
      {
        name: "Offline portal",
        port: "tcp:443",
        host: "offline.apps.example.com",
        ip: "100.64.0.5",
        online: false,
        url: "https://offline.apps.example.com",
      },
      {
        name: "Unavailable app",
        port: "tcp:8443",
      },
      {
        name: "Unsafe scheme",
        port: "tcp:443",
        host: "evil.example.com",
        online: true,
        url: "javascript:alert(1)",
      },
    ],
    devicesAvailable: true,
    devices: [],
  });
  await settle();

  const rows = memberMain.querySelectorAll(".member-service-row");
  assert.equal(rows.length, 6);

  // Row 0: standard HTTPS web service renders Open link + Copy button
  const dashOpen = rows[0].querySelector("a");
  assert.ok(dashOpen);
  assert.equal(dashOpen.textContent, "Open");
  assert.equal(dashOpen.getAttribute("href"), "https://dashboard.apps.example.com/");
  assert.equal(dashOpen.getAttribute("target"), "_blank");
  assert.equal(dashOpen.getAttribute("rel"), "noopener noreferrer");
  assert.ok(rows[0].textContent.includes("dashboard.apps.example.com"));
  const dashCopy = rows[0].querySelector("button");
  await dashCopy.dispatch("click");
  assert.equal(copied.at(-1), "dashboard.apps.example.com");
  assert.equal(toastEl.hidden, false);
  assert.ok(toastEl.textContent.includes("copied to clipboard"));

  // Row 1: non-standard port renders host:port + Copy only (no Open link)
  assert.equal(rows[1].querySelector("a"), null);
  assert.ok(rows[1].textContent.includes("grafana.mesh.example.com:3000"));
  await rows[1].querySelector("button").dispatch("click");
  assert.equal(copied.at(-1), "grafana.mesh.example.com:3000");

  // Row 2: SSH service renders code command + Copy only
  assert.equal(rows[2].querySelector("a"), null);
  const sshCode = rows[2].querySelector("code.member-service-command");
  assert.ok(sshCode);
  assert.equal(sshCode.textContent, "ssh deploy@bastion.mesh.example.com");
  await rows[2].querySelector("button").dispatch("click");
  assert.equal(copied.at(-1), "ssh deploy@bastion.mesh.example.com");
  assert.ok(toastEl.textContent.includes("SSH command copied to clipboard"));

  // Row 3: Offline destination omits Open link and displays Offline badge
  assert.equal(rows[3].querySelector("a"), null);
  assert.ok(rows[3].textContent.includes("Offline"));
  assert.ok(rows[3].querySelector("button"), "Copy still available for known host");

  // Row 4: Unavailable address displays fallback text and no buttons/links
  assert.equal(rows[4].querySelector("a"), null);
  assert.equal(rows[4].querySelector("button"), null);
  assert.ok(rows[4].textContent.includes("Address unavailable"));

  // Row 5: Non-HTTP(S) URL scheme is blocked from rendering Open link
  assert.equal(rows[5].querySelector("a"), null);

  for (const id of timers) clearTimeout(id);
});

test("member /start shows Key expired badge and Re-authenticate drawer with pre-selected OS and --force-reauth commands", async () => {
  const mountMemberPortal = async (memberPayload, userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") => {
    const root = new Element("body");
    const document = {
      title: "Get started · Tailgate",
      body: root,
      activeElement: root,
      querySelector: (selector) => root.querySelector(selector),
      querySelectorAll: (selector) => root.querySelectorAll(selector),
      createElement: (tag) => {
        const node = new Element(tag);
        node._doc = document;
        return node;
      },
      createTextNode: (text) => {
        const node = new DOMNode();
        node.textContent = text;
        return node;
      },
      createRange: () => ({ selectNodeContents() {} }),
    };
    root._doc = document;
    const memberHeader = document.createElement("div");
    memberHeader.setAttribute("id", "member-header");
    const memberMain = document.createElement("main");
    memberMain.setAttribute("id", "member-main");
    const toastEl = document.createElement("div");
    toastEl.setAttribute("id", "toast");
    toastEl.setAttribute("role", "status");
    toastEl.hidden = true;
    root.append(memberHeader, memberMain, toastEl);

    const copied = [];
    const requests = [];
    const timers = new Set();
    const context = createContext({
      document,
      Node: DOMNode,
      window: { getSelection: () => ({ removeAllRanges() {}, addRange() {} }) },
      location: { reload() {} },
      navigator: {
        userAgent,
        clipboard: { writeText: async (value) => { copied.push(value); } },
      },
      AbortController,
      setTimeout: (fn, ms) => {
        const id = setTimeout(fn, ms);
        timers.add(id);
        return id;
      },
      clearTimeout: (id) => {
        timers.delete(id);
        clearTimeout(id);
      },
      fetch: (path, options) => new Promise((resolve, reject) => {
        requests.push({
          path,
          options,
          fail: reject,
          reply: (value, status = 200) => resolve({
            status,
            ok: status >= 200 && status < 300,
            json: async () => value,
          }),
        });
      }),
    });
    runInContext(onboardingSource, context, { filename: "onboarding.js" });
    runInContext(memberSource, context, { filename: "member.js" });

    const take = (path) => {
      const idx = requests.findIndex((r) => r.path === path);
      assert.notEqual(idx, -1, `Expected ${path}`);
      return requests.splice(idx, 1)[0];
    };
    take("/api/session").reply({ authenticated: true, role: "member", csrf: "member-csrf" });
    await settle();
    take("/api/member").reply(memberPayload);
    await settle();
    return {
      root,
      memberMain,
      toastEl,
      copied,
      requests,
      take,
      cleanup: () => { for (const id of timers) clearTimeout(id); },
    };
  };

  const now = Date.now();
  const expiredISO = new Date(now - 2 * 86400000).toISOString();
  const expiringSoonISO = new Date(now + 14 * 86400000).toISOString();
  const healthyISO = new Date(now + 90 * 86400000).toISOString();

  const portal = await mountMemberPortal({
    email: "alex@example.com",
    approved: true,
    controlURL: "https://control.example.com",
    requests: [{ id: "req-1", status: "approved" }],
    services: [{ name: "Grafana", port: "tcp:3000" }],
    devicesAvailable: true,
    devices: [
      { id: "dev-expired", name: "alex-macbook-pro", status: "approved", online: false, os: "macOS", osVersion: "15.2", ipAddresses: ["100.64.0.10"], lastSeen: new Date(now - 2 * 3600000).toISOString(), expiry: expiredISO },
      { id: "dev-soon", name: "alex-linux-dev", status: "approved", online: true, os: "Linux", osVersion: "6.8", ipAddresses: ["100.64.0.14"], expiry: expiringSoonISO },
      { id: "dev-unknown-os", name: "alex-workstation", status: "approved", online: true, os: "", ipAddresses: ["100.64.0.15"], expiry: expiringSoonISO },
      { id: "dev-healthy", name: "alex-ipad", status: "approved", online: true, os: "iOS", ipAddresses: ["100.64.0.16"], expiry: healthyISO },
      { id: "dev-quarantined-no-expiry", name: "alex-studio", status: "quarantined", online: true, os: "macOS", ipAddresses: ["100.64.0.17"], expiry: "0001-01-01T00:00:00Z" },
      { id: "dev-quarantined-healthy-expiry", name: "alex-win-box", status: "quarantined", online: true, os: "Windows", ipAddresses: ["100.64.0.18"], expiry: healthyISO },
      { id: "dev-waiting", name: "alex-new-phone", status: "waiting", online: true, os: "iOS", ipAddresses: ["100.64.0.19"], expiry: healthyISO },
    ],
  });

  try {
    const rows = portal.memberMain.querySelectorAll(".member-device-row");
    assert.equal(rows.length, 7);

    // Expired row: Key expired badge + Re-authenticate beside Remove
    assert.ok(rows[0].querySelector(".member-badge-expired"), "Expired row shows Key expired badge");
    assert.equal(rows[0].querySelector(".member-badge-expired").textContent, "Key expired");
    const expiredReauthBtn = rows[0].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
    assert.ok(expiredReauthBtn, "Expired row shows Re-authenticate button");
    assert.ok(rows[0].querySelector(".member-device-actions .member-remove-btn"), "Expired row keeps Remove button");

    // Expiring-soon row: no Key expired badge, but shows Re-authenticate
    assert.equal(rows[1].querySelector(".member-badge-expired"), null);
    const soonReauthBtn = rows[1].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
    assert.ok(soonReauthBtn, "Expiring-soon row shows Re-authenticate button");

    // Healthy row: no Key expired badge and no Re-authenticate button
    assert.equal(rows[3].querySelector(".member-badge-expired"), null);
    assert.equal(rows[3].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate"), undefined);

    // Quarantined row with disabled expiry (0001-01-01...): shows Needs re-authentication (not Finishing setup) and Re-authenticate
    assert.equal(rows[4].querySelector(".member-badge-expired").textContent, "Needs re-authentication");
    assert.ok(!rows[4].textContent.includes("Finishing setup"));
    const quarantinedNoExpiryBtn = rows[4].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
    assert.ok(quarantinedNoExpiryBtn, "Quarantined row with disabled expiry shows Re-authenticate button");

    // Quarantined row with >30d expiry: shows Needs re-authentication and Re-authenticate
    assert.equal(rows[5].querySelector(".member-badge-expired").textContent, "Needs re-authentication");
    assert.ok(!rows[5].textContent.includes("Finishing setup"));
    assert.ok(rows[5].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate"), "Quarantined row with >30d expiry shows Re-authenticate button");

    // Waiting row with healthy expiry: stays Finishing setup with no Re-authenticate button
    assert.ok(rows[6].textContent.includes("Finishing setup"));
    assert.equal(rows[6].querySelector(".member-badge-expired"), null);
    assert.equal(rows[6].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate"), undefined);

    // Open Re-authenticate drawer for macOS device (even though UA is Windows)
    await expiredReauthBtn.dispatch("click");
    const drawer = portal.root.querySelector("dialog");
    assert.ok(drawer && drawer.open, "Re-authentication drawer opens");
    assert.equal(drawer.attributes.get("aria-label"), "Re-authenticate alex-macbook-pro");
    assert.equal(drawer.children.find((n) => n.tagName === "h2")?.textContent, "Re-authenticate alex-macbook-pro");
    assert.ok(drawer.textContent.includes("restores your approval and service access automatically"));
    assert.ok(drawer.textContent.includes("~30 seconds"), "Drawer notes ~30-second reconciler delay before status updates");

    const tabs = drawer.querySelectorAll('[role="tab"]');
    assert.deepEqual(tabs.map((t) => t.textContent), ["macOS", "Windows", "Linux", "iOS", "Android"]);
    assert.equal(tabs[0].attributes.get("aria-selected"), "true", "Pre-selects macOS tab from device.os");
    assert.equal(
      drawer.querySelector(".onboarding-command").textContent,
      "/Applications/Tailscale.app/Contents/MacOS/Tailscale up --force-reauth",
    );
    assert.ok(!drawer.querySelector(".onboarding-command").textContent.includes("--login-server="), "macOS reauth command omits --login-server");
    assert.ok(drawer.querySelector(".onboarding-guidance").textContent.includes("company profile first"), "macOS guidance notes switching to company profile");

    // Copy macOS --force-reauth command
    await drawer.querySelector(".onboarding-copy-command").dispatch("click");
    await settle();
    assert.equal(
      portal.copied.at(-1),
      "/Applications/Tailscale.app/Contents/MacOS/Tailscale up --force-reauth",
    );
    assert.equal(portal.toastEl.hidden, false);

    // Switch to Windows, Linux, iOS, and Android tabs in reauth mode
    await tabs[1].dispatch("click");
    assert.equal(drawer.querySelector(".onboarding-command").textContent, "tailscale up --force-reauth");
    assert.ok(drawer.querySelector(".onboarding-guidance").textContent.includes("company profile first"));
    await tabs[2].dispatch("click");
    assert.equal(drawer.querySelector(".onboarding-command").textContent, "sudo tailscale up --force-reauth");
    assert.ok(drawer.querySelector(".onboarding-guidance").textContent.includes("company profile first"));
    await tabs[3].dispatch("click");
    assert.equal(drawer.querySelector(".onboarding-mobile-steps").hidden, false);
    assert.ok(drawer.querySelector(".onboarding-mobile-steps").textContent.includes("Re-authenticate"));
    assert.equal(drawer.querySelector(".onboarding-command").textContent, "https://control.example.com");
    await tabs[4].dispatch("click");
    assert.equal(drawer.querySelector(".onboarding-mobile-steps").hidden, false);
    assert.ok(drawer.querySelector(".onboarding-mobile-steps").textContent.includes("Android"));

    // Check device status closes drawer and triggers /api/member refresh
    const checkStatusBtn = drawer.querySelectorAll("button").find((b) => b.textContent === "Check device status");
    assert.ok(checkStatusBtn, "Drawer renders Check device status button");
    await checkStatusBtn.dispatch("click");
    assert.equal(portal.root.querySelector("dialog"), null, "Check device status closes drawer");
    portal.take("/api/member").reply({
      email: "alex@example.com",
      approved: true,
      controlURL: "https://control.example.com",
      requests: [{ id: "req-1", status: "approved" }],
      services: [{ name: "Grafana", port: "tcp:3000" }],
      devicesAvailable: true,
      devices: [
        { id: "dev-expired", name: "alex-macbook-pro", status: "approved", online: false, os: "macOS", ipAddresses: ["100.64.0.10"], expiry: expiredISO },
        { id: "dev-soon", name: "alex-linux-dev", status: "approved", online: true, os: "Linux", ipAddresses: ["100.64.0.14"], expiry: expiringSoonISO },
        { id: "dev-unknown-os", name: "alex-workstation", status: "approved", online: true, os: "", ipAddresses: ["100.64.0.15"], expiry: expiringSoonISO },
      ],
    });
    await settle();

    // Pre-selects Linux for Linux device and falls back to detectPlatform(UA=Windows) when device.os is empty
    const refreshedRows = portal.memberMain.querySelectorAll(".member-device-row");
    const linuxReauthBtn = refreshedRows[1].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
    await linuxReauthBtn.dispatch("click");
    let currentDrawer = portal.root.querySelector("dialog");
    assert.equal(currentDrawer.querySelectorAll('[role="tab"]')[2].attributes.get("aria-selected"), "true");
    assert.equal(currentDrawer.querySelector(".onboarding-command").textContent, "sudo tailscale up --force-reauth");

    const unknownOsReauthBtn = refreshedRows[2].querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
    await unknownOsReauthBtn.dispatch("click");
    currentDrawer = portal.root.querySelector("dialog");
    assert.equal(currentDrawer.querySelectorAll('[role="tab"]')[1].attributes.get("aria-selected"), "true", "Falls back to Windows UA when device.os is empty");

    // Existing Connect another device setup drawer stays in setup mode without --force-reauth
    const connectBtn = portal.memberMain.querySelectorAll("button").find((b) => b.textContent === "Connect another device");
    await connectBtn.dispatch("click");
    currentDrawer = portal.root.querySelector("dialog");
    assert.equal(currentDrawer.attributes.get("aria-label"), "Connect another device");
    assert.equal(currentDrawer.children.find((n) => n.tagName === "h2")?.textContent, "Connect another device");
    assert.equal(currentDrawer.querySelector(".onboarding-command").textContent, "tailscale login --login-server=https://control.example.com");
    assert.ok(!currentDrawer.querySelector(".onboarding-command").textContent.includes("--force-reauth"));
  } finally {
    portal.cleanup();
  }

  // Edge cases: writes=false / deviceWrites=false / blocked=true keep Re-authenticate enabled, and empty controlURL shows fallback status
  const readOnlyPortal = await mountMemberPortal({
    email: "alex@example.com",
    approved: true,
    writes: false,
    deviceWrites: false,
    blocked: true,
    controlURL: "",
    requests: [{ id: "req-1", status: "approved" }],
    services: [{ name: "Grafana", port: "tcp:3000" }],
    devicesAvailable: true,
    devices: [
      { id: "dev-expired", name: "alex-macbook-pro", status: "approved", online: false, os: "macOS", ipAddresses: ["100.64.0.10"], expiry: expiredISO },
    ],
  });

  try {
    const row = readOnlyPortal.memberMain.querySelector(".member-device-row");
    const reauthBtn = row.querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
    const removeBtn = row.querySelector(".member-remove-btn");
    assert.ok(reauthBtn && !reauthBtn.attributes.has("disabled"), "Re-authenticate stays enabled when writes are disabled or blocked");
    assert.ok(removeBtn && removeBtn.attributes.has("disabled"), "Remove stays disabled when writes are disabled or blocked");

    await reauthBtn.dispatch("click");
    const drawer = readOnlyPortal.root.querySelector("dialog");
    assert.ok(drawer && drawer.open);
    assert.ok(drawer.textContent.includes("Your setup address is currently unavailable."));
  } finally {
    readOnlyPortal.cleanup();
  }

  // Read-only (writes=false) and blocked (blocked=true) with controlURL: commands remain available,
  // but drawer displays a paused/read-only notice and does not promise automatic 30-second restoration.
  for (const [label, flags] of [
    ["writes=false", { writes: false, deviceWrites: false, blocked: false }],
    ["blocked=true", { writes: true, deviceWrites: true, blocked: true }],
  ]) {
    const pausedPortal = await mountMemberPortal({
      email: "alex@example.com",
      approved: true,
      ...flags,
      controlURL: "https://control.example.com",
      requests: [{ id: "req-1", status: "approved" }],
      services: [{ name: "Grafana", port: "tcp:3000" }],
      devicesAvailable: true,
      devices: [
        { id: "dev-expired", name: "alex-macbook-pro", status: "approved", online: false, os: "macOS", ipAddresses: ["100.64.0.10"], expiry: expiredISO },
      ],
    });
    try {
      const row = pausedPortal.memberMain.querySelector(".member-device-row");
      const reauthBtn = row.querySelectorAll(".member-device-actions button").find((b) => b.textContent === "Re-authenticate");
      assert.ok(reauthBtn && !reauthBtn.attributes.has("disabled"), `Re-authenticate stays enabled (${label})`);
      await reauthBtn.dispatch("click");
      const drawer = pausedPortal.root.querySelector("dialog");
      assert.ok(drawer && drawer.open, `Drawer opens (${label})`);
      const notice = drawer.querySelector(".member-notice-warn");
      assert.ok(notice, `Drawer shows paused/read-only notice (${label})`);
      assert.ok(notice.textContent.includes("Automatic approval restoration is currently paused"), `Notice mentions paused restoration (${label})`);
      assert.ok(notice.textContent.includes("administrator will need to restore"), `Notice mentions administrator restoration (${label})`);
      assert.ok(!drawer.textContent.includes("restores your approval and service access automatically"), `Drawer omits automatic restoration promise (${label})`);
      assert.ok(!drawer.textContent.includes("~30 seconds"), `Drawer omits ~30-second automatic promise (${label})`);
      assert.equal(
        drawer.querySelector(".onboarding-command").textContent,
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale up --force-reauth",
        `Re-auth command remains available (${label})`,
      );
    } finally {
      pausedPortal.cleanup();
    }
  }
});

test("Audit logs tab loads unified events, applies filters, and builds filtered CSV and JSON export URLs", async () => {
  const h = await signedIn();
  assert.ok(html.includes('<a href="#audit" data-page="audit">Audit logs</a>'));
  h.run('location.hash = "#audit"; render();');
  assert.equal(h.document.title, "Audit logs · Tailgate");
  const navAudit = h.document.querySelector('[data-page="audit"]');
  assert.equal(navAudit.attributes.get("aria-current"), "page");

  const firstReq = h.requests.at(-1);
  assert.ok(firstReq.path.startsWith("/api/audit?"), `expected /api/audit request, got ${firstReq.path}`);
  firstReq.reply({
    events: [
      {
        id: "device-2-0",
        at: "2026-12-09T10:42:00Z",
        category: "device",
        action: "device-renamed",
        actor: "alice@example.com",
        details: "build-01 renamed to build-prod-01 (#2)",
      },
      {
        id: "bridge-14-0",
        at: "2026-12-09T10:18:00Z",
        category: "bridge",
        action: "bridge-updated",
        actor: "alice@example.com",
        details: "gateway-eu-01 rev 14 · +bob@example.com, -carol@example.com",
      },
    ],
    total: 2,
    limit: 25,
    offset: 0,
    actors: ["alice@example.com", "bob@example.com"],
    actions: ["bridge-updated", "device-renamed"],
  });
  await settle();

  const text = h.element("main").textContent;
  assert.ok(text.includes("device-renamed"));
  assert.ok(text.includes("build-01 renamed to build-prod-01 (#2)"));
  assert.ok(text.includes("+bob@example.com, -carol@example.com"));
  assert.ok(text.includes("Showing 1–2 of 2 events"));

  // Apply category and search filters
  const categorySelect = h.element("main").querySelectorAll(".audit-filters select")[0];
  categorySelect.value = "bridge";
  await categorySelect.dispatch("change");
  assert.ok(h.requests.at(-1).path.includes("category=bridge"));

  const searchInput = h.element("main").querySelector(".audit-search input");
  searchInput.value = "gateway-eu-01";
  await searchInput.dispatch("input");
  assert.ok(h.requests.at(-1).path.includes("q=gateway-eu-01"));
  assert.ok(h.requests.at(-1).path.includes("category=bridge"));

  // Export CSV and JSON should include active filters and omit pagination
  const buttons = h.element("main").querySelectorAll("button");
  const csvBtn = buttons.find((b) => b.textContent === "Export CSV");
  const jsonBtn = buttons.find((b) => b.textContent === "Export JSON");
  await csvBtn.dispatch("click");
  await jsonBtn.dispatch("click");
  assert.equal(h.navigations.length, 2);
  assert.ok(h.navigations[0].startsWith("/api/audit/export?format=csv"));
  assert.ok(h.navigations[0].includes("category=bridge"));
  assert.ok(h.navigations[0].includes("q=gateway-eu-01"));
  assert.ok(!h.navigations[0].includes("limit="));
  assert.ok(h.navigations[1].startsWith("/api/audit/export?format=json"));
  assert.ok(h.navigations[1].includes("category=bridge"));
});

test("Audit logs action filter, custom date pickers, Clear filters, and export URLs", async () => {
  const h = await signedIn();
  h.run('location.hash = "#audit"; render();');

  const initialReq = h.requests.at(-1);
  assert.ok(initialReq.path.includes("range=30d"));
  initialReq.reply({
    events: [
      {
        id: "device-4-0",
        at: "2026-12-09T10:42:00Z",
        category: "device",
        action: "device-routes-updated",
        actor: "alice@example.com",
        details: "Updated routes for exit-london (#4) · +10.30.0.0/16",
      },
    ],
    total: 1,
    limit: 25,
    offset: 0,
    actors: ["alice@example.com"],
    actions: ["bridge-updated", "device-routes-updated"],
  });
  await settle();

  const main = h.element("main");
  const searchInput = main.querySelector(".audit-search input");
  const [categorySelect, actionSelect, actorSelect, rangeSelect] =
    main.querySelectorAll(".audit-filters select");
  assert.equal(categorySelect.getAttribute("aria-label"), "Filter by category");
  assert.equal(actionSelect.getAttribute("aria-label"), "Filter by action");
  assert.equal(actorSelect.getAttribute("aria-label"), "Filter by actor");
  assert.equal(rangeSelect.getAttribute("aria-label"), "Filter by time range");
  const dateRangeRow = main.querySelector(".audit-date-range");
  const fromInput = main.querySelector("#audit-date-from");
  const toInput = main.querySelector("#audit-date-to");
  const clearBtn = main.querySelector(".clear-filters");

  // Default state: custom date pickers and Clear filters are hidden; action dropdown is populated
  assert.equal(dateRangeRow.hidden, true);
  assert.equal(clearBtn.hidden, true);
  assert.deepEqual(
    actionSelect.querySelectorAll("option").map((o) => o.value),
    ["all", "bridge-updated", "device-routes-updated"],
  );

  // Filter by action and verify selected action is preserved even on a zero-result reply
  actionSelect.value = "device-routes-updated";
  await actionSelect.dispatch("change");
  const actionReq = h.requests.at(-1);
  assert.ok(actionReq.path.includes("action=device-routes-updated"));
  assert.equal(clearBtn.hidden, false);
  actionReq.reply({ events: [], total: 0, limit: 25, offset: 0, actors: [], actions: [] });
  await settle();
  assert.equal(actionSelect.value, "device-routes-updated");
  assert.ok(
    actionSelect.querySelectorAll("option").some((o) => o.value === "device-routes-updated"),
    "selected action option is retained when zero events match",
  );

  // Switch to custom range: date pickers appear, range= is omitted
  rangeSelect.value = "custom";
  await rangeSelect.dispatch("change");
  assert.equal(dateRangeRow.hidden, false);
  const customEmptyReq = h.requests.at(-1);
  assert.ok(!customEmptyReq.path.includes("range="));
  assert.ok(!customEmptyReq.path.includes("from="));
  assert.ok(!customEmptyReq.path.includes("to="));

  // Set custom from/to dates and verify query + export URLs
  fromInput.value = "2026-12-01";
  await fromInput.dispatch("change");
  assert.ok(h.requests.at(-1).path.includes("from=2026-12-01"));
  assert.ok(!h.requests.at(-1).path.includes("range="));

  toInput.value = "2026-12-09";
  await toInput.dispatch("change");
  const rangedReq = h.requests.at(-1);
  assert.ok(rangedReq.path.includes("action=device-routes-updated"));
  assert.ok(rangedReq.path.includes("from=2026-12-01"));
  assert.ok(rangedReq.path.includes("to=2026-12-09"));
  assert.ok(!rangedReq.path.includes("range="));

  const buttons = main.querySelectorAll("button");
  const csvBtn = buttons.find((b) => b.textContent === "Export CSV");
  const jsonBtn = buttons.find((b) => b.textContent === "Export JSON");
  await csvBtn.dispatch("click");
  await jsonBtn.dispatch("click");
  assert.equal(h.navigations.length, 2);
  for (const [idx, fmt] of [[0, "csv"], [1, "json"]]) {
    const url = h.navigations[idx];
    assert.ok(url.startsWith(`/api/audit/export?format=${fmt}`));
    assert.ok(url.includes("action=device-routes-updated"));
    assert.ok(url.includes("from=2026-12-01"));
    assert.ok(url.includes("to=2026-12-09"));
    assert.ok(!url.includes("range="));
    assert.ok(!url.includes("limit="));
    assert.ok(!url.includes("offset="));
  }

  // Inverted custom date range disables exports and shows inline validation without firing /api/audit
  const reqCountBeforeInvalid = h.requests.length;
  const navCountBeforeInvalid = h.navigations.length;
  fromInput.value = "2026-12-12";
  await fromInput.dispatch("change");
  assert.equal(csvBtn.disabled, true);
  assert.equal(jsonBtn.disabled, true);
  assert.equal(h.requests.length, reqCountBeforeInvalid, "inverted custom range must not fetch /api/audit");
  assert.match(main.querySelector(".audit-status").textContent, /From date must not be after To date/);
  await csvBtn.dispatch("click");
  await jsonBtn.dispatch("click");
  assert.equal(h.navigations.length, navCountBeforeInvalid, "inverted custom range must not trigger export navigation");

  // Restoring valid range re-enables exports
  fromInput.value = "2026-12-01";
  await fromInput.dispatch("change");
  assert.equal(csvBtn.disabled, false);
  assert.equal(jsonBtn.disabled, false);

  // Switching back to a preset range clears from/to and hides date pickers
  rangeSelect.value = "7d";
  await rangeSelect.dispatch("change");
  assert.equal(dateRangeRow.hidden, true);
  assert.equal(fromInput.value, "");
  assert.equal(toInput.value, "");
  const presetReq = h.requests.at(-1);
  assert.ok(presetReq.path.includes("range=7d"));
  assert.ok(!presetReq.path.includes("from="));
  assert.ok(!presetReq.path.includes("to="));

  await csvBtn.dispatch("click");
  const presetExport = h.navigations.at(-1);
  assert.ok(presetExport.includes("range=7d"));
  assert.ok(presetExport.includes("action=device-routes-updated"));
  assert.ok(!presetExport.includes("from="));
  assert.ok(!presetExport.includes("to="));

  // Clear filters resets all controls, hides secondary controls, focuses search, and reloads default range
  categorySelect.value = "device";
  await categorySelect.dispatch("change");
  searchInput.value = "10.30.0.0/16";
  await searchInput.dispatch("input");
  const beforeFocus = searchInput.focusCount;
  await clearBtn.dispatch("click");

  assert.equal(searchInput.value, "");
  assert.equal(categorySelect.value, "all");
  assert.equal(actionSelect.value, "all");
  assert.equal(actorSelect.value, "all");
  assert.equal(rangeSelect.value, "30d");
  assert.equal(fromInput.value, "");
  assert.equal(toInput.value, "");
  assert.equal(dateRangeRow.hidden, true);
  assert.equal(clearBtn.hidden, true);
  assert.equal(searchInput.focusCount, beforeFocus + 1);
  const resetReq = h.requests.at(-1);
  assert.equal(resetReq.path, "/api/audit?range=30d&limit=25&offset=0");

  // Sign-out resets auditAction, auditFrom, and auditTo state
  actionSelect.value = "device-routes-updated";
  await actionSelect.dispatch("change");
  rangeSelect.value = "custom";
  await rangeSelect.dispatch("change");
  fromInput.value = "2026-12-01";
  await fromInput.dispatch("change");
  toInput.value = "2026-12-09";
  await toInput.dispatch("change");
  await h.run("showLogin()");
  assert.equal(h.run("auditAction"), "all");
  assert.equal(h.run("auditFrom"), "");
  assert.equal(h.run("auditTo"), "");
});

test("Access controls and Migration bridge View all links navigate to pre-filtered Audit logs", async () => {
  const h = await signedIn();
  h.run(`
    data.workflow = {
      revision: 4, inventory: "inv", writes: false, blocked: "", denial_verified: true,
      plan: { device_ids: [], teams: [], grants: [] },
      devices: [], proposals: [], users: [], services: [], service_access: [],
      requests: [], audit: [{ at: "2026-12-09T09:55:00Z", actor: "alice@example.com", action: "approved", revision: 4 }]
    };
    data.bridge = {
      revision: 14, writes: false,
      gateways: { "gateway-eu-01": { enabled: true, allowed_users: ["alice@example.com", "bob@example.com"] } },
      audit: [{
        at: "2026-12-09T10:18:00Z", actor: "alice@example.com", gateway: "gateway-eu-01", revision: 14,
        rule: { enabled: true, allowed_users: ["alice@example.com", "bob@example.com"] },
        added_accounts: ["bob@example.com"], removed_accounts: ["carol@example.com"]
      }]
    };
    location.hash = "#access";
    render();
  `);
  const accessLink = h.element("main").querySelector(".audit-view-all");
  assert.ok(accessLink);
  assert.equal(accessLink.attributes.get("href"), "#audit?category=access");

  h.run('location.hash = "#bridge"; render();');
  const bridgeLink = h.element("main").querySelector(".audit-view-all");
  assert.ok(bridgeLink);
  assert.equal(bridgeLink.attributes.get("href"), "#audit?category=bridge");
  assert.ok(h.element("main").textContent.includes("+bob@example.com, -carol@example.com"));

  // Navigating to #audit?category=bridge pre-selects bridge category and queries /api/audit with category=bridge
  h.run('location.hash = "#audit?category=bridge"; render();');
  const categorySelect = h.element("main").querySelectorAll(".audit-filters select")[0];
  assert.equal(categorySelect.value, "bridge");
  assert.ok(h.requests.at(-1).path.includes("category=bridge"));

  // Late audit reply after sign-out must not restore protected views
  const pendingAudit = h.requests.at(-1);
  await h.run("showLogin()");
  pendingAudit.reply({ events: [{ id: "late", at: "2026-12-09T10:00:00Z", category: "bridge", action: "bridge-updated", actor: "alice@example.com", details: "secret" }], total: 1, limit: 25, offset: 0, actors: ["alice@example.com"], actions: ["bridge-updated"] });
  await settle();
  assertSignedOut(h);
  assert.ok(!h.element("main").textContent.includes("secret"));
});

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test("dataTable() renders semantic table headers with scope='col' and sr-only labels", () => {
  const h = harness();
  const table = h.run(`dataTable(
    ["Name", { label: "Owner", class: "owner-col" }, { label: "Actions", srOnly: true }],
    [el("tr", {}, el("td", {}, "app"), el("td", {}, "alice"), el("td", {}, "Edit"))],
  )`);
  assert.equal(table.tagName, "table");
  assert.ok(table.querySelector("thead"));
  assert.ok(table.querySelector("tbody"));
  const headers = table.querySelectorAll("thead th");
  assert.equal(headers.length, 3);
  for (const th of headers) {
    assert.equal(th.attributes.get("scope"), "col");
    assert.ok(th.textContent.trim().length > 0);
  }
  assert.equal(headers[0].textContent, "Name");
  assert.equal(headers[1].className, "owner-col");
  assert.equal(headers[1].textContent, "Owner");
  const srOnly = headers[2].querySelector("span.sr-only");
  assert.ok(srOnly);
  assert.equal(srOnly.textContent, "Actions");
  assert.equal(table.querySelectorAll("tbody tr").length, 1);
});

test("liveStatus() debounces input updates, announces immediately on change, and cancels timers on sign-out and re-render", async () => {
  const h = await signedIn();
  const hidden = h.run(`liveStatus({ srOnly: true, debounceMs: 40 })`);
  assert.equal(hidden.element.className, "sr-only");
  assert.equal(hidden.element.attributes.get("role"), "status");
  assert.equal(hidden.element.attributes.get("aria-live"), "polite");
  assert.equal(hidden.element.attributes.get("aria-atomic"), "true");
  assert.equal(hidden.element.textContent, "");

  // Debounced calls coalesce to the latest text after the debounce window.
  hidden.announce("First", { debounce: true });
  hidden.announce("Second", { debounce: true });
  assert.equal(hidden.element.textContent, "");
  await wait(70);
  assert.equal(hidden.element.textContent, "Second");

  // Immediate announcement updates synchronously.
  hidden.announce("Immediate", { debounce: false });
  assert.equal(hidden.element.textContent, "Immediate");

  // Pending timer is cancelled on view re-render.
  hidden.announce("Stale after render", { debounce: true });
  h.run('location.hash = "#settings"; render();');
  await wait(70);
  assert.equal(hidden.element.textContent, "Immediate");

  // Pending timer is cancelled on clearProtectedState().
  hidden.announce("Stale after sign-out", { debounce: true });
  h.run("clearProtectedState();");
  await wait(70);
  assert.equal(hidden.element.textContent, "Immediate");
});

test("machines(), users(), and dns() tables render scope='col' and non-empty headers", async () => {
  const h = await signedIn();

  // Machines table (write mode: includes leading select-col)
  h.run('location.hash = "#machines"; render();');
  const machineHeaders = h.element("main").querySelectorAll("table thead th");
  assert.equal(machineHeaders.length, 6);
  assert.deepEqual(
    machineHeaders.map((th) => th.textContent.replace(/[↑↓⇅]/g, "").trim()),
    ["Select", "Machine", "Address", "Managed by", "Last seen", "Actions"],
  );
  for (const th of machineHeaders) {
    assert.equal(th.attributes.get("scope"), "col");
  }
  const actionsSr = machineHeaders[5].querySelector("span.sr-only");
  assert.ok(actionsSr);
  assert.equal(actionsSr.textContent, "Actions");

  // Machines table (read-only mode: 5 columns without select-col)
  h.run('data.writes = false; render();');
  const readOnlyMachineHeaders = h.element("main").querySelectorAll("table thead th");
  assert.equal(readOnlyMachineHeaders.length, 5);
  assert.deepEqual(
    readOnlyMachineHeaders.map((th) => th.textContent.replace(/[↑↓⇅]/g, "").trim()),
    ["Machine", "Address", "Managed by", "Last seen", "Actions"],
  );
  h.run('data.writes = true;');

  // Users table (workflow mode: 6 columns)
  h.run(`data.workflow = ${JSON.stringify(directoryFixture)}; location.hash = "#users"; render();`);
  const workflowUserHeaders = h.element("main").querySelectorAll("table thead th");
  assert.equal(workflowUserHeaders.length, 6);
  assert.deepEqual(
    workflowUserHeaders.map((th) => th.textContent.replace(/[↑↓⇅]/g, "").trim()),
    ["User", "Role", "Status", "Devices", "Service permissions", "Actions"],
  );
  for (const th of workflowUserHeaders) {
    assert.equal(th.attributes.get("scope"), "col");
  }
  assert.equal(workflowUserHeaders[5].className, "actions-col");

  // Users table (non-workflow mode: 4 columns)
  h.run('data.workflow = null; location.hash = "#users"; render();');
  const basicUserHeaders = h.element("main").querySelectorAll("table thead th");
  assert.equal(basicUserHeaders.length, 4);
  assert.deepEqual(
    basicUserHeaders.map((th) => th.textContent.replace(/[↑↓⇅]/g, "").trim()),
    ["User", "Role", "Devices", "Service permissions"],
  );
  for (const th of basicUserHeaders) {
    assert.equal(th.attributes.get("scope"), "col");
  }

  // DNS table
  h.run(`data.settings.records = [{ name: "app.mesh.example.com", type: "A", value: "100.64.0.10" }]; location.hash = "#dns"; render();`);
  const dnsHeaders = h.element("main").querySelectorAll("table thead th");
  assert.equal(dnsHeaders.length, 3);
  assert.deepEqual(
    dnsHeaders.map((th) => th.textContent),
    ["Name", "Type", "Address"],
  );
  for (const th of dnsHeaders) {
    assert.equal(th.attributes.get("scope"), "col");
  }
});

test("machines() and users() counts expose persistent live status and preserve focus during filtering", async () => {
  const h = await signedIn();
  h.run(`data.nodes = [
    { id: "1", name: "alpha-mac", givenName: "alpha-mac", ipAddresses: ["100.64.0.2"], online: true, user: { id: "1", name: "Alice", email: "alice@example.com" }, tags: [], approvedRoutes: [] },
    { id: "2", name: "beta-linux", givenName: "beta-linux", ipAddresses: ["100.64.0.3"], online: false, user: { id: "2", name: "Bob", email: "bob@example.com" }, tags: [], approvedRoutes: [] },
  ]; data.users = [
    { id: "1", name: "Alice", email: "alice@example.com" },
    { id: "2", name: "Bob", email: "bob@example.com" },
  ]; location.hash = "#machines"; render();`);

  const mCounts = h.element("main").querySelector(".counts");
  assert.equal(mCounts.attributes.get("role"), "status");
  assert.equal(mCounts.attributes.get("aria-live"), "polite");
  assert.equal(mCounts.attributes.get("aria-atomic"), "true");
  const mLive = mCounts.querySelector(".sr-only");
  assert.equal(mLive.textContent, "2 devices, 1 connected");

  const mSearch = h.element("main").querySelector('input[type="search"]');
  mSearch.focus();
  mSearch.value = "alpha";
  await mSearch.dispatch("input");
  assert.equal(h.document.activeElement, mSearch);
  assert.equal(mLive.textContent, "2 devices, 1 connected", "input announcement is debounced");
  await wait(280);
  assert.equal(mLive.textContent, "1 device, 1 connected");
  assert.equal(h.element("main").querySelector(".counts"), mCounts, "counts container remains mounted");

  const mState = h.element("main").querySelectorAll("select").find((s) => s.attributes.get("aria-label") === "Connection status");
  mSearch.value = "";
  await mSearch.dispatch("input");
  mState.focus();
  mState.value = "offline";
  await mState.dispatch("change");
  assert.equal(h.document.activeElement, mState);
  assert.equal(mLive.textContent, "1 device, 1 connected", "dropdown change announces immediately");

  // Users live status
  h.run(`data.workflow = ${JSON.stringify(directoryFixture)}; location.hash = "#users"; render();`);
  const uCounts = h.element("main").querySelector(".counts");
  assert.equal(uCounts.attributes.get("role"), "status");
  assert.equal(uCounts.attributes.get("aria-live"), "polite");
  assert.equal(uCounts.attributes.get("aria-atomic"), "true");
  const uLive = uCounts.querySelector(".sr-only");

  const uSearch = h.element("main").querySelector('input[type="search"]');
  uSearch.focus();
  uSearch.value = "satellite";
  await uSearch.dispatch("input");
  assert.equal(h.document.activeElement, uSearch);
  assert.match(uLive.textContent, /3 users/, "users input announcement is debounced");
  await wait(280);
  assert.equal(uLive.textContent, "1 user · 1 approved");

  const uSelect = h.element("main").querySelectorAll("select").find((s) => s.attributes.get("aria-label") === "Filter by status");
  uSearch.value = "";
  await uSearch.dispatch("input");
  uSelect.focus();
  uSelect.value = "revoked";
  await uSelect.dispatch("change");
  assert.equal(h.document.activeElement, uSelect);
  assert.equal(uLive.textContent, "1 user · 1 revoked");

  // Pending debounce timer cleared on sign-out
  uSearch.value = "elena";
  await uSearch.dispatch("input");
  h.run("clearProtectedState();");
  await wait(280);
  assert.equal(uLive.textContent, "1 user · 1 revoked", "sign-out cancels pending live-status timer");
});

test("approvals() reviewed requests announce filter and toggle changes via mounted sr-only status region", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(directoryFixture)}; location.hash = "#access"; render();`);

  const status = h.element("main").querySelector(".sr-only[role='status']");
  assert.ok(status, "mounted sr-only status region exists");
  assert.equal(status.attributes.get("aria-live"), "polite");
  assert.equal(status.attributes.get("aria-atomic"), "true");
  assert.equal(status.textContent, "", "silent on initial render");

  const showAll = h.element("main").querySelectorAll("button").find((b) => b.textContent.startsWith("Show all"));
  await showAll.dispatch("click");
  assert.equal(status.textContent, "21 reviewed requests shown.");

  const showFewer = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Show fewer");
  await showFewer.dispatch("click");
  assert.equal(status.textContent, "Showing 5 of 21 reviewed requests.");

  const reqSearch = h.element("main").querySelectorAll("input").find((i) => i.attributes.get("aria-label") === "Search reviewed company requests");
  reqSearch.focus();
  reqSearch.value = "elena.vance";
  await reqSearch.dispatch("input");
  assert.equal(h.document.activeElement, reqSearch);
  assert.equal(status.textContent, "Showing 5 of 21 reviewed requests.", "search announcement is debounced");
  await wait(280);
  assert.equal(status.textContent, "1 reviewed request shown.");

  reqSearch.value = "no-such-person";
  await reqSearch.dispatch("input");
  await wait(280);
  assert.equal(status.textContent, "No matching reviewed requests.");
  assert.equal(h.element("main").querySelector(".sr-only[role='status']"), status, "status element remains mounted");
});

test("addDevice() labels platform tablist and announces platform selection via mounted sr-only status", async () => {
  const h = await signedIn();
  h.run(`data.settings.controlURL = "https://control.example.com"; location.hash = "#machines"; render(); addDevice();`);

  const modal = h.element("modal");
  const tablist = modal.querySelector('[role="tablist"]');
  assert.ok(tablist, "addDevice renders a role=tablist platform selector");
  assert.equal(tablist.attributes.get("aria-label"), "Platform selector");

  const status = modal.querySelector(".sr-only[role='status']");
  assert.ok(status, "mounted sr-only status region exists in addDevice dialog");
  assert.equal(status.attributes.get("aria-live"), "polite");
  assert.equal(status.attributes.get("aria-atomic"), "true");
  assert.equal(status.textContent, "", "silent on initial open");

  const windowsBtn = tablist.querySelectorAll('[role="tab"]').find((b) => b.attributes.get("data-platform") === "Windows");
  const linuxBtn = tablist.querySelectorAll('[role="tab"]').find((b) => b.attributes.get("data-platform") === "Linux");
  windowsBtn.focus();
  await windowsBtn.dispatch("click");
  assert.equal(h.document.activeElement, windowsBtn);
  assert.equal(windowsBtn.attributes.get("aria-selected"), "true");
  assert.match(status.textContent, /Windows selected\..*PowerShell/);

  linuxBtn.focus();
  await linuxBtn.dispatch("click");
  assert.equal(h.document.activeElement, linuxBtn);
  assert.equal(linuxBtn.attributes.get("aria-selected"), "true");
  assert.match(status.textContent, /Linux selected\..*terminal/);
});

const routesSnapshot = {
  ...privateSnapshot,
  nodes: [
    {
      id: "2", name: "build-01", givenName: "build-01",
      ipAddresses: ["100.64.0.10"], online: true,
      user: { id: "1", email: "alice@example.com" }, tags: ["tag:build"],
      approvedRoutes: [],
      availableRoutes: ["0.0.0.0/0", "::/0", "10.40.0.0/16"],
    },
    {
      id: "4", name: "exit-london", givenName: "exit-london",
      ipAddresses: ["100.64.0.20"], online: true,
      user: { id: "1", email: "alice@example.com" }, tags: ["tag:exit"],
      approvedRoutes: ["0.0.0.0/0", "::/0", "10.20.0.0/16"],
      availableRoutes: ["0.0.0.0/0", "::/0", "10.20.0.0/16", "10.30.0.0/16"],
    },
    {
      id: "5", name: "alice-macbook", givenName: "alice-macbook",
      ipAddresses: ["100.64.0.2"], online: true,
      user: { id: "1", email: "alice@example.com" }, tags: [],
      approvedRoutes: [],
      availableRoutes: [],
    },
  ],
};

test("Machines displays Pending routes badge and filters devices awaiting route review", async () => {
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(routesSnapshot)}; location.hash = '#machines'; render();`);
  const rows = () => h.element("main").querySelectorAll("tbody tr");
  assert.equal(rows().length, 3);
  const rowByName = (name) => rows().find((r) => r.textContent.includes(name));
  assert.match(rowByName("build-01").textContent, /Pending routes/);
  assert.match(rowByName("exit-london").textContent, /Exit node/);
  assert.match(rowByName("exit-london").textContent, /Pending routes/);
  assert.doesNotMatch(rowByName("alice-macbook").textContent, /Pending routes/);

  const statusSelect = h.element("main").querySelector("select");
  statusSelect.value = "pending-routes";
  await statusSelect.dispatch("change");
  assert.equal(rows().length, 2);
  assert.match(h.element("main").textContent, /build-01/);
  assert.match(h.element("main").textContent, /exit-london/);
  assert.doesNotMatch(h.element("main").textContent, /alice-macbook/);
});

test("device drawer toggles exit node and subnet routes, saves with CSRF, and refreshes state", async () => {
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(routesSnapshot)}; location.hash = '#machines'; render();`);
  const exitRow = h.element("main").querySelectorAll("tbody tr").find((r) => r.textContent.includes("exit-london"));
  const rowAction = exitRow.querySelector(".row-action");
  const editRoutesBtn = rowAction.querySelectorAll(".menu button").find((b) => b.textContent === "Edit route settings…");
  assert.ok(editRoutesBtn, "Edit route settings menu item is shown when writes are enabled");

  await editRoutesBtn.dispatch("click");
  assert.equal(h.element("drawer").open, true);
  assert.match(h.element("drawer").textContent, /Route settings/);
  assert.match(h.element("drawer").textContent, /Use as exit node/);
  assert.match(h.element("drawer").textContent, /10\.20\.0\.0\/16/);
  assert.match(h.element("drawer").textContent, /Approved/);
  assert.match(h.element("drawer").textContent, /10\.30\.0\.0\/16/);
  assert.match(h.element("drawer").textContent, /Awaiting approval/);

  // Toggling exit node off clears both 0.0.0.0/0 and ::/0 without changing subnet checkboxes.
  const exitSwitch = h.element("drawer").querySelector('[role="switch"]');
  assert.equal(exitSwitch.attributes.get("aria-checked"), "true");
  await exitSwitch.dispatch("click");
  assert.equal(exitSwitch.attributes.get("aria-checked"), "false");

  const checkboxes = h.element("drawer").querySelectorAll('input[type="checkbox"]');
  assert.equal(checkboxes.length, 2);
  assert.equal(checkboxes[0].checked, true);
  assert.equal(checkboxes[1].checked, false);
  checkboxes[1].checked = true;
  await checkboxes[1].dispatch("change");

  const save = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Save route settings");
  const pending = save.dispatch("click");
  const req = h.take("/api/machines/4/routes");
  assert.equal(req.options.headers["X-CSRF-Token"], "original-csrf");
  assert.deepEqual(JSON.parse(req.options.body), { routes: ["10.20.0.0/16", "10.30.0.0/16"] });
  req.reply({ ok: true });
  await settle();

  const updatedSnapshot = JSON.parse(JSON.stringify(routesSnapshot));
  updatedSnapshot.nodes[1].approvedRoutes = ["10.20.0.0/16", "10.30.0.0/16"];
  h.take("/api/snapshot").reply(updatedSnapshot);
  await pending;

  assert.equal(h.element("toast").textContent, "Route settings updated");
  assert.equal(h.element("drawer").open, true);
  assert.equal(h.element("drawer").querySelector('[role="switch"]').attributes.get("aria-checked"), "false");
  assert.doesNotMatch(h.element("drawer").textContent, /Awaiting approval/);

  // Closing the drawer restores focus to a connected control for exit-london in the refreshed table.
  h.element("drawer").close();
  assert.equal(h.document.activeElement.isConnected, true);
});

test("route save failure shows inline alert and preserves draft selections", async () => {
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(routesSnapshot)}; location.hash = '#machines'; render(); showDevice(data.nodes[0]);`);
  const exitSwitch = h.element("drawer").querySelector('[role="switch"]');
  assert.equal(exitSwitch.attributes.get("aria-checked"), "false");
  await exitSwitch.dispatch("click");
  assert.equal(exitSwitch.attributes.get("aria-checked"), "true");

  const save = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Save route settings");
  const pending = save.dispatch("click");
  const req = h.take("/api/machines/2/routes");
  assert.deepEqual(JSON.parse(req.options.body), { routes: ["0.0.0.0/0", "::/0"] });
  req.reply({ error: "Headscale rejected the request (500)" }, 502);
  await pending;

  assert.equal(h.element("drawer").open, true);
  assert.match(h.element("drawer").querySelector('[role="alert"]').textContent, /Headscale rejected/);
  assert.equal(exitSwitch.attributes.get("aria-checked"), "true");
  assert.equal(save.disabled, false);
});

test("read-only mode hides Edit route settings and disables route controls; workflow mode shows Access controls note", async () => {
  const h = await signedIn();
  const readOnly = { ...JSON.parse(JSON.stringify(routesSnapshot)), writes: false, workflow: workflowFixture };
  h.run(`data = ${JSON.stringify(readOnly)}; location.hash = '#machines'; render();`);
  const menuLabels = h.element("main").querySelectorAll(".menu button").map((b) => b.textContent);
  assert.equal(menuLabels.includes("Edit route settings…"), false);

  h.run("showDevice(data.nodes[1]);");
  assert.equal(h.element("drawer").querySelector('[role="switch"]').disabled, true);
  for (const cb of h.element("drawer").querySelectorAll('input[type="checkbox"]')) {
    assert.equal(cb.disabled, true);
  }
  const saveBtn = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Save route settings");
  assert.equal(saveBtn, undefined);
  assert.match(h.element("drawer").textContent, /governed by Access controls/);
});

test("workflow mode requires workflow.writes to edit route settings even when device writes are enabled", async () => {
  const h = await signedIn();
  const workflowReadOnly = {
    ...JSON.parse(JSON.stringify(routesSnapshot)),
    writes: true,
    workflow: { ...workflowFixture, writes: false },
  };
  h.run(`data = ${JSON.stringify(workflowReadOnly)}; location.hash = '#machines'; render();`);
  const menuLabels = h.element("main").querySelectorAll(".menu button").map((b) => b.textContent);
  assert.equal(menuLabels.includes("Edit route settings…"), false);
  assert.equal(menuLabels.includes("Rename…"), true);

  h.run("showDevice(data.nodes[1]);");
  assert.equal(h.element("drawer").querySelector('[role="switch"]').disabled, true);
  assert.equal(
    h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Save route settings"),
    undefined,
  );

  const workflowWritable = {
    ...JSON.parse(JSON.stringify(routesSnapshot)),
    writes: true,
    workflow: { ...workflowFixture, writes: true },
  };
  h.run(`data = ${JSON.stringify(workflowWritable)}; location.hash = '#machines'; render();`);
  const writableLabels = h.element("main").querySelectorAll(".menu button").map((b) => b.textContent);
  assert.equal(writableLabels.includes("Edit route settings…"), true);
  h.run("showDevice(data.nodes[1]);");
  assert.equal(h.element("drawer").querySelector('[role="switch"]').disabled, false);
  assert.ok(
    h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Save route settings"),
  );
});

test("30s background polling refreshes data and 15s timer updates freshness label without re-rendering main", async () => {
  const h = await signedIn({ fakeTimers: true });
  assert.equal(h.element("freshness-label").textContent, "Updated just now");

  // Track main child node identity across 15s freshness label ticks.
  const initialMainChild = h.element("main").children[0];
  await h.advanceTimers(15000);
  assert.equal(h.requests.length, 0, "no snapshot fetch before 30s");
  assert.equal(h.element("main").children[0], initialMainChild, "freshness tick does not re-render main");
  assert.equal(h.element("freshness-label").textContent, "Updated just now");

  // At 30s, a background poll fires.
  await h.advanceTimers(15000);
  const poll = h.take("/api/snapshot");
  assert.equal(h.element("global-refresh").disabled, true, "global-refresh disabled while poll is in flight");
  const updated = JSON.parse(JSON.stringify(privateSnapshot));
  updated.nodes.push({
    id: "2", name: "new-device", givenName: "new-device",
    ipAddresses: ["100.64.0.3"], online: true,
    user: { id: "1", email: "alice@example.com" }, tags: [], approvedRoutes: [],
  });
  h.run("location.hash = '#machines'; render();");
  poll.reply(updated);
  await settle();
  assert.equal(h.element("global-refresh").disabled, false);
  assert.match(h.element("main").textContent, /new-device/);
  assert.equal(h.element("freshness-label").textContent, "Updated just now");

  // When a poll is deferred (e.g. modal open), the 15s freshness timer still advances to 1m ago without re-rendering main.
  const machinesChild = h.element("main").children[0];
  h.run("showDialog('Hold poll', el('p', {}, 'editing'))");
  await h.advanceTimers(60000);
  assert.equal(h.requests.length, 0, "poll is deferred while modal is open");
  assert.equal(h.element("main").children[0], machinesChild, "main is not re-rendered while modal is open");
  assert.equal(h.element("freshness-label").textContent, "Updated 1m ago");
});

test("visibilitychange pauses polling when hidden and refreshes on return after 30s", async () => {
  const h = await signedIn({ fakeTimers: true });

  // Hide the tab: timers are cleared and no polls run even after 2 minutes.
  h.document.hidden = true;
  h.document.visibilityState = "hidden";
  await h.document.dispatch("visibilitychange");
  assert.equal(h.pendingTimers(), 0, "all polling and freshness timers cleared when hidden");
  await h.advanceTimers(120000);
  assert.equal(h.requests.length, 0, "no background polls while tab is hidden");

  // Return to tab after >= 30s: triggers an immediate background refresh.
  h.document.hidden = false;
  h.document.visibilityState = "visible";
  await h.document.dispatch("visibilitychange");
  const poll = h.take("/api/snapshot");
  poll.reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();
  h.take("/api/preauth-keys").reply({ preAuthKeys: [] });
  await settle();
  assert.equal(h.element("freshness-label").textContent, "Updated just now");

  // Hide briefly (10s) and return: should not immediately fetch, but should fetch after remaining 20s.
  h.document.hidden = true;
  h.document.visibilityState = "hidden";
  await h.document.dispatch("visibilitychange");
  await h.advanceTimers(10000);
  h.document.hidden = false;
  h.document.visibilityState = "visible";
  await h.document.dispatch("visibilitychange");
  assert.equal(h.requests.length, 0, "returning before 30s does not immediately refetch");
  await h.advanceTimers(19999);
  assert.equal(h.requests.length, 0);
  await h.advanceTimers(1);
  const delayedPoll = h.take("/api/snapshot");
  delayedPoll.reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();
});

test("background polling defers during open dialogs, row menus, and form input focus, then resumes on close or blur", async () => {
  const h = await signedIn({ fakeTimers: true });
  h.run("location.hash = '#machines'; render();");

  // 1. Open drawer defers poll; closing drawer resumes immediately.
  h.run("showDevice(data.nodes[0]);");
  await h.advanceTimers(30000);
  assert.equal(h.requests.length, 0, "poll deferred while drawer is open");
  h.element("drawer").close();
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();

  // 2. Open modal defers poll; closing modal resumes immediately.
  h.run("showDialog('Edit device', el('p', {}, 'form'));");
  await h.advanceTimers(30000);
  assert.equal(h.requests.length, 0, "poll deferred while modal is open");
  h.element("modal").close();
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();

  // 3. Open .row-action menu defers poll; closing via Escape resumes immediately.
  const rowAction = h.element("main").querySelector(".row-action");
  rowAction.open = true;
  await h.advanceTimers(30000);
  assert.equal(h.requests.length, 0, "poll deferred while row-action menu is open");
  await h.document.dispatch("keydown", { key: "Escape" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();

  // 4. Focused input/select defers poll; blur resumes immediately.
  const search = h.element("main").querySelector('input[type="search"]');
  search.focus();
  await h.advanceTimers(30000);
  assert.equal(h.requests.length, 0, "poll deferred while input has focus");
  h.document.activeElement = h.document.body;
  await h.document.dispatch("blur");
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();

  // 5. In-flight background poll arriving while user opens modal does not clobber view.
  await h.advanceTimers(30000);
  const inFlight = h.take("/api/snapshot");
  h.run("showDialog('Opened mid-fetch', el('p', {}, 'keep me open'));");
  const mutated = JSON.parse(JSON.stringify(privateSnapshot));
  mutated.nodes[0].givenName = "mid-fetch-device";
  inFlight.reply(mutated);
  await settle();
  assert.equal(h.element("modal").open, true);
  assert.doesNotMatch(h.element("main").textContent, /mid-fetch-device/);
  h.element("modal").close();
  await settle();
  h.take("/api/snapshot").reply(mutated);
  await settle();
  assert.match(h.element("main").textContent, /mid-fetch-device/);
});

test("background poll errors keep current view intact and recover on the next poll", async () => {
  const h = await signedIn({ fakeTimers: true });
  h.run("location.hash = '#machines'; render();");
  assert.match(h.element("main").textContent, /private-device/);

  await h.advanceTimers(30000);
  h.take("/api/snapshot").reply({ error: "Upstream timeout" }, 502);
  await settle();

  // View is preserved instead of replaced by an error screen.
  assert.match(h.element("main").textContent, /private-device/);
  assert.equal(h.element("main").querySelector(".error"), null);
  assert.equal(h.element("freshness-label").textContent, "Refresh failed");
  assert.match(h.element("toast").textContent, /Could not refresh data/);

  // Next scheduled poll recovers cleanly.
  await h.advanceTimers(30000);
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();
  assert.equal(h.element("freshness-label").textContent, "Updated just now");
});

test("global refresh button works across tabs, drops stale overlapping responses, and removes duplicate toolbar refresh buttons", async () => {
  const h = await signedIn({ fakeTimers: true });

  // Duplicate toolbar refresh buttons are removed from Machines and Users.
  for (const page of ["machines", "users"]) {
    h.run(`location.hash = '#${page}'; render();`);
    const toolbarRefresh = h.element("main").querySelectorAll("button").filter((b) => b.textContent.includes("Refresh"));
    assert.equal(toolbarRefresh.length, 0, `no duplicate toolbar Refresh button on #${page}`);
  }

  // Trigger a background poll, then overlap with a manual #global-refresh click.
  h.run("location.hash = '#machines'; render();");
  await h.advanceTimers(30000);
  const olderPoll = h.take("/api/snapshot");
  assert.equal(h.element("global-refresh").disabled, true);

  // Even if a manual refresh overlaps with an older background poll, refreshID drops the older response.
  const manualPromise = h.run("refresh()");
  const newerManual = h.take("/api/snapshot");
  const newerSnap = JSON.parse(JSON.stringify(privateSnapshot));
  newerSnap.nodes[0].givenName = "newer-manual-device";
  const olderSnap = JSON.parse(JSON.stringify(privateSnapshot));
  olderSnap.nodes[0].givenName = "older-poll-device";

  newerManual.reply(newerSnap);
  await manualPromise;
  assert.match(h.element("main").textContent, /newer-manual-device/);

  olderPoll.reply(olderSnap);
  await settle();
  assert.match(h.element("main").textContent, /newer-manual-device/);
  assert.doesNotMatch(h.element("main").textContent, /older-poll-device/);
  assert.equal(h.element("global-refresh").disabled, false);

  // Clicking #global-refresh triggers a foreground refresh and disables the button while in flight.
  h.element("global-refresh").dispatch("click");
  assert.equal(h.element("global-refresh").disabled, true);
  const manualReq = h.take("/api/snapshot");
  manualReq.reply(newerSnap);
  await settle();
  assert.equal(h.element("global-refresh").disabled, false);
});

test("sign-out and HTTP 401 stop polling and freshness timers immediately", async () => {
  // 1. Sign-out stops both timers.
  const h1 = await signedIn({ fakeTimers: true });
  assert.ok(h1.pendingTimers() >= 2, "poll and freshness timers are scheduled after sign-in");
  const logout = h1.element("signout").dispatch("click");
  assertSignedOut(h1);
  assert.equal(h1.pendingTimers(), 0, "sign-out clears poll and freshness timers");
  h1.take("/api/logout").reply({ ok: true });
  await logout;
  await h1.advanceTimers(120000);
  assert.equal(h1.requests.length, 0, "no polls fire after sign-out");

  // 2. HTTP 401 during background poll aborts pending requests and stops both timers.
  const h2 = await signedIn({ fakeTimers: true });
  await h2.advanceTimers(30000);
  h2.take("/api/snapshot").reply({ error: "Session expired" }, 401);
  await settle();
  assertSignedOut(h2);
  assert.equal(h2.pendingTimers(), 0, "401 clears poll and freshness timers");
  await h2.advanceTimers(120000);
  assert.equal(h2.requests.length, 0, "no polls fire after 401");
});

const machinesFilterFixture = {
  nodes: [
    {
      id: "10",
      name: "macbook-pro-alice",
      givenName: "macbook-pro-alice",
      ipAddresses: ["100.64.0.12"],
      online: true,
      lastSeen: "2026-04-02T10:00:00Z",
      expiry: "0001-01-01T00:00:00Z",
      user: { id: "u-alice", name: "alice", displayName: "Alice Chen", email: "alice@example.com" },
      tags: ["tag:eng"],
      approvedRoutes: [],
      os: "macOS",
      osVersion: "15.2",
      model: "MacBook Pro",
      version: "1.78.1",
    },
    {
      id: "2",
      name: "linux-gw-2",
      givenName: "linux-gw-2",
      ipAddresses: ["100.64.0.2", "fd7a:115c:a1e0::2"],
      online: false,
      lastSeen: "2026-04-02T09:00:00Z",
      expiry: "2027-01-01T00:00:00Z",
      user: { id: "u-devon", name: "devon", displayName: "Devon Patel", email: "devon@example.com" },
      tags: ["tag:lab"],
      approvedRoutes: ["10.20.0.0/16"],
      os: "Linux",
      osVersion: "6.8",
      model: "Dell OptiPlex",
      version: "1.76.6",
    },
    {
      id: "3",
      name: "win-exit-devon",
      givenName: "win-exit-devon",
      ipAddresses: ["100.64.0.100"],
      online: false,
      lastSeen: "2026-04-01T12:00:00Z",
      expiry: "2027-01-01T00:00:00Z",
      user: { id: "u-devon", name: "devon", displayName: "Devon Patel", email: "devon@example.com" },
      tags: [],
      approvedRoutes: ["0.0.0.0/0"],
      os: "Windows",
      osVersion: "11",
      model: "ThinkPad",
      version: "1.78.0",
    },
    {
      id: "4",
      name: "no-meta-device",
      givenName: "no-meta-device",
      ipAddresses: [],
      online: false,
      lastSeen: "0001-01-01T00:00:00Z",
      expiry: "0001-01-01T00:00:00Z",
      user: { id: "u-zoe", name: "zoe", displayName: "Zoe Kim", email: "zoe@example.com" },
      tags: [],
      approvedRoutes: [],
      os: "",
      version: "",
    },
  ],
  users: [
    { id: "u-alice", name: "alice", displayName: "Alice Chen", email: "alice@example.com" },
    { id: "u-devon", name: "devon", displayName: "Devon Patel", email: "devon@example.com" },
    { id: "u-zoe", name: "zoe", displayName: "Zoe Kim", email: "zoe@example.com" },
  ],
  workflow: {
    ...workflowFixture,
    devices: [
      { id: "10", name: "macbook-pro-alice", email: "alice@example.com", eligible: true, approved: false, reason: "Awaiting review" },
      { id: "2", name: "linux-gw-2", email: "devon@example.com", eligible: true, approved: true, reason: "" },
      { id: "3", name: "win-exit-devon", email: "devon@example.com", eligible: false, approved: false, reason: "Untrusted domain" },
      { id: "4", name: "no-meta-device", email: "zoe@example.com", eligible: false, approved: false, reason: "Missing identity" },
    ],
  },
};

test("Machine inventory labels, filters and search stay independent of policy tags", async () => {
  const h = await signedIn();
  h.run(`Object.assign(data, ${JSON.stringify(machinesFilterFixture)});
    Object.assign(data.nodes[0], {assetType:"personal-device", assetRole:"laptop", location:"mobile"});
    Object.assign(data.nodes[1], {assetType:"server", assetRole:"database-server", location:"google-cloud", country:"united-arab-emirates"});
    location.hash = "#machines"; render();`);
  const rows = () => h.element("main").querySelectorAll("tbody tr .device-link").map(b => b.textContent);
  const select = (name) => h.element("main").querySelectorAll("select").find(s => s.attributes.get("aria-label") === name);
  const choose = async (name, value) => {
    const control = select(name);
    control.value = value;
    await control.dispatch("change");
  };
  const search = h.element("main").querySelector('input[type="search"]');
  const find = async (q) => {
    search.value = q;
    await search.dispatch("input");
    return rows();
  };
  const table = h.element("main").querySelector("tbody");
  assert.match(table.textContent, /ServerDatabase ServerGoogle CloudUnited Arab Emirates/);
  assert.match(table.textContent, /Personal deviceLaptopMobileCountry unknown/);
  assert.deepEqual(await find('hosting:"Google Cloud" role:database-server country:united-arab-emirates type:server'), ["linux-gw-2"]);
  assert.deepEqual(await find("google-cloud"), ["linux-gw-2"]);
  assert.deepEqual(await find("tag:google-cloud"), []);
  assert.deepEqual(await find("tag:eng type:personal-device"), ["macbook-pro-alice"]);
  await find("");
  h.run('selectedDevices.add("10");');
  await choose("Hosting", "google-cloud");
  assert.equal(h.run("selectedDevices.size"), 0);
  assert.deepEqual(rows(), ["linux-gw-2"]);
  await choose("Country", "unknown");
  assert.deepEqual(rows(), []);
  await h.element("main").querySelector(".empty-reset").dispatch("click");
  assert.equal(select("Hosting").value, "");
  assert.equal(rows().length, 4);
  await choose("Country", "unknown");
  await choose("Role", "laptop");
  assert.deepEqual(rows(), ["macbook-pro-alice"]);
  h.run("render(); showDevice(data.nodes[0]);");
  assert.equal(select("Country").value, "unknown");
  assert.match(h.element("drawer").textContent, /CountryUnknown/);
  await h.run("showLogin()");
  assert.equal(h.run("Object.keys(assetFilters).length"), 0);
});

test("Machines parses structured qualifiers, quoted values, multi-token AND search, and unknown prefixes", async () => {
  const h = await signedIn();
  h.run(`Object.assign(data, ${JSON.stringify(machinesFilterFixture)}); location.hash = "#machines"; render();`);
  const rowNames = () =>
    h.element("main").querySelectorAll("tbody tr .device-link").map((b) => b.textContent);
  const search = h.element("main").querySelector('input[type="search"]');

  // Structured qualifiers combined with AND
  search.value = 'os:macos approval:pending tag:eng owner:"Alice Chen" version:1.78';
  await search.dispatch("input");
  assert.deepEqual(rowNames(), ["macbook-pro-alice"]);

  // property: qualifiers
  search.value = "property:exit-node";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), ["win-exit-devon"]);

  search.value = "property:subnet-router approval:approved";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), ["linux-gw-2"]);

  search.value = "property:no-expiry status:connected";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), ["macbook-pro-alice"]);

  // Multi-token free-text AND search
  search.value = "devon 1.78";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), ["win-exit-devon"]);

  // Unknown key:value prefix (including IPv6) is treated as plain text search
  search.value = "fd7a:115c:a1e0::2";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), ["linux-gw-2"]);

  search.value = "unknown:prefix";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), []);
});

test("Machines renders OS and approval dropdowns, approval badges, and hides approval UI without workflow", async () => {
  const h = await signedIn();
  h.run(`Object.assign(data, ${JSON.stringify(machinesFilterFixture)}); location.hash = "#machines"; render();`);
  const rowNames = () =>
    h.element("main").querySelectorAll("tbody tr .device-link").map((b) => b.textContent);

  // Badges show Approved, Pending approval, and Ineligible
  const tableText = h.element("main").querySelector("tbody").textContent;
  assert.match(tableText, /Approved/);
  assert.match(tableText, /Pending approval/);
  assert.match(tableText, /Ineligible/);

  // Device detail drawer includes approval badge and approval reason
  h.run("showDevice(data.nodes[0]);");
  assert.match(h.element("drawer").textContent, /Pending approval/);
  assert.match(h.element("drawer").textContent, /Awaiting review/);
  h.element("drawer").close();

  // OS dropdown filters devices
  const selectByLabel = (label) =>
    h.element("main").querySelectorAll("select").find((s) => s.attributes.get("aria-label") === label);
  const osSelect = selectByLabel("Operating system");
  assert.ok(osSelect, "OS dropdown is rendered");
  osSelect.value = "Linux";
  await osSelect.dispatch("change");
  assert.deepEqual(rowNames(), ["linux-gw-2"]);

  // Approval dropdown combines with OS filter via AND
  const approvalSelect = selectByLabel("Approval status");
  assert.ok(approvalSelect, "Approval dropdown is rendered when workflow is present");
  approvalSelect.value = "pending";
  await approvalSelect.dispatch("change");
  assert.deepEqual(rowNames(), []);

  osSelect.value = "all";
  await osSelect.dispatch("change");
  assert.deepEqual(rowNames(), ["macbook-pro-alice"]);

  // Without data.workflow, approval dropdown and badges are hidden and approval: does not match
  h.run('data.workflow = null; osFilter = "all"; approvalFilter = "all"; query = ""; render();');
  assert.equal(selectByLabel("Approval status"), undefined);
  assert.doesNotMatch(h.element("main").querySelector("tbody").textContent, /Pending approval|Ineligible|Approved/);
  const search = h.element("main").querySelector('input[type="search"]');
  search.value = "approval:approved";
  await search.dispatch("input");
  assert.deepEqual(rowNames(), []);
});

test("Machines sorts by Machine, numeric Address, Managed by, and Last seen with missing values at bottom", async () => {
  const h = await signedIn();
  h.run(`Object.assign(data, ${JSON.stringify(machinesFilterFixture)}); location.hash = "#machines"; render();`);
  const rowNames = () =>
    h.element("main").querySelectorAll("tbody tr .device-link").map((b) => b.textContent);
  const sortBtn = (key) => h.element("main").querySelector(`button[data-sort="${key}"]`);
  const thSort = (key) => sortBtn(key).parent.attributes.get("aria-sort");

  // Default sort: Machine ascending
  assert.equal(thSort("name"), "ascending");
  assert.deepEqual(rowNames(), ["linux-gw-2", "macbook-pro-alice", "no-meta-device", "win-exit-devon"]);

  // Toggle Machine descending
  await sortBtn("name").dispatch("click");
  assert.equal(thSort("name"), "descending");
  assert.deepEqual(rowNames(), ["win-exit-devon", "no-meta-device", "macbook-pro-alice", "linux-gw-2"]);

  // Sort Address ascending: numeric IPv4 (100.64.0.2 < 100.64.0.12 < 100.64.0.100), missing IP at bottom
  await sortBtn("address").dispatch("click");
  assert.equal(thSort("address"), "ascending");
  assert.equal(thSort("name"), "none");
  assert.deepEqual(rowNames(), ["linux-gw-2", "macbook-pro-alice", "win-exit-devon", "no-meta-device"]);

  // Sort Address descending: missing IP STILL at bottom
  await sortBtn("address").dispatch("click");
  assert.equal(thSort("address"), "descending");
  assert.deepEqual(rowNames(), ["win-exit-devon", "macbook-pro-alice", "linux-gw-2", "no-meta-device"]);

  // Sort Last seen ascending: oldest timestamp -> newer -> connected, missing timestamp at bottom
  await sortBtn("lastSeen").dispatch("click");
  assert.equal(thSort("lastSeen"), "ascending");
  assert.deepEqual(rowNames(), ["win-exit-devon", "linux-gw-2", "macbook-pro-alice", "no-meta-device"]);

  // Sort Last seen descending: connected first -> newer -> oldest, missing timestamp STILL at bottom
  await sortBtn("lastSeen").dispatch("click");
  assert.equal(thSort("lastSeen"), "descending");
  assert.deepEqual(rowNames(), ["macbook-pro-alice", "linux-gw-2", "win-exit-devon", "no-meta-device"]);

  // Sort Managed by ascending
  await sortBtn("owner").dispatch("click");
  assert.equal(thSort("owner"), "ascending");
  assert.deepEqual(rowNames(), ["win-exit-devon", "linux-gw-2", "macbook-pro-alice", "no-meta-device"]);
});

test("Machines reset buttons clear active filters and sign-out resets filter and sort state", async () => {
  const h = await signedIn();
  h.run(`Object.assign(data, ${JSON.stringify(machinesFilterFixture)}); location.hash = "#machines"; render();`);
  const toolbarClear = h.element("main").querySelector(".clear-filters");
  assert.equal(toolbarClear.hidden, true, "Clear filters button is hidden when no filters are active");

  const search = h.element("main").querySelector('input[type="search"]');
  const osSelect = h.element("main").querySelectorAll("select").find((s) => s.attributes.get("aria-label") === "Operating system");
  search.value = "nonexistent-device";
  await search.dispatch("input");
  assert.equal(toolbarClear.hidden, false);

  // Empty state exposes a Clear filters button that restores all devices
  const emptyClear = h.element("main").querySelector(".empty-reset");
  assert.ok(emptyClear, "Empty state renders Clear filters button");
  await emptyClear.dispatch("click");
  assert.equal(search.value, "");
  assert.equal(toolbarClear.hidden, true);
  assert.equal(h.element("main").querySelectorAll("tbody tr").length, 4);

  // Toolbar Clear filters resets dropdowns too
  osSelect.value = "macOS";
  await osSelect.dispatch("change");
  assert.equal(toolbarClear.hidden, false);
  assert.equal(h.element("main").querySelectorAll("tbody tr").length, 1);
  await toolbarClear.dispatch("click");
  assert.equal(osSelect.value, "all");
  assert.equal(toolbarClear.hidden, true);
  assert.equal(h.element("main").querySelectorAll("tbody tr").length, 4);

  // Sign-out clears osFilter, approvalFilter, sortBy, and sortDir
  h.run('osFilter = "macOS"; approvalFilter = "pending"; sortBy = "lastSeen"; sortDir = "desc";');
  await h.run("showLogin()");
  assertSignedOut(h);
  assert.equal(h.run("osFilter"), "all");
  assert.equal(h.run("approvalFilter"), "all");
  assert.equal(h.run("sortBy"), "name");
  assert.equal(h.run("sortDir"), "asc");
});

test("global refresh in Devices and Users and Save bridge rules keep focus on the activated button", async () => {
  const h = await signedIn();

  // Devices Refresh via global header button (including simulating real-browser blur when disabled)
  h.run('location.hash = "#machines"; render();');
  const globalRefresh = h.element("global-refresh");
  assert.ok(globalRefresh, "Global refresh button exists");
  globalRefresh.focus();
  const devicesPending = globalRefresh.dispatch("click");
  h.document.activeElement = h.document.body;
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await devicesPending;
  assert.equal(h.document.activeElement.isConnected, true);
  assert.equal(h.document.activeElement, globalRefresh);

  // Users Refresh via global header button
  h.run(`data.workflow = ${JSON.stringify(directoryFixture)}; location.hash = "#users"; render();`);
  globalRefresh.focus();
  const usersPending = globalRefresh.dispatch("click");
  h.document.activeElement = h.document.body;
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), workflow: directoryFixture });
  await usersPending;
  assert.equal(h.document.activeElement.isConnected, true);
  assert.equal(h.document.activeElement, globalRefresh);

  // Migration bridge Save bridge rules (including simulating real-browser blur when save.disabled becomes true)
  h.run(`data.bridge = ${JSON.stringify(bridgeFixture)}; location.hash = "#bridge"; render();`);
  const saveBridge = h.element("main").querySelector('[data-focus-key="bridge-save:migration"]');
  assert.ok(saveBridge, "Bridge save button has data-focus-key");
  saveBridge.focus();
  const bridgePending = saveBridge.dispatch("click");
  // Simulate real browser behavior where setting save.disabled = true drops activeElement to body.
  h.document.activeElement = h.document.body;
  h.take("/api/bridge-config").reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), bridge: { ...bridgeFixture, revision: 8 } });
  await bridgePending;
  assert.equal(h.document.activeElement.isConnected, true);
  assert.notEqual(h.document.activeElement, saveBridge, "DOM was replaced");
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "bridge-save:migration");
});

test("reviewed company requests Show all / Show fewer toggle preserves focus without stealing search focus", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(directoryFixture)}; location.hash = "#access"; render();`);
  const showAll = h.element("main").querySelector('[data-focus-key="reviewed-requests-toggle"]');
  assert.ok(showAll, "Reviewed requests toggle has data-focus-key");
  assert.match(showAll.textContent, /^Show all/);
  showAll.focus();
  await showAll.dispatch("click");
  assert.equal(h.document.activeElement.isConnected, true);
  assert.equal(h.document.activeElement, showAll, "Cached toggle button retains focus after replaceChildren");
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "reviewed-requests-toggle");
  assert.equal(h.document.activeElement.textContent, "Show fewer");

  const showFewer = h.document.activeElement;
  await showFewer.dispatch("click");
  assert.equal(h.document.activeElement.isConnected, true);
  assert.equal(h.document.activeElement, showFewer, "Cached toggle button retains focus after replaceChildren");
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "reviewed-requests-toggle");
  assert.match(h.document.activeElement.textContent, /^Show all/);

  // Typing in the sibling search input keeps focus on the input while reviewedList updates.
  const search = h.element("main").querySelectorAll("input").find(i => i.attributes.get("aria-label") === "Search reviewed company requests");
  search.focus();
  search.value = "elena.vance";
  await search.dispatch("input");
  assert.equal(h.document.activeElement, search);
});

test("manageService step transition moves focus inside modal and restores focus to refreshed Manage access button", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(permissionsFixture)}; location.hash = "#services"; render();`);
  const manageBtn = h.element("main").querySelector('[data-focus-key="service-manage:3:tcp:8443"]');
  assert.ok(manageBtn, "Manage access button has data-focus-key");
  manageBtn.focus();
  await manageBtn.dispatch("click");
  assert.equal(h.element("modal").open, true);
  assert.equal(h.element("modal").contains(h.document.activeElement), true, "Step 1 focuses control inside modal");

  // Toggle Bob so there is a change to review, then advance to step 2.
  const bobBox = h.element("modal").querySelectorAll("input").find(i => i.attributes.get("aria-label") === "Access for bob@example.com");
  bobBox.checked = true;
  await bobBox.dispatch("change");
  const reviewBtn = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Review changes");
  reviewBtn.focus();
  const step2 = reviewBtn.dispatch("click");
  h.take("/api/workflow/service-propose").reply({ proposal_id: "prop-svc-1" });
  await settle();
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), workflow: permissionsFixture });
  await step2;

  assert.equal(h.element("modal").open, true);
  assert.equal(manageBtn.isConnected, false, "Original trigger was detached by background refresh");
  assert.equal(h.element("modal").contains(h.document.activeElement), true, "Step 2 moves focus inside modal instead of document.body");
  assert.equal(h.document.activeElement.isConnected, true);

  // Closing the modal directly restores focus to the live Manage access button.
  h.element("modal").close();
  assert.equal(h.document.activeElement.isConnected, true);
  assert.notEqual(h.document.activeElement, manageBtn);
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "service-manage:3:tcp:8443");

  // Re-open, advance to step 2, and apply the proposal via workflowAction.
  const refreshedManageBtn = h.document.activeElement;
  await refreshedManageBtn.dispatch("click");
  const bobBox2 = h.element("modal").querySelectorAll("input").find(i => i.attributes.get("aria-label") === "Access for bob@example.com");
  bobBox2.checked = true;
  await bobBox2.dispatch("change");
  const reviewBtn2 = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Review changes");
  reviewBtn2.focus();
  const step2Again = reviewBtn2.dispatch("click");
  h.take("/api/workflow/service-propose").reply({ proposal_id: "prop-svc-2" });
  await settle();
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), workflow: permissionsFixture });
  await step2Again;

  const applyBtn = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Apply access");
  applyBtn.focus();
  const applyPending = applyBtn.dispatch("click");
  h.take("/api/workflow/approve").reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), workflow: permissionsFixture });
  await applyPending;

  assert.equal(h.element("modal").open, false);
  assert.equal(h.document.activeElement.isConnected, true);
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "service-manage:3:tcp:8443");
});

test("device rename, device removal, company request review, and workflow action restore live trigger or fall back to #main", async () => {
  const h = await signedIn();
  h.run('location.hash = "#machines"; render();');

  // 1. Device rename restores focus to the refreshed row-action summary.
  const summary1 = h.element("main").querySelector('[data-focus-key="device-actions:1"]');
  const renameBtn = summary1.parent.querySelectorAll(".menu button").find(b => b.textContent === "Rename…");
  renameBtn.focus();
  await renameBtn.dispatch("click");
  h.element("modal").querySelector("#device-change").value = "renamed-device";
  const saveName = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Save name");
  const renamePending = saveName.dispatch("click");
  h.take("/api/machines/1/rename").reply({ ok: true });
  await settle();
  const renamedSnapshot = JSON.parse(JSON.stringify(privateSnapshot));
  renamedSnapshot.nodes[0].givenName = "renamed-device";
  h.take("/api/snapshot").reply(renamedSnapshot);
  await renamePending;
  assert.equal(h.document.activeElement.isConnected, true);
  assert.notEqual(h.document.activeElement, summary1);
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "device-actions:1");

  // 2. Device removal falls back cleanly to #main when the device row is removed.
  const summary2 = h.document.activeElement;
  const removeBtn = summary2.parent.querySelectorAll(".menu button").find(b => b.textContent === "Remove…");
  removeBtn.focus();
  await removeBtn.dispatch("click");
  h.element("modal").querySelector("#device-change").value = "renamed-device";
  const confirmRemove = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Remove device");
  const removePending = confirmRemove.dispatch("click");
  h.take("/api/machines/1/delete").reply({ ok: true });
  await settle();
  const emptySnapshot = JSON.parse(JSON.stringify(privateSnapshot));
  emptySnapshot.nodes = [];
  h.take("/api/snapshot").reply(emptySnapshot);
  await removePending;
  assert.equal(h.document.activeElement, h.element("main"));

  // 3. Company request review removes the pending request trigger and falls back to #main.
  const pendingWorkflow = {
    ...workflowFixture,
    requests: [{ id: "req-1", email: "bob@example.com", reason: "Need access", status: "pending", created_at: "2026-01-01T12:00:00Z" }],
    proposals: [{ id: "prop-1", actor: "admin@example.com", revision: 1, status: "pending", comment: "Grant web", created_at: "2026-01-01T12:00:00Z", plan: workflowFixture.plan }],
  };
  h.run(`data.workflow = ${JSON.stringify(pendingWorkflow)}; location.hash = "#access"; render();`);
  const reviewReqBtn = h.element("main").querySelector('[data-focus-key="company-request-approve:req-1"]');
  reviewReqBtn.focus();
  await reviewReqBtn.dispatch("click");
  const approveReq = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Approve company access");
  const reviewPending = approveReq.dispatch("click");
  h.take("/api/requests/review").reply({ ok: true });
  await settle();
  const afterReqWorkflow = { ...pendingWorkflow, requests: [{ ...pendingWorkflow.requests[0], status: "approved", reviewed_at: "2026-01-01T12:05:00Z" }] };
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), workflow: afterReqWorkflow });
  await reviewPending;
  assert.equal(h.document.activeElement, h.element("main"));

  // 4. Workflow proposal approval removes the pending proposal trigger and falls back to #main.
  const approvePropTrigger = h.element("main").querySelector('[data-focus-key="proposal-approve:prop-1"]');
  approvePropTrigger.focus();
  await approvePropTrigger.dispatch("click");
  const approveProp = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Approve and apply");
  const propPending = approveProp.dispatch("click");
  h.take("/api/workflow/approve").reply({ ok: true });
  await settle();
  const afterPropWorkflow = { ...afterReqWorkflow, proposals: [] };
  h.take("/api/snapshot").reply({ ...JSON.parse(JSON.stringify(privateSnapshot)), workflow: afterPropWorkflow });
  await propPending;
  assert.equal(h.document.activeElement, h.element("main"));
});

test("refresh error state focuses Try again and background refresh does not steal header focus", async () => {
  const h = await signedIn();
  h.run('location.hash = "#machines"; render();');

  // Background refresh while header nav is focused must not steal focus.
  const navLink = h.document.querySelector('[data-page="users"]');
  navLink.focus();
  const bgRefresh = h.run("refresh()");
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await bgRefresh;
  assert.equal(h.document.activeElement, navLink);

  // Failed refresh renders non-destructive banner and moves focus to Retry for keyboard recovery.
  const globalRefresh = h.element("global-refresh");
  globalRefresh.focus();
  const failedRefresh = globalRefresh.dispatch("click");
  h.take("/api/snapshot").reply({ error: "Upstream unavailable" }, 503);
  await failedRefresh;
  assert.equal(h.document.activeElement.isConnected, true);
  assert.equal(h.document.activeElement.textContent, "Retry");
  assert.equal(h.document.activeElement.getAttribute("data-focus-key"), "refresh-retry");
});

test("planEditor renders explicit labels, hint description, and native device fieldsets", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(permissionsFixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");
  // Devices tab is active initially with native fieldset and collapsed Advanced JSON disclosure.
  const devicesFs = modal.querySelector("fieldset");
  assert.ok(devicesFs, "missing Approved device set fieldset");
  assert.equal(devicesFs.querySelector("legend")?.textContent, "Approved device set");
  assert.ok(devicesFs.className.split(/\s+/).includes("card"));
  assert.ok(devicesFs.className.split(/\s+/).includes("approval-picker"));
  assert.equal(devicesFs.querySelectorAll('input[type="checkbox"]').length, 2);

  // Advanced JSON disclosure is collapsed by default and contains labeled #plan-draft + hint.
  const adv = modal.querySelector("details");
  assert.ok(adv, "missing Advanced JSON disclosure");
  assert.equal(adv.attributes.has("open"), false, "Advanced JSON disclosure is collapsed by default");
  for (const [id, labelText, tag] of [
    ["plan-draft", "Complete proposed access plan", "textarea"],
    ["plan-comment", "Change reason", "input"],
  ]) {
    const label = modal.querySelector(`label[for="${id}"]`);
    const control = modal.querySelector(`#${id}`);
    assert.ok(label, `missing visible label for ${id}`);
    assert.equal(label.textContent, labelText);
    assert.ok(control, `missing control #${id}`);
    assert.equal(control.tagName, tag);
    assert.equal(control.attributes.has("aria-label"), false);
  }
  const draft = modal.querySelector("#plan-draft");
  assert.equal(draft.attributes.get("aria-describedby"), "plan-draft-hint");
  const hint = modal.querySelector("#plan-draft-hint");
  assert.ok(hint && hint.textContent.includes("transport_grants"));

  // Switching to Teams tab and adding a team exposes labeled #plan-team-name and Members fieldset.
  const teamsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "teams");
  await teamsTab.dispatch("click");
  const addTeam = modal.querySelectorAll("button").find((b) => b.textContent === "+ Add team");
  await addTeam.dispatch("click");
  const teamLabel = modal.querySelector('label[for="plan-team-name"]');
  const teamInput = modal.querySelector("#plan-team-name");
  assert.ok(teamLabel && teamLabel.textContent === "Team name");
  assert.ok(teamInput && teamInput.tagName === "input");
  assert.equal(modal.querySelector("fieldset")?.querySelector("legend")?.textContent, "Members");
});
test("reviewCompanyRequest renders explicit labels across approve, decline, and revoke flows", async () => {
  const h = await signedIn();
  const w = {
    ...workflowFixture,
    requests: [{ id: "req-1", email: "bob@example.com", reason: "Need access", status: "pending", created_at: "2026-01-01T12:00:00Z" }],
  };
  h.run(`data.workflow = ${JSON.stringify(w)}; location.hash = '#access'; render();`);
  const modal = h.element("modal");

  for (const decision of ["approved", "rejected", "revoked"]) {
    h.run(`reviewCompanyRequest(data.workflow.requests[0], ${JSON.stringify(decision)});`);
    const noteLabel = modal.querySelector('label[for="review-request-note"]');
    const note = modal.querySelector("#review-request-note");
    assert.ok(noteLabel, `note label missing for ${decision}`);
    assert.equal(noteLabel.textContent, "Note for the requester");
    assert.ok(note && note.tagName === "textarea");
    assert.equal(note.attributes.has("aria-label"), false);

    if (decision === "approved") {
      for (const [id, text, tag] of [
        ["review-service-destination", "Service (optional)", "select"],
      ]) {
        const lbl = modal.querySelector(`label[for="${id}"]`);
        const ctrl = modal.querySelector(`#${id}`);
        assert.ok(lbl, `missing label for ${id}`);
        assert.equal(lbl.textContent, text);
        assert.ok(ctrl && ctrl.tagName === tag);
        assert.equal(ctrl.attributes.has("aria-label"), false);
      }
      assert.equal(modal.querySelector("#review-service-name"), null, "free-form service name removed");
      assert.equal(modal.querySelector("#review-service-port"), null, "free-form service port removed");
    } else {
      assert.equal(modal.querySelector("#review-service-destination"), null);
    }
  }
});
test("editService renders all fields via labeledField without aria-label overrides and preserves create/rename", async () => {
  const h = await signedIn();
  h.run(`data.workflow = ${JSON.stringify(permissionsFixture)}; location.hash = '#services'; render(); editService();`);
  const modal = h.element("modal");
  for (const [id, text, tag] of [
    ["service-name", "Name", "input"],
    ["service-destination", "Destination", "select"],
    ["service-protocol", "Protocol", "select"],
    ["service-port", "Port", "input"],
  ]) {
    const lbl = modal.querySelector(`label[for="${id}"]`);
    const ctrl = modal.querySelector(`#${id}`);
    assert.ok(lbl, `missing label for ${id}`);
    assert.equal(lbl.textContent, text);
    assert.ok(ctrl && ctrl.tagName === tag);
    assert.equal(ctrl.attributes.has("aria-label"), false);
  }
  modal.querySelector("#service-name").value = "Internal API";
  modal.querySelector("#service-destination").value = "3";
  modal.querySelector("#service-protocol").value = "tcp";
  modal.querySelector("#service-port").value = "8443";
  const saveCreate = modal.querySelectorAll("button").find((b) => b.textContent === "Save service").dispatch("click");
  const createReq = h.take("/api/workflow/service-save");
  assert.deepEqual(JSON.parse(createReq.options.body), {
    revision: 4,
    inventory: "test-only-inventory-fingerprint",
    service: { name: "Internal API", destination_id: "3", port: "tcp:8443", privileged: false },
  });
  createReq.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: permissionsFixture });
  await saveCreate;

  h.run("editService(data.workflow.services[0]);");
  assert.equal(modal.querySelector("#service-name").value, "Dashboard");
  assert.equal(modal.querySelector("#service-destination").disabled, false);
  assert.equal(modal.querySelector("#service-protocol").disabled, false);
  assert.equal(modal.querySelector("#service-port").disabled, false);
  assert.match(modal.textContent, /1 person has access/);
});

test("services cards render Edit and Delete including orphaned services, and edit/delete flows handle migration proposals", async () => {
  const h = await signedIn();
  const fixture = structuredClone(permissionsFixture);
  fixture.services.push({ name: "Legacy staging DB", destination_id: "99", port: "tcp:5432" });
  h.run(`data.workflow = ${JSON.stringify(fixture)}; location.hash = '#services'; render();`);
  const main = h.element("main");
  const editButtons = main.querySelectorAll("button").filter((b) => b.textContent === "Edit");
  const deleteButtons = main.querySelectorAll("button").filter((b) => b.textContent === "Delete");
  assert.equal(editButtons.length, 1);
  assert.equal(deleteButtons.length, 2, "Delete button must appear on both approved and orphaned service cards");
  assert.match(main.textContent, /Destination is not currently approved\./);

  // Active service endpoint edit -> Review migration -> Approve.
  await editButtons[0].dispatch("click");
  const modal = h.element("modal");
  const portInput = modal.querySelector("#service-port");
  portInput.value = "9443";
  await portInput.dispatch("input");
  const reviewBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Review migration");
  assert.ok(reviewBtn, "active service endpoint change should label button Review migration");
  const updateAction = reviewBtn.dispatch("click");
  const updateReq = h.take("/api/workflow/service-update");
  assert.deepEqual(JSON.parse(updateReq.options.body), {
    revision: 4,
    inventory: "test-only-inventory-fingerprint",
    original_destination_id: "3",
    original_port: "tcp:8443",
    service: { name: "Dashboard", destination_id: "3", port: "tcp:9443", privileged: false },
    comment: "Update service: Dashboard (tcp:8443 -> tcp:9443)",
  });
  updateReq.reply({
    ok: true,
    proposal_id: "prop-migrate-1",
    added_edges: [{ source_id: "1", destination_id: "3", port: "tcp:9443" }],
    removed_edges: [{ source_id: "1", destination_id: "3", port: "tcp:8443" }],
  });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: fixture });
  await updateAction;
  assert.match(modal.textContent, /Review service migration/);
  assert.match(modal.textContent, /Migrated recipients/);
  const applyBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Apply changes");
  assert.ok(applyBtn);
  const approveAction = applyBtn.dispatch("click");
  const approveReq = h.take("/api/workflow/approve");
  assert.deepEqual(JSON.parse(approveReq.options.body), { id: "prop-migrate-1" });
  approveReq.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: fixture });
  await approveAction;

  // Orphaned service delete -> direct deletion without proposal review.
  const orphanDeleteBtn = h.element("main").querySelectorAll("button").filter((b) => b.textContent === "Delete")[1];
  await orphanDeleteBtn.dispatch("click");
  assert.match(modal.textContent, /Delete Legacy staging DB\?/);
  const confirmDelete = modal.querySelectorAll("button").find((b) => b.textContent === "Delete service");
  assert.ok(confirmDelete);
  const delAction = confirmDelete.dispatch("click");
  const delReq = h.take("/api/workflow/service-delete");
  assert.deepEqual(JSON.parse(delReq.options.body), {
    revision: 4,
    inventory: "test-only-inventory-fingerprint",
    destination_id: "99",
    port: "tcp:5432",
    comment: "Delete service: Legacy staging DB (tcp:5432)",
  });
  delReq.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: permissionsFixture });
  await delAction;
});

test("group access is visible during direct service permission review", async () => {
 const h=await signedIn();
 const fixture=structuredClone(permissionsFixture);
 fixture.inherited_access=[{destinations:['3'],users:['person-bob'],rule:{group:'support',tag:'floor-a',ports:['*']}}];
 h.run(`data.workflow=${JSON.stringify(fixture)};document.body.append(services());manageService(data.workflow.services[0]);`);
 assert.match(h.document.body.textContent,/2 people have access/);
 assert.match(h.element('modal').textContent,/Inherited via support/);
 const bob=h.element('modal').querySelectorAll('input').find(i=>i.value==='person-bob');
 assert.equal(bob.checked,false);
 const link = h.element('modal').querySelector('a.inline-link');
 assert.ok(link, "expected direct link to Inventory access rules in Services dialog");
 assert.equal(link.getAttribute('href'), '#access');
 await link.dispatch('click');
 assert.equal(h.run('location.hash'), '#access');
});

test("openDrawer syncs .drawer-footer height with ResizeObserver and cleans up on footerless drawer or close", async () => {
  const h = await signedIn();
  let observed = null;
  let disconnected = 0;
  let observerCallback = null;
  let footerHeight = 70.5;
  h.run(`
    globalThis.ResizeObserver = class {
      constructor(cb) { globalThis.__roCb = cb; }
      observe(el) { globalThis.__roObserved = el; }
      disconnect() { globalThis.__roDisconnected = (globalThis.__roDisconnected || 0) + 1; }
    };
  `);
  const drawer = h.element("drawer");
  const nodeWithRoutes = {
    id: "4",
    name: "exit-london",
    givenName: "exit-london",
    ipAddresses: ["100.64.0.20"],
    online: true,
    user: { id: "1", email: "alice@example.com" },
    tags: ["tag:exit"],
    approvedRoutes: ["0.0.0.0/0", "::/0", "10.20.0.0/16"],
    availableRoutes: ["0.0.0.0/0", "::/0", "10.20.0.0/16", "10.30.0.0/16"],
  };
  h.run(`
    const origShowModal = drawer.showModal.bind(drawer);
    drawer.showModal = () => {
      origShowModal();
      const f = drawer.querySelector(".drawer-footer");
      if (f) f.getBoundingClientRect = () => ({ height: ${footerHeight} });
    };
    showDevice(${JSON.stringify(nodeWithRoutes)});
  `);
  assert.equal(drawer.classList.contains("has-footer"), true);
  assert.equal(drawer.style.getPropertyValue("--drawer-footer-height"), "71px");
  observed = h.run("globalThis.__roObserved");
  assert.ok(observed && observed.className.includes("drawer-footer"));

  // Simulate footer height growth (e.g. wrapped buttons on narrow viewport).
  observed.getBoundingClientRect = () => ({ height: 118.2 });
  observerCallback = h.run("globalThis.__roCb");
  observerCallback();
  assert.equal(drawer.style.getPropertyValue("--drawer-footer-height"), "119px");

  // Opening a drawer without .drawer-footer disconnects the observer and clears state.
  h.run(`showUser({ id: "1", name: "alice", email: "alice@example.com" });`);
  assert.equal(drawer.classList.contains("has-footer"), false);
  assert.equal(drawer.style.getPropertyValue("--drawer-footer-height"), "");
  disconnected = h.run("globalThis.__roDisconnected");
  assert.equal(disconnected, 1);

  // Re-open with footer and close drawer -> observer disconnects and state clears.
  h.run(`
    const origReplace = drawer.replaceChildren.bind(drawer);
    drawer.replaceChildren = (...nodes) => {
      origReplace(...nodes);
      const f = drawer.querySelector(".drawer-footer");
      if (f) f.getBoundingClientRect = () => ({ height: 70.5 });
    };
    showDevice(${JSON.stringify(nodeWithRoutes)});
  `);
  assert.equal(drawer.classList.contains("has-footer"), true);
  assert.equal(drawer.style.getPropertyValue("--drawer-footer-height"), "71px");
  drawer.close();
  assert.equal(drawer.classList.contains("has-footer"), false);
  assert.equal(drawer.style.getPropertyValue("--drawer-footer-height"), "");
  assert.equal(h.run("globalThis.__roDisconnected"), 2);
});

test("Inventory access card renders Sync health, switches tabs, syncs now, and proposes/approves rule and binding changes", async () => {
 const h = await signedIn();
 const now = Date.now();
 const nodeFP = "a".repeat(64);
 const extFP = "b".repeat(64);
 const invWorkflow = {
  ...structuredClone(permissionsFixture),
  requests: [
   { id: "req-1", subject: "subject-1", email: "alice@example.com", status: "approved", reviewed_at: "2026-12-10T00:00:00Z" },
  ],
  inventory_rules: [
   { group: "support", tag: "folder:west", ports: ["tcp:22", "tcp:443"] },
  ],
  inventory_groups: { support: ["subject-1"] },
  inventory_bindings: [
   {
    external_id: "kiosk-17",
    node_id: "3",
    node_name: "kiosk-node",
    fingerprint: nodeFP,
    external_fingerprint: extFP,
    status: "matched",
    tags: ["folder:west"],
   },
  ],
  inventory_labels: { "folder:west": "West office" },
  inventory_counts: { "folder:west": 1 },
  inherited_access: [
   { destinations: ["3"], users: ["person-alice"], rule: { group: "support", tag: "folder:west", ports: ["tcp:22", "tcp:443"] } },
  ],
  inventory_status: {
   configured: true,
   source: "ledger",
   generated_at: new Date(now - 120_000).toISOString(),
   max_age_seconds: 900,
   expires_at: new Date(now + 780_000).toISOString(),
   guard_ready: true,
   guard_heartbeat_at: new Date(now - 4_000).toISOString(),
   bindings: [
    {
     external_id: "kiosk-17",
     node_id: "3",
     node_name: "kiosk-node",
     fingerprint: nodeFP,
     external_fingerprint: extFP,
     status: "matched",
     tags: ["folder:west"],
    },
   ],
   snapshot_devices: [
    { external_id: "kiosk-17", external_fingerprint: extFP, tags: ["folder:west"] },
   ],
   approved_nodes: [
    { node_id: "3", name: "kiosk-node", fingerprint: nodeFP },
   ],
  },
 };

 h.run(`data.workflow=${JSON.stringify(invWorkflow)};location.hash='#access';render();`);
 const mainEl = h.element("main");
 assert.match(mainEl.textContent, /Inventory access/);
 assert.match(mainEl.textContent, /Fresh/);
 assert.match(mainEl.textContent, /Healthy/);
 assert.match(mainEl.textContent, /West office/);
 assert.match(mainEl.textContent, /tcp:22, tcp:443/);
 assert.match(mainEl.textContent, /1 user → 1 device/);

 // Switch to Groups tab and Device bindings tab
 const groupsTab = mainEl.querySelectorAll("button.inventory-tab").find((b) => b.getAttribute("data-tab") === "groups");
 await groupsTab.dispatch("click");
 assert.equal(groupsTab.getAttribute("aria-selected"), "true");
 assert.match(mainEl.textContent, /alice@example\.com/);

 const bindingsTab = mainEl.querySelectorAll("button.inventory-tab").find((b) => b.getAttribute("data-tab") === "bindings");
 await bindingsTab.dispatch("click");
 assert.equal(bindingsTab.getAttribute("aria-selected"), "true");
 assert.match(mainEl.textContent, /kiosk-17/);
 assert.match(mainEl.textContent, /Matched/);

 // Open Bind device dialog and verify fingerprints + out-of-band confirmation
 const bindBtn = mainEl.querySelectorAll("button").find((b) => b.textContent === "Bind device");
 await bindBtn.dispatch("click");
 const modal = h.element("modal");
 assert.match(modal.textContent, new RegExp(nodeFP));
 assert.match(modal.textContent, new RegExp(extFP));
 const reviewBindBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Review changes");
 await reviewBindBtn.dispatch("click");
 assert.match(modal.textContent, /verified both SHA-256 fingerprints/);
 modal.querySelector('input[type="checkbox"]').checked = true;
 const proposeClick = reviewBindBtn.dispatch("click");
 const propReq = h.take("/api/workflow/inventory-propose");
 const propBody = JSON.parse(propReq.options.body);
 assert.equal(propBody.inventory_policy.bindings["kiosk-17"].node_id, "3");
 assert.equal(propBody.inventory_policy.bindings["kiosk-17"].external_fingerprint, extFP);
 propReq.reply({ ok: true, proposal_id: "prop-inv-1" });
 await settle();
 h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: invWorkflow });
 await proposeClick;

 // Approve from the review modal
 const approveBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Approve and apply");
 const approveClick = approveBtn.dispatch("click");
 const approveReq = h.take("/api/workflow/approve");
 assert.deepEqual(JSON.parse(approveReq.options.body), { id: "prop-inv-1" });
 approveReq.reply({ ok: true });
 await settle();
 h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: invWorkflow });
 await approveClick;

 // Sync now button triggers /api/workflow/inventory-sync
 const syncBtn = mainEl.querySelectorAll("button").find((b) => b.textContent === "Sync now");
 const syncClick = syncBtn.dispatch("click");
 const syncReq = h.take("/api/workflow/inventory-sync");
 syncReq.reply({ ok: true });
 await settle();
 h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: invWorkflow });
 await syncClick;
});

test("Inventory access card surfaces exact error cause and affected bindings when degraded", async () => {
 const h = await signedIn();
 const degradedWorkflow = {
  ...structuredClone(permissionsFixture),
  inventory_unavailable: true,
  inventory_rules: [{ group: "support", tag: "folder:west", ports: ["tcp:22"] }],
  inventory_groups: { support: ["subject-1"] },
  inventory_bindings: [
   {
    external_id: "kiosk-17",
    node_id: "3",
    node_name: "kiosk-node",
    fingerprint: "a".repeat(64),
    external_fingerprint: "b".repeat(64),
    status: "external_mismatch",
    detail: "External fingerprint in snapshot does not match bound fingerprint",
   },
  ],
  inventory_status: {
   configured: true,
   source: "ledger",
   generated_at: new Date(Date.now() - 3600_000).toISOString(),
   max_age_seconds: 900,
   guard_ready: false,
   last_error: {
    category: "guard_unready",
    message: "Inventory guard heartbeat is missing",
   },
   bindings: [
    {
     external_id: "kiosk-17",
     node_id: "3",
     node_name: "kiosk-node",
     fingerprint: "a".repeat(64),
     external_fingerprint: "b".repeat(64),
     status: "external_mismatch",
     detail: "External fingerprint in snapshot does not match bound fingerprint",
    },
   ],
  },
 };

 h.run(`data.workflow=${JSON.stringify(degradedWorkflow)};location.hash='#access';render();`);
 const mainEl = h.element("main");
 const alertEl = mainEl.querySelector(".inventory-diagnostics");
 assert.ok(alertEl, "expected diagnostic alert box");
 assert.match(alertEl.textContent, /Guard heartbeat unready/);
 assert.match(alertEl.textContent, /Inventory guard heartbeat is missing/);
 assert.match(alertEl.textContent, /kiosk-17/);
 assert.match(alertEl.textContent, /External fingerprint in snapshot does not match bound fingerprint/);

 // Verify node_quarantined binding renders amber "Node quarantined" badge.
 const qMeta = h.run(`bindingStatusMeta("node_quarantined")`);
 assert.equal(qMeta.label, "Node quarantined");
 assert.equal(qMeta.cls, "badge amber");
});

test("verifiedCompanyMembers handles mixed RFC3339 timestamps and tie-breakers, and inventoryGroupDialog lets admins uncheck revoked or unverified members", async () => {
  const h = await signedIn();
  const groupWorkflow = {
    ...structuredClone(permissionsFixture),
    requests: [
      // Mixed fractional and whole-second timestamps: fractional .500Z is newer than Z, so revoked wins.
      { id: "r1", subject: "subj-revoked", email: "revoked@example.com", status: "approved", reviewed_at: "2026-06-01T10:00:00Z" },
      { id: "r2", subject: "subj-revoked", email: "revoked@example.com", status: "revoked", reviewed_at: "2026-06-01T10:00:00.500Z" },
      // Equal timestamps: non-approved wins tie-breaker (matching Go verifiedGoogleSubjects).
      { id: "r3", subject: "subj-tie", email: "tie@example.com", status: "revoked", reviewed_at: "2026-06-01T12:00:00Z" },
      { id: "r4", subject: "subj-tie", email: "tie@example.com", status: "approved", reviewed_at: "2026-06-01T12:00:00Z" },
      // Verified approved member.
      { id: "r5", subject: "subj-alice", email: "alice@example.com", status: "approved", reviewed_at: "2026-06-01T09:00:00Z" },
    ],
    inventory_rules: [],
    inventory_groups: {
      support: ["subj-alice", "subj-revoked", "subj-seeded-unverified"],
    },
    inventory_bindings: [],
    inventory_status: {
      configured: true,
      source: "config",
      generated_at: new Date().toISOString(),
      max_age_seconds: 900,
      guard_ready: true,
      bindings: [],
      snapshot_devices: [],
      approved_nodes: [],
    },
  };

  h.run(`data.workflow=${JSON.stringify(groupWorkflow)};location.hash='#access';render();`);
  const verified = [...h.run(`verifiedCompanyMembers(data.workflow).map(m => m.subject)`)];
  assert.deepEqual(verified, ["subj-alice"]);

  const mainEl = h.element("main");
  const groupsTab = mainEl.querySelectorAll("button.inventory-tab").find((b) => b.getAttribute("data-tab") === "groups");
  await groupsTab.dispatch("click");
  const editBtn = mainEl.querySelector('button[data-focus-key="inv-group-edit:support"]');
  assert.ok(editBtn, "expected Edit button for support group");
  await editBtn.dispatch("click");

  const modal = h.element("modal");
  assert.match(modal.textContent, /Revoked/);
  assert.match(modal.textContent, /Unverified/);
  const checkboxes = modal.querySelectorAll('input[type="checkbox"]');
  assert.equal(checkboxes.length, 3);
  const byVal = Object.fromEntries(checkboxes.map((cb) => [cb.getAttribute("value"), cb]));
  assert.equal(byVal["subj-alice"].checked, true);
  assert.equal(byVal["subj-revoked"].checked, true);
  assert.equal(byVal["subj-seeded-unverified"].checked, true);

  // Uncheck revoked and unverified subjects so the group can be saved cleanly.
  byVal["subj-revoked"].checked = false;
  await byVal["subj-revoked"].dispatch("change");
  byVal["subj-seeded-unverified"].checked = false;
  await byVal["subj-seeded-unverified"].dispatch("change");

  const reviewBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Review changes");
  const submitClick = reviewBtn.dispatch("click");
  const propReq = h.take("/api/workflow/inventory-propose");
  const propBody = JSON.parse(propReq.options.body);
  assert.deepEqual(propBody.inventory_policy.groups.support, ["subj-alice"]);
  propReq.reply({ ok: true, proposal_id: "prop-clean-group" });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: groupWorkflow });
  await submitClick;
});

test("304 background polls preserve #main node identity, skip /api/audit, recover from 502, and clear ETag on sign-out", async () => {
  const h = harness({ fakeTimers: true });
  h.take("/api/session").reply({ authenticated: true, demo: false, csrf: "etag-csrf", authMode: "token" });
  await settle();

  // Initial foreground refresh omits If-None-Match and stores ETag.
  const initialReq = h.take("/api/snapshot");
  assert.equal(initialReq.options.headers["If-None-Match"], undefined);
  initialReq.reply(JSON.parse(JSON.stringify(privateSnapshot)), 200, { ETag: '"snap-v1"' });
  await settle();
  assert.equal(h.run("snapshotETag"), '"snap-v1"');

  // Switch to #machines and record mounted child identity.
  h.run("location.hash = '#machines'; render();");
  const machinesRoot = h.element("main").children[0];
  const initialUpdated = h.element("updated").textContent;

  // Advance 30s: background poll sends If-None-Match and receives 304 Not Modified.
  await h.advanceTimers(30000);
  const poll304 = h.take("/api/snapshot");
  assert.equal(poll304.options.headers["If-None-Match"], '"snap-v1"');
  poll304.reply(null, 304, { ETag: '"snap-v1"' });
  await settle();

  assert.equal(h.element("main").children[0], machinesRoot, "304 background poll must not rebuild #main");
  assert.equal(h.element("freshness-label").textContent, "Updated just now");
  assert.equal(h.element("freshness-label").className, "freshness");
  assert.ok(h.element("updated").textContent.startsWith("Updated "));
  assert.ok(initialUpdated.startsWith("Updated "));

  // Switch to #audit: initial render fetches /api/audit once, then 304 background polls fire zero /api/audit requests.
  h.run("location.hash = '#audit'; render();");
  const initialAudit = h.requests.find((r) => r.path.startsWith("/api/audit"));
  assert.ok(initialAudit, "initial #audit render loads /api/audit");
  h.requests.splice(h.requests.indexOf(initialAudit), 1);
  initialAudit.reply({ events: [], total: 0, offset: 0, limit: 25, actors: [] });
  await settle();
  const auditRoot = h.element("main").children[0];

  for (let i = 0; i < 3; i++) {
    await h.advanceTimers(30000);
    const auditPoll = h.take("/api/snapshot");
    assert.equal(auditPoll.options.headers["If-None-Match"], '"snap-v1"');
    auditPoll.reply(null, 304, { ETag: '"snap-v1"' });
    await settle();
  }
  assert.equal(
    h.requests.filter((r) => r.path.startsWith("/api/audit")).length,
    0,
    "unchanged 304 background polls on #audit must not refetch /api/audit",
  );
  assert.equal(h.element("main").children[0], auditRoot, "audit DOM stays mounted across 304 polls");

  // Manual #global-refresh omits If-None-Match, gets 200 OK, updates ETag, and reloads /api/audit.
  h.element("global-refresh").dispatch("click");
  const manualReq = h.take("/api/snapshot");
  assert.equal(manualReq.options.headers["If-None-Match"], undefined, "foreground refresh must omit If-None-Match");
  manualReq.reply(JSON.parse(JSON.stringify(privateSnapshot)), 200, { ETag: '"snap-v2"' });
  await settle();
  assert.equal(h.run("snapshotETag"), '"snap-v2"');
  const reloadedAudit = h.requests.find((r) => r.path.startsWith("/api/audit"));
  assert.ok(reloadedAudit, "manual foreground refresh on #audit reloads /api/audit");
  h.requests.splice(h.requests.indexOf(reloadedAudit), 1);
  reloadedAudit.reply({ events: [], total: 0, offset: 0, limit: 25, actors: [] });
  await settle();

  // Background 502 error sets Refresh failed; subsequent 304 clears error and restores Updated just now.
  await h.advanceTimers(30000);
  const failedPoll = h.take("/api/snapshot");
  assert.equal(failedPoll.options.headers["If-None-Match"], '"snap-v2"');
  failedPoll.reply({ error: "Upstream unavailable" }, 502);
  await settle();
  assert.equal(h.element("freshness-label").textContent, "Refresh failed");
  assert.equal(h.element("freshness-label").className, "freshness error");

  await h.advanceTimers(30000);
  const recoveryPoll = h.take("/api/snapshot");
  assert.equal(recoveryPoll.options.headers["If-None-Match"], '"snap-v2"');
  recoveryPoll.reply(null, 304, { ETag: '"snap-v2"' });
  await settle();
  assert.equal(h.element("freshness-label").textContent, "Updated just now");
  assert.equal(h.element("freshness-label").className, "freshness");
  assert.equal(h.requests.filter((r) => r.path.startsWith("/api/audit")).length, 0);

  // Foreground refresh failure after a 304 poll shows #refresh-banner with the 304-updated timestamp
  // (agreeing with #updated, not the stale 200 payload updatedAt), and a subsequent 304 clears #refresh-banner.
  await h.advanceTimers(120000);
  const tsPoll = h.take("/api/snapshot");
  assert.equal(tsPoll.options.headers["If-None-Match"], '"snap-v2"');
  tsPoll.reply(null, 304, { ETag: '"snap-v2"' });
  await settle();
  const updatedAfter304 = h.element("updated").textContent.replace(/^Updated\s+/, "");
  const stalePayloadTime = new Date(privateSnapshot.updatedAt).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
  assert.notEqual(updatedAfter304, stalePayloadTime, "test setup expects 304 timestamp to differ from initial 200 payload");

  const failedForeground = h.run("refresh()");
  h.take("/api/snapshot").reply({ error: "Coordinator unreachable" }, 502);
  await failedForeground;
  const staleBanner = h.document.querySelector("#refresh-banner");
  assert.ok(staleBanner, "foreground refresh failure shows #refresh-banner");
  assert.ok(
    staleBanner.textContent.includes(updatedAfter304),
    `expected #refresh-banner (${staleBanner.textContent}) to include 304-updated time ${updatedAfter304}`,
  );

  const recoverBannerPoll = h.run("refresh({ background: true })");
  const recoverBannerReq = h.take("/api/snapshot");
  assert.equal(recoverBannerReq.options.headers["If-None-Match"], '"snap-v2"');
  recoverBannerReq.reply(null, 304, { ETag: '"snap-v2"' });
  await recoverBannerPoll;
  assert.equal(h.document.querySelector("#refresh-banner"), null, "304 background recovery clears #refresh-banner");
  assert.equal(h.element("freshness-label").textContent, "Updated just now");

  // In-flight 304 arriving while user is busy defers poll instead of updating freshness immediately.
  await h.advanceTimers(30000);
  const busyPoll = h.take("/api/snapshot");
  h.run("showDialog('Busy', el('p', {}, 'hold'))");
  busyPoll.reply(null, 304, { ETag: '"snap-v2"' });
  await settle();
  assert.equal(h.run("pollDeferred"), true, "304 arriving while modal is open respects isUserBusy deferral");
  h.element("modal").close();
  await settle();
  const resumedPoll = h.take("/api/snapshot");
  assert.equal(resumedPoll.options.headers["If-None-Match"], '"snap-v2"');
  resumedPoll.reply(null, 304, { ETag: '"snap-v2"' });
  await settle();
  assert.equal(h.run("pollDeferred"), false);

  // Sign-out clears stored snapshotETag.
  const logout = h.element("signout").dispatch("click");
  assertSignedOut(h);
  assert.equal(h.run("snapshotETag"), "");
  h.take("/api/logout").reply({ ok: true });
  await logout;
});
test("device approval expiry requires confirmation and sends a bounded workflow request", async () => {
  for (const disabled of [false, true]) {
    const h = await signedIn();
    h.run(`data.workflow = ${JSON.stringify(workflowFixture)};
      Object.assign(data.workflow.devices[0], {id:data.nodes[0].id,
        can_toggle_expiry:true, approval_expiry:"2027-02-01T00:00:00Z",
        expiry_disabled:${disabled}});
      showDevice(data.nodes[0]);`);
    const label = disabled ? "Enable approval expiry" : "Disable approval expiry";
    const button = (id, text) => h.element(id).querySelectorAll("button").find(b => b.textContent === text);
    await button("drawer", label + "…").dispatch("click");
    assert.equal(h.requests.length, 0);
    assert.match(h.element("modal").textContent, /Headscale/);
    const action = button("modal", label).dispatch("click");
    const request = h.take("/api/workflow/expiry");
    assert.equal(request.options.headers["X-CSRF-Token"], "original-csrf");
    assert.deepEqual(JSON.parse(request.options.body), {
      id: h.run("data.nodes[0].id"), disabled: !disabled, revision: 4,
      inventory: workflowFixture.inventory,
    });
    request.reply({ok:true});
    await settle();
    h.take("/api/snapshot").reply(privateSnapshot);
    await action;
  }
});

test("Settings Pre-auth keys card lists keys, generates one-time secret and clears on close, and revokes with confirmation", async () => {
  const h = await signedIn();
  const futureExp = new Date(Date.now() + 29 * 24 * 3600 * 1000).toISOString();
  const pastExp = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
  h.run(`data.keyWrites = true; data.settings.controlURL = "https://control.example.com"; preAuthKeysState = { keys: [], loading: false, error: "", loaded: false }; location.hash = "#settings"; render();`);
  await settle();

  h.take("/api/preauth-keys").reply({
    preAuthKeys: [
      {
        id: "1",
        prefix: "tskey-auth-k9f2…",
        aclTags: ["tag:build"],
        reusable: true,
        ephemeral: false,
        used: false,
        expiration: futureExp,
        createdAt: "2026-12-01T00:00:00Z",
      },
      {
        id: "2",
        prefix: "tskey-auth-r1x0…",
        aclTags: ["tag:relay"],
        reusable: false,
        ephemeral: false,
        used: false,
        expiration: pastExp,
        createdAt: "2026-11-20T00:00:00Z",
      },
    ],
  });
  await settle();

  const card = h.element("pre-auth-keys-card");
  assert.ok(card, "Pre-auth keys card renders in Settings");
  assert.ok(card.textContent.includes("tskey-auth-k9f2…"));
  assert.ok(card.textContent.includes("tag:build"));
  assert.ok(card.textContent.includes("Reusable"));
  assert.ok(card.textContent.includes("Active"));
  assert.ok(card.textContent.includes("Expired"));

  // Open Generate key dialog and create a key.
  const genBtn = card.querySelectorAll("button").find((b) => b.textContent === "Generate key");
  assert.ok(genBtn, "Generate key button is visible when keyWrites is enabled");
  await genBtn.dispatch("click");
  const modal = h.element("modal");
  assert.equal(modal.open, true);
  const tagInput = modal.querySelector("#preauth-tag");
  const expirySelect = modal.querySelector("#preauth-expiry");
  tagInput.value = "tag:worker";
  expirySelect.value = "168";
  const submitBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Generate key");
  const submitPromise = submitBtn.dispatch("click");
  await settle();

  const createReq = h.take("/api/preauth-keys");
  assert.equal(createReq.options.method, "POST");
  assert.equal(createReq.options.headers["X-CSRF-Token"], "original-csrf");
  const createBody = JSON.parse(createReq.options.body);
  assert.deepEqual(createBody.aclTags, ["tag:worker"]);
  assert.equal(createBody.reusable, false);
  assert.equal(createBody.ephemeral, false);

  const rawSecret = "tskey-auth-onetime-secret-9999999999";
  createReq.reply({
    preAuthKey: {
      id: "3",
      prefix: "tskey-auth-onet…",
      aclTags: ["tag:worker"],
      reusable: false,
      ephemeral: false,
      used: false,
      expiration: futureExp,
      createdAt: "2026-12-16T00:00:00Z",
    },
    key: rawSecret,
  });
  await submitPromise;
  await settle();

  // Reload triggered after create.
  h.take("/api/preauth-keys").reply({
    preAuthKeys: [
      {
        id: "3",
        prefix: "tskey-auth-onet…",
        aclTags: ["tag:worker"],
        reusable: false,
        ephemeral: false,
        used: false,
        expiration: futureExp,
        createdAt: "2026-12-16T00:00:00Z",
      },
    ],
  });
  await settle();

  // Verify raw secret is displayed once in command box and copyable.
  const secretCode = modal.querySelector(".preauth-secret-code");
  assert.ok(secretCode, "Generated key command box is displayed");
  assert.ok(secretCode.textContent.includes(`--auth-key=${rawSecret}`));
  const copyCmdBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Copy command");
  await copyCmdBtn.dispatch("click");
  await settle();
  assert.ok(h.copied.at(-1).includes(`--auth-key=${rawSecret}`));

  // Closing the dialog clears the raw secret from the DOM.
  modal.close();
  assert.equal(modal.textContent.includes(rawSecret), false, "Raw secret cleared when modal closes");

  // Revoke active key with confirmation.
  const revokeBtn = h.element("pre-auth-keys-card").querySelector(".preauth-revoke-btn");
  assert.ok(revokeBtn, "Revoke button is shown for active key");
  await revokeBtn.dispatch("click");
  assert.equal(modal.open, true);
  assert.ok(modal.textContent.includes("tskey-auth-onet…"));
  const confirmRevoke = modal.querySelectorAll("button").find((b) => b.textContent === "Revoke key");
  const revokePromise = confirmRevoke.dispatch("click");
  await settle();

  const expireReq = h.take("/api/preauth-keys/3/expire");
  assert.equal(expireReq.options.method, "POST");
  assert.equal(expireReq.options.headers["X-CSRF-Token"], "original-csrf");
  assert.deepEqual(JSON.parse(expireReq.options.body), { confirm: true });
  expireReq.reply({ ok: true });
  await settle();
  h.take("/api/preauth-keys").reply({
    preAuthKeys: [
      {
        id: "3",
        prefix: "tskey-auth-onet…",
        aclTags: ["tag:worker"],
        reusable: false,
        ephemeral: false,
        used: false,
        expiration: pastExp,
        createdAt: "2026-12-16T00:00:00Z",
      },
    ],
  });
  await revokePromise;
  await settle();

  assert.equal(modal.open, false);
  assert.ok(h.element("pre-auth-keys-card").textContent.includes("Expired"));
  assert.ok(h.element("pre-auth-keys-card").textContent.includes("Revoked"));
});

test("Settings Pre-auth keys read-only mode hides write controls and workflow mode shows workload pin note", async () => {
  const h = await signedIn();
  h.run(`data.keyWrites = false; data.workflow = ${JSON.stringify(workflowFixture)}; location.hash = "#settings"; render();`);
  await settle();
  const card = h.element("pre-auth-keys-card");
  assert.ok(card.textContent.includes("Read-only"));
  assert.equal(card.querySelectorAll("button").some((b) => b.textContent === "Generate key"), false);
  assert.ok(card.textContent.includes("Approval workflow is active: pre-tagged servers also require a workload pin"));
});

test("addDevice Linux server tab shows --auth-key command and links to Settings", async () => {
  const h = await signedIn();
  h.run(`data.settings.controlURL = "https://control.example.com"; data.workflow = ${JSON.stringify(workflowFixture)}; location.hash = "#machines"; render(); addDevice();`);
  const modal = h.element("modal");
  assert.equal(modal.open, true);
  const tabs = modal.querySelectorAll('[role="tab"]');
  const serverTab = tabs.find((t) => t.textContent === "Linux server");
  assert.ok(serverTab, "Linux server tab exists in addDevice modal");
  await serverTab.dispatch("click");
  assert.equal(serverTab.attributes.get("aria-selected"), "true");
  assert.equal(
    modal.querySelector(".onboarding-command").textContent,
    "sudo tailscale up --login-server=https://control.example.com --auth-key=<pre-auth-key>",
  );
  const settingsLink = modal.querySelector(".onboarding-settings-link");
  assert.ok(settingsLink, "Settings link is shown on Linux server tab");
  assert.equal(settingsLink.attributes.get("href"), "#settings");
  assert.ok(modal.textContent.includes("workload pin"));

  // Clicking Settings link closes modal and navigates to #settings.
  await settingsLink.dispatch("click");
  assert.equal(modal.open, false);
  assert.equal(h.run("location.hash"), "#settings");
});

test("Settings Pre-auth keys refreshes on global-refresh and revisit without flashing loading state", async () => {
  const h = await signedIn();
  const futureExp = new Date(Date.now() + 29 * 24 * 3600 * 1000).toISOString();
  h.run(`data.keyWrites = true; location.hash = "#settings"; render();`);
  await settle();

  h.take("/api/preauth-keys").reply({
    preAuthKeys: [
      {
        id: "10",
        prefix: "hskey-auth-a1b2c3d4e5f6…",
        aclTags: ["tag:build"],
        reusable: false,
        ephemeral: false,
        used: false,
        expiration: futureExp,
        createdAt: "2026-12-01T00:00:00Z",
      },
    ],
  });
  await settle();
  assert.ok(h.element("pre-auth-keys-card").textContent.includes("Active"));

  // Explicit #global-refresh refreshes pre-auth keys without replacing existing rows with Loading…
  const refreshPromise = h.element("global-refresh").dispatch("click");
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(privateSnapshot)));
  await settle();
  // While the refreshed /api/preauth-keys request is still in-flight, existing rows remain visible.
  assert.equal(h.element("pre-auth-keys-card").textContent.includes("Loading pre-auth keys"), false);
  assert.ok(h.element("pre-auth-keys-card").textContent.includes("hskey-auth-a1b2c3d4e5f6…"));

  h.take("/api/preauth-keys").reply({
    preAuthKeys: [
      {
        id: "10",
        prefix: "hskey-auth-a1b2c3d4e5f6…",
        aclTags: ["tag:build"],
        reusable: false,
        ephemeral: false,
        used: true,
        expiration: futureExp,
        createdAt: "2026-12-01T00:00:00Z",
      },
    ],
  });
  await refreshPromise;
  await settle();
  assert.ok(h.element("pre-auth-keys-card").textContent.includes("Used"));

  // Navigating away and revisiting #settings triggers another refresh.
  h.run(`location.hash = "#machines"; render();`);
  h.run(`location.hash = "#settings"; render();`);
  await settle();
  const revisitReq = h.take("/api/preauth-keys");
  revisitReq.reply({ preAuthKeys: [] });
  await settle();
  assert.ok(h.element("pre-auth-keys-card").textContent.includes("No pre-auth keys"));
});

test("Generate pre-auth key omits fake control.example.com when controlURL is unavailable", async () => {
  const h = await signedIn();
  const futureExp = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
  h.run(`data.keyWrites = true; data.settings.controlURL = ""; location.hash = "#settings"; render();`);
  await settle();
  h.take("/api/preauth-keys").reply({ preAuthKeys: [] });
  await settle();

  const genBtn = h.element("pre-auth-keys-card").querySelectorAll("button").find((b) => b.textContent === "Generate key");
  await genBtn.dispatch("click");
  const modal = h.element("modal");
  modal.querySelector("#preauth-tag").value = "tag:worker";
  modal.querySelector("#preauth-expiry").value = "24";
  const submitBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Generate key");
  const submitPromise = submitBtn.dispatch("click");
  await settle();

  const rawSecret = "hskey-auth-a1b2c3d4e5f6-realsecretvalue999";
  h.take("/api/preauth-keys").reply({
    preAuthKey: {
      id: "5",
      prefix: "hskey-auth-a1b2c3d4e5f6…",
      aclTags: ["tag:worker"],
      reusable: false,
      ephemeral: false,
      used: false,
      expiration: futureExp,
      createdAt: "2026-12-16T00:00:00Z",
    },
    key: rawSecret,
  });
  await submitPromise;
  await settle();
  h.take("/api/preauth-keys").reply({ preAuthKeys: [] });
  await settle();

  assert.equal(modal.textContent.includes("control.example.com"), false, "Must not interpolate fake control.example.com");
  assert.equal(modal.querySelector(".preauth-secret-code").textContent, rawSecret);
  assert.ok(modal.textContent.includes("Control server URL is unavailable"));
  assert.equal(modal.querySelectorAll("button").some((b) => b.textContent === "Copy command"), false);
  const copyKeyBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Copy key");
  assert.ok(copyKeyBtn, "Copy key button is shown");
  await copyKeyBtn.dispatch("click");
  await settle();
  assert.equal(h.copied.at(-1), rawSecret);

  modal.close();
  assert.equal(modal.textContent.includes(rawSecret), false);
});

test("Add device Linux server tab reflects read-only keyWrites and recommends --auth-key=file:", async () => {
  const h = await signedIn();
  h.run(`data.keyWrites = false; data.settings.controlURL = "https://control.example.com"; addDevice();`);
  const modal = h.element("modal");
  const serverTab = modal.querySelectorAll("button.onboarding-tab").find((b) => b.textContent === "Linux server");
  assert.ok(serverTab, "expected Linux server tab");
  await serverTab.dispatch("click");
  assert.match(modal.textContent, /View scoped pre-auth keys in Settings/);
  assert.doesNotMatch(modal.textContent, /Generate a pre-auth key in Settings/);
  assert.match(modal.textContent, /--auth-key=file:\/path\/to\/key/);
});

test("bridge reconciliation strip displays connected, syncing, polling, client_not_ready, offline, and never_seen states", async () => {
  const h = await signedIn();
  const nowISO = new Date(Date.now() - 2000).toISOString();
  const cases = [
    {
      name: "connected",
      telemetry: { status: "connected", last_poll_at: nowISO, served_revision: 4, applied_revision: 4, client_state: "Running", permitted_devices: 3 },
      patterns: [/Connected · Synced/, /Applied revision 4 of 4/, /Client: Running · 3 permitted devices/, /Heartbeat /],
    },
    {
      name: "syncing",
      telemetry: { status: "syncing", last_poll_at: nowISO, served_revision: 4, applied_revision: 3, client_state: "Running", permitted_devices: 2 },
      patterns: [/Syncing/, /Applied revision 3 of 4/],
    },
    {
      name: "polling",
      telemetry: { status: "polling", last_poll_at: nowISO, served_revision: 4 },
      patterns: [/Polling/, /Served revision 4 of 4 \(poll-only\)/],
    },
    {
      name: "client_not_ready",
      telemetry: { status: "client_not_ready", last_poll_at: nowISO, served_revision: 4, applied_revision: 0, client_state: "NeedsLogin", permitted_devices: 0 },
      patterns: [/Client not ready/, /Client: NeedsLogin · 0 permitted devices/],
    },
    {
      name: "offline",
      telemetry: { status: "offline", last_poll_at: nowISO, served_revision: 4, applied_revision: 4, client_state: "Running", permitted_devices: 1 },
      patterns: [/Offline/, /Applied revision 4 of 4/],
    },
    {
      name: "never_seen",
      telemetry: { status: "never_seen" },
      patterns: [/Never seen/, /No polls recorded yet/],
    },
  ];
  for (const tc of cases) {
    const br = {
      version: 1,
      revision: 4,
      writes: true,
      gateways: { "example-gateway": { enabled: true, allowed_users: ["alice@example.com"] } },
      telemetry: { "example-gateway": tc.telemetry },
      audit: [],
    };
    h.run(`data.bridge = ${JSON.stringify(br)}; location.hash = "#bridge"; render();`);
    const strip = h.element("main").querySelector(".bridge-reconciliation-strip");
    assert.ok(strip, `missing strip for ${tc.name}`);
    assert.equal(strip.getAttribute("data-status"), tc.name);
    for (const pat of tc.patterns) {
      assert.match(strip.textContent, pat, `${tc.name} strip missing ${pat}: ${strip.textContent}`);
    }
  }
});

test("Users view supports column sorting, role/status filters, and Clear filters with focus restoration", async () => {
  const h = await signedIn();
  const fixture = structuredClone(directoryFixture);
  fixture.users = [
    {id:"u-alice", name:"Alice Chen", email:"alice@example.com", role:"admin", status:"approved", request_id:"req-1", reviewed_at:"2026-03-14T15:00:00Z", reviewer:"ops@example.com", device_ids:["1", "2"], services:[{name:"Satellite", destination_id:"3", port:"tcp:8443"}]},
    {id:"u-bob", name:"Bob Rivera", email:"bob@example.com", role:"member", status:"approved", request_id:"req-2", reviewed_at:"2026-03-15T15:00:00Z", reviewer:"alice@example.com", device_ids:["1"], services:[]},
    {id:"invite:inv-1", name:"maya@example.com", email:"maya@example.com", role:"member", status:"invited", invite_id:"inv-1", invited_at:"2026-12-10T10:00:00Z", invited_by:"alice@example.com", expires_at:"2026-12-17T10:00:00Z", device_ids:[], services:[{name:"Satellite", destination_id:"3", port:"tcp:8443"}]},
    {id:"u-sam", name:"Sam Ortiz", email:"sam@example.com", role:"member", status:"revoked", request_id:"req-3", reviewed_at:"2026-12-10T12:00:00Z", reviewer:"alice@example.com", device_ids:[], services:[]},
  ];
  h.run(`data.workflow=${JSON.stringify(fixture)};location.hash="#users";render();`);

  const main = h.element("main");
  const counts = () => main.querySelector(".counts").textContent;
  assert.match(counts(), /4 users · 2 approved · 1 invited · 1 revoked/);

  // Role badges rendered in table.
  const pills = main.querySelectorAll(".pill").map(p => p.textContent);
  assert.ok(pills.includes("Admin"));
  assert.ok(pills.includes("Member"));
  assert.ok(pills.includes("Invited"));

  // Clear filters is hidden initially.
  const clearBtn = main.querySelector(".clear-filters");
  assert.equal(clearBtn.hidden, true);

  // Sorting by Devices toggles asc/desc and updates aria-sort.
  const devicesSortBtn = main.querySelectorAll(".sort-btn").find(b => b.attributes.get("data-sort") === "devices");
  await devicesSortBtn.dispatch("click");
  const ths = main.querySelectorAll("thead th");
  const devicesTh = ths.find(th => th.querySelector(".sort-btn")?.attributes.get("data-sort") === "devices");
  assert.equal(devicesTh.attributes.get("aria-sort"), "ascending");
  const firstOrder = main.querySelectorAll("tbody tr").map(r => r.querySelector(".person-link").textContent);
  assert.equal(firstOrder[firstOrder.length - 1], "Alice Chen");

  await devicesSortBtn.dispatch("click");
  assert.equal(devicesTh.attributes.get("aria-sort"), "descending");
  const descOrder = main.querySelectorAll("tbody tr").map(r => r.querySelector(".person-link").textContent);
  assert.equal(descOrder[0], "Alice Chen");

  // Filtering by Admin role reveals Clear filters.
  const roleSelect = main.querySelectorAll("select").find(s => s.attributes.get("aria-label") === "Filter by role");
  roleSelect.value = "admin";
  await roleSelect.dispatch("change");
  assert.equal(clearBtn.hidden, false);
  assert.match(counts(), /1 user · 1 approved/);
  assert.match(main.textContent, /Alice Chen/);
  assert.doesNotMatch(main.textContent, /Bob Rivera/);

  // Filtering to an empty result shows Clear filters in the empty state and resets focus to search.
  const search = main.querySelector('input[type="search"]');
  search.value = "nonexistent-user";
  await search.dispatch("input");
  assert.match(main.textContent, /No matching users/);
  const emptyReset = main.querySelector(".empty-reset");
  assert.ok(emptyReset, "empty state includes Clear filters button");
  await emptyReset.dispatch("click");
  assert.equal(search.value, "");
  assert.equal(roleSelect.value, "all");
  assert.equal(clearBtn.hidden, true);
  assert.equal(h.document.activeElement, search);
  assert.match(counts(), /4 users/);
});

test("User drawer shows role badge, clickable device cards, View in Machines, and Re-approve action", async () => {
  const h = await signedIn();
  const fixture = structuredClone(directoryFixture);
  fixture.users = [
    {id:"u-sam", name:"Sam Ortiz", email:"sam@example.com", role:"member", status:"revoked", request_id:"req-sam", reviewed_at:"2026-12-10T12:00:00Z", reviewer:"alice@example.com", device_ids:["1"], services:[]},
  ];
  fixture.requests = [
    {id:"req-sam", email:"sam@example.com", reason:"Contractor access", status:"revoked", created_at:"2026-11-01T10:00:00Z", reviewed_at:"2026-12-10T12:00:00Z", reviewer:"alice@example.com"},
  ];
  h.run(`data.workflow=${JSON.stringify(fixture)};location.hash="#users";render();`);

  const main = h.element("main");
  const rowReapprove = main.querySelectorAll("button").find(b => b.textContent === "Re-approve");
  assert.ok(rowReapprove, "revoked user has Re-approve action in table");

  // Open user drawer.
  await main.querySelector(".person-link").dispatch("click");
  const drawer = h.element("drawer");
  assert.equal(drawer.open, true);
  assert.match(drawer.textContent, /Member/);
  assert.match(drawer.textContent, /Revoked/);
  assert.ok(drawer.querySelector(".drawer-device-card"), "renders device card");
  assert.ok(drawer.querySelector(".copy-ip"), "renders copyable IP button");

  // Click Re-approve company access in drawer -> sends /api/requests/review with decision approved.
  const drawerReapprove = drawer.querySelectorAll("button").find(b => b.textContent === "Re-approve company access");
  assert.ok(drawerReapprove, "drawer shows Re-approve company access button");
  await drawerReapprove.dispatch("click");
  const confirm = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Approve company access");
  const reviewAction = confirm.dispatch("click");
  const req = h.take("/api/requests/review");
  assert.deepEqual(JSON.parse(req.options.body), {id:"req-sam", decision:"approved", note:""});
  req.reply({ok:true});
  await settle();
  h.take("/api/snapshot").reply({...privateSnapshot, workflow: fixture});
  await reviewAction;

  // Re-open user drawer, click device to open showDevice.
  await h.element("main").querySelector(".person-link").dispatch("click");
  const deviceBtn = h.element("drawer").querySelector(".device-link");
  assert.ok(deviceBtn, "device name is clickable button");
  await deviceBtn.dispatch("click");
  assert.match(h.element("drawer").textContent, /DNS name/);

  // Re-open user drawer, click View in Machines -> switches to #machines with owner: filter.
  await h.element("main").querySelector(".person-link").dispatch("click");
  const viewMachines = h.element("drawer").querySelector(".drawer-machines-link");
  assert.ok(viewMachines, "drawer includes View in Machines link");
  await viewMachines.dispatch("click");
  assert.equal(h.run("location.hash"), "#machines");
  assert.equal(h.run("query"), "owner:sam@example.com");
});

test("Invite user dialog creates invite with copyable /start link and Cancel invite calls backend", async () => {
  const h = await signedIn();
  const fixture = structuredClone(directoryFixture);
  fixture.users = [
    {id:"invite:inv-1", name:"maya@example.com", email:"maya@example.com", role:"member", status:"invited", invite_id:"inv-1", invited_at:"2026-12-10T10:00:00Z", invited_by:"alice@example.com", expires_at:"2026-12-17T10:00:00Z", device_ids:[], services:[]},
  ];
  h.run(`data.workflow=${JSON.stringify(fixture)};location.hash="#users";render();`);

  // In token-auth mode, Invite user CTA must not be shown.
  assert.equal(
    h.element("main").querySelectorAll("button").find(b => b.textContent === "Invite user"),
    undefined,
    "Invite user button is hidden in token-auth mode",
  );

  // Switch to Google mode and verify Invite user CTA appears and works.
  h.run(`authMode="google";render();`);
  const inviteBtn = h.element("main").querySelectorAll("button").find(b => b.textContent === "Invite user");
  assert.ok(inviteBtn, "header displays Invite user button in Google mode");
  await inviteBtn.dispatch("click");

  const modal = h.element("modal");
  modal.querySelector("#invite-user-email").value = "new.hire@example.com";
  const submitBtn = modal.querySelectorAll("button").find(b => b.textContent === "Invite user");
  const inviteAction = submitBtn.dispatch("click");
  const req = h.take("/api/requests/invite");
  assert.deepEqual(JSON.parse(req.options.body), {email:"new.hire@example.com", note:""});
  req.reply({id:"inv-2", email:"new.hire@example.com", expires_at:"2026-12-23T10:00:00Z", start_url:"https://admin.example.com/start"});
  await settle();
  h.take("/api/snapshot").reply({...privateSnapshot, workflow: fixture});
  await inviteAction;

  assert.match(h.element("modal").textContent, /https:\/\/admin\.example\.com\/start/);
  assert.ok(h.element("modal").querySelectorAll("button").find(b => b.textContent === "Copy link"));
  h.element("modal").close();

  // Cancel invite from Users table row.
  const cancelBtn = h.element("main").querySelectorAll("button").find(b => b.textContent === "Cancel invite");
  assert.ok(cancelBtn, "invited user row shows Cancel invite button");
  await cancelBtn.dispatch("click");
  const confirmCancel = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Cancel invite");
  const cancelAction = confirmCancel.dispatch("click");
  const cancelReq = h.take("/api/requests/invite/cancel");
  assert.deepEqual(JSON.parse(cancelReq.options.body), {id:"inv-1"});
  cancelReq.reply({ok:true});
  await settle();
  h.take("/api/snapshot").reply({...privateSnapshot, workflow: fixture});
  await cancelAction;
});

test("Users view hides Invite, Revoke, Re-approve, and Cancel invite when workflow is blocked or writes are paused", async () => {
  const h = await signedIn();
  const baseFixture = structuredClone(directoryFixture);
  baseFixture.users = [
    {id:"u-approved", name:"Alex Kim", email:"alex@example.com", role:"admin", status:"approved", request_id:"req-alex", reviewed_at:"2026-12-10T10:00:00Z", reviewer:"ops@example.com", device_ids:["1"], services:[]},
    {id:"u-revoked", name:"Sam Ortiz", email:"sam@example.com", role:"member", status:"revoked", request_id:"req-sam", reviewed_at:"2026-12-10T12:00:00Z", reviewer:"alex@example.com", device_ids:[], services:[]},
    {id:"invite:inv-1", name:"maya@example.com", email:"maya@example.com", role:"member", status:"invited", invite_id:"inv-1", invited_at:"2026-12-10T10:00:00Z", invited_by:"alex@example.com", expires_at:"2026-12-17T10:00:00Z", device_ids:[], services:[]},
  ];

  // Baseline: healthy workflow in Google mode shows all four mutation actions.
  h.run(`authMode="google";data.workflow=${JSON.stringify(baseFixture)};location.hash="#users";render();`);
  const hasButton = (root, label) => Boolean(root.querySelectorAll("button").find(b => b.textContent === label));
  assert.equal(hasButton(h.element("main"), "Invite user"), true);
  assert.equal(hasButton(h.element("main"), "Revoke"), true);
  assert.equal(hasButton(h.element("main"), "Re-approve"), true);
  assert.equal(hasButton(h.element("main"), "Cancel invite"), true);

  for (const [label, patch] of [
    ["blocked", { blocked: "policy drift detected", writes_paused: false }],
    ["writes_paused", { blocked: "", writes_paused: true }],
  ]) {
    const restricted = { ...structuredClone(baseFixture), ...patch };
    h.run(`data.workflow=${JSON.stringify(restricted)};location.hash="#users";render();`);
    const main = h.element("main");
    assert.equal(hasButton(main, "Invite user"), false, `Invite user hidden when ${label}`);
    assert.equal(hasButton(main, "Revoke"), false, `Revoke hidden when ${label}`);
    assert.equal(hasButton(main, "Re-approve"), false, `Re-approve hidden when ${label}`);
    assert.equal(hasButton(main, "Cancel invite"), false, `Cancel invite hidden when ${label}`);

    // Drawer must also omit mutation actions for approved, revoked, and invited users.
    const personLinks = main.querySelectorAll(".person-link");
    assert.equal(personLinks.length, 3);
    for (const link of personLinks) {
      await link.dispatch("click");
      const drawer = h.element("drawer");
      assert.equal(hasButton(drawer, "Revoke company access"), false, `drawer Revoke hidden when ${label}`);
      assert.equal(hasButton(drawer, "Re-approve company access"), false, `drawer Re-approve hidden when ${label}`);
      assert.equal(hasButton(drawer, "Cancel invite"), false, `drawer Cancel invite hidden when ${label}`);
    }
  }
});

test("bridge searchable user picker supports autocomplete, normalization, bulk paste, inline validation, and pre-save diff", async () => {
  const h = await signedIn();
  const br = {
    version: 1,
    revision: 4,
    writes: true,
    gateways: {
      "example-gateway": { enabled: true, allowed_users: ["alice@example.com", "bob@example.com"] },
    },
    telemetry: {
      "example-gateway": {
        status: "connected",
        last_poll_at: new Date(Date.now() - 1000).toISOString(),
        served_revision: 4,
        applied_revision: 4,
        client_state: "Running",
        permitted_devices: 3,
      },
    },
    audit: [],
  };
  h.run(`
    data.users = [
      { id: "1", name: "alice", displayName: "Alice Chen", email: "alice@example.com" },
      { id: "2", name: "bob", displayName: "Bob Patel", email: "bob@example.com" },
      { id: "3", name: "carol", displayName: "Carol Lin", email: "carol@example.com" },
    ];
    data.bridge = ${JSON.stringify(br)};
    location.hash = "#bridge";
    render();
  `);

  const input = h.element("bridge-users-example-gateway");
  const listbox = h.element("bridge-listbox-example-gateway");

  // Search for Carol in workspace directory and select from autocomplete using real browser mousedown + click sequence.
  input.value = "carol";
  await input.dispatch("input");
  assert.equal(listbox.hidden, false);
  const options = listbox.querySelectorAll('[role="option"]');
  assert.ok(options.length >= 1);
  assert.match(options[0].textContent, /Carol Lin/);
  assert.match(options[0].textContent, /carol@example\.com/);
  let mousedownPrevented = false;
  await options[0].dispatch("mousedown", { preventDefault() { mousedownPrevented = true; } });
  assert.equal(mousedownPrevented, true, "mousedown should prevent input blur");
  assert.equal(h.element("main").querySelectorAll(".bridge-chip").length, 2, "mousedown alone must not commit option");
  await options[0].dispatch("click");
  assert.equal(h.element("main").querySelector(".bridge-picker-error").textContent, "", "mousedown+click must not trigger duplicate-email error");

  // Chip added and diff preview updated.
  const chipsAfterAdd = h.element("main").querySelectorAll(".bridge-chip").map(c => c.getAttribute("data-email"));
  assert.deepEqual(chipsAfterAdd, ["alice@example.com", "bob@example.com", "carol@example.com"]);
  assert.match(h.element("main").querySelector(".bridge-diff").textContent, /\+1 added \(carol@example\.com\)/);

  // Mixed-case custom email normalizes to lowercase on Enter.
  input.value = "  Dave.Ops@Example.COM  ";
  await input.dispatch("keydown", { key: "Enter", preventDefault() {} });
  assert.ok(h.element("main").querySelectorAll(".bridge-chip").some(c => c.getAttribute("data-email") === "dave.ops@example.com"));

  // Duplicate email is flagged inline and not added twice.
  input.value = "Alice@Example.com";
  await input.dispatch("keydown", { key: "Enter", preventDefault() {} });
  assert.match(h.element("main").querySelector(".bridge-picker-error").textContent, /already in the list/);

  // Bulk paste splits multiple emails and adds valid ones.
  await input.dispatch("paste", {
    preventDefault() {},
    clipboardData: { getData: () => "eve@example.com\nFrank@Example.com" },
  });
  const afterPaste = h.element("main").querySelectorAll(".bridge-chip").map(c => c.getAttribute("data-email"));
  assert.ok(afterPaste.includes("eve@example.com"));
  assert.ok(afterPaste.includes("frank@example.com"));

  // Invalid email blocks Save inline before sending network request.
  input.value = "tag:bridge";
  const save = h.element("main").querySelectorAll("button").find(b => b.textContent === "Save bridge rules");
  await save.dispatch("click");
  assert.equal(h.requests.length, 0);
  assert.match(h.element("main").querySelector(".bridge-picker-error").textContent, /Invalid email/);

  // Removing a saved chip shows -1 removed in diff preview.
  input.value = "";
  const removeBob = h.element("main").querySelectorAll(".bridge-chip-remove").find(b => b.getAttribute("aria-label") === "Remove bob@example.com");
  assert.ok(removeBob);
  await removeBob.dispatch("click");
  assert.match(h.element("main").querySelector(".bridge-diff").textContent, /-1 removed \(bob@example\.com\)/);
});

test("bridge telemetry updates in-place via updateBridgeTelemetryDOM without disturbing unsaved drafts", async () => {
  const h = await signedIn();
  const br = {
    version: 1,
    revision: 5,
    writes: true,
    gateways: { "example-gateway": { enabled: true, allowed_users: ["alice@example.com"] } },
    telemetry: {
      "example-gateway": {
        status: "syncing",
        last_poll_at: new Date(Date.now() - 1000).toISOString(),
        served_revision: 5,
        applied_revision: 4,
        client_state: "Running",
        permitted_devices: 1,
      },
    },
    audit: [],
  };
  h.run(`data.bridge = ${JSON.stringify(br)}; location.hash = "#bridge"; render();`);
  const input = h.element("bridge-users-example-gateway");
  input.value = "draft@example.com";
  assert.match(h.element("main").querySelector(".bridge-reconciliation-strip").textContent, /Syncing/);

  // Simulate telemetry poll response transitioning to Connected.
  h.run(`updateBridgeTelemetryDOM({
    revision: 5,
    telemetry: {
      "example-gateway": {
        status: "connected",
        last_poll_at: new Date(Date.now() - 1000).toISOString(),
        served_revision: 5,
        applied_revision: 5,
        client_state: "Running",
        permitted_devices: 2
      }
    }
  });`);
  const strip = h.element("main").querySelector(".bridge-reconciliation-strip");
  assert.equal(strip.getAttribute("data-status"), "connected");
  assert.match(strip.textContent, /Connected · Synced/);
  assert.match(strip.textContent, /Applied revision 5 of 5/);
  assert.equal(h.element("bridge-users-example-gateway").value, "draft@example.com");

  // External revision advance with an unsaved draft preserves the draft and does not force a re-render.
  h.run(`updateBridgeTelemetryDOM({
    revision: 6,
    telemetry: {
      "example-gateway": {
        status: "syncing",
        last_poll_at: new Date(Date.now() - 1000).toISOString(),
        served_revision: 6,
        applied_revision: 5,
        client_state: "Running",
        permitted_devices: 2
      }
    }
  });`);
  assert.equal(h.requests.length, 0);
  assert.equal(h.element("bridge-users-example-gateway").value, "draft@example.com");

  // When idle (no unsaved draft), an external revision advance triggers a background refresh so Saved revision stays consistent.
  input.value = "";
  h.run(`updateBridgeTelemetryDOM({
    revision: 6,
    telemetry: {
      "example-gateway": {
        status: "connected",
        last_poll_at: new Date(Date.now() - 1000).toISOString(),
        served_revision: 6,
        applied_revision: 6,
        client_state: "Running",
        permitted_devices: 2
      }
    }
  });`);
  const snapReq = h.take("/api/snapshot");
  snapReq.reply({
    ...JSON.parse(JSON.stringify(privateSnapshot)),
    bridge: {
      ...br,
      revision: 6,
      telemetry: {
        "example-gateway": {
          status: "connected",
          last_poll_at: new Date(Date.now() - 1000).toISOString(),
          served_revision: 6,
          applied_revision: 6,
          client_state: "Running",
          permitted_devices: 2,
        },
      },
    },
  });
  await new Promise(r => setImmediate(r));
  assert.match(h.element("main").querySelector(".bridge-meta").textContent, /Saved revision 6/);
  assert.match(h.element("main").querySelector(".bridge-reconciliation-strip").textContent, /Applied revision 6 of 6/);
});

test("bridge picker options use tabindex=-1 and telemetry revision changes defer /api/snapshot while user is busy", async () => {
  const h = await signedIn();
  const br = {
    version: 1,
    revision: 4,
    writes: true,
    gateways: {
      "example-gateway": { enabled: true, allowed_users: [] },
    },
    telemetry: {
      "example-gateway": { status: "connected", served_revision: 4, applied_revision: 4, client_state: "Running", permitted_devices: 1 },
    },
    audit: [],
  };
  h.run(`data.bridge = ${JSON.stringify(br)}; location.hash = "#bridge"; render();`);
  const input = h.element("main").querySelector(".bridge-picker-input");
  input.focus();
  await input.dispatch("focus");
  const userOptions = h.element("main").querySelectorAll(".bridge-listbox button[role='option']");
  assert.ok(userOptions.length > 0, "expected autocomplete options");
  for (const opt of userOptions) {
    assert.equal(opt.getAttribute("tabindex"), "-1", "listbox options must not enter the Tab order");
  }
  input.value = "custom-only@example.com";
  await input.dispatch("input");
  const customOption = h.element("main").querySelector(".bridge-listbox button.custom[role='option']");
  assert.ok(customOption, "expected custom email option");
  assert.equal(customOption.getAttribute("tabindex"), "-1");
  input.value = "";
  await input.dispatch("input");

  // While focus remains in the empty picker input, external revision drift must set pollDeferred
  // instead of firing /api/snapshot on every 2s telemetry poll.
  const snapCountBefore = h.requests.filter((r) => r.path === "/api/snapshot").length;
  h.run(`updateBridgeTelemetryDOM({ revision: 5, telemetry: { "example-gateway": { status: "connected", served_revision: 5, applied_revision: 5, client_state: "Running", permitted_devices: 2 } } });`);
  h.run(`updateBridgeTelemetryDOM({ revision: 5, telemetry: { "example-gateway": { status: "connected", served_revision: 5, applied_revision: 5, client_state: "Running", permitted_devices: 2 } } });`);
  assert.equal(h.requests.filter((r) => r.path === "/api/snapshot").length, snapCountBefore, "must not poll /api/snapshot while picker input is focused");
  assert.equal(h.run("pollDeferred"), true);
});

test("structured planEditor edits existing teams and grants without Advanced JSON and validates inputs inline", async () => {
  const h = await signedIn();
  const structuredFixture = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: true },
      { id: "3", name: "db-prod-01", email: "ops@example.com", eligible: true, approved: true },
    ],
    plan: {
      device_ids: ["1", "2", "3"],
      teams: [
        { name: "developers", device_ids: ["1"] },
        { name: "legacy", device_ids: ["2"] },
      ],
      grants: [
        { team: "developers", destination_ids: ["3"], ports: ["tcp:443", "tcp:22"] },
      ],
    },
  };
  h.run(`data.workflow = ${JSON.stringify(structuredFixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");

  // Manual "Update draft from selections" button is removed.
  assert.equal(modal.querySelectorAll("button").find((b) => b.textContent === "Update draft from selections"), undefined);

  // Switch to Teams tab, edit developers to add device 2, and delete legacy team.
  const teamsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "teams");
  await teamsTab.dispatch("click");
  const editBtns = modal.querySelectorAll("button").filter((b) => b.textContent === "Edit");
  await editBtns[0].dispatch("click");

  // Invalid team name shows inline error.
  const nameInput = modal.querySelector("#plan-team-name");
  nameInput.value = "Bad Name!";
  await nameInput.dispatch("input");
  assert.match(modal.querySelector(".inline-field-error").textContent, /lowercase letter/);
  nameInput.value = "developers";
  await nameInput.dispatch("input");

  // Check workstation-leo (#2) in developers team.
  const dev2Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "2");
  dev2Box.checked = true;
  await dev2Box.dispatch("change");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Save team").dispatch("click");

  // Delete legacy team.
  const delBtns = modal.querySelectorAll("button").filter((b) => b.textContent === "Delete");
  await delBtns[1].dispatch("click");
  assert.equal(teamsTab.textContent, "Teams (1)");

  // Switch to Grants tab, edit developers grant, validate bad port, remove tcp:22 chip, add tcp:5432.
  const grantsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "grants");
  await grantsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Edit").dispatch("click");

  const portInput = modal.querySelector("#plan-allowed-ports");
  portInput.value = "tcp:*";
  await modal.querySelectorAll("button").find((b) => b.textContent === "Add port").dispatch("click");
  assert.match(modal.querySelector(".inline-field-error").textContent, /ranges and wildcards are forbidden/);

  portInput.value = "tcp:5432";
  await modal.querySelectorAll("button").find((b) => b.textContent === "Add port").dispatch("click");

  const removeTcp22 = modal.querySelectorAll("button").find((b) => b.attributes.get("aria-label") === "Remove port tcp:22");
  assert.ok(removeTcp22, "expected removable chip for tcp:22");
  await removeTcp22.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Save grant").dispatch("click");

  // Submit for review without opening Advanced JSON.
  modal.querySelector("#plan-comment").value = "Add Leo to developers and switch port";
  const submit = modal.querySelectorAll("button").find((b) => b.textContent === "Submit for review");
  const action = submit.dispatch("click");
  const req = h.take("/api/workflow/propose");
  const body = JSON.parse(req.options.body);
  assert.deepEqual(body.plan, {
    device_ids: ["1", "2", "3"],
    teams: [{ name: "developers", device_ids: ["1", "2"] }],
    grants: [{ team: "developers", destination_ids: ["3"], ports: ["tcp:443", "tcp:5432"] }],
  });
  assert.equal(body.comment, "Add Leo to developers and switch port");
  req.reply({ ok: true, proposal_id: "prop-structured" });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: structuredFixture });
  await action;
});

test("planEditor Advanced JSON syncs bi-directionally and preserves structured state on invalid JSON", async () => {
  const h = await signedIn();
  const fixture = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "relay-eu", email: "", eligible: true, approved: true },
    ],
    plan: { device_ids: ["1"], teams: [], grants: [] },
  };
  h.run(`data.workflow = ${JSON.stringify(fixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");
  const draft = modal.querySelector("#plan-draft");
  const teamsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "teams");

  // Valid JSON edit updates structured state (including transport_grants preservation).
  draft.value = JSON.stringify({
    device_ids: ["1", "2"],
    teams: [{ name: "ops", device_ids: ["1"] }],
    grants: [],
    transport_grants: [{ kind: "exit-node", source_ids: ["1"], destination_id: "2" }],
  });
  await draft.dispatch("input");
  assert.equal(teamsTab.textContent, "Teams (1)");

  // Invalid JSON shows inline error without losing structured state.
  draft.value = "{not valid json";
  await draft.dispatch("input");
  const advErr = modal.querySelector(".plan-advanced-body .inline-field-error");
  assert.equal(advErr.hidden, false);
  assert.match(advErr.textContent, /valid JSON/);
  assert.equal(teamsTab.textContent, "Teams (1)");
});

test("approvals renders structured proposal_diffs with collapsed raw JSON and supports single-device Approve device flow", async () => {
  const h = await signedIn();
  const diffWorkflow = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: false },
    ],
    proposals: [{
      id: "prop-diff-1",
      revision: 4,
      actor: "maya@example.com",
      status: "pending",
      comment: "Add Leo and staging-db grant",
      created_at: "2026-01-01T12:00:00Z",
      plan: {
        device_ids: ["1", "2"],
        teams: [{ name: "developers", device_ids: ["1", "2"] }],
        grants: [{ team: "developers", destination_ids: ["1"], ports: ["tcp:5432"] }],
      },
    }],
    proposal_diffs: {
      "prop-diff-1": {
        added_devices: ["2"],
        removed_devices: [],
        added_teams: [],
        removed_teams: [],
        updated_teams: [{ name: "developers", added_devices: ["2"], removed_devices: [] }],
        added_grants: [{ team: "developers", destination_ids: ["1"], ports: ["tcp:5432"] }],
        removed_grants: [{ team: "legacy", destination_ids: ["1"], ports: ["tcp:22"] }],
        added_transport: [],
        removed_transport: [],
        updated_transport: [],
      },
    },
  };
  h.run(`data.workflow = ${JSON.stringify(diffWorkflow)}; location.hash = '#access'; render();`);
  const main = h.element("main");

  // Pending proposal renders structured diff rows and hides raw JSON in collapsed details.
  assert.match(main.textContent, /team:developers/);
  assert.match(main.textContent, /Added workstation-leo \(#2\)/);
  assert.match(main.textContent, /grant:developers/);
  assert.match(main.textContent, /tcp:5432/);
  const details = main.querySelector("details");
  assert.ok(details, "expected collapsed raw JSON disclosure on pending proposal");
  assert.equal(details.attributes.has("open"), false);
  assert.equal(details.querySelector("summary").textContent, "View raw JSON");

  // Review and approve modal also displays structured diff and collapsed raw JSON.
  await main.querySelectorAll("button").find((b) => b.textContent === "Review and approve").dispatch("click");
  const modal = h.element("modal");
  assert.match(modal.textContent, /team:developers/);
  assert.equal(modal.querySelector("details").attributes.has("open"), false);
  modal.close();

  // Eligible pending device row has Approve device button (approved row does not).
  const approveBtns = main.querySelectorAll("button").filter((b) => b.textContent === "Approve device");
  assert.equal(approveBtns.length, 1);

  // Clicking Approve device calls /api/workflow/device-approve and opens focused confirmation dialog.
  const startApprove = approveBtns[0].dispatch("click");
  const devReq = h.take("/api/workflow/device-approve");
  assert.deepEqual(JSON.parse(devReq.options.body), {
    id: "2",
    revision: 4,
    inventory: diffWorkflow.inventory,
  });
  devReq.reply({
    ok: true,
    proposal_id: "single-dev-prop",
    diff: {
      added_devices: ["2"],
      removed_devices: [],
      added_teams: [],
      removed_teams: [],
      updated_teams: [],
      added_grants: [],
      removed_grants: [],
      added_transport: [],
      removed_transport: [],
      updated_transport: [],
    },
  });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: diffWorkflow });
  await startApprove;

  assert.equal(modal.open, true);
  assert.match(modal.textContent, /workstation-leo/);
  assert.match(modal.textContent, /leo@example\.com/);
  assert.match(modal.textContent, /personal Taildrop/);
  assert.match(modal.textContent, /Approve workstation-leo \(#2\)/);

  // Cancel proposal rejects the created single-device proposal cleanly.
  const cancelBtn = modal.querySelectorAll("button").find((b) => b.textContent === "Cancel proposal");
  assert.ok(cancelBtn, "expected Cancel proposal button");
  const cancelRun = cancelBtn.dispatch("click");
  const rejectReq = h.take("/api/workflow/reject");
  assert.deepEqual(JSON.parse(rejectReq.options.body), { id: "single-dev-prop" });
  rejectReq.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: diffWorkflow });
  await cancelRun;
  assert.equal(modal.open, false);
});

test("planDiffCard renders device_grants diffs instead of No plan changes", async () => {
  const h = await signedIn();
  const deviceGrantWorkflow = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: true },
      { id: "3", name: "db-prod-01", email: "ops@example.com", eligible: true, approved: true },
    ],
    proposals: [{
      id: "prop-dg-1",
      revision: 4,
      actor: "maya@example.com",
      status: "pending",
      comment: "Update privileged device grants",
      created_at: "2026-01-01T12:00:00Z",
      plan: {
        device_ids: ["1", "2", "3"],
        teams: [],
        grants: [],
        device_grants: [{ destination_id: "3", port: "tcp:22", device_ids: ["2"] }],
      },
    }],
    proposal_diffs: {
      "prop-dg-1": {
        added_devices: [],
        removed_devices: [],
        added_teams: [],
        removed_teams: [],
        updated_teams: [],
        added_grants: [],
        removed_grants: [],
        added_device_grants: [{ destination_id: "3", port: "tcp:5432", device_ids: ["1"] }],
        removed_device_grants: [{ destination_id: "2", port: "tcp:8443", device_ids: ["3"] }],
        updated_device_grants: [{ destination_id: "3", port: "tcp:22", added_devices: ["2"], removed_devices: ["1"] }],
        added_transport: [],
        removed_transport: [],
        updated_transport: [],
      },
    },
  };
  h.run(`data.workflow = ${JSON.stringify(deviceGrantWorkflow)}; location.hash = '#access'; render();`);
  const main = h.element("main");
  assert.doesNotMatch(main.textContent, /No plan changes\./);
  assert.match(main.textContent, /device-grant:tcp:5432 → db-prod-01 \(#3\)/);
  assert.match(main.textContent, /device-grant:tcp:8443 → workstation-leo \(#2\)/);
  assert.match(main.textContent, /device-grant:tcp:22 → db-prod-01 \(#3\)/);
  assert.match(main.textContent, /Added workstation-leo \(#2\) · Removed laptop-maya \(#1\)/);
});

test("planEditor blocks submission with unsaved new team or grant draft and preserves memberships on device uncheck/recheck", async () => {
  const h = await signedIn();
  const fixture = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: true },
      { id: "3", name: "db-prod-01", email: "ops@example.com", eligible: true, approved: true },
    ],
    plan: {
      device_ids: ["1", "2", "3"],
      teams: [{ name: "developers", device_ids: ["1", "2"] }],
      grants: [{ team: "developers", destination_ids: ["2", "3"], ports: ["tcp:443"] }],
    },
  };
  h.run(`data.workflow = ${JSON.stringify(fixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");
  const submit = modal.querySelectorAll("button").find((b) => b.textContent === "Submit for review");
  const modalErr = modal.querySelector(".modal-error");

  // Uncheck device 2 in Devices tab: draft prunes device 2, warning is shown, and re-checking restores team + grant references.
  let dev2Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "2");
  dev2Box.checked = false;
  await dev2Box.dispatch("change");
  assert.match(modal.textContent, /1 unchecked device is still referenced by teams or grants/);
  const prunedDraft = JSON.parse(modal.querySelector("#plan-draft").value);
  assert.deepEqual(prunedDraft.teams, [{ name: "developers", device_ids: ["1"] }]);
  assert.deepEqual(prunedDraft.grants, [{ team: "developers", destination_ids: ["3"], ports: ["tcp:443"] }]);

  dev2Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "2");
  dev2Box.checked = true;
  await dev2Box.dispatch("change");
  const restoredDraft = JSON.parse(modal.querySelector("#plan-draft").value);
  assert.deepEqual(restoredDraft.teams, [{ name: "developers", device_ids: ["1", "2"] }]);
  assert.deepEqual(restoredDraft.grants, [{ team: "developers", destination_ids: ["2", "3"], ports: ["tcp:443"] }]);

  // Open "+ Add team" draft and click Submit without saving -> blocked with inline error, no API call.
  const teamsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "teams");
  await teamsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "+ Add team").dispatch("click");
  modal.querySelector("#plan-team-name").value = "ops";
  await modal.querySelector("#plan-team-name").dispatch("input");
  await submit.dispatch("click");
  assert.equal(modalErr.hidden, false);
  assert.match(modalErr.textContent, /unsaved new team/i);
  assert.equal(h.requests.length, 0);

  // Cancel new team clears error.
  await modal.querySelectorAll(".plan-card-actions button").find((b) => b.textContent === "Cancel").dispatch("click");
  assert.equal(modalErr.hidden, true);

  // Open "+ Add grant" draft and click Submit without saving -> blocked with inline error, no API call.
  const grantsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "grants");
  await grantsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "+ Add grant").dispatch("click");
  await submit.dispatch("click");
  assert.equal(modalErr.hidden, false);
  assert.match(modalErr.textContent, /unsaved new grant/i);
  assert.equal(h.requests.length, 0);
});

test("Approve device button disables while request is in flight and blocks double-click duplicate proposals", async () => {
  const h = await signedIn();
  const wf = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: false },
    ],
  };
  h.run(`data.workflow = ${JSON.stringify(wf)}; location.hash = '#access'; render();`);
  const main = h.element("main");
  const approveBtn = main.querySelectorAll("button").find((b) => b.textContent === "Approve device");
  assert.ok(approveBtn);
  assert.equal(approveBtn.disabled, false);

  // First click disables button immediately; second click while in-flight is ignored.
  const firstClick = approveBtn.dispatch("click");
  assert.equal(approveBtn.disabled, true);
  await approveBtn.dispatch("click");
  assert.equal(h.requests.filter((r) => r.path === "/api/workflow/device-approve").length, 1);

  const req = h.take("/api/workflow/device-approve");
  req.reply({ error: "temporary error" }, 503);
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: wf });
  await firstClick;
  assert.equal(approveBtn.disabled, false);
});

test("planEditor drops emptied teams and grants in prunedPlan when unchecking sole member or sole destination", async () => {
  const h = await signedIn();
  const fixture = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: true },
      { id: "3", name: "db-prod-01", email: "ops@example.com", eligible: true, approved: true },
    ],
    plan: {
      device_ids: ["1", "2", "3"],
      teams: [
        { name: "solo-team", device_ids: ["1"] },
        { name: "ops-team", device_ids: ["2"] },
      ],
      grants: [
        { team: "solo-team", destination_ids: ["3"], ports: ["tcp:443"] },
        { team: "ops-team", destination_ids: ["3"], ports: ["tcp:5432"] },
      ],
    },
  };
  h.run(`data.workflow = ${JSON.stringify(fixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");

  // Uncheck device 1 (sole member of solo-team): solo-team and its grant are dropped from pruned draft, while ops-team + grant remain.
  let dev1Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "1");
  dev1Box.checked = false;
  await dev1Box.dispatch("change");
  let draft = JSON.parse(modal.querySelector("#plan-draft").value);
  assert.deepEqual(draft.teams, [{ name: "ops-team", device_ids: ["2"] }]);
  assert.deepEqual(draft.grants, [{ team: "ops-team", destination_ids: ["3"], ports: ["tcp:5432"] }]);

  // Also uncheck device 3 (sole destination of ops-team grant): ops-team stays, but ops-team grant is dropped.
  let dev3Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "3");
  dev3Box.checked = false;
  await dev3Box.dispatch("change");
  draft = JSON.parse(modal.querySelector("#plan-draft").value);
  assert.deepEqual(draft.teams, [{ name: "ops-team", device_ids: ["2"] }]);
  assert.deepEqual(draft.grants, []);

  // Re-checking devices 1 and 3 restores both teams and both grants non-destructively.
  dev1Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "1");
  dev1Box.checked = true;
  await dev1Box.dispatch("change");
  dev3Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "3");
  dev3Box.checked = true;
  await dev3Box.dispatch("change");
  draft = JSON.parse(modal.querySelector("#plan-draft").value);
  assert.deepEqual(draft.teams, fixture.plan.teams);
  assert.deepEqual(draft.grants, fixture.plan.grants);
});

test("planEditor blocks Submit for review when an existing team or grant edit card is open", async () => {
  const h = await signedIn();
  const fixture = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "3", name: "db-prod-01", email: "ops@example.com", eligible: true, approved: true },
    ],
    plan: {
      device_ids: ["1", "3"],
      teams: [{ name: "developers", device_ids: ["1"] }],
      grants: [{ team: "developers", destination_ids: ["3"], ports: ["tcp:443"] }],
    },
  };
  h.run(`data.workflow = ${JSON.stringify(fixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");
  const submit = modal.querySelectorAll("button").find((b) => b.textContent === "Submit for review");
  const modalErr = modal.querySelector(".modal-error");

  // Open existing team edit card and type an invalid team name -> Submit is blocked without sending API request.
  const teamsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "teams");
  await teamsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Edit").dispatch("click");
  modal.querySelector("#plan-team-name").value = "INVALID_NAME";
  await modal.querySelector("#plan-team-name").dispatch("input");
  await submit.dispatch("click");
  assert.equal(modalErr.hidden, false);
  assert.match(modalErr.textContent, /open team editor/i);
  assert.equal(h.requests.length, 0);

  // Cancel discards edits without deleting the team and clears the error.
  await modal.querySelectorAll(".plan-card-actions button").find((b) => b.textContent === "Cancel").dispatch("click");
  assert.equal(modalErr.hidden, true);
  assert.deepEqual(JSON.parse(modal.querySelector("#plan-draft").value).teams, [{ name: "developers", device_ids: ["1"] }]);

  // Open existing grant edit card and type an unadded port -> Submit is blocked without sending API request.
  const grantsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "grants");
  await grantsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Edit").dispatch("click");
  modal.querySelector("#plan-allowed-ports").value = "tcp:8080";
  await modal.querySelector("#plan-allowed-ports").dispatch("input");
  await submit.dispatch("click");
  assert.equal(modalErr.hidden, false);
  assert.match(modalErr.textContent, /open grant editor/i);
  assert.equal(h.requests.length, 0);

  // Cancel closes the grant edit card and clears the error.
  await modal.querySelectorAll(".plan-card-actions button").find((b) => b.textContent === "Cancel").dispatch("click");
  assert.equal(modalErr.hidden, true);
});

test("planEditor Cancel discards edits to existing team and grant without mutating summary or draft.value", async () => {
  const h = await signedIn();
  const fixture = {
    ...workflowFixture,
    devices: [
      { id: "1", name: "laptop-maya", email: "maya@example.com", eligible: true, approved: true },
      { id: "2", name: "workstation-leo", email: "leo@example.com", eligible: true, approved: true },
      { id: "3", name: "db-prod-01", email: "ops@example.com", eligible: true, approved: true },
    ],
    plan: {
      device_ids: ["1", "2", "3"],
      teams: [
        { name: "developers", device_ids: ["1"] },
        { name: "ops", device_ids: ["2"] },
      ],
      grants: [{ team: "developers", destination_ids: ["3"], ports: ["tcp:443"] }],
    },
  };
  h.run(`data.workflow = ${JSON.stringify(fixture)}; location.hash = '#access'; render(); planEditor();`);
  const modal = h.element("modal");
  const draft = modal.querySelector("#plan-draft");
  const initialDraftValue = draft.value;

  // Edit existing team name and members, verify draft.value is not mutated in place, then Cancel.
  const teamsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "teams");
  await teamsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Edit").dispatch("click");

  const nameInput = modal.querySelector("#plan-team-name");
  nameInput.value = "platform";
  await nameInput.dispatch("input");
  const dev1Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "1");
  dev1Box.checked = false;
  await dev1Box.dispatch("change");
  const dev2Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "2");
  dev2Box.checked = true;
  await dev2Box.dispatch("change");

  assert.equal(draft.value, initialDraftValue, "editing an existing team must not mutate draft.value before Save");

  await modal.querySelectorAll(".plan-card-actions button").find((b) => b.textContent === "Cancel").dispatch("click");
  assert.equal(draft.value, initialDraftValue, "Cancel must leave draft.value unchanged");
  const teamSummary = modal.querySelectorAll(".plan-item-summary")[0].textContent;
  assert.match(teamSummary, /developers/);
  assert.match(teamSummary, /1 member/);
  assert.doesNotMatch(teamSummary, /platform/);

  // Edit existing grant team, destinations, and ports, verify draft.value is not mutated in place, then Cancel.
  const grantsTab = modal.querySelectorAll("button").find((b) => b.attributes.get("data-plan-tab") === "grants");
  await grantsTab.dispatch("click");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Edit").dispatch("click");

  const teamSelect = modal.querySelector("#plan-grant-team");
  teamSelect.value = "ops";
  await teamSelect.dispatch("change");
  const dest3Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "3");
  dest3Box.checked = false;
  await dest3Box.dispatch("change");
  const dest2Box = modal.querySelectorAll('input[type="checkbox"]').find((i) => i.value === "2");
  dest2Box.checked = true;
  await dest2Box.dispatch("change");
  await modal.querySelector(".chip-remove").dispatch("click");
  const portInput = modal.querySelector("#plan-allowed-ports");
  portInput.value = "tcp:5432";
  await modal.querySelectorAll("button").find((b) => b.textContent === "Add port").dispatch("click");

  assert.equal(draft.value, initialDraftValue, "editing an existing grant must not mutate draft.value before Save");

  await modal.querySelectorAll(".plan-card-actions button").find((b) => b.textContent === "Cancel").dispatch("click");
  assert.equal(draft.value, initialDraftValue, "Cancel must leave draft.value unchanged");
  const grantSummary = modal.querySelectorAll(".plan-item-summary")[0].textContent;
  assert.match(grantSummary, /developers/);
  assert.match(grantSummary, /db-prod-01/);
  assert.match(grantSummary, /tcp:443/);
  assert.doesNotMatch(grantSummary, /ops/);
  assert.doesNotMatch(grantSummary, /workstation-leo/);
  assert.doesNotMatch(grantSummary, /tcp:5432/);
});

test("SSH logins card shows origin badges, hides Edit/Revoke for config-pinned rules, and creates/reviews proposals", async () => {
  const h = await signedIn();
  const sshWorkflow = structuredClone(workflowFixture);
  sshWorkflow.users = [
    { id: "a".repeat(64), email: "alice@example.com", name: "Alice", device_ids: ["1"], status: "approved" },
  ];
  sshWorkflow.devices = [
    { id: "1", name: "dev-laptop", email: "alice@example.com", approved: true, eligible: true },
    { id: "2", name: "prod-bastion", email: "ops@example.com", approved: true, eligible: true },
  ];
  sshWorkflow.plan = {
    device_ids: ["1", "2"],
    teams: [{ name: "ops", device_ids: ["1"] }],
    grants: [{ team: "ops", destination_ids: ["2"], ports: ["tcp:22"] }],
  };
  sshWorkflow.ssh_rules = [
    {
      type: "identity",
      origin: "ledger",
      source_user_id: "a".repeat(64),
      source_email: "alice@example.com",
      destination_id: "2",
      user: "deploy",
      action: "accept",
      active: true,
    },
    {
      type: "device",
      origin: "config",
      source_id: "1",
      destination_id: "2",
      user: "reviewer",
      action: "accept",
      active: true,
    },
  ];
  h.run(`data.workflow = ${JSON.stringify(sshWorkflow)}; location.hash = "#access"; render();`);

  const rows = h.element("main").querySelectorAll(".ssh-rule-row");
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /alice@example\.com -> prod-bastion \(#2\) as deploy · accept/);
  assert.ok(rows[0].querySelectorAll("button").some(b => b.textContent === "Edit"));
  assert.ok(rows[0].querySelectorAll("button").some(b => b.textContent === "Revoke"));
  assert.match(rows[1].textContent, /dev-laptop \(#1\) -> prod-bastion \(#2\) as reviewer · accept/);
  assert.match(rows[1].textContent, /Config-pinned/);
  assert.equal(rows[1].querySelectorAll("button").length, 0);

  // Open Add SSH rule modal and verify segmented toggle + live preview + proposal submit.
  const addBtn = h.element("main").querySelectorAll("button").find(b => b.textContent === "Add SSH rule");
  assert.ok(addBtn);
  await addBtn.dispatch("click");
  const modal = h.element("modal");
  assert.match(modal.textContent, /Add SSH rule/);
  assert.match(modal.textContent, /Verified user \(identity\)/);
  assert.match(modal.textContent, /Approved device/);

  const hostInput = modal.querySelector("#ssh-host-account");
  hostInput.value = "opsuser";
  await hostInput.dispatch("input");
  assert.match(modal.querySelector(".ssh-preview-line").textContent, /alice@example\.com -> prod-bastion \(#2\) as opsuser · accept · Active \(tcp:22 granted\)/);

  const createBtn = modal.querySelectorAll("button").find(b => b.textContent === "Create proposal");
  const proposeAction = createBtn.dispatch("click");
  const req = h.take("/api/workflow/ssh-propose");
  assert.equal(req.options.headers["X-CSRF-Token"], "original-csrf");
  const body = JSON.parse(req.options.body);
  assert.equal(body.ssh_operation, "add");
  assert.equal(body.ssh_rule.type, "identity");
  assert.equal(body.ssh_rule.source_user_id, "a".repeat(64));
  assert.equal(body.ssh_rule.destination_id, "2");
  assert.equal(body.ssh_rule.user, "opsuser");
  assert.equal(body.ssh_rule.action, "accept");
  assert.equal(body.ssh_rule.check_period, "");
  req.reply({
    ok: true,
    proposal_id: "prop-ssh-1",
    projected_ssh: [{ source_id: "1", destination_id: "2", user: "opsuser", action: "accept", active: true }],
  });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: sshWorkflow });
  await proposeAction;
  assert.match(h.element("modal").textContent, /Review SSH rule proposal/);
  assert.ok(h.element("modal").querySelectorAll("button").some(b => b.textContent === "Approve and apply"));
});

test("SSH add and revoke dialogs refresh workflow state on 409 conflict before retry", async () => {
  const h = await signedIn();
  const sshWorkflow = structuredClone(workflowFixture);
  sshWorkflow.revision = 5;
  sshWorkflow.inventory = "inv-old";
  sshWorkflow.users = [
    { id: "a".repeat(64), email: "alice@example.com", name: "Alice", device_ids: ["1"], status: "approved" },
  ];
  sshWorkflow.devices = [
    { id: "1", name: "dev-laptop", email: "alice@example.com", approved: true, eligible: true },
    { id: "2", name: "prod-bastion", email: "ops@example.com", approved: true, eligible: true },
  ];
  sshWorkflow.ssh_rules = [
    {
      type: "identity",
      origin: "ledger",
      source_user_id: "a".repeat(64),
      source_email: "alice@example.com",
      destination_id: "2",
      user: "deploy",
      action: "accept",
      active: true,
    },
  ];
  const refreshedWorkflow = structuredClone(sshWorkflow);
  refreshedWorkflow.revision = 6;
  refreshedWorkflow.inventory = "inv-new";

  h.run(`data.workflow = ${JSON.stringify(sshWorkflow)}; location.hash = "#access"; render();`);

  // 1. Add dialog refreshes on 409 and sends updated revision/inventory on retry.
  const addBtn = h.element("main").querySelectorAll("button").find(b => b.textContent === "Add SSH rule");
  await addBtn.dispatch("click");
  const modal = h.element("modal");
  const hostInput = modal.querySelector("#ssh-host-account");
  hostInput.value = "opsuser";
  await hostInput.dispatch("input");
  const createBtn = modal.querySelectorAll("button").find(b => b.textContent === "Create proposal");

  const firstTry = createBtn.dispatch("click");
  const req1 = h.take("/api/workflow/ssh-propose");
  assert.equal(JSON.parse(req1.options.body).revision, 5);
  assert.equal(JSON.parse(req1.options.body).inventory, "inv-old");
  req1.reply({ error: "stale revision" }, 409);
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: refreshedWorkflow });
  await firstTry;
  assert.equal(createBtn.disabled, false);
  assert.match(modal.querySelector(".modal-error").textContent, /stale revision/);

  const secondTry = createBtn.dispatch("click");
  const req2 = h.take("/api/workflow/ssh-propose");
  assert.equal(JSON.parse(req2.options.body).revision, 6);
  assert.equal(JSON.parse(req2.options.body).inventory, "inv-new");
  req2.reply({ ok: true, proposal_id: "prop-ssh-retry", projected_ssh: [] });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: refreshedWorkflow });
  await secondTry;

  // 2. Revoke dialog refreshes on 409 and sends updated revision/inventory on retry.
  h.run(`data.workflow = ${JSON.stringify(sshWorkflow)}; location.hash = "#access"; render();`);
  const revokeBtn = h.element("main").querySelectorAll(".ssh-revoke-btn")[0];
  await revokeBtn.dispatch("click");
  const revokeModal = h.element("modal");
  const confirmBtn = revokeModal.querySelectorAll("button").find(b => b.textContent === "Create revoke proposal");

  const revTry1 = confirmBtn.dispatch("click");
  const rreq1 = h.take("/api/workflow/ssh-propose");
  assert.equal(JSON.parse(rreq1.options.body).revision, 5);
  rreq1.reply({ error: "stale revision" }, 409);
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: refreshedWorkflow });
  await revTry1;
  assert.equal(confirmBtn.disabled, false);
  assert.match(revokeModal.querySelector(".modal-error").textContent, /stale revision/);

  const revTry2 = confirmBtn.dispatch("click");
  const rreq2 = h.take("/api/workflow/ssh-propose");
  assert.equal(JSON.parse(rreq2.options.body).revision, 6);
  assert.equal(JSON.parse(rreq2.options.body).inventory, "inv-new");
  rreq2.reply({ ok: true, proposal_id: "prop-ssh-rev-retry", projected_ssh: [] });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: refreshedWorkflow });
  await revTry2;
});

test("Revoke SSH rule opens removal confirmation dialog and sends revoke operation", async () => {
  const h = await signedIn();
  const sshWorkflow = structuredClone(workflowFixture);
  sshWorkflow.users = [
    { id: "a".repeat(64), email: "alice@example.com", name: "Alice", device_ids: ["1"], status: "approved" },
  ];
  sshWorkflow.devices = [
    { id: "1", name: "dev-laptop", email: "alice@example.com", approved: true, eligible: true },
    { id: "2", name: "prod-bastion", email: "ops@example.com", approved: true, eligible: true },
  ];
  sshWorkflow.ssh_rules = [
    {
      type: "identity",
      origin: "ledger",
      source_user_id: "a".repeat(64),
      source_email: "alice@example.com",
      destination_id: "2",
      user: "deploy",
      action: "accept",
      active: true,
    },
  ];
  h.run(`data.workflow = ${JSON.stringify(sshWorkflow)}; location.hash = "#access"; render();`);
  const revokeBtn = h.element("main").querySelectorAll(".ssh-revoke-btn")[0];
  await revokeBtn.dispatch("click");
  assert.match(h.element("modal").textContent, /Revoke SSH rule/);
  assert.match(h.element("modal").querySelector(".ssh-diff-removed").textContent, /alice@example\.com -> prod-bastion \(#2\) as deploy/);

  const confirmBtn = h.element("modal").querySelectorAll("button").find(b => b.textContent === "Create revoke proposal");
  const revokeAction = confirmBtn.dispatch("click");
  const req = h.take("/api/workflow/ssh-propose");
  const body = JSON.parse(req.options.body);
  assert.equal(body.ssh_operation, "revoke");
  assert.equal(body.ssh_rule.user, "deploy");
  req.reply({ ok: true, proposal_id: "prop-ssh-2", projected_ssh: [] });
  await settle();
  h.take("/api/snapshot").reply({ ...privateSnapshot, workflow: sshWorkflow });
  await revokeAction;
  assert.match(h.element("modal").textContent, /Review SSH rule revocation/);
});

test("SSH rule dialog disables submit with inline message when devices or users are empty and previews effective_plan", async () => {
  const h = await signedIn();

  // 1. No approved devices: submit disabled with inline message in both tabs.
  const noDevicesWorkflow = structuredClone(workflowFixture);
  noDevicesWorkflow.users = [
    { id: "a".repeat(64), email: "alice@example.com", name: "Alice", device_ids: [], status: "approved" },
  ];
  noDevicesWorkflow.devices = [
    { id: "1", name: "pending-laptop", email: "alice@example.com", approved: false, eligible: true },
  ];
  noDevicesWorkflow.ssh_rules = [];
  h.run(`data.workflow = ${JSON.stringify(noDevicesWorkflow)}; location.hash = "#access"; render();`);
  await h.element("main").querySelectorAll("button").find(b => b.textContent === "Add SSH rule").dispatch("click");
  let modal = h.element("modal");
  let createBtn = modal.querySelectorAll("button").find(b => b.textContent === "Create proposal");
  assert.equal(createBtn.disabled, true);
  assert.equal(modal.querySelector(".ssh-availability-notice").hidden, false);
  assert.match(modal.querySelector(".ssh-availability-notice").textContent, /Approve at least one device/);
  modal.close();

  // 2. Approved devices exist, no verified users: defaults to device (enabled), switching to identity disables submit with inline notice.
  const noUsersWorkflow = structuredClone(workflowFixture);
  noUsersWorkflow.users = [];
  noUsersWorkflow.devices = [
    { id: "1", name: "dev-laptop", email: "alice@example.com", approved: true, eligible: true },
    { id: "2", name: "prod-bastion", email: "ops@example.com", approved: true, eligible: true },
  ];
  noUsersWorkflow.plan = {
    device_ids: ["1", "2"],
    teams: [{ name: "ops", device_ids: ["1"] }],
    grants: [{ team: "ops", destination_ids: ["2"], ports: ["tcp:22"] }],
    device_grants: [],
  };
  // effective_plan removes the quarantined source device, so preview must show Inactive.
  noUsersWorkflow.effective_plan = {
    device_ids: ["2"],
    teams: [{ name: "ops", device_ids: [] }],
    grants: [{ team: "ops", destination_ids: ["2"], ports: ["tcp:22"] }],
    device_grants: [],
  };
  noUsersWorkflow.ssh_rules = [];
  h.run(`data.workflow = ${JSON.stringify(noUsersWorkflow)}; location.hash = "#access"; render();`);
  await h.element("main").querySelectorAll("button").find(b => b.textContent === "Add SSH rule").dispatch("click");
  modal = h.element("modal");
  createBtn = modal.querySelectorAll("button").find(b => b.textContent === "Create proposal");
  assert.equal(createBtn.disabled, false);
  assert.equal(modal.querySelector(".ssh-availability-notice").hidden, true);
  assert.match(modal.querySelector(".ssh-preview-line").textContent, /Inactive \(no tcp:22 grant in current plan\)/);

  const identityTab = modal.querySelectorAll("button").find(b => b.textContent === "Verified user (identity)");
  await identityTab.dispatch("click");
  assert.equal(createBtn.disabled, true);
  assert.equal(modal.querySelector(".ssh-availability-notice").hidden, false);
  assert.match(modal.querySelector(".ssh-availability-notice").textContent, /No verified users/);

  const deviceTab = modal.querySelectorAll("button").find(b => b.textContent === "Approved device");
  await deviceTab.dispatch("click");
  assert.equal(createBtn.disabled, false);
  assert.equal(modal.querySelector(".ssh-availability-notice").hidden, true);
});

test("Machines shows amber Expires in Xd badges and filters via Expiring soon dropdown and qualifiers", async () => {
  const now = Date.now();
  const isoInDays = (days) => new Date(now + days * 86400000).toISOString();
  const snap = {
    ...privateSnapshot,
    nodes: [
      { id: "1", givenName: "soon-laptop", name: "soon-laptop", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: isoInDays(14) },
      { id: "2", givenName: "urgent-box", name: "urgent-box", ipAddresses: ["100.64.0.3"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: false, os: "Windows", expiry: isoInDays(5) },
      { id: "3", givenName: "healthy-phone", name: "healthy-phone", ipAddresses: ["100.64.0.4"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "iOS", expiry: isoInDays(60) },
      { id: "4", givenName: "no-expiry-srv", name: "no-expiry-srv", ipAddresses: ["100.64.0.5"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "Linux", expiry: "" },
      { id: "5", givenName: "expired-host", name: "expired-host", ipAddresses: ["100.64.0.6"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: false, os: "Linux", expiry: isoInDays(-2) },
    ],
  };
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#machines'; render();`);
  const rows = () => h.element("main").querySelectorAll("tbody tr");
  const rowByName = (name) => rows().find((r) => r.textContent.includes(name));

  assert.match(rowByName("soon-laptop").textContent, /Expires in 14d/);
  assert.match(rowByName("urgent-box").textContent, /Expires in 5d/);
  assert.doesNotMatch(rowByName("healthy-phone").textContent, /Expires in/);
  assert.match(rowByName("no-expiry-srv").textContent, /No expiry/);
  assert.doesNotMatch(rowByName("no-expiry-srv").textContent, /Expires in/);
  assert.match(rowByName("expired-host").textContent, /Expired/);
  assert.doesNotMatch(rowByName("expired-host").textContent, /Expires in/);

  const statusSelect = h.element("main").querySelector("select");
  assert.ok(statusSelect.querySelectorAll("option").some((o) => o.getAttribute("value") === "expiring-soon" && o.textContent === "Expiring soon"));
  statusSelect.value = "expiring-soon";
  await statusSelect.dispatch("change");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent).sort(), ["soon-laptop", "urgent-box"]);

  statusSelect.value = "all";
  await statusSelect.dispatch("change");
  const search = h.element("main").querySelectorAll("input").find((i) => i.getAttribute("aria-label") === "Search machines");
  search.value = "status:expiring-soon";
  await search.dispatch("input");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent).sort(), ["soon-laptop", "urgent-box"]);

  search.value = "property:expiring-soon";
  await search.dispatch("input");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent).sort(), ["soon-laptop", "urgent-box"]);
});

test("Machine key expiry toggle works from row menu and device drawer with confirmation and workflow notice", async () => {
  const now = Date.now();
  const soonIso = new Date(now + 14 * 86400000).toISOString();
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: workflowFixture,
    nodes: [
      { id: "1", givenName: "alice-macbook", name: "alice-macbook", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: soonIso },
      { id: "2", givenName: "build-01", name: "build-01", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "Linux", expiry: "" },
    ],
  };
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#machines'; render();`);

  // Row menu shows Disable key expiry… for expiring node and Enable key expiry… for no-expiry node.
  const menus = h.element("main").querySelectorAll(".menu");
  assert.ok(menus[0].querySelectorAll("button").some((b) => b.textContent === "Disable key expiry…"));
  assert.ok(menus[1].querySelectorAll("button").some((b) => b.textContent === "Enable key expiry…"));

  // Open device drawer for alice-macbook and click Disable key expiry…
  const openAlice = h.element("main").querySelectorAll(".device-link").find((b) => b.textContent === "alice-macbook");
  await openAlice.dispatch("click");
  assert.match(h.element("drawer").textContent, /Key expiry/);
  assert.match(h.element("drawer").textContent, /\(in 14 days\)/);

  const drawerDisableBtn = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Disable key expiry…");
  assert.ok(drawerDisableBtn);
  await drawerDisableBtn.dispatch("click");
  assert.match(h.element("modal").textContent, /Tailgate approval expiry and workload pin deadlines still remain enforced/);

  const confirmInput = h.element("modal").querySelector("#device-change");
  confirmInput.value = "alice-macbook";
  const submitDisable = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Disable key expiry");
  const reqPromise = submitDisable.dispatch("click");
  const req = h.take("/api/machines/1/expiry");
  assert.equal(req.options.headers["X-CSRF-Token"], "original-csrf");
  assert.deepEqual(JSON.parse(req.options.body), { mode: "disable", confirmation: "alice-macbook" });
  req.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply({
    ...snap,
    nodes: [
      { ...snap.nodes[0], expiry: "" },
      snap.nodes[1],
    ],
  });
  await reqPromise;

  // Re-open alice-macbook and verify Enable key expiry… is now offered.
  const openAlice2 = h.element("main").querySelectorAll(".device-link").find((b) => b.textContent === "alice-macbook");
  await openAlice2.dispatch("click");
  const drawerEnableBtn = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Enable key expiry…");
  assert.ok(drawerEnableBtn);
  await drawerEnableBtn.dispatch("click");
  const confirmInput2 = h.element("modal").querySelector("#device-change");
  confirmInput2.value = "alice-macbook";
  const submitEnable = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Enable key expiry");
  const reqPromise2 = submitEnable.dispatch("click");
  const req2 = h.take("/api/machines/1/expiry");
  assert.deepEqual(JSON.parse(req2.options.body), { mode: "enable", confirmation: "alice-macbook" });
  req2.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply(snap);
  await reqPromise2;
});

test("Machine key expiry toggle is hidden when workflow.writes is false or node is already expired", async () => {
  const now = Date.now();
  const soonIso = new Date(now + 14 * 86400000).toISOString();
  const expiredIso = new Date(now - 2 * 86400000).toISOString();

  // Workflow mode with access writes disabled hides key expiry controls even when device writes=true.
  const noAccessWritesSnap = {
    ...privateSnapshot,
    writes: true,
    workflow: { ...workflowFixture, writes: false },
    nodes: [
      { id: "1", givenName: "alice-macbook", name: "alice-macbook", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: soonIso },
    ],
  };
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(noAccessWritesSnap)}; location.hash = '#machines'; render();`);
  const menuButtons = h.element("main").querySelector(".menu").querySelectorAll("button").map((b) => b.textContent);
  assert.ok(!menuButtons.some((t) => /key expiry/i.test(t)), "row menu hides key expiry when workflow.writes is false");
  await h.element("main").querySelector(".device-link").dispatch("click");
  assert.equal(h.element("drawer").querySelector(".drawer-key-expiry-section"), null, "drawer hides Key expiry section when workflow.writes is false");
  h.element("drawer").close();

  // Expired node hides key expiry controls even when workflow.writes=true.
  const expiredNodeSnap = {
    ...privateSnapshot,
    writes: true,
    workflow: workflowFixture,
    nodes: [
      { id: "1", givenName: "expired-host", name: "expired-host", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: false, os: "Linux", expiry: expiredIso },
    ],
  };
  h.run(`data = ${JSON.stringify(expiredNodeSnap)}; location.hash = '#machines'; render();`);
  const expiredMenuButtons = h.element("main").querySelector(".menu").querySelectorAll("button").map((b) => b.textContent);
  assert.ok(!expiredMenuButtons.some((t) => /key expiry/i.test(t)), "row menu hides key expiry for expired device");
  await h.element("main").querySelector(".device-link").dispatch("click");
  assert.equal(h.element("drawer").querySelector(".drawer-key-expiry-section"), null, "drawer hides Key expiry section for expired device");
  h.element("drawer").close();

  // Blocked workflow hides key expiry controls.
  const blockedSnap = {
    ...privateSnapshot,
    writes: true,
    workflow: { ...workflowFixture, writes: true, blocked: "reconciliation required" },
    nodes: [
      { id: "1", givenName: "alice-macbook", name: "alice-macbook", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: soonIso },
    ],
  };
  h.run(`data = ${JSON.stringify(blockedSnap)}; location.hash = '#machines'; render();`);
  assert.ok(!h.element("main").querySelector(".menu").querySelectorAll("button").some((b) => /key expiry/i.test(b.textContent)), "row menu hides key expiry when workflow is blocked");
  await h.element("main").querySelector(".device-link").dispatch("click");
  assert.equal(h.element("drawer").querySelector(".drawer-key-expiry-section"), null, "drawer hides Key expiry section when workflow is blocked");
  h.element("drawer").close();

  // Paused workflow writes hides key expiry controls.
  const pausedSnap = {
    ...privateSnapshot,
    writes: true,
    workflow: { ...workflowFixture, writes: true, writes_paused: true },
    nodes: [
      { id: "1", givenName: "alice-macbook", name: "alice-macbook", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: soonIso },
    ],
  };
  h.run(`data = ${JSON.stringify(pausedSnap)}; location.hash = '#machines'; render();`);
  assert.ok(!h.element("main").querySelector(".menu").querySelectorAll("button").some((b) => /key expiry/i.test(b.textContent)), "row menu hides key expiry when workflow writes are paused");
  await h.element("main").querySelector(".device-link").dispatch("click");
  assert.equal(h.element("drawer").querySelector(".drawer-key-expiry-section"), null, "drawer hides Key expiry section when workflow writes are paused");
  h.element("drawer").close();

  // Workload receipt with no Headscale expiry hides "Enable key expiry…", while finite expiry still allows "Disable key expiry…".
  const workloadSnap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      devices: [
        { id: "1", approved: true, device_class: "workload" },
        { id: "2", approved: true, device_class: "workload" },
      ],
    },
    nodes: [
      { id: "1", givenName: "workload-no-expiry", name: "workload-no-expiry", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "Linux", expiry: "" },
      { id: "2", givenName: "workload-finite", name: "workload-finite", ipAddresses: ["100.64.0.11"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "Linux", expiry: soonIso },
    ],
  };
  h.run(`data = ${JSON.stringify(workloadSnap)}; location.hash = '#machines'; render();`);
  const wfRows = h.element("main").querySelectorAll("tbody tr");
  const wfRowByName = (name) => wfRows.find((r) => r.textContent.includes(name));
  assert.ok(!wfRowByName("workload-no-expiry").querySelector(".menu").querySelectorAll("button").some((b) => /key expiry/i.test(b.textContent)), "row menu hides Enable key expiry for workload with no expiry");
  assert.ok(wfRowByName("workload-finite").querySelector(".menu").querySelectorAll("button").some((b) => b.textContent === "Disable key expiry…"), "row menu still allows Disable key expiry for workload with finite expiry");
  await wfRowByName("workload-no-expiry").querySelector(".device-link").dispatch("click");
  assert.equal(h.element("drawer").querySelector(".drawer-key-expiry-section"), null, "drawer hides Key expiry section for workload with no expiry");
  h.element("drawer").close();
  await wfRowByName("workload-finite").querySelector(".device-link").dispatch("click");
  assert.ok(h.element("drawer").querySelector(".drawer-key-expiry-section"), "drawer shows Key expiry section for workload with finite expiry");
});

test("Workflow approval_expiry drives Expiring soon badges and filters while keeping Headscale Key expiry accurate", async () => {
  const now = Date.now();
  const isoInDays = (days) => new Date(now + days * 86400000).toISOString();
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      devices: [
        { id: "1", approved: true, device_class: "personal", approval_expiry: isoInDays(10), expiry_disabled: false },
        { id: "2", approved: true, device_class: "personal", approval_expiry: isoInDays(10), expiry_disabled: true },
        { id: "3", approved: true, device_class: "personal", approval_expiry: isoInDays(8), expiry_disabled: false },
        { id: "4", approved: true, device_class: "personal", approval_expiry: isoInDays(60), expiry_disabled: false },
      ],
    },
    nodes: [
      { id: "1", givenName: "tagged-human", name: "tagged-human", ipAddresses: ["100.64.0.2"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: "" },
      { id: "2", givenName: "approval-exempt", name: "approval-exempt", ipAddresses: ["100.64.0.3"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "macOS", expiry: "" },
      { id: "3", givenName: "both-expiries", name: "both-expiries", ipAddresses: ["100.64.0.4"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "Linux", expiry: isoInDays(20) },
      { id: "4", givenName: "healthy-human", name: "healthy-human", ipAddresses: ["100.64.0.5"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true, os: "iOS", expiry: "" },
    ],
  };
  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#machines'; render();`);
  const rows = () => h.element("main").querySelectorAll("tbody tr");
  const rowByName = (name) => rows().find((r) => r.textContent.includes(name));

  // Approved tagged device with cleared Headscale expiry keeps No expiry badge AND shows Expires in 10d from approval_expiry.
  assert.match(rowByName("tagged-human").textContent, /No expiry/);
  assert.match(rowByName("tagged-human").textContent, /Expires in 10d/);
  // Approval-expiry disabled device does not show Expires in badge.
  assert.match(rowByName("approval-exempt").textContent, /No expiry/);
  assert.doesNotMatch(rowByName("approval-exempt").textContent, /Expires in/);
  // Device with both Headscale (20d) and approval_expiry (8d) shows earlier 8d badge.
  assert.match(rowByName("both-expiries").textContent, /Expires in 8d/);
  // Device with >30d approval_expiry does not show Expires in badge.
  assert.doesNotMatch(rowByName("healthy-human").textContent, /Expires in/);

  // Expiring soon dropdown includes tagged-human and both-expiries only.
  const statusSelect = h.element("main").querySelector("select");
  statusSelect.value = "expiring-soon";
  await statusSelect.dispatch("change");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent).sort(), ["both-expiries", "tagged-human"]);

  // status:expiring-soon and property:expiring-soon qualifiers match the same devices.
  statusSelect.value = "all";
  await statusSelect.dispatch("change");
  const search = h.element("main").querySelectorAll("input").find((i) => i.getAttribute("aria-label") === "Search machines");
  search.value = "status:expiring-soon";
  await search.dispatch("input");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent).sort(), ["both-expiries", "tagged-human"]);

  search.value = "property:expiring-soon";
  await search.dispatch("input");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent).sort(), ["both-expiries", "tagged-human"]);

  // Drawer for tagged-human keeps Headscale Key expiry section tied strictly to Headscale n.expiry (No expiry -> Enable key expiry…).
  search.value = "";
  await search.dispatch("input");
  const openTagged = h.element("main").querySelectorAll(".device-link").find((b) => b.textContent === "tagged-human");
  await openTagged.dispatch("click");
  const drawerText = h.element("drawer").textContent;
  assert.match(drawerText, /Expires in 10d/);
  assert.match(drawerText, /\(in 10 days\)/);
  assert.ok(h.element("drawer").querySelectorAll("button").some((b) => b.textContent === "Enable key expiry…"));
});

test("Release review regressions: el() boolean attrs, View in Machines owner filter, missing binding guard, bridge busy check, planEditor null check, and SSH invited filter", async () => {
  const h = await signedIn();

  // H8: el() must not emit disabled="false" attribute when disabled: false.
  const boolCheck = h.run(`(() => {
    const enabledBtn = el("button", { type: "button", disabled: false }, "×");
    const disabledBtn = el("button", { type: "button", disabled: true }, "×");
    return {
      enabledProp: enabledBtn.disabled,
      enabledAttr: enabledBtn.getAttribute("disabled"),
      disabledProp: disabledBtn.disabled,
      disabledAttr: disabledBtn.getAttribute("disabled"),
    };
  })()`);
  assert.equal(boolCheck.enabledProp, false);
  assert.equal(boolCheck.enabledAttr, null);
  assert.equal(boolCheck.disabledProp, true);
  assert.equal(boolCheck.disabledAttr, "");

  // H10: View in Machines owner:<email> matches workflow-approved tagged devices via wfDevice.email.
  const taggedWorkflowSnap = {
    ...privateSnapshot,
    nodes: [
      { id: "10", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], tags: ["tag:tailgate-aaa"], online: true },
    ],
    workflow: {
      ...workflowFixture,
      devices: [
        { id: "10", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true },
      ],
      users: [
        { id: "u-alice", email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["10"], services: [] },
        { id: "invite:inv-1", email: "invited@example.com", name: "invited@example.com", status: "invited", device_ids: [], services: [] },
      ],
    },
  };
  h.run(`data = ${JSON.stringify(taggedWorkflowSnap)}; location.hash = '#machines'; render();`);
  const search = h.element("main").querySelectorAll("input").find((i) => i.getAttribute("aria-label") === "Search machines");
  search.value = "owner:alice@example.com";
  await search.dispatch("input");
  const matchedRows = h.element("main").querySelectorAll("tbody tr");
  assert.equal(matchedRows.length, 1);
  assert.match(matchedRows[0].textContent, /alice-laptop/);

  // M10a: openSSHRuleDialog must exclude invited users from Verified user dropdown.
  h.run(`openSSHRuleDialog(null);`);
  const sshUserOptions = h.element("modal").querySelectorAll("select")[0].querySelectorAll("option").map((o) => o.textContent);
  assert.ok(sshUserOptions.some((t) => t.includes("alice@example.com")));
  assert.ok(!sshUserOptions.some((t) => t.includes("invited@example.com")));
  h.element("modal").close();

  // M9: planEditor Submit rejects null in Advanced JSON instead of proposing an empty wipe plan.
  h.run(`planEditor();`);
  const draft = h.element("modal").querySelector("#plan-draft");
  draft.value = "null";
  const submitPlanBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Submit for review");
  await submitPlanBtn.dispatch("click");
  assert.match(h.element("modal").querySelector(".modal-error").textContent, /JSON object/);
  h.element("modal").close();

  // H9: Editing a missing inventory device binding disables submit and never falls back to snapDevices[0].
  const invSnap = {
    ...taggedWorkflowSnap,
    workflow: {
      ...taggedWorkflowSnap.workflow,
      inventory_bindings: [
        { external_id: "kiosk-missing", node_id: "10", node_name: "alice-laptop", fingerprint: "a".repeat(64), external_fingerprint: "b".repeat(64), status: "missing_external" },
      ],
      inventory_status: {
        configured: true,
        source: "ledger",
        guard_ready: true,
        approved_nodes: [{ node_id: "10", name: "alice-laptop", fingerprint: "a".repeat(64) }],
        snapshot_devices: [{ external_id: "kiosk-other", external_fingerprint: "c".repeat(64), tags: ["kiosk"] }],
      },
    },
  };
  h.run(`data = ${JSON.stringify(invSnap)}; inventoryBindingDialog("kiosk-missing");`);
  const bindingSubmit = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Review changes");
  assert.equal(bindingSubmit.disabled, true);
  assert.match(h.element("modal").querySelector(".modal-error").textContent, /kiosk-missing/);
  h.element("modal").close();

  // H11: isUserBusy() returns true when Migration Bridge has unsaved diff pills.
  const bridgeSnap = {
    ...taggedWorkflowSnap,
    bridge: {
      version: 1,
      revision: 2,
      writes: true,
      gateways: { "gw-1": { enabled: true, allowed_users: ["alice@example.com"] } },
      telemetry: { "gw-1": { status: "connected", served_revision: 2, applied_revision: 2 } },
      audit: [],
    },
  };
  h.run(`data = ${JSON.stringify(bridgeSnap)}; location.hash = '#bridge'; render();`);
  const chipRemove = h.element("main").querySelector(".bridge-chip-remove");
  assert.equal(chipRemove.disabled, false);
  assert.equal(chipRemove.getAttribute("disabled"), null);
  await chipRemove.dispatch("click");
  assert.equal(h.run(`isUserBusy(document.body)`), true);
});

test("Ledger taxonomy badges, env/project filters, drift indicator, and classification/privileged proposals work", async () => {
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 12,
      inventory: "inv-digest-12",
      devices: [
        {
          id: "1",
          name: "alice-laptop",
          email: "alice@example.com",
          approved: true,
          eligible: true,
          device_class: "personal",
          taxonomy: { asset_type: "personal-device", asset_role: "laptop", hosting: "mobile", country: "unknown", environment: "prod", projects: ["alpha"] },
          privileged_approved: false,
          can_edit_taxonomy: true,
          can_set_privileged: true,
        },
        {
          id: "2",
          name: "uat-srv",
          email: "",
          approved: true,
          eligible: true,
          device_class: "workload",
          taxonomy: { asset_type: "server", asset_role: "uat-server", hosting: "hetzner", country: "germany", environment: "uat", projects: ["alpha"] },
          can_edit_taxonomy: true,
          can_set_privileged: false,
        },
      ],
      proposals: [
        {
          id: "prop-priv-1",
          revision: 12,
          status: "pending",
          actor: "admin@example.com",
          created_at: "2026-12-17T10:00:00Z",
          comment: "Grant privileged access to alice-laptop",
          privileged_only: true,
          taxonomy_changes: [{ device_id: "1", privileged_approved: true }],
          plan: { device_ids: ["1", "2"], teams: [], grants: [] },
        },
      ],
      proposal_taxonomy: {
        "prop-priv-1": [
          {
            device_id: "1",
            before_class: "personal",
            after_class: "personal",
            before_privileged: false,
            after_privileged: true,
          },
        ],
      },
      proposal_diffs: {},
      proposal_edges: {},
      proposal_ssh_access: {},
    },
    nodes: [
      {
        id: "1",
        givenName: "alice-laptop",
        name: "alice-laptop",
        ipAddresses: ["100.64.0.10"],
        user: { id: "1", name: "alice", email: "alice@example.com" },
        online: true,
        assetType: "personal-device",
        assetRole: "laptop",
        location: "mobile",
        country: "unknown",
        environment: "prod",
        projects: ["alpha"],
        taxonomySource: "ledger",
        taxonomyDrift: true,
      },
      {
        id: "2",
        givenName: "uat-srv",
        name: "uat-srv",
        ipAddresses: ["100.64.0.20"],
        user: { id: "2", name: "srv", email: "" },
        online: true,
        assetType: "server",
        assetRole: "uat-server",
        location: "hetzner",
        country: "germany",
        environment: "uat",
        projects: ["alpha"],
        taxonomySource: "ledger",
        taxonomyDrift: false,
      },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#machines'; render();`);
  const rows = () => h.element("main").querySelectorAll("tbody tr");
  assert.match(rows()[0].textContent, /Taxonomy drift/);
  assert.match(rows()[0].textContent, /Env: Prod/);

  // Filter by env:uat and project:alpha
  const search = h.element("main").querySelectorAll("input").find((i) => i.getAttribute("aria-label") === "Search machines");
  search.value = "env:uat project:alpha";
  await search.dispatch("input");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent), ["uat-srv"]);

  // Clear filter, open alice-laptop drawer, submit classification proposal.
  search.value = "";
  await search.dispatch("input");
  await rows().find((r) => r.textContent.includes("alice-laptop")).querySelector(".device-link").dispatch("click");
  assert.match(h.element("drawer").textContent, /Approval ledger \(differs from inventory file\)/);
  assert.match(h.element("drawer").textContent, /Standard only \(not authorized\)/);

  const editTaxBtn = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Edit classification…");
  assert.ok(editTaxBtn, "expected Edit classification… button in drawer");
  await editTaxBtn.dispatch("click");
  h.element("modal").querySelector("#taxonomy-country").value = "germany";
  h.element("modal").querySelector("#taxonomy-projects").value = "alpha, beta";
  const proposeTaxBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose classification");
  await proposeTaxBtn.dispatch("click");
  const taxReq = h.take("/api/workflow/taxonomy-propose");
  const taxBody = JSON.parse(taxReq.options.body);
  assert.equal(taxBody.taxonomy_changes[0].taxonomy.country, "germany");
  assert.deepEqual(taxBody.taxonomy_changes[0].taxonomy.projects, ["alpha", "beta"]);
  taxReq.reply({ ok: true, proposal_id: "p-tax" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await settle();

  // Reopen drawer and submit separate privileged access proposal.
  await rows().find((r) => r.textContent.includes("alice-laptop")).querySelector(".device-link").dispatch("click");
  const privBtn = h.element("drawer").querySelectorAll("button").find((b) => b.textContent === "Grant privileged access…");
  assert.ok(privBtn, "expected Grant privileged access… button in drawer");
  await privBtn.dispatch("click");
  const proposePrivBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose privileged access");
  await proposePrivBtn.dispatch("click");
  const privReq = h.take("/api/workflow/privileged-propose");
  const privBody = JSON.parse(privReq.options.body);
  assert.equal(privBody.taxonomy_changes[0].privileged_approved, true);
  privReq.reply({ ok: true, proposal_id: "p-priv", privileged_only: true });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await settle();

  // Switch to #access and verify pending privileged proposal renders dedicated badge & diff.
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  const accessText = h.element("main").textContent;
  assert.match(accessText, /Privileged access authorization changes/);
  assert.match(accessText, /Separate privileged review/);
  assert.match(accessText, /Privileged access: Standard → Authorized/);
});

test("Dynamic groups & rules UI supports group: filter, tab switching, my-devices preset, port profiles, and proposal diff", async () => {
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 20,
      inventory: "inv-digest-20",
      users: [{ id: "a".repeat(64), email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["1"] }],
      devices: [
        { id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true, device_class: "personal" },
        { id: "2", name: "alpha-uat-1", email: "", approved: true, eligible: true, device_class: "workload", dynamic_groups: ["alpha-uat-servers"] },
      ],
      dynamic_policy: {
        identity_groups: [{ name: "new-stack-dev", description: "Devs", user_ids: ["a".repeat(64)] }],
        dynamic_groups: [{
          name: "alpha-uat-servers",
          description: "Alpha UAT in DE",
          match: { asset_types: ["server"], countries: ["germany"], environments: ["uat"], projects: ["alpha"] },
        }],
        port_profiles: [{ name: "alpha-uat", description: "App ports", ports: ["tcp:8443", "tcp:19100-19102"] }],
        rules: [{
          id: "dev-to-uat",
          kind: "app",
          name: "Devs to Alpha UAT",
          source: { kind: "identity_group", name: "new-stack-dev" },
          destination: { kind: "dynamic_group", name: "alpha-uat-servers" },
          port_profiles: ["alpha-uat"],
          enabled: true,
        }],
      },
      identity_group_members: [{ name: "new-stack-dev", user_ids: ["a".repeat(64)], device_ids: ["1"] }],
      dynamic_group_members: [{ name: "alpha-uat-servers", device_ids: ["2"], excluded_count: 1 }],
      dynamic_rule_matches: [{ rule_id: "dev-to-uat", compiled_grants: 1, source_devices: 1, destination_devices: 1 }],
      proposals: [{
        id: "prop-dyn-1",
        revision: 20,
        status: "pending",
        actor: "admin@example.com",
        created_at: "2026-12-17T11:00:00Z",
        comment: "Add my-devices rule",
        dynamic_policy: { identity_groups: [], dynamic_groups: [], port_profiles: [], rules: [] },
        plan: { device_ids: ["1", "2"], teams: [], grants: [] },
      }],
      proposal_dynamic_diffs: {
        "prop-dyn-1": { added_rules: ["my-devices"], added_port_profiles: ["web-apps"] },
      },
      proposal_diffs: {},
      proposal_edges: { "prop-dyn-1": { added_edges: [], removed_edges: [] } },
      proposal_ssh_access: {},
    },
    nodes: [
      { id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "2", givenName: "alpha-uat-1", name: "alpha-uat-1", ipAddresses: ["100.64.0.20"], user: { id: "2", name: "srv", email: "" }, online: true },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#machines'; render();`);
  const search = h.element("main").querySelectorAll("input").find((i) => i.getAttribute("aria-label") === "Search machines");
  search.value = "group:alpha-uat-servers";
  await search.dispatch("input");
  const rows = () => h.element("main").querySelectorAll("tbody tr");
  assert.deepEqual(rows().map((r) => r.querySelector(".device-link").textContent), ["alpha-uat-1"]);

  // Open device drawer and verify Dynamic groups row.
  await rows()[0].querySelector(".device-link").dispatch("click");
  assert.match(h.element("drawer").textContent, /Dynamic groups/);
  assert.match(h.element("drawer").textContent, /alpha-uat-servers/);
  h.element("drawer").close();

  // Switch to #access and inspect Dynamic groups & rules card + proposal diff.
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  const mainText = h.element("main").textContent;
  assert.match(mainText, /Dynamic groups & rules/);
  assert.match(mainText, /Devs to Alpha UAT/);
  assert.match(mainText, /Dynamic groups & rules changes/);
  assert.match(mainText, /Added dynamic rules: my-devices/);

  // Switch tabs to Dynamic groups and Port profiles.
  const tabById = (id) => h.element("main").querySelectorAll("button[role='tab']").find((b) => b.dataset.tab === id);
  await tabById("groups").dispatch("click");
  assert.match(h.element("main").textContent, /1 matching/);
  assert.match(h.element("main").textContent, /Country = Germany/);
  await tabById("profiles").dispatch("click");
  assert.match(h.element("main").textContent, /all-non-ssh/);
  assert.match(h.element("main").textContent, /tcp:19100-19102/);

  // Enable my-devices via one-click preset and verify dynamic-propose payload.
  const enableMyBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Enable my-devices");
  assert.ok(enableMyBtn, "expected Enable my-devices button");
  await enableMyBtn.dispatch("click");
  const confirmMyBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose my-devices rule");
  await confirmMyBtn.dispatch("click");
  const req = h.take("/api/workflow/dynamic-propose");
  const body = JSON.parse(req.options.body);
  const myRule = body.dynamic_policy.rules.find((r) => r.id === "my-devices");
  assert.ok(myRule, "expected my-devices rule in proposed dynamic_policy");
  assert.equal(myRule.source.kind, "builtin_my_devices");
  assert.deepEqual(myRule.port_profiles, ["all-non-ssh"]);
  req.reply({ ok: true, proposal_id: "p-my" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await settle();
});

test("Privileged dynamic rules & SSH tab surfaces opt-in counts and submits separate privileged proposals", async () => {
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 30,
      inventory: "inv-digest-30",
      users: [{ id: "a".repeat(64), email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["1", "3"] }],
      devices: [
        { id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true, device_class: "personal", privileged_approved: true },
        { id: "2", name: "de-server-1", email: "", approved: true, eligible: true, device_class: "workload", dynamic_groups: ["germany-servers"] },
        { id: "3", name: "alice-new", email: "alice@example.com", approved: true, eligible: true, device_class: "personal", privileged_approved: false },
      ],
      dynamic_policy: {
        identity_groups: [{ name: "devops", description: "DevOps", user_ids: ["a".repeat(64)] }],
        dynamic_groups: [{ name: "germany-servers", match: { asset_types: ["server"], countries: ["germany"] } }],
        port_profiles: [],
        rules: [{
          id: "devops-ssh",
          kind: "ssh",
          name: "DevOps SSH to Germany",
          source: { kind: "identity_group", name: "devops" },
          destination: { kind: "dynamic_group", name: "germany-servers" },
          ssh_users: ["devops"],
          privileged: true,
          enabled: true,
        }],
      },
      identity_group_members: [{ name: "devops", user_ids: ["a".repeat(64)], device_ids: ["1", "3"] }],
      dynamic_group_members: [{ name: "germany-servers", device_ids: ["2"], excluded_count: 0 }],
      dynamic_rule_matches: [{
        rule_id: "devops-ssh",
        compiled_grants: 1,
        compiled_ssh: 1,
        source_devices: 1,
        blocked_unprivileged_sources: 1,
        destination_devices: 1,
        privileged: true,
      }],
      proposals: [{
        id: "prop-priv-dyn-1",
        revision: 30,
        status: "pending",
        actor: "admin@example.com",
        created_at: "2026-12-17T12:00:00Z",
        comment: "Add Japan kiosk SSH",
        privileged_only: true,
        dynamic_policy: { identity_groups: [], dynamic_groups: [], port_profiles: [], rules: [] },
        plan: { device_ids: ["1", "2", "3"], teams: [], grants: [] },
      }],
      proposal_dynamic_diffs: { "prop-priv-dyn-1": { added_rules: ["japan-ssh"] } },
      proposal_diffs: {},
      proposal_edges: { "prop-priv-dyn-1": { added_edges: [], removed_edges: [] } },
      proposal_ssh_access: { "prop-priv-dyn-1": [{ source_id: "1", destination_id: "2", user: "devops", action: "accept", active: true }] },
    },
    nodes: [
      { id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "2", givenName: "de-server-1", name: "de-server-1", ipAddresses: ["100.64.0.20"], user: { id: "2", name: "srv", email: "" }, online: true },
      { id: "3", givenName: "alice-new", name: "alice-new", ipAddresses: ["100.64.0.30"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  assert.match(h.element("main").textContent, /Privileged dynamic rules & SSH changes/);
  assert.match(h.element("main").textContent, /Separate privileged review/);

  const privTab = h.element("main").querySelectorAll("button[role='tab']").find((b) => b.dataset.tab === "privileged");
  assert.ok(privTab, "expected Privileged & SSH tab");
  await privTab.dispatch("click");
  const privText = h.element("main").textContent;
  assert.match(privText, /Explicit SSH/);
  assert.match(privText, /SSH tcp:22 · users: devops/);
  assert.match(privText, /1 awaiting privileged opt-in/);

  const addPrivBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Add privileged / SSH rule");
  assert.ok(addPrivBtn, "expected Add privileged / SSH rule button");
  await addPrivBtn.dispatch("click");
  h.element("modal").querySelector("#priv-rule-id").value = "japan-ssh";
  h.element("modal").querySelector("#priv-rule-name").value = "Japan SSH";
  h.element("modal").querySelector("#priv-rule-src").value = "identity_group:devops";
  h.element("modal").querySelector("#priv-rule-dst").value = "dynamic_group:germany-servers";
  h.element("modal").querySelector("#priv-rule-ssh-users").value = "ops";
  const submitPrivBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose privileged rule");
  await submitPrivBtn.dispatch("click");
  const req = h.take("/api/workflow/privileged-dynamic-propose");
  const body = JSON.parse(req.options.body);
  const added = body.dynamic_policy.rules.find((r) => r.id === "japan-ssh");
  assert.ok(added, "expected japan-ssh rule in payload");
  assert.equal(added.kind, "ssh");
  assert.equal(added.privileged, true);
  assert.deepEqual(added.ssh_users, ["ops"]);
  req.reply({ ok: true, proposal_id: "p-ssh-2", privileged_only: true });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await settle();
});

test("History & rollback tab displays checkpoints, submits rollback-propose, and renders rollback badge", async () => {
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 42,
      inventory: "inv-digest-42",
      devices: [{ id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true, device_class: "personal" }],
      dynamic_policy: { identity_groups: [], dynamic_groups: [], port_profiles: [], rules: [] },
      checkpoints: [
        { revision: 42, applied_at: "2026-12-17T12:10:00Z", actor: "admin@example.com", action: "dynamic policy approved", dynamic_rules: 0, dynamic_groups: 1, identity_groups: 1, classified_devices: 1 },
        { revision: 40, applied_at: "2026-12-17T11:50:00Z", actor: "admin@example.com", action: "privileged dynamic policy approved", comment: "Known good SSH", dynamic_rules: 2, dynamic_groups: 2, identity_groups: 1, classified_devices: 1 },
      ],
      proposals: [{
        id: "prop-rb-40",
        revision: 42,
        status: "pending",
        actor: "admin@example.com",
        created_at: "2026-12-17T12:12:00Z",
        comment: "Rollback to revision 40",
        rollback_from_revision: 40,
        privileged_impact: true,
        dynamic_policy: { identity_groups: [], dynamic_groups: [], port_profiles: [], rules: [] },
        plan: { device_ids: ["1"], teams: [], grants: [] },
      }],
      proposal_dynamic_diffs: { "prop-rb-40": { added_rules: ["devops-ssh"] } },
      proposal_diffs: {},
      proposal_edges: { "prop-rb-40": { added_edges: [], removed_edges: [] } },
      proposal_ssh_access: {},
    },
    nodes: [{ id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true }],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  assert.match(h.element("main").textContent, /Rollback to revision 40/);

  const histTab = h.element("main").querySelectorAll("button[role='tab']").find((b) => b.dataset.tab === "history");
  assert.ok(histTab, "expected History & rollback tab");
  await histTab.dispatch("click");
  const text = h.element("main").textContent;
  assert.match(text, /Rev 42/);
  assert.match(text, /Rev 40/);
  assert.match(text, /Known good SSH/);

  const rbBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Propose rollback…");
  assert.ok(rbBtn, "expected Propose rollback… button on non-current checkpoint");
  await rbBtn.dispatch("click");
  h.element("modal").querySelector("#rollback-comment").value = "Restore rev 40";
  const confirmRbBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose rollback to rev 40");
  await confirmRbBtn.dispatch("click");
  const req = h.take("/api/workflow/rollback-propose");
  const body = JSON.parse(req.options.body);
  assert.equal(body.rollback_revision, 40);
  assert.equal(body.comment, "Restore rev 40");
  req.reply({ ok: true, proposal_id: "p-rb", rollback_revision: 40 });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await settle();
});

test("Dynamic groups & rollback review regressions: privileged rollback modal, skipped exclusions, privileged group lane, revoked members, and remove confirmation", async () => {
  const aliceID = "a".repeat(64);
  const revokedBobID = "b".repeat(64);
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 50,
      inventory: "inv-digest-50",
      users: [{ id: aliceID, email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["1"] }],
      devices: [
        { id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true, device_class: "personal", privileged_approved: true },
        { id: "3", name: "shared-kiosk", email: "alice@example.com", approved: true, eligible: true, device_class: "shared", exclude_user_grants: true },
      ],
      dynamic_policy: {
        identity_groups: [{ name: "devops", description: "Ops", user_ids: [aliceID, revokedBobID] }],
        dynamic_groups: [{ name: "de-servers", match: { asset_types: ["server"], countries: ["germany"] } }],
        port_profiles: [],
        rules: [
          {
            id: "devops-ssh",
            kind: "ssh",
            name: "DevOps SSH",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ssh_users: ["ops"],
            privileged: true,
            enabled: true,
          },
          {
            id: "app-web",
            kind: "app",
            name: "App Web",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ports: ["tcp:443"],
            enabled: true,
          },
        ],
      },
      identity_group_members: [{ name: "devops", user_ids: [aliceID, revokedBobID], device_ids: ["1"] }],
      dynamic_group_members: [{ name: "de-servers", device_ids: [], excluded_count: 0 }],
      dynamic_rule_matches: [
        { rule_id: "devops-ssh", privileged: true },
        { rule_id: "app-web", privileged: false },
      ],
      proposals: [{
        id: "prop-rb-priv",
        revision: 50,
        status: "pending",
        actor: "admin@example.com",
        created_at: "2026-12-17T12:30:00Z",
        comment: "Rollback SSH to rev 45",
        rollback_from_revision: 45,
        privileged_impact: true,
        rollback_skipped_users: 1,
        rollback_skipped_devices: [{ device_id: "3", reason: "shared device cannot revert to personal-device via rollback" }],
        dynamic_policy: {
          identity_groups: [],
          dynamic_groups: [],
          port_profiles: [],
          rules: [{
            id: "devops-ssh",
            kind: "ssh",
            name: "DevOps SSH",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ssh_users: ["ops"],
            privileged: true,
            enabled: true,
          }],
        },
        plan: { device_ids: ["1", "3"], teams: [], grants: [] },
      }],
      proposal_dynamic_diffs: { "prop-rb-priv": { added_rules: ["devops-ssh"] } },
      proposal_diffs: {},
      proposal_edges: { "prop-rb-priv": { added_edges: [], removed_edges: [] } },
      proposal_ssh_access: {},
    },
    nodes: [
      { id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "3", givenName: "shared-kiosk", name: "shared-kiosk", ipAddresses: ["100.64.0.30"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);

  // 1. Rollback card renders privileged header, rule details, and revocation-safety exclusions.
  const mainText = h.element("main").textContent;
  assert.match(mainText, /Privileged dynamic rules & SSH changes/);
  assert.match(mainText, /Revocation-safety exclusions/);
  assert.match(mainText, /Skipped 1 revoked or unverified user/);
  assert.match(mainText, /shared-kiosk \(#3\): shared device cannot revert/);
  assert.match(mainText, /Rule devops-ssh \[ssh, privileged\]: devops → de-servers/);

  // 2. Opening Review and approve shows privileged rollback copy (never "non-SSH rules") and gates Apply behind confirmation checkbox.
  const reviewBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Review and approve");
  assert.ok(reviewBtn, "expected Review and approve button");
  await reviewBtn.dispatch("click");
  const modalText = h.element("modal").textContent;
  assert.match(modalText, /Approve privileged policy rollback/);
  assert.doesNotMatch(modalText, /non-SSH rules/);
  const applyBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Approve and apply");
  assert.equal(applyBtn.disabled, true, "privileged rollback approve button must be disabled until confirmed");
  const confirmCb = h.element("modal").querySelector("#privileged-approve-confirm");
  assert.ok(confirmCb, "expected privileged approval confirmation checkbox");
  confirmCb.checked = true;
  await confirmCb.dispatch("change");
  assert.equal(applyBtn.disabled, false);
  h.element("modal").close();

  // 3. Remove button on standard rule opens a confirmation dialog instead of firing immediately.
  const removeBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Remove");
  assert.ok(removeBtn, "expected Remove button");
  await removeBtn.dispatch("click");
  assert.match(h.element("modal").textContent, /Remove dynamic rule app-web/);
  h.element("modal").close();

  // 4. Editing a privileged-referenced identity group drops revoked member IDs and auto-selects privileged review lane.
  const idTab = h.element("main").querySelectorAll("button[role='tab']").find((b) => b.dataset.tab === "identities");
  await idTab.dispatch("click");
  const editIgBtn = h.element("main").querySelectorAll("button").find((b) => b.textContent === "Edit");
  await editIgBtn.dispatch("click");
  assert.match(h.element("modal").textContent, /1 revoked or unverified member will be removed/);
  const privLaneCb = h.element("modal").querySelector("#dyn-ig-priv-lane");
  assert.equal(privLaneCb.checked, true, "privileged-referenced identity group must default to privileged lane");
  const submitIgBtn = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose identity group");
  await submitIgBtn.dispatch("click");
  const igReq = h.take("/api/workflow/privileged-dynamic-propose");
  const igBody = JSON.parse(igReq.options.body);
  assert.deepEqual(igBody.dynamic_policy.identity_groups[0].user_ids, [aliceID]);
  igReq.reply({ ok: true, proposal_id: "p-ig-priv", privileged_only: true });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await settle();

  // 5. writes_paused hides Review and approve and Reject buttons.
  const pausedSnap = JSON.parse(JSON.stringify(snap));
  pausedSnap.workflow.writes_paused = true;
  h.run(`data = ${JSON.stringify(pausedSnap)}; location.hash = '#access'; render();`);
  const pausedButtons = h.element("main").querySelectorAll("button").map((b) => b.textContent);
  assert.ok(!pausedButtons.includes("Review and approve"), "Review and approve must be hidden when writes_paused");
  assert.ok(!pausedButtons.includes("Reject"), "Reject must be hidden when writes_paused");
});

test("Redesigned #access console renders triage KPIs, top pending queue, inline device filters, direct taxonomy/privileged actions, and compact applied plan", async () => {
  const aliceID = "a".repeat(64);
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 12,
      inventory: "inv-digest-12",
      users: [{ id: aliceID, email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["1", "2"] }],
      devices: [
        {
          id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true,
          device_class: "personal", privileged_approved: false, can_edit_taxonomy: true, can_set_privileged: true,
          taxonomy: { asset_type: "personal-device", asset_role: "laptop", hosting: "mobile", country: "germany" },
        },
        {
          id: "2", name: "alice-workstation", email: "alice@example.com", approved: true, eligible: true,
          device_class: "personal", privileged_approved: true, can_edit_taxonomy: true, can_set_privileged: true,
          taxonomy: { asset_type: "personal-device", asset_role: "workstation", hosting: "office", country: "germany" },
        },
        {
          id: "3", name: "pending-kiosk", email: "bob@example.com", approved: false, eligible: true,
          device_class: "shared", exclude_user_grants: true,
        },
      ],
      plan: {
        device_ids: ["1", "2"],
        teams: [{ name: "ops", device_ids: ["1"] }],
        grants: [{ team: "ops", destination_ids: ["2"], ports: ["tcp:443"] }],
        device_grants: [],
      },
      requests: [{ id: "req-1", email: "carol@example.com", reason: "Join engineering", status: "pending", created_at: "2026-12-17T10:00:00Z" }],
      proposals: [{
        id: "prop-top-1",
        revision: 12,
        status: "pending",
        actor: "admin@example.com",
        created_at: "2026-12-17T11:00:00Z",
        comment: "Allow web access",
        plan: { device_ids: ["1", "2"], teams: [], grants: [] },
      }],
      checkpoints: [
        { revision: 12, applied_at: "2026-12-17T11:00:00Z", actor: "admin@example.com", action: "approved" },
        { revision: 11, applied_at: "2026-12-17T10:00:00Z", actor: "admin@example.com", action: "approved" },
      ],
      dynamic_policy: { identity_groups: [], dynamic_groups: [], port_profiles: [], rules: [] },
    },
    nodes: [
      { id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "2", givenName: "alice-workstation", name: "alice-workstation", ipAddresses: ["100.64.0.11"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "3", givenName: "pending-kiosk", name: "pending-kiosk", ipAddresses: ["100.64.0.12"], user: { id: "2", name: "bob", email: "bob@example.com" }, online: true },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  const main = h.element("main");

  // 1. Triage KPI strip reflects counts and highlights attention items.
  const kpiProposals = main.querySelector('[data-kpi="proposals"]');
  const kpiRequests = main.querySelector('[data-kpi="requests"]');
  const kpiDevices = main.querySelector('[data-kpi="devices"]');
  const kpiCheckpoints = main.querySelector('[data-kpi="checkpoints"]');
  assert.ok(kpiProposals.classList.contains("kpi-attention"));
  assert.ok(kpiRequests.classList.contains("kpi-attention"));
  assert.ok(kpiDevices.classList.contains("kpi-attention"));
  assert.match(kpiProposals.textContent, /1/);
  assert.match(kpiCheckpoints.textContent, /2/);

  // 2. Pending proposals card appears BEFORE Dynamic groups & rules and BEFORE Devices in DOM order.
  const cards = main.querySelectorAll("#access-proposals, #access-requests, #access-dynamic, #access-devices");
  assert.deepEqual(cards.map((c) => c.getAttribute("id")), [
    "access-proposals",
    "access-requests",
    "access-dynamic",
    "access-devices",
  ]);

  // 3. Direct Reject button on pending proposal calls /api/workflow/reject immediately.
  const rejectBtn = main.querySelector('[data-focus-key="proposal-reject:prop-top-1"]');
  assert.ok(rejectBtn, "expected Reject button with data-focus-key");
  const rejectAction = rejectBtn.dispatch("click");
  const rejectReq = h.take("/api/workflow/reject");
  assert.deepEqual(JSON.parse(rejectReq.options.body), { id: "prop-top-1" });
  const clearedSnap = JSON.parse(JSON.stringify(snap));
  clearedSnap.workflow.proposals = [];
  rejectReq.reply({ ok: true });
  await settle();
  h.take("/api/snapshot").reply(clearedSnap);
  await rejectAction;
  assert.match(main.querySelector("#access-proposals").textContent, /No pending proposals — all changes are applied/);

  // 4. Inline Devices filter pills & search filter in-place without losing focus.
  const devSearch = main.querySelectorAll("input").find((i) => i.getAttribute("aria-label") === "Filter approval devices");
  assert.ok(devSearch, "expected inline approval devices search input");
  devSearch.focus();
  devSearch.value = "workstation";
  await devSearch.dispatch("input");
  assert.equal(h.document.activeElement, devSearch, "device search input must keep focus");
  const filteredRows = main.querySelectorAll(".access-device-row");
  assert.equal(filteredRows.length, 1);
  assert.match(filteredRows[0].textContent, /alice-workstation/);
  devSearch.value = "";
  await devSearch.dispatch("input");

  const privFilterBtn = main.querySelector('.filter-pill[data-filter="privileged"]');
  await privFilterBtn.dispatch("click");
  assert.equal(main.querySelectorAll(".access-device-row").length, 1);
  assert.match(main.querySelector(".access-device-row").textContent, /alice-workstation/);

  const pendingFilterBtn = main.querySelector('.filter-pill[data-filter="pending"]');
  await pendingFilterBtn.dispatch("click");
  assert.equal(main.querySelectorAll(".access-device-row").length, 1);
  assert.match(main.querySelector(".access-device-row").textContent, /pending-kiosk/);

  // 5. Direct Edit classification and Grant privileged actions work right from #access.
  await main.querySelector('.filter-pill[data-filter="all"]').dispatch("click");
  const taxBtn = main.querySelector('[data-focus-key="approval-device-taxonomy:1"]');
  assert.ok(taxBtn, "expected Edit classification… button on #access device row");
  await taxBtn.dispatch("click");
  assert.match(h.element("modal").textContent, /Edit classification for alice-laptop/);
  h.element("modal").close();

  const privBtn = main.querySelector('[data-focus-key="approval-device-privileged:1"]');
  assert.ok(privBtn, "expected Grant privileged… button on #access device row");
  assert.equal(privBtn.textContent, "Grant privileged…");
  await privBtn.dispatch("click");
  assert.match(h.element("modal").textContent, /Grant privileged access for alice-laptop/);
  h.element("modal").close();

  // 6. Clicking Checkpoints KPI switches dynamic card to History & rollback tab.
  await main.querySelector('[data-kpi="checkpoints"]').dispatch("click");
  const historyTab = main.querySelectorAll("button[role='tab']").find((b) => b.dataset.tab === "history");
  assert.equal(historyTab.getAttribute("aria-selected"), "true");

  // 7. Applied plan renders summary metrics and collapsed raw JSON disclosure.
  const appliedMetrics = main.querySelectorAll(".applied-metric");
  assert.equal(appliedMetrics.length, 4);
  const appliedDetails = main.querySelectorAll("details").find((d) => d.querySelector("summary")?.textContent === "View applied plan JSON");
  assert.ok(appliedDetails, "expected collapsible Applied plan JSON disclosure");
  assert.equal(appliedDetails.attributes.has("open"), false);

  // 8. clearProtectedState resets #access device filter state.
  h.run("clearProtectedState()");
  assert.equal(h.run("accessDeviceQuery"), "");
  assert.equal(h.run("accessDeviceFilter"), "all");
});

test("One-click Disable / Enable on dynamic rules routes standard and privileged lanes accurately", async () => {
  const aliceID = "a".repeat(64);
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 35,
      inventory: "inv-digest-35",
      users: [{ id: aliceID, email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["1"] }],
      devices: [
        { id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true, device_class: "personal", privileged_approved: false },
        { id: "2", name: "de-server-1", email: "", approved: true, eligible: true, device_class: "workload" },
      ],
      dynamic_policy: {
        identity_groups: [{ name: "devops", user_ids: [aliceID] }],
        dynamic_groups: [{ name: "de-servers", match: { asset_types: ["server"], countries: ["germany"] } }],
        port_profiles: [],
        rules: [
          {
            id: "std-web",
            kind: "app",
            name: "Standard web",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ports: ["tcp:443"],
            enabled: true,
          },
          {
            id: "std-paused",
            kind: "app",
            name: "Paused web",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ports: ["tcp:8443"],
            enabled: false,
          },
          {
            id: "priv-ssh-on",
            kind: "ssh",
            name: "Active SSH",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ssh_users: ["ops"],
            privileged: true,
            enabled: true,
          },
          {
            id: "priv-ssh-off",
            kind: "ssh",
            name: "Paused SSH",
            source: { kind: "identity_group", name: "devops" },
            destination: { kind: "dynamic_group", name: "de-servers" },
            ssh_users: ["ops"],
            privileged: true,
            enabled: false,
          },
        ],
      },
      dynamic_rule_matches: [
        { rule_id: "std-web", source_devices: 1, destination_devices: 1 },
        { rule_id: "priv-ssh-on", privileged: true, source_devices: 0, blocked_unprivileged_sources: 1, destination_devices: 1 },
        { rule_id: "priv-ssh-off", privileged: true },
      ],
      proposals: [],
    },
    nodes: [
      { id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "2", givenName: "de-server-1", name: "de-server-1", ipAddresses: ["100.64.0.20"], user: { id: "2", name: "srv", email: "" }, online: true },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  const main = h.element("main");

  // 1. Standard enabled rule Disable -> dynamic-propose with enabled: false.
  const disableStd = main.querySelector('[data-focus-key="dynamic-rule-toggle:std-web"]');
  assert.equal(disableStd.textContent, "Disable");
  await disableStd.dispatch("click");
  const confirmDisableStd = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose disable");
  const p1 = confirmDisableStd.dispatch("click");
  const req1 = h.take("/api/workflow/dynamic-propose");
  assert.equal(JSON.parse(req1.options.body).dynamic_policy.rules.find((r) => r.id === "std-web").enabled, false);
  req1.reply({ ok: true, proposal_id: "p-dis-std" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await p1;

  // 2. Disabled standard rule shows muted row and Enable -> dynamic-propose with enabled: true.
  const enableStd = main.querySelector('[data-focus-key="dynamic-rule-toggle:std-paused"]');
  assert.equal(enableStd.textContent, "Enable");
  assert.ok(enableStd.closest("tr").classList.contains("row-disabled"));
  await enableStd.dispatch("click");
  const confirmEnableStd = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose enable");
  const p2 = confirmEnableStd.dispatch("click");
  const req2 = h.take("/api/workflow/dynamic-propose");
  assert.equal(JSON.parse(req2.options.body).dynamic_policy.rules.find((r) => r.id === "std-paused").enabled, true);
  req2.reply({ ok: true, proposal_id: "p-en-std" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await p2;

  // 3. Switch to Privileged & SSH tab: disabling active SSH rule uses standard lane (dynamic-propose).
  const privTab = main.querySelectorAll("button[role='tab']").find((b) => b.dataset.tab === "privileged");
  await privTab.dispatch("click");
  const disablePriv = main.querySelector('[data-focus-key="dynamic-rule-toggle:priv-ssh-on"]');
  assert.equal(disablePriv.textContent, "Disable");
  await disablePriv.dispatch("click");
  const confirmDisablePriv = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose disable");
  const p3 = confirmDisablePriv.dispatch("click");
  const req3 = h.take("/api/workflow/dynamic-propose");
  assert.equal(JSON.parse(req3.options.body).dynamic_policy.rules.find((r) => r.id === "priv-ssh-on").enabled, false);
  req3.reply({ ok: true, proposal_id: "p-dis-priv" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await p3;

  // 4. Re-enabling disabled SSH rule uses separate privileged lane (privileged-dynamic-propose).
  const enablePriv = main.querySelector('[data-focus-key="dynamic-rule-toggle:priv-ssh-off"]');
  assert.equal(enablePriv.textContent, "Enable");
  await enablePriv.dispatch("click");
  const confirmEnablePriv = h.element("modal").querySelectorAll("button").find((b) => b.textContent === "Propose privileged enable");
  assert.ok(confirmEnablePriv, "re-enabling privileged rule must use privileged enable button");
  const p4 = confirmEnablePriv.dispatch("click");
  const req4 = h.take("/api/workflow/privileged-dynamic-propose");
  assert.equal(JSON.parse(req4.options.body).dynamic_policy.rules.find((r) => r.id === "priv-ssh-off").enabled, true);
  req4.reply({ ok: true, proposal_id: "p-en-priv", privileged_only: true });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await p4;

  // 5. Clicking awaiting privileged opt-in pill filters #access Devices to unprivileged personal devices.
  const optInPill = main.querySelectorAll("button").find((b) => b.textContent === "1 awaiting privileged opt-in");
  assert.ok(optInPill, "expected clickable awaiting privileged opt-in pill");
  await optInPill.dispatch("click");
  assert.equal(h.run("accessDeviceFilter"), "unprivileged");
  assert.equal(main.querySelectorAll(".access-device-row").length, 1);
  assert.match(main.querySelector(".access-device-row").textContent, /alice-laptop/);
});

test("Guided autogroup wizard bundles inline identity group, dynamic group, port profile, and rule with live match previews and automatic lane routing", async () => {
  const aliceID = "a".repeat(64);
  const snap = {
    ...privateSnapshot,
    writes: true,
    workflow: {
      ...workflowFixture,
      writes: true,
      revision: 60,
      inventory: "inv-digest-60",
      users: [{ id: aliceID, email: "alice@example.com", name: "Alice", status: "approved", device_ids: ["1"] }],
      devices: [
        {
          id: "1", name: "alice-laptop", email: "alice@example.com", approved: true, eligible: true,
          device_class: "personal", privileged_approved: false,
          taxonomy: { asset_type: "personal-device", asset_role: "laptop", hosting: "mobile", country: "germany" },
        },
        {
          id: "2", name: "alpha-uat-1", email: "", approved: true, eligible: true,
          device_class: "workload",
          taxonomy: { asset_type: "server", asset_role: "uat-server", hosting: "hetzner", country: "germany", environment: "uat", projects: ["alpha"] },
        },
        {
          id: "3", name: "prod-db-1", email: "", approved: true, eligible: true,
          device_class: "workload",
          taxonomy: { asset_type: "server", asset_role: "database", hosting: "hetzner", country: "germany", environment: "prod", projects: ["alpha"] },
        },
      ],
      dynamic_policy: { identity_groups: [], dynamic_groups: [], port_profiles: [], rules: [] },
      proposals: [],
    },
    nodes: [
      { id: "1", givenName: "alice-laptop", name: "alice-laptop", ipAddresses: ["100.64.0.10"], user: { id: "1", name: "alice", email: "alice@example.com" }, online: true },
      { id: "2", givenName: "alpha-uat-1", name: "alpha-uat-1", ipAddresses: ["100.64.0.20"], user: { id: "2", name: "srv", email: "" }, online: true },
      { id: "3", givenName: "prod-db-1", name: "prod-db-1", ipAddresses: ["100.64.0.30"], user: { id: "3", name: "srv", email: "" }, online: true },
    ],
  };

  const h = await signedIn();
  h.run(`data = ${JSON.stringify(snap)}; location.hash = '#access'; render();`);
  const main = h.element("main");
  const modal = h.element("modal");

  // 1. Standard guided flow: inline identity group + inline dynamic group + inline port profile + rule in one proposal.
  const guidedBtn = main.querySelector('[data-focus-key="dynamic-guided-setup"]');
  assert.ok(guidedBtn, "expected Guided setup… button");
  await guidedBtn.dispatch("click");
  assert.equal(modal.open, true);
  assert.ok(modal.classList.contains("wide"), "guided wizard opens wide modal");

  // Step 1 defaults to new identity group when none exist; check member and verify live counter.
  const igSlug = modal.querySelector("#wiz-ig-name");
  igSlug.value = "alpha-devs";
  await igSlug.dispatch("input");
  const aliceCb = modal.querySelector('input[type="checkbox"]');
  aliceCb.checked = true;
  await aliceCb.dispatch("change");
  assert.match(modal.textContent, /1 verified member · 1 eligible personal device/);
  await modal.querySelectorAll("button").find((b) => b.textContent === "Next").dispatch("click");

  // Step 2: create inline dynamic group matching UAT servers and verify live match preview updates!
  const dgSlug = modal.querySelector("#wiz-dg-name");
  dgSlug.value = "alpha-uat-servers";
  await dgSlug.dispatch("input");
  const dgEnv = modal.querySelector("#wiz-dg-envs");
  dgEnv.value = "uat";
  await dgEnv.dispatch("input");
  assert.match(modal.textContent, /Matches 1 approved device/);
  assert.match(modal.textContent, /alpha-uat-1/);
  await modal.querySelectorAll("button").find((b) => b.textContent === "Next").dispatch("click");

  // Step 3: auto-suggested rule slug, inline port profile, standard lane detection, single submit.
  assert.equal(modal.querySelector("#wiz-rule-id").value, "alpha-devs-to-alpha-uat-servers");
  const ppToggle = modal.querySelector("#wiz-new-pp-toggle");
  ppToggle.checked = true;
  await ppToggle.dispatch("change");
  modal.querySelector("#wiz-pp-name").value = "uat-web";
  await modal.querySelector("#wiz-pp-name").dispatch("input");
  modal.querySelector("#wiz-pp-ports").value = "tcp:8443, tcp:19100-19102";
  await modal.querySelector("#wiz-pp-ports").dispatch("input");
  assert.match(modal.textContent, /Standard review lane/);
  const submitStd = modal.querySelectorAll("button").find((b) => b.textContent === "Propose autogroup rule");
  assert.ok(submitStd, "expected Propose autogroup rule button on standard lane");
  const stdRun = submitStd.dispatch("click");
  const stdReq = h.take("/api/workflow/dynamic-propose");
  const stdBody = JSON.parse(stdReq.options.body);
  assert.equal(stdBody.dynamic_policy.identity_groups.length, 1);
  assert.equal(stdBody.dynamic_policy.identity_groups[0].name, "alpha-devs");
  assert.equal(stdBody.dynamic_policy.dynamic_groups.length, 1);
  assert.equal(stdBody.dynamic_policy.dynamic_groups[0].name, "alpha-uat-servers");
  assert.equal(stdBody.dynamic_policy.port_profiles.length, 1);
  assert.equal(stdBody.dynamic_policy.port_profiles[0].name, "uat-web");
  assert.equal(stdBody.dynamic_policy.rules.length, 1);
  assert.equal(stdBody.dynamic_policy.rules[0].id, "alpha-devs-to-alpha-uat-servers");
  assert.deepEqual(stdBody.dynamic_policy.rules[0].port_profiles, ["uat-web"]);
  stdReq.reply({ ok: true, proposal_id: "p-wiz-std" });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await stdRun;

  // 2. Privileged guided flow: sensitive role (database) automatically routes to privileged-dynamic-propose and warns about unprivileged source device.
  await main.querySelector('[data-focus-key="dynamic-guided-setup"]').dispatch("click");
  modal.querySelector("#wiz-ig-name").value = "dba-team";
  await modal.querySelector("#wiz-ig-name").dispatch("input");
  const cb2 = modal.querySelector('input[type="checkbox"]');
  cb2.checked = true;
  await cb2.dispatch("change");
  await modal.querySelectorAll("button").find((b) => b.textContent === "Next").dispatch("click");

  modal.querySelector("#wiz-dg-name").value = "prod-dbs";
  await modal.querySelector("#wiz-dg-name").dispatch("input");
  modal.querySelector("#wiz-dg-roles").value = "database";
  await modal.querySelector("#wiz-dg-roles").dispatch("input");
  assert.match(modal.textContent, /Matches 1 approved device/);
  assert.match(modal.textContent, /prod-db-1/);
  assert.match(modal.textContent, /Sensitive role: database/);
  await modal.querySelectorAll("button").find((b) => b.textContent === "Next").dispatch("click");

  modal.querySelector("#wiz-ports").value = "tcp:5432";
  await modal.querySelector("#wiz-ports").dispatch("input");
  assert.match(modal.textContent, /Separate privileged review lane/);
  assert.match(modal.textContent, /1 source personal device needs privileged opt-in/);
  const submitPriv = modal.querySelectorAll("button").find((b) => b.textContent === "Propose privileged rule");
  assert.ok(submitPriv, "expected Propose privileged rule button for sensitive database role");
  const privRun = submitPriv.dispatch("click");
  const privReq = h.take("/api/workflow/privileged-dynamic-propose");
  const privBody = JSON.parse(privReq.options.body);
  assert.equal(privBody.dynamic_policy.rules[0].privileged, true);
  assert.equal(privBody.dynamic_policy.dynamic_groups[0].name, "prod-dbs");
  assert.equal(privBody.dynamic_policy.identity_groups[0].name, "dba-team");
  privReq.reply({ ok: true, proposal_id: "p-wiz-priv", privileged_only: true });
  await settle();
  h.take("/api/snapshot").reply(JSON.parse(JSON.stringify(snap)));
  await privRun;

  // 3. Individual Add group dialog also displays live match preview and quick-pick chips.
  const addGroupBtn = main.querySelectorAll("button").find((b) => b.textContent === "Add group");
  await addGroupBtn.dispatch("click");
  assert.equal(modal.classList.contains("wide"), false, "non-wizard dialogs clear wide modal class");
  const serverType = modal.querySelector("#dyn-dg-type-server");
  serverType.checked = true;
  await serverType.dispatch("change");
  assert.match(modal.textContent, /Matches 2 approved devices/);
  const uatChip = modal.querySelectorAll(".quick-pick-chip").find((c) => c.dataset.slug === "uat");
  assert.ok(uatChip, "expected fleet quick-pick chip for uat");
  await uatChip.dispatch("click");
  assert.match(modal.textContent, /Matches 1 approved device/);
  assert.match(modal.textContent, /alpha-uat-1/);
  modal.close();
});

test("app.js guards non-JSON 502, malformed 200 JSON, and non-JSON 401 responses without surfacing SyntaxError", async () => {
  // 1. HTML 502 on initial /api/snapshot shows clear HTTP 502 error in boot error card
  const h502 = harness();
  h502.take("/api/session").reply({ authenticated: true, demo: false, csrf: "csrf-502", authMode: "token" });
  await settle();
  h502.take("/api/snapshot").replyRaw("<html><body>502 Bad Gateway</body></html>", 502, {
    "Content-Type": "text/html; charset=utf-8",
  });
  await settle();
  assertConsoleHidden(h502);
  assert.equal(h502.run("csrf"), "csrf-502");
  const err502 = h502.document.querySelector(".login-error").textContent;
  assert.match(err502, /HTTP 502/);
  assert.doesNotMatch(err502, /SyntaxError|Unexpected token/);

  // 2. Malformed JSON 200 on initial /api/snapshot shows clear HTTP 200 error in boot error card
  const h200 = harness();
  h200.take("/api/session").reply({ authenticated: true, demo: false, csrf: "csrf-200", authMode: "token" });
  await settle();
  h200.take("/api/snapshot").replyRaw("{broken json", 200, {
    "Content-Type": "application/json",
  });
  await settle();
  assertConsoleHidden(h200);
  assert.equal(h200.run("csrf"), "csrf-200");
  const err200 = h200.document.querySelector(".login-error").textContent;
  assert.match(err200, /HTTP 200/);
  assert.doesNotMatch(err200, /SyntaxError|Unexpected token/);

  // 3. Non-JSON 401 on initial /api/snapshot still triggers showLogin() and clears state
  const h401 = harness();
  h401.take("/api/session").reply({ authenticated: true, demo: false, csrf: "csrf-401", authMode: "token" });
  await settle();
  h401.take("/api/snapshot").replyRaw("<html><body>Unauthorized</body></html>", 401, {
    "Content-Type": "text/html",
  });
  await settle();
  assertSignedOut(h401);
  assert.ok(h401.document.querySelector("#login-token"), "expected sign-in form rather than boot error card on 401");
  assert.equal(h401.element("main").querySelectorAll("button").find((b) => b.textContent === "Retry"), undefined);
});

test("member.js guards non-JSON 502, malformed 200 JSON, and non-JSON 401 responses without surfacing SyntaxError", async () => {
  const createMemberHarness = () => {
    const memberHeader = new Element("header");
    memberHeader.setAttribute("id", "member-header");
    const memberMain = new Element("main");
    memberMain.setAttribute("id", "member-main");
    const toastEl = new Element("div");
    toastEl.setAttribute("id", "toast");
    toastEl.hidden = true;
    const root = new Element("div");
    root.append(memberHeader, memberMain, toastEl);
    const document = {
      body: root,
      createElement: (tag) => new Element(tag),
      createTextNode: (text) => {
        const node = new DOMNode();
        node.textContent = text;
        return node;
      },
      querySelector: (selector) => root.querySelector(selector),
      querySelectorAll: (selector) => root.querySelectorAll(selector),
      activeElement: null,
      addEventListener() {},
      removeEventListener() {},
    };
    const requests = [];
    const timers = new Set();
    const context = createContext({
      document,
      Node: DOMNode,
      window: { getSelection: () => ({ removeAllRanges() {}, addRange() {} }) },
      location: { reload() {} },
      navigator: {
        userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        clipboard: { writeText: async () => {} },
      },
      AbortController,
      setTimeout: (fn, ms) => {
        const id = setTimeout(fn, ms);
        timers.add(id);
        return id;
      },
      clearTimeout: (id) => {
        timers.delete(id);
        clearTimeout(id);
      },
      fetch: (path, options) => new Promise((resolve, reject) => {
        requests.push({
          path,
          options,
          fail: reject,
          reply: (value, status = 200, headers = null) => resolve({
            status,
            ok: status >= 200 && status < 300,
            ...(headers ? { headers: new Headers(headers) } : {}),
            json: async () => value,
          }),
          replyRaw: (body, status = 200, headers = null) => resolve({
            status,
            ok: status >= 200 && status < 300,
            ...(headers ? { headers: new Headers(headers) } : {}),
            json: async () => JSON.parse(body),
          }),
        });
      }),
    });
    runInContext(onboardingSource, context, { filename: "onboarding.js" });
    runInContext(memberSource, context, { filename: "member.js" });
    const take = (path) => {
      const idx = requests.findIndex((r) => r.path === path);
      assert.notEqual(idx, -1, `Expected ${path}`);
      return requests.splice(idx, 1)[0];
    };
    return {
      memberMain,
      take,
      run: (code) => runInContext(code, context),
      cleanup: () => { for (const id of timers) clearTimeout(id); },
    };
  };

  // 1. HTML 502 on /api/member shows clear HTTP 502 error in member boot alert
  const m502 = createMemberHarness();
  try {
    m502.take("/api/session").reply({ authenticated: true, role: "member", csrf: "member-csrf" });
    await settle();
    m502.take("/api/member").replyRaw("<html><body>502 Bad Gateway</body></html>", 502, {
      "Content-Type": "text/html; charset=utf-8",
    });
    await settle();
    const err502 = m502.memberMain.querySelector(".login-error").textContent;
    assert.match(err502, /HTTP 502/);
    assert.doesNotMatch(err502, /SyntaxError|Unexpected token/);
  } finally {
    m502.cleanup();
  }

  // 2. Malformed JSON 200 on /api/member shows clear HTTP 200 error
  const m200 = createMemberHarness();
  try {
    m200.take("/api/session").reply({ authenticated: true, role: "member", csrf: "member-csrf" });
    await settle();
    m200.take("/api/member").replyRaw("{not valid json", 200, {
      "Content-Type": "application/json",
    });
    await settle();
    const err200 = m200.memberMain.querySelector(".login-error").textContent;
    assert.match(err200, /HTTP 200/);
    assert.doesNotMatch(err200, /SyntaxError|Unexpected token/);
  } finally {
    m200.cleanup();
  }

  // 3. Non-JSON 401 on /api/member signs the member out cleanly without throwing SyntaxError
  const m401 = createMemberHarness();
  try {
    m401.take("/api/session").reply({ authenticated: true, role: "member", csrf: "member-csrf" });
    await settle();
    m401.take("/api/member").replyRaw("", 401, {
      "Content-Type": "text/plain",
    });
    await settle();
    assert.equal(m401.run("signedIn"), false);
    assert.equal(m401.run("csrf"), "");
    assert.ok(m401.memberMain.textContent.includes("Get started"));
    assert.ok(m401.memberMain.querySelector(".google-signin"));
    assert.equal(m401.memberMain.querySelector(".login-error"), null);
  } finally {
    m401.cleanup();
  }
});

test("Activity separates flow endpoints and SSH programs with local search", async () => {
  const h = await signedIn();
  const at = "2026-12-09T10:42:00Z";
  const reply = {host:"fixture",updated:at,
    flows:[{at,local:"100.100.1.1:22",peer:"100.100.1.2:50001",protocol:"TCP",sent:52,received:40}],
    commands:[{at,session:"123",account:"alice",program:"whoami",uid:1000}]};
  for (const [hash, shown, hidden] of [["#activity","100.100.1.2:50001","whoami"],["#activity?view=commands","whoami","100.100.1.2:50001"]]) {
    h.run('location.hash = "' + hash + '"; render();');
    const req = h.requests.at(-1);
    assert.equal(req.path, "/api/activity");
    req.reply(reply);
    await settle();
    const content = h.element("main");
    assert.ok(content.textContent.includes(shown),content.textContent);
    assert.ok(!content.textContent.includes(hidden));
    const search = content.querySelector(".audit-search input");
    search.value="zzzz";
    await search.dispatch("input");
    assert.ok(content.textContent.includes("No matching records"));
  }
});
