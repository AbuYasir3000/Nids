import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { access, mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, delimiter, join, resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";

const usage = "Usage: node scripts/browser_smoke.mjs --url http://127.0.0.1:8000 --capture capture.csv [--chrome executable]";

async function chromeExecutable(configured) {
  if (configured) return configured;
  const candidates = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];
  for (const folder of (process.env.PATH ?? "").split(delimiter).filter(Boolean)) {
    for (const name of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]) {
      candidates.push(join(folder, name));
    }
  }
  const accessible = await Promise.all(candidates.map((candidate) => access(candidate, constants.X_OK).then(() => true, () => false)));
  const index = accessible.indexOf(true);
  assert(index >= 0, "Chrome executable not found. Set CHROME_BIN or pass --chrome.");
  return candidates[index];
}

function startChrome(executable, profile) {
  const args = [
    "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--window-size=1440,1000", `--user-data-dir=${profile}`,
  ];
  if (process.env.CHROME_NO_SANDBOX === "1") args.push("--no-sandbox");
  const child = spawn(executable, args, { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
  const pending = new Map();
  const pageExceptions = [];
  let nextId = 0;
  let stderr = "";
  let failure;
  let output = "";
  const decoder = new StringDecoder();

  function fail(error) {
    failure = error;
    for (const { reject, timer } of pending.values()) {
      clearTimeout(timer);
      reject(error);
    }
    pending.clear();
  }

  child.on("error", fail);
  child.stdio[3].on("error", fail);
  child.stdio[4].on("error", fail);
  child.stderr.on("data", (chunk) => { stderr = (stderr + chunk).slice(-4000); });
  const closed = new Promise((done) => child.once("close", (code, signal) => {
    fail(new Error(`Chrome exited (${code ?? signal})${stderr ? `\n${stderr.trim()}` : ""}`));
    done();
  }));
  child.stdio[4].on("data", (chunk) => {
    const messages = (output + decoder.write(chunk)).split("\0");
    output = messages.pop();
    for (const json of messages) {
      if (!json) continue;
      let message;
      try {
        message = JSON.parse(json);
      } catch (error) {
        fail(new Error("Chrome returned an invalid DevTools response", { cause: error }));
        return;
      }
      if (message.method === "Runtime.exceptionThrown") {
        const detail = message.params.exceptionDetails;
        if (pageExceptions.length < 5) pageExceptions.push(detail.exception?.description ?? detail.text);
      }
      const request = pending.get(message.id);
      if (!request) continue;
      pending.delete(message.id);
      clearTimeout(request.timer);
      if (message.error) request.reject(new Error(`${request.method}: ${message.error.message}`));
      else request.resolve(message.result);
    }
  });

  function send(method, params = {}, sessionId) {
    if (failure) return Promise.reject(failure);
    const id = ++nextId;
    return new Promise((resolveRequest, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Chrome did not answer ${method} within 10 seconds${stderr ? `\n${stderr.trim()}` : ""}`));
      }, 10000);
      pending.set(id, { method, resolve: resolveRequest, reject, timer });
      child.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }

  return { send, pageExceptions, async close() {
    // The browser may close its side of the pipe before acknowledging Browser.close.
    const closeRequest = send("Browser.close").catch(() => {});
    await Promise.race([closed, delay(2000, undefined, { ref: false })]);
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    await closed;
    await closeRequest;
  } };
}

async function waitFor(description, read, { timeout = 20000, diagnostics } = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = await read();
    if (result) return result;
    await delay(100);
  }
  const detail = await diagnostics?.();
  throw new Error(`Timed out waiting for ${description}${detail ? `\n${detail}` : ""}`);
}

function requireAX(nodes, role, name) {
  assert(nodes.some((node) => !node.ignored && node.role?.value === role && name.test(node.name?.value ?? "")),
    `Accessibility tree is missing ${role} named ${name}`);
}

const keys = { Tab: 9, Enter: 13, Escape: 27, End: 35, ArrowLeft: 37, ArrowRight: 39 };

async function runSmoke(browser, url, capture) {
  const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => browser.send(method, params, sessionId);
  const query = async (callback, ...args) => {
    const expression = `(${callback.toString()})(...${JSON.stringify(args)})`;
    const response = await send("Runtime.evaluate", { expression, returnByValue: true });
    if (response.exceptionDetails) {
      const { exception, text } = response.exceptionDetails;
      throw new Error(exception?.description ?? text);
    }
    return response.result.value;
  };
  const key = async (value) => {
    const params = { key: value, code: value, windowsVirtualKeyCode: keys[value] };
    const press = value === "Enter" ? { type: "keyDown", text: "\r", unmodifiedText: "\r" } : { type: "rawKeyDown" };
    await send("Input.dispatchKeyEvent", { ...params, ...press });
    await send("Input.dispatchKeyEvent", { ...params, type: "keyUp" });
  };
  const focus = (selector) => query((target) => {
    const element = document.querySelector(target);
    element?.focus();
    return element === document.activeElement;
  }, selector);
  const navigate = async (name) => {
    assert(await query((label) => {
      const button = Array.from(document.querySelectorAll('nav[aria-label="Workspace"] button'))
        .find((element) => element.textContent.trim() === label);
      button?.focus();
      return button === document.activeElement;
    }, name), `Could not focus the ${name} workspace button`);
    await key("Enter");
    await waitFor(`${name} workspace selection`, () => query((label) =>
      document.querySelector('nav[aria-label="Workspace"] [aria-current="page"]')?.textContent.trim() === label, name));
  };
  const ax = async () => (await send("Accessibility.getFullAXTree")).nodes;

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Page.bringToFront");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  const page = await send("Page.navigate", { url });
  assert(!page.errorText && !page.isDownload, `Dashboard could not load: ${page.errorText ?? "unexpected download"}`);
  await waitFor("the served dashboard to connect to the detector", () => query(() =>
    document.querySelector(".api-status-pill")?.textContent.includes("Detector ready")), {
    diagnostics: async () => (await query(() => document.querySelector(".api-status-pill")?.textContent)) ?? "Dashboard did not render",
  });

  const landing = await ax();
  requireAX(landing, "navigation", /^Workspace$/);
  requireAX(landing, "button", /^Captures$/);
  requireAX(landing, "button", /^Choose a network capture\b/);
  requireAX(landing, "button", /^Run analysis$/);
  requireAX(landing, "button", /^Use (light|dark) theme$/);
  assert(await query(() => {
    const panel = document.querySelector("main .panel-enter");
    return panel && matchMedia("(prefers-reduced-motion: reduce)").matches &&
      getComputedStyle(panel).animationName === "none" && getComputedStyle(panel).transitionDuration === "0s";
  }), "Reduced motion should disable workspace entrance animations and transitions");
  console.log("✓ Dashboard connects to the detector and names upload controls in Chrome’s accessibility tree");

  const fileInput = 'input[type="file"][aria-label="Choose a network capture"]';
  const { root } = await send("DOM.getDocument");
  const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: fileInput });
  assert(nodeId, "The capture input could not be found");
  await send("DOM.setFileInputFiles", { nodeId, files: [capture] });
  await waitFor("the selected fixture and enabled analysis button", () => query((file) =>
    document.querySelector(".dropzone-title")?.textContent === file &&
    document.querySelector(".run-detection-btn:enabled") !== null, basename(capture)));
  assert(await focus(fileInput), "The capture input could not receive keyboard focus");
  await key("Tab");
  assert(await query(() => document.activeElement?.matches(".run-detection-btn:enabled")),
    "Tab from the capture input should focus Run analysis");
  await key("Enter");
  await waitFor("capture analysis and findings", () => query((file) => {
    const error = document.querySelector(".threat-verdict-card[role=alert]")?.textContent.trim();
    if (error) throw new Error(error);
    return document.querySelector('.analysis-job-progress[data-status="completed"]') !== null &&
      document.querySelector("#capture-findings strong")?.textContent === file;
  }, basename(capture)), { timeout: 90000,
    diagnostics: () => query(() => document.querySelector(".analysis-job-progress")?.innerText) });
  console.log("✓ Keyboard activation runs a real capture and renders its findings");

  await navigate("Incidents");
  const incident = ".incident-list button.incident-item";
  await waitFor("a correlated incident", () => focus(incident));
  await key("Enter");
  await waitFor("focus to move to the selected incident details", () => query(() =>
    document.activeElement?.id === "incident-detail"));
  const inspection = '.incident-flow-evidence button[aria-label^="Inspect Flow "]';
  const evidence = await waitFor("linked flow evidence and a grouping reason", () => query((selector) => {
    const reason = document.querySelector(".incident-reasons li")?.textContent.trim();
    const button = document.querySelector(selector);
    if (!reason || !button) return null;
    const endpoints = button.closest("tr").cells[1];
    return {
      label: button.getAttribute("aria-label").replace(/^Inspect /, ""),
      endpoints: [endpoints.querySelector("code").textContent, endpoints.querySelector("span").textContent.replace(/^To /, "")],
    };
  }, inspection));
  const incidentAX = await ax();
  requireAX(incidentAX, "heading", /^Why these flows were grouped$/);
  requireAX(incidentAX, "combobox", /^Review outcome$/);
  requireAX(incidentAX, "textbox", /^Review note/);

  assert(await focus(inspection), "The linked flow inspection button could not receive focus");
  await key("Enter");
  await waitFor("the flow evidence modal", () => query(() => document.querySelector("dialog[open]") !== null));
  assert.deepEqual(await query(() => ({
    label: document.querySelector("dialog[open] .evidence-eyebrow")?.textContent.trim(),
    endpoints: [...document.querySelectorAll("dialog[open] .evidence-endpoints code")].map((endpoint) => endpoint.textContent),
  })), evidence, "The evidence dialog should match the linked flow number and both observed endpoints");
  const modalAX = await ax();
  requireAX(modalAX, "dialog", /^Flow evidence$/);
  requireAX(modalAX, "button", /^Close flow evidence$/);
  assert(await query(() => Boolean(document.activeElement?.closest("dialog[open]"))), "Keyboard focus should move into the flow dialog");
  await key("Escape");
  await waitFor("Escape to close the dialog and return focus to the flow", () => query((selector) =>
    !document.querySelector("dialog[open]") && document.activeElement === document.querySelector(selector), inspection));
  console.log("✓ Incident grouping and the exact linked flow are available through keyboard-accessible evidence");

  await navigate("Replay");
  const scrubber = 'input[type="range"][aria-label="Seek to a recorded UTC minute"]';
  const replayWindow = (index) => query((selector, expectedIndex) => {
    const slider = document.querySelector(selector);
    const times = [...document.querySelectorAll(".replay-window-time time")];
    const start = times[0];
    if (Number(slider?.value) !== expectedIndex || times.length !== 2 ||
        !slider.getAttribute("aria-valuetext")?.includes(start.textContent)) return null;
    return {
      times: times.map((time) => ({ iso: time.dateTime, label: time.textContent })),
      counts: [...document.querySelectorAll('[aria-label="Window findings"] dd')].map((count) => count.textContent),
      flows: [...document.querySelectorAll('.replay-evidence button[aria-label^="Inspect Flow "]')]
        .map((button) => button.getAttribute("aria-label")),
    };
  }, scrubber, index);
  const initial = await waitFor("the first replay window and its findings", () => replayWindow(0));
  requireAX(await ax(), "slider", /^Seek to a recorded UTC minute$/);
  assert(initial.times.every(({ label }) => label.endsWith(" UTC")), "Replay windows must display UTC");
  assert.equal(Date.parse(initial.times[1].iso) - Date.parse(initial.times[0].iso), 60000, "Replay windows must span one minute");
  assert(initial.flows.length > 0, "The first replay window should have visible flow evidence");
  assert(await focus(scrubber), "The replay slider could not receive keyboard focus");
  await key("ArrowRight");
  const next = await waitFor("the next recorded UTC window after ArrowRight", () => replayWindow(1));
  assert(Date.parse(next.times[0].iso) > Date.parse(initial.times[0].iso), "Seeking should advance to a later recorded UTC minute");
  assert(next.flows.length > 0 && next.flows.every((flow) => !initial.flows.includes(flow)),
    "Adjacent replay windows should show their own flow evidence");
  assert(await focus(scrubber), "The replay slider could not regain keyboard focus");
  await key("ArrowLeft");
  assert.deepEqual(await waitFor("the first window after seeking back", () => replayWindow(0)), initial,
    "Seeking back to the same UTC minute should reproduce timestamps, counts and flow identifiers");

  const lastIndex = await query((selector) => Number(document.querySelector(selector).max), scrubber);
  assert(Number.isInteger(lastIndex) && lastIndex > 0, "The smoke fixture should have several recorded replay windows");
  assert(await focus(scrubber), "The replay slider could not receive focus before seeking to the end");
  await key("End");
  const last = await waitFor("the final replay window after pressing End", () => replayWindow(lastIndex));
  assert(await focus(scrubber), "The replay slider could not receive focus before playback");
  await key("ArrowLeft");
  await waitFor("the penultimate replay window", () => replayWindow(lastIndex - 1));
  assert(await focus(".replay-play"), "Play could not receive keyboard focus");
  await key("Enter");
  assert.deepEqual(await waitFor("playback to advance to the final recorded window", () => replayWindow(lastIndex)), last,
    "Playing to the same UTC minute should reproduce the final window evidence");
  console.log("✓ Replay keyboard seeking and playback show the same synchronized UTC evidence");

  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await send("Emulation.setTouchEmulationEnabled", { enabled: true });
  const mobile = await waitFor("the compact layout", () => query(() => {
    const width = document.documentElement.clientWidth;
    const nav = document.querySelector('nav[aria-label="Workspace"]');
    if (width !== 390 || !nav) return null;
    return { width, pageWidth: document.documentElement.scrollWidth, navWidth: nav.clientWidth, navContent: nav.scrollWidth };
  }));
  assert(mobile.pageWidth <= mobile.width + 1, `Replay layout overflows the mobile viewport (${mobile.pageWidth}px / ${mobile.width}px)`);
  assert(mobile.navWidth > 0 && mobile.navContent > mobile.navWidth, "Workspace navigation should scroll within the compact header");
  assert.deepEqual(browser.pageExceptions, [], "Chrome recorded an uncaught dashboard exception");
  console.log("✓ Reduced motion and a 390 px viewport keep the workspace usable");
}

async function main() {
  const { values } = parseArgs({ options: {
    url: { type: "string" }, capture: { type: "string" }, chrome: { type: "string" }, help: { type: "boolean" },
  } });
  if (values.help) {
    console.log(usage);
    return;
  }
  assert(values.url && values.capture, usage);
  const url = new URL(values.url);
  assert(["http:", "https:"].includes(url.protocol), "Dashboard URL must use HTTP or HTTPS");
  const capture = resolve(values.capture);
  assert((await stat(capture)).isFile(), "Capture fixture must be a regular file");
  const executable = await chromeExecutable(values.chrome ?? process.env.CHROME_BIN);
  const profile = await mkdtemp(join(tmpdir(), "netra-browser-smoke-"));
  let browser;
  try {
    browser = startChrome(executable, profile);
    await runSmoke(browser, url.href, capture);
  } finally {
    try {
      await browser?.close();
    } finally {
      await rm(profile, { recursive: true, force: true });
    }
  }
}

try {
  await main();
} catch (error) {
  console.error(error.stack ?? error);
  process.exitCode = 1;
}
