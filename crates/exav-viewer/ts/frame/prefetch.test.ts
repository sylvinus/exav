// @vitest-environment jsdom
// The sandboxed viewer's `prefetch`: a frame that is not shown is told to
// fetch, and removed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createSandboxedViewer } from "./index.js";
import { checkPrefetch, PROTOCOL } from "./protocol.js";

/** The frames `prefetch` added, each with what it was sent over its port. */
function frames() {
  return [...document.querySelectorAll("iframe")];
}

/** Plays the frame app up to its `prefetch` message, which it answers `ok`. */
async function play(iframe: HTMLIFrameElement, ok: boolean) {
  const sent: MessagePort[] = [];
  iframe.contentWindow!.postMessage = ((_message: unknown, _target: string, transfer: MessagePort[]) => sent.push(...transfer)) as never;
  iframe.dispatchEvent(new Event("load"));
  const port = sent[0]!;
  const asked = new Promise<unknown>((resolve) => (port.onmessage = (e) => resolve(e.data)));
  port.postMessage({ type: "ready", protocol: PROTOCOL, policy: null, formats: null });
  const message = await asked;
  port.postMessage({ type: "prefetched", ok });
  return message;
}

const viewer = () => createSandboxedViewer({ url: "https://frame.test/index.html", formats: ["pdf", "image"], options: { pdf: { comments: false } } });

beforeEach(() => void vi.spyOn(console, "warn").mockImplementation(() => {}));
afterEach(() => {
  for (const f of frames()) f.remove();
  vi.restoreAllMocks();
});

describe("prefetch in the sandbox", () => {
  it("asks a hidden frame of the same sandbox for the formats it shows, then removes it", async () => {
    const v = viewer();
    const done = v.prefetch(["pdf", "dwg"]);
    const [iframe] = frames();
    expect(iframe!.getAttribute("sandbox")).toBe("allow-scripts");
    expect(iframe!.style.display).toBe("none");
    expect(iframe!.getAttribute("src")).toBe("https://frame.test/index.html");
    expect(await play(iframe!, true)).toEqual({ type: "prefetch", formats: ["pdf"], options: { pdf: { comments: false } } });
    await done;
    expect(frames()).toEqual([]);
    // Once per page.
    await v.prefetch(["pdf"]);
    expect(frames()).toEqual([]);
  });

  it("asks again for a format that could not be had", async () => {
    const v = viewer();
    const done = v.prefetch(["pdf"]);
    await play(frames()[0]!, false);
    await done;
    expect(frames()).toEqual([]);
    void v.prefetch(["pdf"]);
    expect(frames()).toHaveLength(1);
  });

  it("is checked by the frame", () => {
    expect(checkPrefetch({ type: "prefetch", formats: ["pdf", "nope"], options: {} }, ["pdf"])?.formats).toEqual(["pdf"]);
    expect(checkPrefetch({ type: "prefetch", formats: "pdf" }, ["pdf"])).toBeNull();
  });
});
