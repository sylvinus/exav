/**
 * Workers and Trusted Types in the frame.
 *
 * The frame's origin is opaque: `new Worker(url)` on its own scripts throws,
 * and a module worker from a `blob:` URL does not start. A classic worker
 * from a `blob:` URL does. So every worker an engine asks for
 * is started from a blob made here, which holds one `importScripts` of the
 * script the engine named. That script must be one of the frame's own: the
 * frame's build puts a classic bundle where each module worker was.
 *
 * Under `require-trusted-types-for 'script'` a worker's URL must come from a
 * policy: `exav-worker` accepts only the blobs made here. There is no other,
 * so no text is taken as HTML or as a script.
 */

type Policy = { createScriptURL(url: string): unknown };
type Factory = { createPolicy(name: string, rules: Record<string, (value: string) => string | null>): Policy };

const tt = (globalThis as { trustedTypes?: Factory }).trustedTypes;

/**
 * What a worker's blob runs: the script named, through a policy of its own that
 * accepts only it. The console says which engine a host forgot to publish.
 */
export function workerBoot(script: string): string {
  const url = JSON.stringify(script);
  return [
    `self.EXAV_SCRIPT = ${url};`,
    "(() => {",
    "  const get = self.fetch;",
    // An app that answers every address with its page gives HTML, not a 404.
    `  if (get) self.fetch = (u, o) => get.call(self, u, o).then((r) => {
    if (/_bg\\.wasm$/.test(String(u)) && (!r.ok || /html/.test(r.headers.get("content-type")))) console.error("@exav/viewer: " + u + " is not served (HTTP " + r.status + "). The frame's engines are the .wasm files of the package's wasm/ folder: publish them beside the frame's index.html, as exav-viewer-assets --frame does.");
    return r;
  });`,
    "  const t = self.trustedTypes;",
    `  const p = t && t.createPolicy("exav-worker", { createScriptURL: (u) => { if (u !== ${url}) throw new TypeError("not this worker's script"); return u; } });`,
    `  importScripts(p ? p.createScriptURL(${url}) : ${url});`,
    "})();",
  ].join("\n");
}

/**
 * Installs the policy and replaces `Worker` with a constructor that starts
 * a classic worker for any script under `base`, and refuses anything else.
 */
export function installWorkers(base: URL): void {
  const ours = new Set<string>();
  const policy = tt?.createPolicy("exav-worker", {
    createScriptURL(url) {
      if (!ours.has(url)) throw new TypeError("not a worker this frame made");
      return url;
    },
  });
  const Native = globalThis.Worker;
  class FrameWorker extends Native {
    constructor(url: string | URL, options?: WorkerOptions) {
      const script = new URL(String(url), base);
      if (script.origin !== base.origin || !script.pathname.startsWith(base.pathname) || !/\.m?js$/.test(script.pathname)) {
        throw new TypeError(`not one of the frame's workers: ${script.href}`);
      }
      const blob = URL.createObjectURL(new Blob([workerBoot(script.href)], { type: "text/javascript" }));
      ours.add(blob);
      // Classic, whatever was asked: the build made every worker one.
      super((policy ? policy.createScriptURL(blob) : blob) as string, options?.name ? { name: options.name } : {});
    }
  }
  globalThis.Worker = FrameWorker;
}
