/** Asks for a file's password by the status `password`, as the PDF view does. */
import type { RenderContext } from "../../core/types.js";
import type { AskPassword } from "../../pdf/engine.js";

export function askPassword(ctx: Pick<RenderContext, "status" | "signal">): AskPassword {
  return (wrong) =>
    new Promise<string>((resolve, reject) => {
      const stop = () => reject(new DOMException("aborted", "AbortError"));
      if (ctx.signal.aborted) return stop();
      ctx.signal.addEventListener("abort", stop, { once: true });
      let given = false;
      ctx.status({
        phase: "password",
        ...(wrong && { wrong }),
        reply(password) {
          if (given || ctx.signal.aborted) return;
          given = true;
          ctx.signal.removeEventListener("abort", stop);
          ctx.status({ phase: "loading", step: "read" });
          resolve(password);
        },
      });
    });
}
