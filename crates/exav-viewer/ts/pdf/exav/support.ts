/** Why exav's modules cannot run here, or null. */
export function unsupported(): string | null {
  if (typeof Worker === "undefined") return "there are no workers here";
  if (typeof WebAssembly === "undefined") return "there is no WebAssembly here";
  return null;
}
