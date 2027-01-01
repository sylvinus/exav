/**
 * While a selection is being dragged, the end of each text layer covers it
 * whole, so that the pointer off the text leaves the selection where it was:
 * Firefox and WebKit otherwise move its start to the page's top.
 */
export function createTextEnds(root: HTMLElement) {
  const onStart = (e: MouseEvent) => {
    (e.target as Element | null)?.closest?.(".exav-viewer-pdf-text")?.classList.add("exav-viewer-pdf-selecting");
  };
  const onEnd = () => {
    for (const layer of root.querySelectorAll(".exav-viewer-pdf-selecting")) layer.classList.remove("exav-viewer-pdf-selecting");
  };
  root.addEventListener("mousedown", onStart);
  document.addEventListener("pointerup", onEnd);
  window.addEventListener("blur", onEnd);
  return {
    /** Puts the end after the runs of a layer that has them all. */
    add(layer: HTMLElement) {
      const end = document.createElement("div");
      end.className = "exav-viewer-pdf-text-end";
      layer.append(end);
    },
    destroy() {
      root.removeEventListener("mousedown", onStart);
      document.removeEventListener("pointerup", onEnd);
      window.removeEventListener("blur", onEnd);
    },
  };
}
