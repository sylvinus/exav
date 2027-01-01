// The PDF engine's chunk, loaded when a PDF is opened or prefetched. The plugin
// imports this file too, which keeps it out of the chunk of `pagesRenderer`
// that the Office views share: that one would then name the PDF engine's files.
export const loadEngine = () => import("./exav/index.js");
