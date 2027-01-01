/** `?pdfFonts=`: where `@exav/fonts` is served; given again, where `@exav/fonts-cjk` is. */
// Absolute: the frame would resolve a relative one against its own page.
const urls = new URLSearchParams(location.search).getAll("pdfFonts").map((url) => new URL(url, location.href).href);

/** For the PDF and Office plugins, here and in the frame. */
export const FONT_OPTIONS = { ...(urls.length > 0 && { fonts: { url: urls.length > 1 ? urls : urls[0]! } }) };
