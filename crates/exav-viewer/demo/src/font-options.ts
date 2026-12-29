/** `?pdfFonts=`: where `@exav/fonts` is served. */
const fonts = new URLSearchParams(location.search).get("pdfFonts");

/** For the PDF and Office plugins, here and in the frame. */
// Absolute: the frame would resolve a relative one against its own page.
export const FONT_OPTIONS = { ...(fonts !== null && { fonts: { url: new URL(fonts, location.href).href } }) };
