/**
 * The substitutes of the 14 standard fonts of PDF, which the module is handed
 * when a page names one (`wasm/`, copied there by the build). Each address is
 * written out, so that a bundler copies the file.
 */
export const STANDARD_FONTS = new Map<string, string>([
  ["FoxitSans.pfb", new URL("../../../wasm/FoxitSans.pfb", import.meta.url).href],
  ["FoxitSansBold.pfb", new URL("../../../wasm/FoxitSansBold.pfb", import.meta.url).href],
  ["FoxitSansItalic.pfb", new URL("../../../wasm/FoxitSansItalic.pfb", import.meta.url).href],
  ["FoxitSansBoldItalic.pfb", new URL("../../../wasm/FoxitSansBoldItalic.pfb", import.meta.url).href],
  ["FoxitFixed.pfb", new URL("../../../wasm/FoxitFixed.pfb", import.meta.url).href],
  ["FoxitFixedBold.pfb", new URL("../../../wasm/FoxitFixedBold.pfb", import.meta.url).href],
  ["FoxitFixedItalic.pfb", new URL("../../../wasm/FoxitFixedItalic.pfb", import.meta.url).href],
  ["FoxitFixedBoldItalic.pfb", new URL("../../../wasm/FoxitFixedBoldItalic.pfb", import.meta.url).href],
  ["FoxitSerif.pfb", new URL("../../../wasm/FoxitSerif.pfb", import.meta.url).href],
  ["FoxitSerifBold.pfb", new URL("../../../wasm/FoxitSerifBold.pfb", import.meta.url).href],
  ["FoxitSerifItalic.pfb", new URL("../../../wasm/FoxitSerifItalic.pfb", import.meta.url).href],
  ["FoxitSerifBoldItalic.pfb", new URL("../../../wasm/FoxitSerifBoldItalic.pfb", import.meta.url).href],
  ["FoxitDingbats.pfb", new URL("../../../wasm/FoxitDingbats.pfb", import.meta.url).href],
  ["FoxitSymbol.pfb", new URL("../../../wasm/FoxitSymbol.pfb", import.meta.url).href],
]);
