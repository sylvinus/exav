import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";

import { builtinTranslate, loadLanguage } from "../core/messages.js";
import { downloadFile, setSaver } from "../core/save.js";
import type { Controllers, RenderContext, RendererHandle, Session, Status, ViewerFile } from "../core/types.js";
import { sanitize } from "../text/decode.js";
import { renderer as textRenderer } from "../text/renderer.js";
import "../test/blob.js";
import { parse } from "../test/invoice-wasm.js";
import type { InvoiceOptions } from "./index.js";
import { renderer } from "./renderer.js";
import type { Item, Section } from "./types.js";
import { words, WORDS } from "./words.js";

// The page reads in workers, which jsdom has not: the same modules, in this process.
const engine = vi.hoisted(() => ({ read: 0 }));
vi.mock("./engine.js", async () => {
  const real = await import("../test/invoice-wasm.js");
  return {
    readInvoice: async (request: Parameters<typeof real.parse>[0]) => {
      engine.read++;
      const data = await real.parse(request);
      return { data, content: real.content(request.bytes) };
    },
  };
});
vi.mock("../text/engine.js", async () => {
  const real = await import("../test/text-wasm.js");
  return {
    openTextEngine: () => ({
      decode: real.decodeText,
      format: real.formatLines,
      markdown: real.readMarkdown,
      close() {},
    }),
  };
});

const b64 = (s: string) => btoa(s);

const ubl = (inner: string) => `<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
  xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
  xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:ID>A-1</cbc:ID>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  ${inner}
</Invoice>`;

const FULL = ubl(`
  <cac:AccountingSupplierParty><cac:Party>
    <cac:PartyName><cbc:Name>&lt;img src=x onerror=alert(1)&gt; &#x202E;gpj</cbc:Name></cac:PartyName>
    <cac:PostalAddress><cac:Country><cbc:IdentificationCode>DE</cbc:IdentificationCode></cac:Country></cac:PostalAddress>
  </cac:Party></cac:AccountingSupplierParty>
  <cac:AdditionalDocumentReference>
    <cbc:ID>doc</cbc:ID>
    <cac:Attachment>
      <cbc:EmbeddedDocumentBinaryObject mimeCode="text/plain" filename="hello.txt">${b64("hello world")}</cbc:EmbeddedDocumentBinaryObject>
      <cac:ExternalReference><cbc:URI>https://example.com/x</cbc:URI></cac:ExternalReference>
    </cac:Attachment>
  </cac:AdditionalDocumentReference>
  <cac:LegalMonetaryTotal><cbc:PayableAmount currencyID="EUR">100.50</cbc:PayableAmount></cac:LegalMonetaryTotal>
  <cac:InvoiceLine>
    <cbc:ID>1</cbc:ID>
    <cbc:InvoicedQuantity unitCode="HUR">2.0</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="EUR">100.50</cbc:LineExtensionAmount>
    <cac:Item><cbc:Name>Work</cbc:Name></cac:Item>
  </cac:InvoiceLine>
  <ext:Thing xmlns:ext="urn:example:ext">not on the page</ext:Thing>
`);

/** Technical fields, legal remarks and totals side by side. */
const EVERYWHERE = ubl(`
  <cbc:CustomizationID>urn:spec</cbc:CustomizationID>
  <cbc:ProfileID>urn:process</cbc:ProfileID>
  <cbc:UBLVersionID>2.1</cbc:UBLVersionID>
  <cbc:UUID>4c1a</cbc:UUID>
  <cbc:Note>a legal note</cbc:Note>
  <cac:BillingReference><cac:InvoiceDocumentReference><cbc:ID>A-0</cbc:ID></cac:InvoiceDocumentReference></cac:BillingReference>
  <cac:AccountingSupplierParty><cac:Party>
    <cbc:EndpointID schemeID="0088">4012</cbc:EndpointID>
    <cac:PartyName><cbc:Name>Trading</cbc:Name></cac:PartyName>
    <cac:PartyTaxScheme><cbc:CompanyID schemeID="VA">DE1</cbc:CompanyID></cac:PartyTaxScheme>
    <cac:PartyLegalEntity><cbc:RegistrationName>Legal GmbH</cbc:RegistrationName></cac:PartyLegalEntity>
    <cac:PostalAddress><cbc:CityName>Berlin</cbc:CityName></cac:PostalAddress>
  </cac:Party></cac:AccountingSupplierParty>
  <cac:TaxTotal>
    <cbc:TaxAmount>0.00</cbc:TaxAmount>
    <cac:TaxSubtotal><cbc:TaxableAmount>60.00</cbc:TaxableAmount><cbc:TaxAmount>0.00</cbc:TaxAmount>
      <cac:TaxCategory><cbc:ID>AE</cbc:ID><cbc:Percent>0</cbc:Percent>
        <cbc:TaxExemptionReasonCode>VATEX-EU-AE</cbc:TaxExemptionReasonCode>
        <cbc:TaxExemptionReason>Reverse the charge</cbc:TaxExemptionReason>
      </cac:TaxCategory>
    </cac:TaxSubtotal>
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:PayableAmount>20.00</cbc:PayableAmount>
    <cbc:PrepaidAmount>40.00</cbc:PrepaidAmount>
    <cbc:TaxInclusiveAmount>60.00</cbc:TaxInclusiveAmount>
    <cbc:TaxExclusiveAmount>60.00</cbc:TaxExclusiveAmount>
    <cbc:AllowanceTotalAmount>1.00</cbc:AllowanceTotalAmount>
    <cbc:LineExtensionAmount>61.00</cbc:LineExtensionAmount>
  </cac:LegalMonetaryTotal>
`);

/** A FatturaPA of one invoice, or of two when a second number is given. */
function fattura(total: string, second = ""): string {
  const body = (number: string) =>
    `<FatturaElettronicaBody><DatiGenerali><DatiGeneraliDocumento><Divisa>EUR</Divisa><Numero>${number}</Numero>${total}</DatiGeneraliDocumento></DatiGenerali>` +
    "<DatiBeniServizi><DettaglioLinee><NumeroLinea>1</NumeroLinea><Descrizione>x</Descrizione></DettaglioLinee></DatiBeniServizi></FatturaElettronicaBody>";
  return (
    '<p:FatturaElettronica xmlns:p="http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2"><FatturaElettronicaHeader>' +
    "<CedentePrestatore><Sede><Comune>Roma</Comune></Sede></CedentePrestatore></FatturaElettronicaHeader>" +
    `${body("B-1")}${second ? body(second) : ""}</p:FatturaElettronica>`
  );
}

interface Opened {
  host: HTMLElement;
  handle: RendererHandle;
  published: Controllers[];
  nested: ViewerFile[];
  destroyed: { count: number };
}

async function open(xml: string | Uint8Array, options: InvoiceOptions = {}): Promise<Opened> {
  const host = document.createElement("div");
  document.body.append(host);
  const bytes = typeof xml === "string" ? new TextEncoder().encode(xml) : xml;
  const blob = new Blob([bytes as BlobPart]);
  const published: Controllers[] = [];
  const nested: ViewerFile[] = [];
  const destroyed = { count: 0 };
  const statuses: Status[] = [];
  const ctx = {
    file: { id: "1", name: "a.xml", path: "a.xml", type: "", source: null },
    options,
    source: { blob: async () => blob, bytes: async () => bytes, url: async () => "", progress: { get: () => null, subscribe: () => () => {} } },
    signal: new AbortController().signal,
    assetBase: "",
    status: (s: Status) => statuses.push(s),
    controllers: (c: Controllers) => published.push(c),
    detector: { detectBytes: async (name: string) => (name.endsWith(".txt") ? "text" : null) },
    mountNested: (_host: HTMLElement, file: ViewerFile) => {
      nested.push(file);
      return { destroy: () => destroyed.count++, resize() {} } as unknown as Session;
    },
  } as unknown as RenderContext<InvoiceOptions>;
  const handle = await renderer.mount(host, ctx);
  expect(statuses.at(-1)).toEqual({ phase: "ready" });
  return { host, handle, published, nested, destroyed };
}

const text = (e: Element) => e.textContent ?? "";
const button = (host: Element, label: string) => [...host.querySelectorAll("button")].find((b) => b.textContent === label)!;
const page = (o: Opened) => o.host.querySelector<HTMLElement>(".exav-viewer-invoice-scroller")!;

describe("the invoice page", () => {
  it("shows each value as written, with the names of codes and units", async () => {
    const o = await open(FULL);
    const shown = text(page(o));
    expect(page(o).querySelector("h1")?.textContent).toBe("Invoice");
    expect(shown).toContain("Commercial invoice (380)");
    expect(shown).toContain("Germany (DE)");
    expect(shown).toContain("100.50 EUR");
    expect(shown).toContain("2.0 Hours (HUR)");
    const table = page(o).querySelector('table[role="table"]')!;
    expect(table.querySelector("caption")?.textContent).toBe("Lines");
    expect([...table.querySelectorAll('th[role="columnheader"]')].map(text)).toContain("Amount");
    expect(table.querySelector('td[role="cell"]')?.getAttribute("data-label")).toBeTruthy();
  });

  it("keeps the file's strings as text: no markup, no link, no hidden direction", async () => {
    const o = await open(FULL);
    expect(o.host.querySelector("img, a, iframe")).toBeNull();
    expect(text(page(o))).toContain("<img src=x onerror=alert(1)>");
    expect(text(page(o))).not.toContain("\u202E");
    expect(text(page(o))).toContain("https://example.com/x");
  });

  it("counts and names what it does not show, and leads to the XML", async () => {
    const o = await open(FULL);
    const warning = page(o).querySelector(".exav-viewer-invoice-warning")!;
    expect(text(warning)).toContain("1 element of the XML holds text that this page does not show.");
    expect(text(warning.querySelector("details")!)).toContain("Invoice/Thing");
    button(warning, "Show the XML").click();
    await vi.waitFor(() => expect(o.host.querySelector(".exav-viewer-text")?.textContent).toContain("not on the page"));
    expect(page(o).hidden).toBe(true);
    button(o.host, "Show the invoice").click();
    expect(page(o).hidden).toBe(false);
    o.handle.destroy();
    expect(o.host.querySelector(".exav-viewer-invoice-root")).toBeNull();
  });

  it("says when the XML cannot be shown, and tries again when asked again", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const o = await open(FULL);
    const mount = vi.spyOn(textRenderer, "mount").mockRejectedValueOnce(new Error("no worker"));
    button(page(o), "Show the XML").click();
    const said = () => o.host.querySelector(".exav-viewer-invoice-message")!.textContent;
    await vi.waitFor(() => expect(said()).toBe("This attachment cannot be read."));
    button(o.host, "Show the invoice").click();
    button(page(o), "Show the XML").click();
    await vi.waitFor(() => expect(o.host.querySelector(".exav-viewer-text")?.textContent).toContain("not on the page"));
    expect(said()).toBe("");
    expect(mount).toHaveBeenCalledTimes(2);
    mount.mockRestore();
    o.handle.destroy();
  });

  it("says when the XML is damaged", async () => {
    const o = await open(FULL.replace("</Invoice>", ""));
    expect(text(page(o))).toContain("The XML is damaged");
  });

  it("lists a packed file with its size, opens it, and goes back", async () => {
    const o = await open(FULL);
    const file = page(o).querySelector(".exav-viewer-invoice-files li")!;
    expect(text(file)).toContain("hello.txt");
    expect(text(file)).toContain("text/plain, 11 byte");
    button(file, "Open").click();
    await vi.waitFor(() => expect(o.nested).toHaveLength(1));
    expect(o.nested[0]!.name).toBe("hello.txt");
    expect(new TextDecoder().decode((o.nested[0]!.source as { bytes: Uint8Array }).bytes)).toBe("hello world");
    expect(page(o).hidden).toBe(true);
    const archive = o.published.at(-1)!.archive!;
    expect(archive.get().of).toBe("invoice");
    expect(archive.get().opened?.member.uncompressedSize).toBe(11);
    archive.back();
    expect(o.destroyed.count).toBe(1);
    expect(page(o).hidden).toBe(false);
    expect(o.published.at(-1)!.archive).toBeUndefined();
  });

  it("saves a packed file under its name, unless the host turns that off", async () => {
    const saved: [string, string][] = [];
    setSaver((name, bytes) => saved.push([name, new TextDecoder().decode(bytes)]));
    try {
      const o = await open(FULL);
      button(page(o), "Save").click();
      expect(saved).toEqual([["hello.txt", "hello world"]]);
      expect(o.nested).toEqual([]);
      expect(button(page(await open(FULL, { save: false })), "Save")).toBeUndefined();
    } finally {
      setSaver(downloadFile);
    }
  });

  it("says when a packed file has no viewer or cannot be decoded", async () => {
    const o = await open(FULL.replace('filename="hello.txt"', 'filename="a.bin"'));
    button(page(o), "Open").click();
    await vi.waitFor(() => expect(o.host.querySelector('[role="alert"]')?.textContent).toBe("No viewer opens this kind of file."));
    const broken = await open(FULL.replace(b64("hello world"), "@@@@"));
    button(page(broken), "Open").click();
    await vi.waitFor(() => expect(broken.host.querySelector('[role="alert"]')?.textContent).toBe("This attachment cannot be read."));
  });

  it("shows the XML when the file is not read as an invoice", async () => {
    const before = engine.read;
    const o = await open(FULL, { maxBytes: 10 });
    expect(engine.read).toBe(before);
    expect(text(o.host)).toContain("This file could not be read as an invoice");
    expect(o.host.querySelector(".exav-viewer-text")?.textContent).toContain("A-1");
    expect(page(o).hidden).toBe(true);
  });

  it("passes the limits to the reader, and shows the XML past them", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const o = await open(FULL, { maxMemoryBytes: 100 });
    expect(text(o.host)).toContain("This file could not be read as an invoice");
  });

  it("is drawn in the language of the host", async () => {
    await loadLanguage("fr");
    const o = await open(FULL);
    o.handle.controllers.page!.localize(builtinTranslate("fr"), "fr");
    expect(page(o).querySelector("h1")?.textContent).toBe("Facture");
    expect(text(page(o))).toContain("Allemagne (DE)");
    // A host's own words answer first.
    o.handle.controllers.page!.localize(((key: string) => (key === "invoice_invoice" ? "Bill" : key)) as never, "en");
    expect(page(o).querySelector("h1")?.textContent).toBe("Bill");
  });

  it("is laid out from the right in Arabic, the XML apart", async () => {
    const o = await open(FULL);
    const way = (part: string) => o.host.querySelector<HTMLElement>(`.exav-viewer-invoice-${part}`)!.dir;
    o.handle.controllers.page!.localize(builtinTranslate("ar"), "ar-YE");
    expect([way("root"), way("source")]).toEqual(["rtl", "ltr"]);
    o.handle.controllers.page!.localize(builtinTranslate("fr"), "fr");
    expect(way("root")).toBe("ltr");
  });

  it("opens a signed envelope as the invoice it holds, and says the signature was not checked", async () => {
    const file = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "e2e", "fixtures", "invoice.xml.p7m");
    const o = await open(new Uint8Array(fs.readFileSync(file)));
    expect(text(page(o))).toContain("The signature was not checked.");
    expect(text(page(o))).toContain("Fattura");
    // The XML view shows the invoice, not the envelope's bytes.
    button(page(o), "Show the XML").click();
    await vi.waitFor(() => expect(o.host.querySelector(".exav-viewer-invoice-source")!.textContent).toContain("FatturaElettronicaHeader"));
    o.handle.destroy();
  });

  it("names a FatturaPA's document type and means of payment, and titles a credit note so", async () => {
    const xml = fattura("<ImportoTotaleDocumento>1.00</ImportoTotaleDocumento><TipoDocumento>TD04</TipoDocumento>").replace(
      "</DatiBeniServizi>",
      "</DatiBeniServizi><DatiPagamento><DettaglioPagamento><ModalitaPagamento>MP05</ModalitaPagamento></DettaglioPagamento></DatiPagamento>",
    );
    const o = await open(xml);
    expect(page(o).querySelector("h1")?.textContent).toBe("Credit note (FatturaPA)");
    expect(text(page(o))).toContain("Credit note (TD04)");
    expect(text(page(o))).toContain("Bank transfer (MP05)");
    o.handle.destroy();
  });

  it.each([
    ["SelfBilledInvoice", "Self-billed invoice"],
    ["SelfBilledCreditNote", "Self-billed credit note"],
    ["FreightInvoice", "Freight invoice"],
  ])("titles a UBL %s so", async (root, title) => {
    const xml = ubl("").replaceAll("Invoice-2", `${root}-2`).replace("<Invoice ", `<${root} `).replace("</Invoice>", `</${root}>`);
    const o = await open(xml.replace("<cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>", ""));
    expect(page(o).querySelector("h1")?.textContent).toBe(title);
    expect(text(page(o))).toContain("A-1");
    o.handle.destroy();
  });

  it("draws a ZUGFeRD 1.0 invoice", async () => {
    const xml =
      '<rsm:CrossIndustryDocument xmlns:rsm="urn:ferd:CrossIndustryDocument:invoice:1p0" ' +
      'xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:12" ' +
      'xmlns:udt="urn:un:unece:uncefact:data:standard:UnqualifiedDataType:15">' +
      "<rsm:HeaderExchangedDocument><ram:ID>Z-1</ram:ID>" +
      '<ram:IssueDateTime><udt:DateTimeString format="102">20180413</udt:DateTimeString></ram:IssueDateTime>' +
      "</rsm:HeaderExchangedDocument></rsm:CrossIndustryDocument>";
    const o = await open(xml);
    expect(page(o).querySelector("h1")?.textContent).toBe("Invoice");
    expect(text(page(o))).toContain("Z-1");
    expect(text(page(o))).toContain("2018-04-13");
    o.handle.destroy();
  });

  it("puts every value the reader gives on the page, and no other", async () => {
    const samples = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "demo", "examples", "files", "invoice");
    const forms = [...fs.readdirSync(samples).map((f) => fs.readFileSync(path.join(samples, f), "utf8")), FULL, EVERYWHERE];
    expect(forms.length).toBeGreaterThan(4);
    for (const xml of forms) {
      const data = await parse({ bytes: new TextEncoder().encode(xml), maxBytes: 0, maxMemoryBytes: 0 });
      const wanted = new Map<string, number>();
      const allowed = new Set<string>(data.unshown.map(([name]) => sanitize(name)));
      const want = (v: string) => wanted.set(sanitize(v), (wanted.get(sanitize(v)) ?? 0) + 1);
      const items = (all: readonly Item[]) => {
        for (const item of all) {
          want(item.v);
          for (const [name, v] of item.a ?? []) {
            want(v);
            allowed.add(name);
          }
        }
      };
      const walk = (all: readonly Section[]) => {
        for (const s of all) {
          items(s.i);
          // "VAT" is said once for the table.
          const cells = s.tb?.r.flat(2) ?? [];
          const vat = (i: Item) => i.l === "tax_scheme" && i.v === "VAT";
          items([...cells.filter((i) => !vat(i)), ...cells.filter(vat).slice(0, 1)]);
          for (const f of s.f) {
            if (f.n) want(f.n);
            if (f.m) want(f.m);
          }
          walk(s.s);
        }
      };
      walk(data.sections);
      const o = await open(xml);
      const shown = [...page(o).querySelectorAll("bdi")].map(text);
      for (const [v, count] of wanted) {
        expect(shown.filter((s) => s === v).length, `${v} in ${xml.slice(0, 200)}`).toBeGreaterThanOrEqual(count);
      }
      for (const s of shown) expect(wanted.has(s) || allowed.has(s), `${s} is not the file's`).toBe(true);
      o.handle.destroy();
    }
  });

  it("puts the amount due at the top, else a total under its own name, and computes none", async () => {
    const hero = (o: Opened) => page(o).querySelector(".exav-viewer-invoice-hero");
    const due = hero(await open(FULL))!;
    expect(text(due.querySelector("dt")!)).toBe("Amount due");
    expect(text(due.querySelector("dd")!)).toBe("100.50 EUR");
    const total = hero(await open(fattura("<ImportoTotaleDocumento>12.20</ImportoTotaleDocumento>")))!;
    expect(text(total.querySelector("dt")!)).toBe("Document total");
    // The invoice's currency, beside an amount that names none.
    expect(text(total.querySelector("dd")!)).toBe("12.20 EUR");
    expect(hero(await open(fattura("")))).toBeNull();
    // The one payment of a file with no total; of several, none is what is owed.
    const paid = (...amounts: string[]) =>
      fattura("").replace(
        "</FatturaElettronicaBody>",
        `<DatiPagamento>${amounts.map((a) => `<DettaglioPagamento><ImportoPagamento>${a}</ImportoPagamento></DettaglioPagamento>`).join("")}</DatiPagamento></FatturaElettronicaBody>`,
      );
    const payment = hero(await open(paid("32.95")))!;
    expect(text(payment)).toBe("Payment amount32.95 EUR");
    expect(hero(await open(paid("10.00", "22.95")))).toBeNull();
  });

  it("says the tax scheme VAT once for a table, and any other on its row", async () => {
    const line = (id: string, scheme: string) =>
      `<cac:InvoiceLine><cbc:ID>${id}</cbc:ID><cac:Item><cbc:Name>Work</cbc:Name><cac:ClassifiedTaxCategory><cbc:ID>S</cbc:ID><cac:TaxScheme><cbc:ID>${scheme}</cbc:ID></cac:TaxScheme></cac:ClassifiedTaxCategory></cac:Item></cac:InvoiceLine>`;
    const o = await open(ubl(line("1", "VAT") + line("2", "VAT") + line("3", "GST")));
    const rows = [...page(o).querySelectorAll("tbody tr")].map(text);
    expect(rows.map((r) => r.includes("VAT"))).toEqual([false, false, false]);
    expect(rows[2]).toContain("Tax scheme: GST");
    expect(text(page(o).querySelector(".exav-viewer-invoice-more-body")!)).toBe("Lines · Tax schemeVAT");
  });

  it("draws a tax that gives only the reason it is not charged", async () => {
    const o = await open(ubl("<cac:TaxTotal><cac:TaxSubtotal><cac:TaxCategory><cbc:TaxExemptionReason>Small business</cbc:TaxExemptionReason></cac:TaxCategory></cac:TaxSubtotal></cac:TaxTotal>"));
    expect(text(page(o).querySelector("table")!)).toContain("Small business");
  });

  it("sets the technical fields apart, closed, and nothing that bears on what is owed", async () => {
    const o = await open(EVERYWHERE);
    const more = page(o).querySelector<HTMLElement>(".exav-viewer-invoice-more-body")!;
    expect(more.hidden).toBe(true);
    for (const technical of ["urn:spec", "urn:process", "2.1", "4c1a", "0088"]) expect(text(more), technical).toContain(technical);
    for (const owed of ["Reverse the charge", "VATEX-EU-AE", "A-0", "40.00", "a legal note"]) {
      expect(text(more), owed).not.toContain(owed);
      expect(text(page(o)), owed).toContain(owed);
    }
    // A tax number's scheme says which number it is.
    expect(text(page(o).querySelector(".exav-viewer-invoice-party")!)).toContain("(schemeID VA)");
    const toggle = button(page(o), "More details");
    toggle.click();
    expect(more.hidden).toBe(false);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
  });

  it("lays out parties as addresses and the totals in the order they add up", async () => {
    const o = await open(EVERYWHERE);
    const seller = page(o).querySelector('.exav-viewer-invoice-party[data-section="seller"]')!;
    expect(text(seller.querySelector(".exav-viewer-invoice-who dd")!)).toBe("Legal GmbH");
    expect([...seller.querySelectorAll(".exav-viewer-invoice-envelope dt")].every((dt) => dt.className === "exav-viewer-invoice-sr")).toBe(true);
    const rows = [...page(o).querySelectorAll(".exav-viewer-invoice-totals > div")].map((r) => text(r.querySelector("dt")!));
    expect(rows).toEqual(["Sum of lines", "Allowances", "Total without tax", "Tax amount", "Tax 0 % · Reverse charge (AE)", "Total with tax", "Already paid", "Amount due"]);
  });

  it("draws each invoice of a file whole, after the parties they share", async () => {
    const o = await open(fattura("", "B-2"));
    const invoices = [...page(o).querySelectorAll(".exav-viewer-invoice-one")];
    expect(invoices.map((i) => text(i.querySelector("h2")!))).toEqual(["Invoice 1 of 2", "Invoice 2 of 2"]);
    expect(invoices.map((i) => i.querySelectorAll('table[role="table"]').length)).toEqual([1, 1]);
    expect(text(invoices[1]!)).toContain("B-2");
    expect(text(invoices[0]!)).not.toContain("B-2");
    expect(page(o).querySelectorAll('[data-section="seller"]')).toHaveLength(1);
  });

  it("counts in the language that is loaded, and in English without", async () => {
    expect(["unshown", "unshown", "no_such_label"].map((key, i) => words()(key, { count: i + 1 }))).toEqual([
      "1 element of the XML holds text that this page does not show.",
      "2 elements of the XML hold text that this page does not show.",
      "no_such_label",
    ]);
    await loadLanguage("de");
    expect(words(builtinTranslate("de"), "de")("unshown", { count: 2 })).toBe("2 Elemente des XML enthalten Text, den diese Seite nicht zeigt.");
  });

  it("names the document types of EN 16931's list", async () => {
    await loadLanguage("fr");
    const listed = [71, 80, 81, 82, 83, 84, 102, 130, 202, 203, 204, 211, 218, 219, 261, 262, 295, 296, 308, 325, 326, 331, 380, 381, 382, 383, 384, 385, 386, 387, 388, 389, 390, 393, 394, 395, 396, 420, 456, 457, 458, 471, 472, 500, 501, 503, 527, 532, 553, 575, 623, 633, 751, 780, 817, 870, 875, 876, 877, 935];
    for (const code of listed) expect(WORDS, `type.${code}`).toHaveProperty([`type.${code}`]);
    expect(words(builtinTranslate("fr"), "fr")("type.385" as never)).toBe("Facture récapitulative");
  });
});
