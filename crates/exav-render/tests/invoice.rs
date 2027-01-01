//! The invoice reader: what each syntax shows, every value as written, and
//! what it counts as not shown.

use exav_render::invoice::{Error, Limits, is_invoice, read};
use serde_json::Value;

const UBL_NS: &str = "xmlns:cac=\"urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2\" \
xmlns:cbc=\"urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2\" \
xmlns:ext=\"urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2\"";

fn ubl(root: &str, body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{root} xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:{root}-2\" {UBL_NS}>{body}</{root}>"
    )
}

fn page(xml: &[u8]) -> Value {
    let invoice = read(xml, &Limits::default()).unwrap();
    serde_json::from_str(&invoice.to_json()).unwrap()
}

/// Every section of the page, itself and its subsections.
fn sections(page: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    let mut stack: Vec<&Value> = page["sections"].as_array().unwrap().iter().rev().collect();
    while let Some(s) = stack.pop() {
        out.push(s);
        stack.extend(s["s"].as_array().unwrap().iter().rev());
    }
    out
}

/// The values under `label`, in the items and in the cells of the tables.
fn values(page: &Value, label: &str) -> Vec<String> {
    let mut out = Vec::new();
    for s in sections(page) {
        let mut items: Vec<&Value> = s["i"].as_array().unwrap().iter().collect();
        if let Some(rows) = s["tb"]["r"].as_array() {
            for cell in rows.iter().flat_map(|r| r.as_array().unwrap()) {
                items.extend(cell.as_array().unwrap());
            }
        }
        out.extend(
            items
                .iter()
                .filter(|i| i["l"] == label)
                .map(|i| i["v"].as_str().unwrap().to_string()),
        );
    }
    out
}

/// The cells of the column `name` of the table titled `title`.
fn column(page: &Value, title: &str, name: &str) -> Vec<String> {
    let table = sections(page)
        .into_iter()
        .find(|s| s["t"] == title)
        .unwrap();
    let at = table["tb"]["c"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c == name)
        .unwrap();
    table["tb"]["r"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r[at]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["v"].as_str().unwrap())
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

fn unshown(page: &Value) -> Vec<(String, u64)> {
    page["unshown"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| (u[0].as_str().unwrap().to_string(), u[1].as_u64().unwrap()))
        .collect()
}

#[test]
fn a_ubl_invoice_shows_each_value_as_written() {
    let xml = ubl(
        "Invoice",
        "<cbc:ID> R-7 </cbc:ID><cbc:IssueDate>2026-12-01</cbc:IssueDate>\
         <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>\
         <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>\
         <cbc:Note>one</cbc:Note><cbc:Note>two &amp; &#x41;</cbc:Note>\
         <cac:AccountingSupplierParty><cac:Party>\
           <cbc:EndpointID schemeID=\"EM\">a@b.example</cbc:EndpointID>\
           <cac:PartyName><cbc:Name>Seller</cbc:Name></cac:PartyName>\
           <cac:PartyTaxScheme><cbc:CompanyID>DE1</cbc:CompanyID><cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:PartyTaxScheme>\
         </cac:Party></cac:AccountingSupplierParty>\
         <cac:LegalMonetaryTotal><cbc:PayableAmount currencyID=\"EUR\">1190.0000</cbc:PayableAmount></cac:LegalMonetaryTotal>\
         <cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:InvoicedQuantity unitCode=\"H87\">02</cbc:InvoicedQuantity>\
           <cbc:LineExtensionAmount currencyID=\"EUR\">1000.00</cbc:LineExtensionAmount>\
           <cac:Item><cbc:Name>Paper</cbc:Name>\
             <cac:AdditionalItemProperty><cbc:Name>colour</cbc:Name><cbc:Value>red</cbc:Value></cac:AdditionalItemProperty>\
             <cac:AdditionalItemProperty><cbc:Name>size</cbc:Name><cbc:Value>A4</cbc:Value></cac:AdditionalItemProperty>\
           </cac:Item></cac:InvoiceLine>",
    );
    let page = page(xml.as_bytes());
    assert_eq!(page["syntax"], "ubl");
    assert_eq!(page["title"], "invoice");
    assert_eq!(page["wellFormed"], true);
    assert_eq!(values(&page, "number"), ["R-7"]);
    assert_eq!(values(&page, "note"), ["one", "two & A"]);
    assert_eq!(values(&page, "amount_due"), ["1190.0000"]);
    assert_eq!(column(&page, "lines", "quantity"), ["02"]);
    assert_eq!(column(&page, "lines", "line_amount"), ["1000.00"]);
    assert_eq!(
        column(&page, "lines", "details"),
        ["colour|red|size|A4"],
        "a property stays beside its value"
    );
    let json = page.to_string();
    assert!(json.contains(r#"["schemeID","EM"]"#), "{json}");
    assert!(json.contains(r#"["unitCode","H87"]"#), "{json}");
    assert!(unshown(&page).is_empty(), "{:?}", unshown(&page));
}

#[test]
fn what_no_section_shows_is_counted_by_name() {
    let xml = ubl(
        "Invoice",
        "<ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent>\
           <x:Loyalty xmlns:x=\"urn:x\"><x:Points>12</x:Points><x:Points>13</x:Points></x:Loyalty>\
         </ext:ExtensionContent></ext:UBLExtension></ext:UBLExtensions>\
         <cbc:ID>1</cbc:ID><cbc:Unheard>?</cbc:Unheard>\
         <x:ID xmlns:x=\"urn:x\">not the number</x:ID>\
         <cac:LegalMonetaryTotal>stray</cac:LegalMonetaryTotal>\
         <cbc:Empty/><cbc:Blank>  </cbc:Blank>",
    );
    let page = page(xml.as_bytes());
    assert_eq!(values(&page, "number"), ["1"]);
    assert_eq!(
        unshown(&page),
        [
            ("Invoice/ID".to_string(), 1),
            ("Invoice/LegalMonetaryTotal".to_string(), 1),
            ("Invoice/Unheard".to_string(), 1),
            ("Loyalty/Points".to_string(), 2),
        ]
    );
}

#[test]
fn credit_notes_are_titled_so() {
    let xml = ubl(
        "CreditNote",
        "<cbc:ID>C1</cbc:ID><cbc:CreditNoteTypeCode>381</cbc:CreditNoteTypeCode>\
         <cac:CreditNoteLine><cbc:ID>1</cbc:ID><cbc:CreditedQuantity>3</cbc:CreditedQuantity></cac:CreditNoteLine>",
    );
    let page_ = page(xml.as_bytes());
    assert_eq!(page_["title"], "credit_note");
    assert_eq!(column(&page_, "lines", "quantity"), ["3"]);
    let typed = ubl("Invoice", "<cbc:InvoiceTypeCode>381</cbc:InvoiceTypeCode>");
    assert_eq!(page(typed.as_bytes())["title"], "credit_note");
    assert_eq!(page(cii("381", "").as_bytes())["title"], "credit_note");
}

fn cii(type_code: &str, more: &str) -> String {
    format!(
        "<rsm:CrossIndustryInvoice xmlns:rsm=\"urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100\" \
         xmlns:ram=\"urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100\" \
         xmlns:udt=\"urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100\">\
         <rsm:ExchangedDocument><ram:ID>471102</ram:ID><ram:TypeCode>{type_code}</ram:TypeCode>\
         <ram:IssueDateTime><udt:DateTimeString format=\"102\">20180305</udt:DateTimeString></ram:IssueDateTime>\
         </rsm:ExchangedDocument><rsm:SupplyChainTradeTransaction>{more}</rsm:SupplyChainTradeTransaction>\
         </rsm:CrossIndustryInvoice>"
    )
}

#[test]
fn a_cii_invoice_shows_parties_lines_and_totals() {
    let xml = cii(
        "380",
        "<ram:IncludedSupplyChainTradeLineItem>\
           <ram:AssociatedDocumentLineDocument><ram:LineID>1</ram:LineID></ram:AssociatedDocumentLineDocument>\
           <ram:SpecifiedTradeProduct><ram:Name>Paper</ram:Name></ram:SpecifiedTradeProduct>\
           <ram:SpecifiedLineTradeDelivery><ram:BilledQuantity unitCode=\"H87\">20.0000</ram:BilledQuantity></ram:SpecifiedLineTradeDelivery>\
         </ram:IncludedSupplyChainTradeLineItem>\
         <ram:ApplicableHeaderTradeAgreement><ram:SellerTradeParty><ram:Name>Lieferant</ram:Name></ram:SellerTradeParty>\
         </ram:ApplicableHeaderTradeAgreement>\
         <ram:ApplicableHeaderTradeSettlement><ram:SpecifiedTradeSettlementHeaderMonetarySummation>\
           <ram:TaxTotalAmount currencyID=\"EUR\">56.87</ram:TaxTotalAmount>\
           <ram:DuePayableAmount>529.87</ram:DuePayableAmount>\
         </ram:SpecifiedTradeSettlementHeaderMonetarySummation></ram:ApplicableHeaderTradeSettlement>",
    );
    let page = page(xml.as_bytes());
    assert_eq!(page["syntax"], "cii");
    assert_eq!(values(&page, "issue_date"), ["2018-03-05"]);
    assert!(!page.to_string().contains(r#""format""#));
    assert_eq!(values(&page, "name"), ["Lieferant"]);
    assert_eq!(column(&page, "lines", "quantity"), ["20.0000"]);
    assert_eq!(values(&page, "amount_due"), ["529.87"]);
    assert!(unshown(&page).is_empty(), "{:?}", unshown(&page));
}

#[test]
fn every_credit_note_code_titles_a_credit_note() {
    for code in [
        "81", "83", "261", "262", "296", "308", "381", "396", "420", "458", "502", "503", "532",
    ] {
        assert_eq!(
            page(cii(code, "").as_bytes())["title"],
            "credit_note",
            "{code}"
        );
    }
    for code in ["80", "380", "384"] {
        assert_eq!(page(cii(code, "").as_bytes())["title"], "invoice", "{code}");
    }
}

#[test]
fn a_ubl_name_beside_the_legal_one_is_the_trading_name_of_seller_and_buyer() {
    let party = |role: &str| {
        format!(
            "<cac:{role}><cac:Party><cac:PartyName><cbc:Name>{role}</cbc:Name></cac:PartyName>\
             </cac:Party></cac:{role}>"
        )
    };
    let xml = ubl(
        "Invoice",
        &format!(
            "{}{}<cac:PayeeParty><cac:PartyName><cbc:Name>Payee</cbc:Name></cac:PartyName></cac:PayeeParty>",
            party("AccountingSupplierParty"),
            party("AccountingCustomerParty")
        ),
    );
    let page = page(xml.as_bytes());
    assert_eq!(
        values(&page, "trading_name"),
        ["AccountingSupplierParty", "AccountingCustomerParty"]
    );
    assert_eq!(values(&page, "name"), ["Payee"]);
}

#[test]
fn a_cii_referenced_document_of_type_50_is_the_tender_or_lot() {
    let document = |id: &str, kind: &str| {
        format!(
            "<ram:AdditionalReferencedDocument><ram:IssuerAssignedID>{id}</ram:IssuerAssignedID>\
             <ram:TypeCode>{kind}</ram:TypeCode></ram:AdditionalReferencedDocument>"
        )
    };
    let xml = cii(
        "380",
        &format!(
            "<ram:ApplicableHeaderTradeAgreement>{}{}</ram:ApplicableHeaderTradeAgreement>",
            document("LOT-7", "50"),
            document("DOC-1", "916")
        ),
    );
    let page = page(xml.as_bytes());
    assert_eq!(values(&page, "tender_reference"), ["LOT-7"]);
    assert_eq!(values(&page, "document_reference"), ["DOC-1"]);
}

#[test]
fn a_cii_date_of_format_102_is_written_with_dashes_when_it_is_one() {
    for (written, shown) in [
        ("20240229", "2024-02-29"),
        ("20180413", "2018-04-13"),
        ("20230229", "20230229"),
        ("20181301", "20181301"),
        ("13.04.2018", "13.04.2018"),
    ] {
        let xml = cii("380", "").replace("20180305", written);
        assert_eq!(values(&page(xml.as_bytes()), "issue_date"), [shown]);
    }
    // Without the format code, as written.
    let xml = cii("380", "").replace(" format=\"102\"", "");
    assert_eq!(values(&page(xml.as_bytes()), "issue_date"), ["20180305"]);
}

fn fattura(open: &str, close: &str) -> String {
    let body = |n: &str| {
        format!(
            "<FatturaElettronicaBody><DatiGenerali><DatiGeneraliDocumento><TipoDocumento>TD01</TipoDocumento>\
             <Divisa>EUR</Divisa><Data>2014-12-18</Data><Numero>{n}</Numero></DatiGeneraliDocumento></DatiGenerali>\
             <DatiBeniServizi><DettaglioLinee><NumeroLinea>1</NumeroLinea><Descrizione>x</Descrizione>\
             <PrezzoTotale>5.00</PrezzoTotale></DettaglioLinee></DatiBeniServizi>\
             <Allegati><NomeAttachment>a.txt</NomeAttachment><FormatoAttachment>TXT</FormatoAttachment>\
             <Attachment>aGVs\n  bG8=</Attachment></Allegati></FatturaElettronicaBody>"
        )
    };
    format!(
        "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"http://example.invalid/x.xsl\"?>\
         <{open}><FatturaElettronicaHeader><CedentePrestatore><Sede><Nazione>IT</Nazione></Sede>\
         </CedentePrestatore></FatturaElettronicaHeader>{}{}</{close}>",
        body("123"),
        body("124")
    )
}

#[test]
fn a_fattura_of_credit_notes_is_titled_so_and_its_codes_are_listed() {
    let xml = |first: &str, second: &str| {
        let ns = "http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2";
        fattura(
            &format!("p:FatturaElettronica xmlns:p=\"{ns}\""),
            "p:FatturaElettronica",
        )
        .replacen("TD01", first, 1)
        .replacen("TD01", second, 1)
        .replacen(
            "</DatiBeniServizi>",
            "</DatiBeniServizi><DatiPagamento><DettaglioPagamento>\
             <ModalitaPagamento>MP05</ModalitaPagamento></DettaglioPagamento></DatiPagamento>",
            1,
        )
    };
    let credit = page(xml("TD04", "TD08").as_bytes());
    assert_eq!(credit["title"], "fattura_credit_note");
    let text = credit.to_string();
    assert!(text.contains(r#""c":"td""#), "{text}");
    assert!(text.contains(r#""c":"mp""#), "{text}");
    assert_eq!(page(xml("TD04", "TD01").as_bytes())["title"], "fattura");
}

#[test]
fn a_fattura_with_two_invoices_shows_both_and_their_files() {
    let ns = "http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2";
    // Children unqualified, as the schema has them, and in the root's
    // namespace, as some files write them.
    for xml in [
        fattura(
            &format!("p:FatturaElettronica xmlns:p=\"{ns}\""),
            "p:FatturaElettronica",
        ),
        fattura(
            &format!("FatturaElettronica xmlns=\"{ns}\""),
            "FatturaElettronica",
        ),
    ] {
        let page = page(xml.as_bytes());
        assert_eq!(page["syntax"], "fatturapa");
        assert_eq!(values(&page, "number"), ["123", "124"]);
        assert_eq!(values(&page, "country"), ["IT"]);
        let files: Vec<&Value> = sections(&page)
            .iter()
            .flat_map(|s| s["f"].as_array().unwrap())
            .collect();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["n"], "a.txt");
        assert_eq!(files[0]["m"], "TXT");
        assert_eq!(files[0]["d"], "aGVsbG8=");
        assert!(unshown(&page).is_empty(), "{:?}", unshown(&page));
    }
}

#[test]
fn technical_fields_are_marked_and_no_others() {
    let marked = |page: &Value| {
        let mut out: Vec<String> = sections(page)
            .iter()
            .flat_map(|s| s["i"].as_array().unwrap())
            .filter(|i| i["x"] == 1)
            .map(|i| i["l"].as_str().unwrap().to_string())
            .collect();
        out.sort();
        out
    };
    let ubl = ubl(
        "Invoice",
        "<cbc:CustomizationID>s</cbc:CustomizationID><cbc:ID>1</cbc:ID><cbc:Note>n</cbc:Note>",
    );
    assert_eq!(marked(&page(ubl.as_bytes())), ["specification"]);
    let cii = cii("380", "").replace(
        "</rsm:ExchangedDocument>",
        "<ram:LanguageID>de</ram:LanguageID></rsm:ExchangedDocument>",
    );
    assert_eq!(marked(&page(cii.as_bytes())), ["language"]);
    let ns = "http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2";
    let fattura = format!(
        "<FatturaElettronica xmlns=\"{ns}\"><FatturaElettronicaHeader><DatiTrasmissione>\
         <IdTrasmittente><IdCodice>7</IdCodice></IdTrasmittente><ProgressivoInvio>1</ProgressivoInvio>\
         </DatiTrasmissione></FatturaElettronicaHeader></FatturaElettronica>"
    );
    assert_eq!(
        marked(&page(fattura.as_bytes())),
        ["sender_id", "transmission_number"]
    );
}

#[test]
fn a_packed_file_of_a_ubl_invoice_has_its_name_and_type() {
    let xml = ubl(
        "Invoice",
        "<cac:AdditionalDocumentReference><cbc:ID>A1</cbc:ID><cac:Attachment>\
         <cbc:EmbeddedDocumentBinaryObject mimeCode=\"application/pdf\" filename=\"a.pdf\">JVBERg==</cbc:EmbeddedDocumentBinaryObject>\
         <cac:ExternalReference><cbc:URI>https://example.invalid/a</cbc:URI></cac:ExternalReference>\
         </cac:Attachment></cac:AdditionalDocumentReference>",
    );
    let page = page(xml.as_bytes());
    let file = sections(&page)
        .iter()
        .flat_map(|s| s["f"].as_array().unwrap())
        .next()
        .unwrap()
        .clone();
    assert_eq!(file["n"], "a.pdf");
    assert_eq!(file["m"], "application/pdf");
    assert_eq!(file["d"], "JVBERg==");
    assert_eq!(
        values(&page, "external_link"),
        ["https://example.invalid/a"]
    );
}

#[test]
fn an_invoice_is_told_by_its_root_and_namespace() {
    let invoice = ubl("Invoice", "");
    assert!(is_invoice(invoice.as_bytes()));
    // Cut after the root's start tag, as the first bytes of a long file are.
    let cut = format!(
        "{}<cbc:ID>1</cb",
        &invoice[..invoice.len() - "</Invoice>".len()]
    );
    assert!(is_invoice(cut.as_bytes()));
    assert!(is_invoice(cii("380", "").as_bytes()));
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(invoice.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert!(is_invoice(&utf16));
    // Without a byte order mark, told by the zero of its first `<`.
    let big: Vec<u8> = invoice.encode_utf16().flat_map(u16::to_be_bytes).collect();
    assert!(is_invoice(&big));
    // A byte of another encoding before the root.
    let mut latin = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><!-- \xE9 -->".to_vec();
    latin.extend_from_slice(&invoice.as_bytes()[invoice.find("?>").unwrap() + 2..]);
    assert!(is_invoice(&latin));
    for other in [
        "<Invoice/>",
        "<Invoice xmlns=\"urn:other\"/>",
        "<a><Invoice xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:Invoice-2\"/></a>",
        "<FatturaElettronica/>",
        "text <Invoice xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:Invoice-2\"/>",
        "<!-- urn:oasis:names:specification:ubl:schema:xsd:Invoice-2 --><Invoice/>",
    ] {
        assert!(!is_invoice(other.as_bytes()), "{other}");
    }
    assert_eq!(
        read(b"<a/>", &Limits::default()).err(),
        Some(Error::NotInvoice)
    );
}

#[test]
fn other_encodings_are_decoded() {
    let latin = ubl("Invoice", "<cbc:ID>a</cbc:ID>").replace("UTF-8", "ISO-8859-1");
    let mut bytes = latin.into_bytes();
    let at = bytes.windows(2).position(|w| w == b">a").unwrap() + 1;
    bytes[at] = 0xE9;
    let page = page(&bytes);
    assert_eq!(values(&page, "number"), ["é"]);
    assert_eq!(page["wellFormed"], true);
}

#[test]
fn a_damaged_document_is_said_to_be() {
    let whole = ubl("Invoice", "<cbc:ID>1</cbc:ID>");
    for bad in [
        whole[..whole.len() - "</Invoice>".len()].to_string(),
        whole.replace("</cbc:ID>", "</cbc:Other>"),
        whole.replace(">1<", ">1&nbsp;<"),
        format!("{whole}<second/>"),
    ] {
        let page = page_of_damaged(&bad);
        assert_eq!(page, false, "{bad}");
    }
}

fn page_of_damaged(xml: &str) -> Value {
    match read(xml.as_bytes(), &Limits::default()) {
        Ok(i) => serde_json::from_str::<Value>(&i.to_json()).unwrap()["wellFormed"].clone(),
        Err(_) => Value::Bool(false),
    }
}

#[test]
fn an_entity_of_the_files_own_is_not_expanded() {
    let xml = ubl("Invoice", "<cbc:ID>a&e;b</cbc:ID>").replace(
        "<Invoice ",
        "<!DOCTYPE Invoice [<!ENTITY e \"SECRET\">]><Invoice ",
    );
    let page = page(xml.as_bytes());
    assert_eq!(values(&page, "number"), ["ab"]);
    assert_eq!(page["wellFormed"], false);
}

#[test]
fn the_limits_refuse_and_zero_takes_them_off() {
    let xml = ubl("Invoice", &"<cbc:Note>n</cbc:Note>".repeat(1000));
    let limits = |max_bytes, max_memory| Limits {
        max_bytes,
        max_memory,
    };
    let at = |l: Limits| {
        read(xml.as_bytes(), &l)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    assert_eq!(at(limits(100, 0)), Err("too large".into()));
    assert_eq!(at(limits(0, 1000)), Err("too large".into()));
    assert_eq!(at(limits(0, 0)), Ok(()));
}

/// A `SignedData` envelope around `content`, with no signer.
fn signed(content: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x82];
        out.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        out.extend(value);
        out
    }
    // The object identifiers 1.2.840.113549.1.7.1 (data) and .2 (signedData).
    let oid = |last| tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, last]);
    let inner = [oid(1), tlv(0xA0, &tlv(0x04, content))].concat();
    let data = [tlv(0x02, &[1]), tlv(0x31, &[]), tlv(0x30, &inner)].concat();
    let data = [data, tlv(0x31, &[])].concat();
    tlv(0x30, &[oid(2), tlv(0xA0, &tlv(0x30, &data))].concat())
}

#[test]
fn an_invoice_in_a_signed_envelope_is_read_and_said_to_be_signed() {
    let envelope = signed(ubl("Invoice", "<cbc:ID>A-1</cbc:ID>").as_bytes());
    assert!(is_invoice(&envelope));
    // The end of the file is cut inside the content.
    let cut = &envelope[..envelope.len() - 20];
    assert!(is_invoice(cut));
    let page = page(&envelope);
    assert_eq!(values(&page, "number"), ["A-1"]);
    assert_eq!(page["signed"], true);
    assert!(read(cut, &Limits::default()).is_err());
}

#[test]
fn hostile_nesting_is_refused() {
    let xml = ubl("Invoice", &"<a>".repeat(100_000));
    assert!(matches!(
        read(xml.as_bytes(), &Limits::default()),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn a_zugferd_1_invoice_is_read_under_its_own_names() {
    let xml = "<rsm:CrossIndustryDocument xmlns:rsm=\"urn:ferd:CrossIndustryDocument:invoice:1p0\" \
        xmlns:ram=\"urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:12\" \
        xmlns:udt=\"urn:un:unece:uncefact:data:standard:UnqualifiedDataType:15\">\
        <rsm:SpecifiedExchangedDocumentContext><ram:GuidelineSpecifiedDocumentContextParameter>\
        <ram:ID>urn:p</ram:ID></ram:GuidelineSpecifiedDocumentContextParameter></rsm:SpecifiedExchangedDocumentContext>\
        <rsm:HeaderExchangedDocument><ram:ID>R-1</ram:ID><ram:TypeCode>381</ram:TypeCode>\
        <ram:IssueDateTime><udt:DateTimeString format=\"102\">20180413</udt:DateTimeString></ram:IssueDateTime>\
        </rsm:HeaderExchangedDocument>\
        <rsm:SpecifiedSupplyChainTradeTransaction>\
        <ram:ApplicableSupplyChainTradeAgreement>\
        <ram:SellerTradeParty><ram:Name>Seller</ram:Name></ram:SellerTradeParty>\
        <ram:BuyerOrderReferencedDocument><ram:ID>PO-9</ram:ID></ram:BuyerOrderReferencedDocument>\
        <ram:AdditionalReferencedDocument><ram:IssueDateTime>2018-04-01</ram:IssueDateTime><ram:ID>D-1</ram:ID>\
        </ram:AdditionalReferencedDocument></ram:ApplicableSupplyChainTradeAgreement>\
        <ram:ApplicableSupplyChainTradeDelivery><ram:DeliveryNoteReferencedDocument><ram:ID>N-2</ram:ID>\
        </ram:DeliveryNoteReferencedDocument></ram:ApplicableSupplyChainTradeDelivery>\
        <ram:ApplicableSupplyChainTradeSettlement>\
        <ram:ApplicableTradeTax><ram:ApplicablePercent>19</ram:ApplicablePercent></ram:ApplicableTradeTax>\
        <ram:SpecifiedLogisticsServiceCharge><ram:Description>Freight</ram:Description>\
        <ram:AppliedAmount>5.80</ram:AppliedAmount></ram:SpecifiedLogisticsServiceCharge>\
        <ram:SpecifiedTradeSettlementMonetarySummation><ram:GrandTotalAmount>11.90</ram:GrandTotalAmount>\
        </ram:SpecifiedTradeSettlementMonetarySummation></ram:ApplicableSupplyChainTradeSettlement>\
        <ram:IncludedSupplyChainTradeLineItem>\
        <ram:AssociatedDocumentLineDocument><ram:LineID>1</ram:LineID></ram:AssociatedDocumentLineDocument>\
        <ram:SpecifiedSupplyChainTradeAgreement><ram:NetPriceProductTradePrice><ram:ChargeAmount>5.00</ram:ChargeAmount>\
        </ram:NetPriceProductTradePrice></ram:SpecifiedSupplyChainTradeAgreement>\
        <ram:SpecifiedSupplyChainTradeDelivery><ram:BilledQuantity unitCode=\"C62\">2</ram:BilledQuantity>\
        </ram:SpecifiedSupplyChainTradeDelivery>\
        <ram:SpecifiedSupplyChainTradeSettlement><ram:SpecifiedTradeSettlementMonetarySummation>\
        <ram:LineTotalAmount>10.00</ram:LineTotalAmount></ram:SpecifiedTradeSettlementMonetarySummation>\
        <ram:SpecifiedTradeAccountingAccount><ram:ID>K-7</ram:ID></ram:SpecifiedTradeAccountingAccount>\
        </ram:SpecifiedSupplyChainTradeSettlement>\
        <ram:SpecifiedTradeProduct><ram:Name>Thing</ram:Name></ram:SpecifiedTradeProduct>\
        </ram:IncludedSupplyChainTradeLineItem>\
        </rsm:SpecifiedSupplyChainTradeTransaction></rsm:CrossIndustryDocument>";
    assert!(is_invoice(xml.as_bytes()));
    let page = page(xml.as_bytes());
    assert_eq!(page["title"], "credit_note");
    for (label, value) in [
        ("number", "R-1"),
        ("issue_date", "2018-04-13"),
        ("specification", "urn:p"),
        ("order_reference", "PO-9"),
        ("document_reference", "D-1"),
        ("delivery_note", "N-2"),
        ("reason", "Freight"),
        ("amount", "5.80"),
        ("total_with_tax", "11.90"),
        ("accounting_reference", "K-7"),
    ] {
        assert!(values(&page, label).iter().any(|v| v == value), "{label}");
    }
    assert!(
        values(&page, "issue_date")
            .iter()
            .any(|v| v == "2018-04-01")
    );
    assert_eq!(column(&page, "lines", "quantity"), ["2"]);
    assert_eq!(column(&page, "lines", "unit_price"), ["5.00"]);
    assert_eq!(column(&page, "lines", "line_amount"), ["10.00"]);
    assert_eq!(column(&page, "taxes", "rate"), ["19"]);
    assert_eq!(unshown(&page), []);
}

#[test]
fn a_zugferd_1_release_candidate_has_no_namespace_below_and_bare_dates() {
    let xml = "<rsm:Invoice xmlns:rsm=\"urn:un:unece:uncefact:data:standard:CBFBUY:5\">\
        <rsm:HeaderExchangedDocument><ID>RE-1</ID>\
        <IssueDateTime format=\"102\">20180413</IssueDateTime></rsm:HeaderExchangedDocument>\
        <rsm:SpecifiedSupplyChainTradeTransaction><ApplicableSupplyChainTradeSettlement>\
        <SpecifiedTradePaymentTerms><DueDateDateTime format=\"102\">20180430</DueDateDateTime>\
        </SpecifiedTradePaymentTerms></ApplicableSupplyChainTradeSettlement>\
        </rsm:SpecifiedSupplyChainTradeTransaction></rsm:Invoice>";
    assert!(is_invoice(xml.as_bytes()));
    let page = page(xml.as_bytes());
    assert_eq!(values(&page, "number"), ["RE-1"]);
    assert_eq!(values(&page, "issue_date"), ["2018-04-13"]);
    assert_eq!(values(&page, "due_date"), ["2018-04-30"]);
    assert_eq!(unshown(&page), []);
}

/// A UBL kind shows its number, seller, total and the lines it names.
fn ubl_kind(root: &str, line: &str, quantity: &str, title: &str) {
    let xml = ubl(
        root,
        &format!(
            "<cbc:ID>S-1</cbc:ID>\
             <cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>Seller</cbc:Name></cac:PartyName>\
             </cac:Party></cac:AccountingSupplierParty>\
             <cac:LegalMonetaryTotal><cbc:PayableAmount>3.00</cbc:PayableAmount></cac:LegalMonetaryTotal>\
             <cac:{line}><cbc:ID>1</cbc:ID><cbc:{quantity}>2</cbc:{quantity}></cac:{line}>"
        ),
    );
    assert!(is_invoice(xml.as_bytes()));
    let page = page(xml.as_bytes());
    assert_eq!(page["title"], title);
    assert_eq!(values(&page, "trading_name"), ["Seller"]);
    assert_eq!(values(&page, "amount_due"), ["3.00"]);
    assert_eq!(column(&page, "lines", "quantity"), ["2"]);
    assert_eq!(unshown(&page), []);
}

#[test]
fn a_ubl_self_billed_invoice_is_read() {
    ubl_kind(
        "SelfBilledInvoice",
        "InvoiceLine",
        "InvoicedQuantity",
        "self_billed_invoice",
    );
    let credit = ubl(
        "SelfBilledInvoice",
        "<cbc:InvoiceTypeCode>261</cbc:InvoiceTypeCode>",
    );
    assert_eq!(page(credit.as_bytes())["title"], "self_billed_credit_note");
}

#[test]
fn a_ubl_self_billed_credit_note_is_read() {
    ubl_kind(
        "SelfBilledCreditNote",
        "CreditNoteLine",
        "CreditedQuantity",
        "self_billed_credit_note",
    );
}

#[test]
fn a_ubl_freight_invoice_is_read() {
    ubl_kind(
        "FreightInvoice",
        "InvoiceLine",
        "InvoicedQuantity",
        "freight_invoice",
    );
}
