//! FatturaPA 1.2, the Italian electronic invoice: one header and one
//! `FatturaElettronicaBody` for each invoice in the file. The document type
//! and the payment means go out with their code lists (`td`, `mp`), which the
//! page names; the other codes (tax regime...) are shown as they are.

use super::{Get, Spec, Spec::*};

const TAX_ID: &[Spec] = &[
    C("IdPaese", "tax_id_country", "country"),
    F("IdCodice", "tax_id"),
];

const PERSON: &[Spec] = &[
    F("Anagrafica/Denominazione", "name"),
    F("Anagrafica/Titolo", "title"),
    F("Anagrafica/Nome", "first_name"),
    F("Anagrafica/Cognome", "last_name"),
    F("Anagrafica/CodEORI", "eori"),
    S("", "IdFiscaleIVA", TAX_ID),
    F("CodiceFiscale", "fiscal_code"),
    F("RegimeFiscale", "tax_regime"),
    F("AlboProfessionale", "professional_register"),
    F("ProvinciaAlbo", "register_province"),
    F("NumeroIscrizioneAlbo", "register_number"),
    F("DataIscrizioneAlbo", "register_date"),
    F("NumeroLicenzaGuida", "driving_licence"),
];

const ADDRESS: &[Spec] = &[
    F("Indirizzo", "street"),
    F("NumeroCivico", "house_number"),
    F("CAP", "postcode"),
    F("Comune", "city"),
    F("Provincia", "region"),
    C("Nazione", "country", "country"),
];

const PARTY: &[Spec] = &[
    S("", "DatiAnagrafici", PERSON),
    S("", "Sede", ADDRESS),
    S("permanent_establishment", "StabileOrganizzazione", ADDRESS),
    S(
        "tax_representative",
        "RappresentanteFiscale",
        &[
            S("", "IdFiscaleIVA", TAX_ID),
            F("Denominazione", "name"),
            F("Nome", "first_name"),
            F("Cognome", "last_name"),
        ],
    ),
    F("IscrizioneREA/Ufficio", "rea_office"),
    F("IscrizioneREA/NumeroREA", "rea_number"),
    F("IscrizioneREA/CapitaleSociale", "share_capital"),
    F("IscrizioneREA/SocioUnico", "sole_shareholder"),
    F("IscrizioneREA/StatoLiquidazione", "liquidation_state"),
    F("Contatti/Telefono", "phone"),
    F("Contatti/Fax", "fax"),
    F("Contatti/Email", "email"),
    F("RiferimentoAmministrazione", "administrative_reference"),
];

const TRANSMISSION: &[Spec] = &[
    S(
        "",
        "IdTrasmittente",
        &[
            C("IdPaese", "sender_country", "country"),
            F("IdCodice", "sender_id"),
        ],
    ),
    F("ProgressivoInvio", "transmission_number"),
    F("FormatoTrasmissione", "transmission_format"),
    F("CodiceDestinatario", "recipient_code"),
    F("PECDestinatario", "recipient_pec"),
    F("ContattiTrasmittente/Telefono", "phone"),
    F("ContattiTrasmittente/Email", "email"),
];

const DISCOUNT: &[Spec] = &[
    F("Tipo", "discount_type"),
    F("Percentuale", "percentage"),
    F("Importo", "amount"),
];

const DOCUMENT_DATA: &[Spec] = &[
    F("Numero", "number"),
    C("TipoDocumento", "document_type", "td"),
    F("Data", "issue_date"),
    C("Divisa", "currency", "currency"),
    F("ImportoTotaleDocumento", "document_total"),
    F("Arrotondamento", "rounding"),
    F("Art73", "art73"),
    F("Causale", "note"),
    S(
        "withholding",
        "DatiRitenuta",
        &[
            F("TipoRitenuta", "withholding_type"),
            F("ImportoRitenuta", "amount"),
            F("AliquotaRitenuta", "rate"),
            F("CausalePagamento", "payment_reason"),
        ],
    ),
    S(
        "stamp_duty",
        "DatiBollo",
        &[
            F("BolloVirtuale", "virtual_stamp"),
            F("ImportoBollo", "amount"),
        ],
    ),
    S(
        "welfare_fund",
        "DatiCassaPrevidenziale",
        &[
            F("TipoCassa", "fund_type"),
            F("AlCassa", "rate"),
            F("ImportoContributoCassa", "amount"),
            F("ImponibileCassa", "base_amount"),
            F("AliquotaIVA", "vat_rate"),
            F("Ritenuta", "withholding_applies"),
            F("Natura", "exemption_code"),
            F("RiferimentoAmministrazione", "administrative_reference"),
        ],
    ),
    S("discount", "ScontoMaggiorazione", DISCOUNT),
];

const REFERENCE: &[Spec] = &[
    F("RiferimentoNumeroLinea", "line_reference"),
    F("IdDocumento", "document_reference"),
    F("Data", "issue_date"),
    F("NumItem", "item_number"),
    F("CodiceCommessaConvenzione", "job_code"),
    F("CodiceCUP", "cup_code"),
    F("CodiceCIG", "cig_code"),
];

const GENERAL: &[Spec] = &[
    S("", "DatiGeneraliDocumento", DOCUMENT_DATA),
    S("purchase_order", "DatiOrdineAcquisto", REFERENCE),
    S("contract", "DatiContratto", REFERENCE),
    S("agreement", "DatiConvenzione", REFERENCE),
    S("receipt", "DatiRicezione", REFERENCE),
    S("linked_invoices", "DatiFattureCollegate", REFERENCE),
    S(
        "progress_report",
        "DatiSAL",
        &[F("RiferimentoFase", "phase_reference")],
    ),
    S(
        "delivery_note",
        "DatiDDT",
        &[
            F("NumeroDDT", "number"),
            F("DataDDT", "issue_date"),
            F("RiferimentoNumeroLinea", "line_reference"),
        ],
    ),
    S(
        "transport",
        "DatiTrasporto",
        &[
            S("carrier", "DatiAnagraficiVettore", PERSON),
            F("MezzoTrasporto", "means_of_transport"),
            F("CausaleTrasporto", "transport_reason"),
            F("NumeroColli", "packages"),
            F("Descrizione", "description"),
            F("UnitaMisuraPeso", "weight_unit"),
            F("PesoLordo", "gross_weight"),
            F("PesoNetto", "net_weight"),
            F("DataOraRitiro", "collection_time"),
            F("DataInizioTrasporto", "transport_start"),
            F("TipoResa", "delivery_terms"),
            S("delivery_address", "IndirizzoResa", ADDRESS),
            F("DataOraConsegna", "delivery_time"),
        ],
    ),
    S(
        "main_invoice",
        "FatturaPrincipale",
        &[
            F("NumeroFatturaPrincipale", "number"),
            F("DataFatturaPrincipale", "issue_date"),
        ],
    ),
];

const LINE_DETAILS: &[Spec] = &[
    F("TipoCessionePrestazione", "supply_type"),
    S(
        "",
        "CodiceArticolo",
        &[F("CodiceTipo", "code_type"), F("CodiceValore", "item_code")],
    ),
    F("DataInizioPeriodo", "start_date"),
    F("DataFinePeriodo", "end_date"),
    S("", "ScontoMaggiorazione", DISCOUNT),
    F("Ritenuta", "withholding_applies"),
    F("Natura", "exemption_code"),
    F("RiferimentoAmministrazione", "administrative_reference"),
    S(
        "",
        "AltriDatiGestionali",
        &[
            F("TipoDato", "property"),
            F("RiferimentoTesto", "value"),
            F("RiferimentoNumero", "value"),
            F("RiferimentoData", "value"),
        ],
    ),
];

const GOODS: &[Spec] = &[
    T(
        "lines",
        "DettaglioLinee",
        &[
            ("line_number", &[F("NumeroLinea", "")]),
            ("description", &[F("Descrizione", "")]),
            ("quantity", &[F("Quantita", "")]),
            ("unit", &[F("UnitaMisura", "")]),
            ("unit_price", &[F("PrezzoUnitario", "")]),
            ("vat_rate", &[F("AliquotaIVA", "")]),
            ("line_amount", &[F("PrezzoTotale", "")]),
            ("details", LINE_DETAILS),
        ],
    ),
    T(
        "taxes",
        "DatiRiepilogo",
        &[
            ("vat_rate", &[F("AliquotaIVA", "")]),
            ("base_amount", &[F("ImponibileImporto", "")]),
            ("tax_amount", &[F("Imposta", "")]),
            (
                "details",
                &[
                    F("Natura", "exemption_code"),
                    F("SpeseAccessorie", "ancillary_costs"),
                    F("Arrotondamento", "rounding"),
                    F("EsigibilitaIVA", "vat_due_rule"),
                    F("RiferimentoNormativo", "legal_reference"),
                ],
            ),
        ],
    ),
];

const PAYMENT: &[Spec] = &[
    F("CondizioniPagamento", "payment_conditions"),
    S(
        "",
        "DettaglioPagamento",
        &[
            F("Beneficiario", "payee"),
            C("ModalitaPagamento", "payment_means", "mp"),
            F("DataRiferimentoTerminiPagamento", "terms_reference_date"),
            F("GiorniTerminiPagamento", "payment_days"),
            F("DataScadenzaPagamento", "due_date"),
            F("ImportoPagamento", "amount"),
            F("CodUfficioPostale", "post_office_code"),
            F("CognomeQuietanzante", "last_name"),
            F("NomeQuietanzante", "first_name"),
            F("CFQuietanzante", "fiscal_code"),
            F("TitoloQuietanzante", "title"),
            F("IstitutoFinanziario", "bank_name"),
            F("IBAN", "account"),
            F("ABI", "abi"),
            F("CAB", "cab"),
            F("BIC", "bic"),
            F("ScontoPagamentoAnticipato", "early_discount"),
            F("DataLimitePagamentoAnticipato", "early_discount_date"),
            F("PenalitaPagamentiRitardati", "late_penalty"),
            F("DataDecorrenzaPenale", "penalty_date"),
            F("CodicePagamento", "payment_reference"),
        ],
    ),
];

const BODY: &[Spec] = &[
    S("", "DatiGenerali", GENERAL),
    S("", "DatiBeniServizi", GOODS),
    S(
        "vehicle",
        "DatiVeicoli",
        &[F("Data", "issue_date"), F("TotalePercorso", "distance")],
    ),
    S("payment", "DatiPagamento", PAYMENT),
    S(
        "attachments",
        "Allegati",
        &[
            F("NomeAttachment", "name"),
            F("FormatoAttachment", "format"),
            F("AlgoritmoCompressione", "compression"),
            F("DescrizioneAttachment", "description"),
            File {
                data: "Attachment",
                name: Get::Child("NomeAttachment"),
                mime: Get::Child("FormatoAttachment"),
            },
        ],
    ),
];

pub(super) const DOCUMENT: &[Spec] = &[
    S(
        "transmission",
        "FatturaElettronicaHeader/DatiTrasmissione",
        &[X(TRANSMISSION)],
    ),
    S(
        "seller",
        "FatturaElettronicaHeader/CedentePrestatore",
        PARTY,
    ),
    S(
        "tax_representative",
        "FatturaElettronicaHeader/RappresentanteFiscale",
        &[S("", "DatiAnagrafici", PERSON)],
    ),
    S(
        "buyer",
        "FatturaElettronicaHeader/CessionarioCommittente",
        PARTY,
    ),
    S(
        "intermediary",
        "FatturaElettronicaHeader/TerzoIntermediarioOSoggettoEmittente",
        &[S("", "DatiAnagrafici", PERSON)],
    ),
    F("FatturaElettronicaHeader/SoggettoEmittente", "issued_by"),
    S("fattura_body", "FatturaElettronicaBody", BODY),
];
