//! UN/CEFACT Cross Industry Invoice D16B (`CrossIndustryInvoice:100`), with
//! the elements EN 16931, XRechnung and Factur-X use. ZUGFeRD 1.0 is much the
//! same model under other names: the paths are written with D16B's, and
//! [`ZUGFERD1_NAMES`] gives its own.

use super::{Get, Prefixes, Spec, Spec::*};

/// The root namespaces of ZUGFeRD 1.0 and of its release candidate.
pub(super) const ZUGFERD1: &str = "urn:ferd:CrossIndustryDocument:invoice:1p0";
pub(super) const ZUGFERD1_RC: &str = "urn:un:unece:uncefact:data:standard:CBFBUY:5";

pub(super) const ZUGFERD1_PREFIXES: Prefixes = &[
    ("rsm", ZUGFERD1),
    (
        "ram",
        "urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:12",
    ),
    (
        "udt",
        "urn:un:unece:uncefact:data:standard:UnqualifiedDataType:15",
    ),
    (
        "qdt",
        "urn:un:unece:uncefact:data:standard:QualifiedDataType:12",
    ),
];

/// The release candidate's elements below the root's own have no namespace.
pub(super) const ZUGFERD1_RC_PREFIXES: Prefixes =
    &[("rsm", ZUGFERD1_RC), ("ram", ""), ("udt", ""), ("qdt", "")];

/// Where ZUGFeRD 1.0 names an element otherwise: D16B's name, then its own.
pub(super) const ZUGFERD1_NAMES: &[(&str, &str)] = &[
    (
        "ExchangedDocumentContext",
        "SpecifiedExchangedDocumentContext",
    ),
    ("ExchangedDocument", "HeaderExchangedDocument"),
    (
        "SupplyChainTradeTransaction",
        "SpecifiedSupplyChainTradeTransaction",
    ),
    (
        "ApplicableHeaderTradeAgreement",
        "ApplicableSupplyChainTradeAgreement",
    ),
    (
        "ApplicableHeaderTradeDelivery",
        "ApplicableSupplyChainTradeDelivery",
    ),
    (
        "ApplicableHeaderTradeSettlement",
        "ApplicableSupplyChainTradeSettlement",
    ),
    (
        "SpecifiedLineTradeAgreement",
        "SpecifiedSupplyChainTradeAgreement",
    ),
    (
        "SpecifiedLineTradeDelivery",
        "SpecifiedSupplyChainTradeDelivery",
    ),
    (
        "SpecifiedLineTradeSettlement",
        "SpecifiedSupplyChainTradeSettlement",
    ),
    (
        "SpecifiedTradeSettlementHeaderMonetarySummation",
        "SpecifiedTradeSettlementMonetarySummation",
    ),
    (
        "SpecifiedTradeSettlementLineMonetarySummation",
        "SpecifiedTradeSettlementMonetarySummation",
    ),
    ("IssuerAssignedID", "ID"),
    ("RateApplicablePercent", "ApplicablePercent"),
];

pub(super) const PREFIXES: Prefixes = &[
    (
        "rsm",
        "urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100",
    ),
    (
        "ram",
        "urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100",
    ),
    (
        "udt",
        "urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100",
    ),
    (
        "qdt",
        "urn:un:unece:uncefact:data:standard:QualifiedDataType:100",
    ),
];

const PARTY: &[Spec] = &[
    F("ram:Name", "name"),
    F("ram:Description", "description"),
    F(
        "ram:SpecifiedLegalOrganization/ram:TradingBusinessName",
        "trading_name",
    ),
    S(
        "",
        "ram:PostalTradeAddress",
        &[
            F("ram:LineOne", "street"),
            F("ram:LineTwo", "street2"),
            F("ram:LineThree", "address_line"),
            F("ram:PostcodeCode", "postcode"),
            F("ram:CityName", "city"),
            F("ram:CountrySubDivisionName", "region"),
            C("ram:CountryID", "country", "country"),
        ],
    ),
    F("ram:SpecifiedTaxRegistration/ram:ID", "tax_id"),
    F("ram:SpecifiedLegalOrganization/ram:ID", "registration_id"),
    F("ram:ID", "id"),
    F("ram:GlobalID", "id"),
    F(
        "ram:URIUniversalCommunication/ram:URIID",
        "electronic_address",
    ),
    S(
        "",
        "ram:DefinedTradeContact",
        &[
            F("ram:PersonName", "contact"),
            F("ram:DepartmentName", "department"),
            F(
                "ram:TelephoneUniversalCommunication/ram:CompleteNumber",
                "phone",
            ),
            F("ram:EmailURIUniversalCommunication/ram:URIID", "email"),
        ],
    ),
];

const ALLOWANCE: &[Spec] = &[
    C(
        "ram:ChargeIndicator/udt:Indicator",
        "charge_or_allowance",
        "charge",
    ),
    F("ram:ReasonCode", "reason_code"),
    F("ram:Reason", "reason"),
    F("ram:CalculationPercent", "percentage"),
    F("ram:BasisAmount", "base_amount"),
    F("ram:ActualAmount", "amount"),
    C(
        "ram:CategoryTradeTax/ram:CategoryCode",
        "tax_category",
        "tax",
    ),
    F("ram:CategoryTradeTax/ram:RateApplicablePercent", "rate"),
    F("ram:CategoryTradeTax/ram:TypeCode", "tax_scheme"),
];

const PERIOD: &[Spec] = &[
    F("ram:StartDateTime/udt:DateTimeString", "start_date"),
    F("ram:EndDateTime/udt:DateTimeString", "end_date"),
];

const NOTE: &[Spec] = &[
    F("ram:SubjectCode", "subject_code"),
    F("ram:ContentCode", "content_code"),
    F("ram:Content", "note"),
];

const LINE_DETAILS: &[Spec] = &[
    F(
        "ram:AssociatedDocumentLineDocument/ram:ParentLineID",
        "parent_line",
    ),
    F(
        "ram:AssociatedDocumentLineDocument/ram:LineStatusReasonCode",
        "reason_code",
    ),
    S(
        "",
        "ram:AssociatedDocumentLineDocument/ram:IncludedNote",
        NOTE,
    ),
    F(
        "ram:SpecifiedTradeProduct/ram:SellerAssignedID",
        "seller_item_id",
    ),
    F(
        "ram:SpecifiedTradeProduct/ram:BuyerAssignedID",
        "buyer_item_id",
    ),
    F("ram:SpecifiedTradeProduct/ram:GlobalID", "standard_item_id"),
    F(
        "ram:SpecifiedTradeProduct/ram:DesignatedProductClassification/ram:ClassCode",
        "classification",
    ),
    C(
        "ram:SpecifiedTradeProduct/ram:OriginTradeCountry/ram:ID",
        "origin_country",
        "country",
    ),
    S(
        "",
        "ram:SpecifiedTradeProduct/ram:ApplicableProductCharacteristic",
        &[F("ram:Description", "property"), F("ram:Value", "value")],
    ),
    F(
        "ram:SpecifiedLineTradeAgreement/ram:BuyerOrderReferencedDocument/ram:LineID",
        "order_line",
    ),
    F(
        "ram:SpecifiedLineTradeAgreement/ram:NetPriceProductTradePrice/ram:BasisQuantity",
        "price_base_quantity",
    ),
    S(
        "",
        "ram:SpecifiedLineTradeAgreement/ram:GrossPriceProductTradePrice",
        &[
            F("ram:ChargeAmount", "gross_price"),
            F("ram:BasisQuantity", "price_base_quantity"),
            S(
                "",
                "ram:AppliedTradeAllowanceCharge",
                &[
                    C(
                        "ram:ChargeIndicator/udt:Indicator",
                        "price_discount",
                        "charge",
                    ),
                    F("ram:ActualAmount", "amount"),
                ],
            ),
        ],
    ),
    S(
        "",
        "ram:SpecifiedLineTradeSettlement/ram:BillingSpecifiedPeriod",
        PERIOD,
    ),
    S(
        "",
        "ram:SpecifiedLineTradeSettlement/ram:SpecifiedTradeAllowanceCharge",
        ALLOWANCE,
    ),
    S(
        "",
        "ram:SpecifiedLineTradeSettlement/ram:AdditionalReferencedDocument",
        &[
            F("ram:IssuerAssignedID", "document_reference"),
            F("ram:TypeCode", "document_type_code"),
            F("ram:ReferenceTypeCode", "reference_type_code"),
        ],
    ),
    F(
        "ram:SpecifiedLineTradeSettlement/ram:ApplicableTradeTax/ram:ExemptionReason",
        "exemption_reason",
    ),
    F(
        "ram:SpecifiedLineTradeSettlement/ram:ApplicableTradeTax/ram:ExemptionReasonCode",
        "exemption_code",
    ),
    F(
        "ram:SpecifiedLineTradeSettlement/ram:ReceivableSpecifiedTradeAccountingAccount/ram:ID",
        "accounting_reference",
    ),
    // ZUGFeRD 1.0.
    F(
        "ram:SpecifiedLineTradeSettlement/ram:SpecifiedTradeAccountingAccount/ram:ID",
        "accounting_reference",
    ),
    F(
        "ram:SpecifiedLineTradeSettlement/ram:ApplicableTradeTax/ram:TypeCode",
        "tax_scheme",
    ),
];

const LINES: Spec = T(
    "lines",
    "ram:IncludedSupplyChainTradeLineItem",
    &[
        (
            "line_number",
            &[F("ram:AssociatedDocumentLineDocument/ram:LineID", "")],
        ),
        (
            "description",
            &[
                F("ram:SpecifiedTradeProduct/ram:Name", ""),
                F("ram:SpecifiedTradeProduct/ram:Description", ""),
            ],
        ),
        (
            "quantity",
            &[F("ram:SpecifiedLineTradeDelivery/ram:BilledQuantity", "")],
        ),
        (
            "unit_price",
            &[F(
                "ram:SpecifiedLineTradeAgreement/ram:NetPriceProductTradePrice/ram:ChargeAmount",
                "",
            )],
        ),
        (
            "tax_category",
            &[C(
                "ram:SpecifiedLineTradeSettlement/ram:ApplicableTradeTax/ram:CategoryCode",
                "",
                "tax",
            )],
        ),
        (
            "rate",
            &[F(
                "ram:SpecifiedLineTradeSettlement/ram:ApplicableTradeTax/ram:RateApplicablePercent",
                "",
            )],
        ),
        (
            "line_amount",
            &[F(
                "ram:SpecifiedLineTradeSettlement/ram:SpecifiedTradeSettlementLineMonetarySummation/ram:LineTotalAmount",
                "",
            )],
        ),
        ("details", LINE_DETAILS),
    ],
);

const AGREEMENT: &[Spec] = &[
    F("ram:BuyerReference", "buyer_reference"),
    S("seller", "ram:SellerTradeParty", PARTY),
    S("buyer", "ram:BuyerTradeParty", PARTY),
    S(
        "tax_representative",
        "ram:SellerTaxRepresentativeTradeParty",
        PARTY,
    ),
    F(
        "ram:SellerOrderReferencedDocument/ram:IssuerAssignedID",
        "sales_order",
    ),
    F(
        "ram:BuyerOrderReferencedDocument/ram:IssuerAssignedID",
        "order_reference",
    ),
    F(
        "ram:ContractReferencedDocument/ram:IssuerAssignedID",
        "contract_reference",
    ),
    S(
        "",
        "ram:SpecifiedProcuringProject",
        &[F("ram:ID", "project_reference"), F("ram:Name", "name")],
    ),
    S(
        "references",
        "ram:AdditionalReferencedDocument",
        &[
            F("ram:IssuerAssignedID", "document_reference"),
            F("ram:TypeCode", "document_type_code"),
            F("ram:ReferenceTypeCode", "reference_type_code"),
            F("ram:Name", "document_description"),
            F("ram:URIID", "external_link"),
            F(
                "ram:FormattedIssueDateTime/qdt:DateTimeString",
                "issue_date",
            ),
            // ZUGFeRD 1.0.
            F("ram:IssueDateTime", "issue_date"),
            File {
                data: "ram:AttachmentBinaryObject",
                name: Get::Attr("filename"),
                mime: Get::Attr("mimeCode"),
            },
        ],
    ),
];

const DELIVERY: &[Spec] = &[
    F(
        "ram:ActualDeliverySupplyChainEvent/ram:OccurrenceDateTime/udt:DateTimeString",
        "delivery_date",
    ),
    F(
        "ram:DespatchAdviceReferencedDocument/ram:IssuerAssignedID",
        "despatch_advice",
    ),
    F(
        "ram:ReceivingAdviceReferencedDocument/ram:IssuerAssignedID",
        "receipt_advice",
    ),
    // ZUGFeRD 1.0.
    F(
        "ram:DeliveryNoteReferencedDocument/ram:IssuerAssignedID",
        "delivery_note",
    ),
    S("delivery", "ram:ShipToTradeParty", PARTY),
    S("ship_from", "ram:ShipFromTradeParty", PARTY),
];

const SETTLEMENT: &[Spec] = &[
    C("ram:InvoiceCurrencyCode", "currency", "currency"),
    C("ram:TaxCurrencyCode", "tax_currency", "currency"),
    F("ram:PaymentReference", "payment_reference"),
    F("ram:CreditorReferenceID", "creditor_id"),
    S("payee", "ram:PayeeTradeParty", PARTY),
    S("invoicee", "ram:InvoiceeTradeParty", PARTY),
    S("invoicer", "ram:InvoicerTradeParty", PARTY),
    S("", "ram:BillingSpecifiedPeriod", PERIOD),
    S(
        "",
        "ram:InvoiceReferencedDocument",
        &[
            F("ram:IssuerAssignedID", "preceding_invoice"),
            F(
                "ram:FormattedIssueDateTime/qdt:DateTimeString",
                "preceding_invoice_date",
            ),
        ],
    ),
    F(
        "ram:ReceivableSpecifiedTradeAccountingAccount/ram:ID",
        "accounting_reference",
    ),
    S("allowances", "ram:SpecifiedTradeAllowanceCharge", ALLOWANCE),
    // ZUGFeRD 1.0: a delivery charge of its own.
    S(
        "allowances",
        "ram:SpecifiedLogisticsServiceCharge",
        &[
            F("ram:Description", "reason"),
            F("ram:AppliedAmount", "amount"),
            C(
                "ram:AppliedTradeTax/ram:CategoryCode",
                "tax_category",
                "tax",
            ),
            F("ram:AppliedTradeTax/ram:RateApplicablePercent", "rate"),
            F("ram:AppliedTradeTax/ram:TypeCode", "tax_scheme"),
        ],
    ),
    F(
        "ram:SpecifiedTradeAccountingAccount/ram:ID",
        "accounting_reference",
    ),
    T(
        "taxes",
        "ram:ApplicableTradeTax",
        &[
            ("tax_category", &[C("ram:CategoryCode", "", "tax")]),
            ("rate", &[F("ram:RateApplicablePercent", "")]),
            ("base_amount", &[F("ram:BasisAmount", "")]),
            ("tax_amount", &[F("ram:CalculatedAmount", "")]),
            (
                "details",
                &[
                    F("ram:TypeCode", "tax_scheme"),
                    F("ram:ExemptionReasonCode", "exemption_code"),
                    F("ram:ExemptionReason", "exemption_reason"),
                    F("ram:TaxPointDate/udt:DateString", "tax_point_date"),
                    F("ram:DueDateTypeCode", "description_code"),
                ],
            ),
        ],
    ),
    S(
        "totals",
        "ram:SpecifiedTradeSettlementHeaderMonetarySummation",
        &[
            F("ram:LineTotalAmount", "lines_total"),
            F("ram:AllowanceTotalAmount", "allowances_total"),
            F("ram:ChargeTotalAmount", "charges_total"),
            F("ram:TaxBasisTotalAmount", "total_without_tax"),
            F("ram:TaxTotalAmount", "tax_total"),
            F("ram:GrandTotalAmount", "total_with_tax"),
            F("ram:TotalPrepaidAmount", "paid_amount"),
            F("ram:RoundingAmount", "rounding"),
            F("ram:DuePayableAmount", "amount_due"),
        ],
    ),
    S(
        "payment",
        "ram:SpecifiedTradeSettlementPaymentMeans",
        &[
            C("ram:TypeCode", "payment_means", "means"),
            F("ram:Information", "note"),
            F(
                "ram:PayeePartyCreditorFinancialAccount/ram:IBANID",
                "account",
            ),
            F(
                "ram:PayeePartyCreditorFinancialAccount/ram:ProprietaryID",
                "account",
            ),
            F(
                "ram:PayeePartyCreditorFinancialAccount/ram:AccountName",
                "account_name",
            ),
            F(
                "ram:PayeeSpecifiedCreditorFinancialInstitution/ram:BICID",
                "bic",
            ),
            F(
                "ram:ApplicableTradeSettlementFinancialCard/ram:ID",
                "card_number",
            ),
            F(
                "ram:ApplicableTradeSettlementFinancialCard/ram:CardholderName",
                "card_holder",
            ),
            F(
                "ram:PayerPartyDebtorFinancialAccount/ram:IBANID",
                "debited_account",
            ),
        ],
    ),
    S(
        "payment_terms",
        "ram:SpecifiedTradePaymentTerms",
        &[
            F("ram:Description", "note"),
            F("ram:DueDateDateTime/udt:DateTimeString", "due_date"),
            F("ram:DirectDebitMandateID", "mandate"),
        ],
    ),
];

const TRANSACTION: &[Spec] = &[
    S("", "ram:ApplicableHeaderTradeAgreement", AGREEMENT),
    S("", "ram:ApplicableHeaderTradeDelivery", DELIVERY),
    LINES,
    S("", "ram:ApplicableHeaderTradeSettlement", SETTLEMENT),
];

pub(super) const DOCUMENT: &[Spec] = &[
    F("rsm:ExchangedDocument/ram:ID", "number"),
    C(
        "rsm:ExchangedDocument/ram:TypeCode",
        "document_type",
        "type",
    ),
    F(
        "rsm:ExchangedDocument/ram:IssueDateTime/udt:DateTimeString",
        "issue_date",
    ),
    F("rsm:ExchangedDocument/ram:Name", "document_name"),
    X(&[F("rsm:ExchangedDocument/ram:LanguageID", "language")]),
    S("", "rsm:ExchangedDocument/ram:IncludedNote", NOTE),
    X(&[
        F(
            "rsm:ExchangedDocumentContext/ram:GuidelineSpecifiedDocumentContextParameter/ram:ID",
            "specification",
        ),
        F(
            "rsm:ExchangedDocumentContext/ram:BusinessProcessSpecifiedDocumentContextParameter/ram:ID",
            "process",
        ),
    ]),
    S("", "rsm:SupplyChainTradeTransaction", TRANSACTION),
];
