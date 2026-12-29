//! OASIS UBL 2.1 `Invoice` and `CreditNote`, with the elements EN 16931 and
//! XRechnung use. The self-billed kinds and the freight invoice are read with
//! the same paths.

use super::{Get, Prefixes, Spec, Spec::*};

pub(super) const PREFIXES: Prefixes = &[
    (
        "cac",
        "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2",
    ),
    (
        "cbc",
        "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2",
    ),
];

const ADDRESS: &[Spec] = &[
    F("cbc:StreetName", "street"),
    F("cbc:AdditionalStreetName", "street2"),
    F("cac:AddressLine/cbc:Line", "address_line"),
    F("cbc:PostalZone", "postcode"),
    F("cbc:CityName", "city"),
    F("cbc:CountrySubentity", "region"),
    C("cac:Country/cbc:IdentificationCode", "country", "country"),
];

const PARTY: &[Spec] = &[
    F("cac:PartyName/cbc:Name", "name"),
    F("cac:PartyLegalEntity/cbc:RegistrationName", "legal_name"),
    S("", "cac:PostalAddress", ADDRESS),
    S(
        "",
        "cac:PartyTaxScheme",
        &[
            F("cbc:CompanyID", "tax_id"),
            F("cac:TaxScheme/cbc:ID", "tax_scheme"),
        ],
    ),
    F("cac:PartyLegalEntity/cbc:CompanyID", "registration_id"),
    F("cac:PartyLegalEntity/cbc:CompanyLegalForm", "legal_form"),
    F("cac:PartyIdentification/cbc:ID", "id"),
    F("cbc:EndpointID", "electronic_address"),
    F("cac:Contact/cbc:Name", "contact"),
    F("cac:Contact/cbc:Telephone", "phone"),
    F("cac:Contact/cbc:ElectronicMail", "email"),
];

const TAX_CATEGORY: &[Spec] = &[
    C("cbc:ID", "tax_category", "tax"),
    F("cbc:Percent", "rate"),
    F("cbc:TaxExemptionReasonCode", "exemption_code"),
    F("cbc:TaxExemptionReason", "exemption_reason"),
    F("cac:TaxScheme/cbc:ID", "tax_scheme"),
];

const ALLOWANCE: &[Spec] = &[
    C("cbc:ChargeIndicator", "charge_or_allowance", "charge"),
    F("cbc:AllowanceChargeReasonCode", "reason_code"),
    F("cbc:AllowanceChargeReason", "reason"),
    F("cbc:MultiplierFactorNumeric", "percentage"),
    F("cbc:BaseAmount", "base_amount"),
    F("cbc:Amount", "amount"),
    S("", "cac:TaxCategory", TAX_CATEGORY),
];

const TAXES: &[Spec] = &[
    F("cbc:TaxAmount", "tax_total"),
    T(
        "taxes",
        "cac:TaxSubtotal",
        &[
            ("tax_category", &[C("cac:TaxCategory/cbc:ID", "", "tax")]),
            ("rate", &[F("cac:TaxCategory/cbc:Percent", "")]),
            ("base_amount", &[F("cbc:TaxableAmount", "")]),
            ("tax_amount", &[F("cbc:TaxAmount", "")]),
            (
                "details",
                &[
                    F("cac:TaxCategory/cac:TaxScheme/cbc:ID", "tax_scheme"),
                    F(
                        "cac:TaxCategory/cbc:TaxExemptionReasonCode",
                        "exemption_code",
                    ),
                    F("cac:TaxCategory/cbc:TaxExemptionReason", "exemption_reason"),
                ],
            ),
        ],
    ),
];

/// The lines inside a line (XRechnung's extension), as deep as the file nests
/// them, which the XML reader bounds.
static SUB_LINE: [Spec; 10] = [
    F("cbc:ID", "line_number"),
    F("cac:Item/cbc:Name", "name"),
    F("cac:Item/cbc:Description", "description"),
    F("cbc:InvoicedQuantity", "quantity"),
    F("cbc:CreditedQuantity", "quantity"),
    F("cac:Price/cbc:PriceAmount", "unit_price"),
    F("cbc:LineExtensionAmount", "line_amount"),
    C(
        "cac:Item/cac:ClassifiedTaxCategory/cbc:ID",
        "tax_category",
        "tax",
    ),
    F("cac:Item/cac:ClassifiedTaxCategory/cbc:Percent", "rate"),
    S("", "", &LINE_DETAILS),
];

/// What a line says besides the columns of its own.
static LINE_DETAILS: [Spec; 18] = [
    S("sub_line", "cac:SubInvoiceLine", &SUB_LINE),
    F("cbc:Note", "note"),
    F(
        "cac:Item/cac:SellersItemIdentification/cbc:ID",
        "seller_item_id",
    ),
    F(
        "cac:Item/cac:BuyersItemIdentification/cbc:ID",
        "buyer_item_id",
    ),
    F(
        "cac:Item/cac:StandardItemIdentification/cbc:ID",
        "standard_item_id",
    ),
    F(
        "cac:Item/cac:CommodityClassification/cbc:ItemClassificationCode",
        "classification",
    ),
    C(
        "cac:Item/cac:OriginCountry/cbc:IdentificationCode",
        "origin_country",
        "country",
    ),
    S(
        "",
        "cac:Item/cac:AdditionalItemProperty",
        &[F("cbc:Name", "property"), F("cbc:Value", "value")],
    ),
    F("cac:OrderLineReference/cbc:LineID", "order_line"),
    F("cac:DocumentReference/cbc:ID", "document_reference"),
    F(
        "cac:DocumentReference/cbc:DocumentTypeCode",
        "document_type_code",
    ),
    F("cbc:AccountingCost", "accounting_reference"),
    F("cac:InvoicePeriod/cbc:StartDate", "start_date"),
    F("cac:InvoicePeriod/cbc:EndDate", "end_date"),
    S("", "cac:AllowanceCharge", ALLOWANCE),
    F("cac:Price/cbc:BaseQuantity", "price_base_quantity"),
    S(
        "",
        "cac:Price/cac:AllowanceCharge",
        &[
            C("cbc:ChargeIndicator", "price_discount", "charge"),
            F("cbc:Amount", "amount"),
            F("cbc:BaseAmount", "gross_price"),
        ],
    ),
    F(
        "cac:Item/cac:ClassifiedTaxCategory/cac:TaxScheme/cbc:ID",
        "tax_scheme",
    ),
];

/// The table of lines, `quantity` being the line's quantity element.
macro_rules! lines {
    ($line:literal, $quantity:literal) => {
        T(
            "lines",
            $line,
            &[
                ("line_number", &[F("cbc:ID", "")]),
                (
                    "description",
                    &[
                        F("cac:Item/cbc:Name", ""),
                        F("cac:Item/cbc:Description", ""),
                    ],
                ),
                ("quantity", &[F($quantity, "")]),
                ("unit_price", &[F("cac:Price/cbc:PriceAmount", "")]),
                (
                    "tax_category",
                    &[C("cac:Item/cac:ClassifiedTaxCategory/cbc:ID", "", "tax")],
                ),
                (
                    "rate",
                    &[F("cac:Item/cac:ClassifiedTaxCategory/cbc:Percent", "")],
                ),
                ("line_amount", &[F("cbc:LineExtensionAmount", "")]),
                ("details", &LINE_DETAILS),
            ],
        )
    };
}

/// The header and everything but the lines, which differ by the root.
macro_rules! document {
    ($type:literal, $line:literal, $quantity:literal) => {
        &[
            F("cbc:ID", "number"),
            C($type, "document_type", "type"),
            F("cbc:IssueDate", "issue_date"),
            F("cbc:IssueTime", "issue_time"),
            F("cbc:DueDate", "due_date"),
            F("cbc:TaxPointDate", "tax_point_date"),
            C("cbc:DocumentCurrencyCode", "currency", "currency"),
            C("cbc:TaxCurrencyCode", "tax_currency", "currency"),
            F("cbc:BuyerReference", "buyer_reference"),
            F("cbc:AccountingCost", "accounting_reference"),
            F("cbc:Note", "note"),
            F("cac:InvoicePeriod/cbc:StartDate", "start_date"),
            F("cac:InvoicePeriod/cbc:EndDate", "end_date"),
            F("cac:InvoicePeriod/cbc:DescriptionCode", "description_code"),
            F("cac:OrderReference/cbc:ID", "order_reference"),
            F("cac:OrderReference/cbc:SalesOrderID", "sales_order"),
            F("cac:ContractDocumentReference/cbc:ID", "contract_reference"),
            F("cac:ProjectReference/cbc:ID", "project_reference"),
            F("cac:DespatchDocumentReference/cbc:ID", "despatch_advice"),
            F("cac:ReceiptDocumentReference/cbc:ID", "receipt_advice"),
            F("cac:OriginatorDocumentReference/cbc:ID", "tender_reference"),
            S(
                "",
                "cac:BillingReference/cac:InvoiceDocumentReference",
                &[
                    F("cbc:ID", "preceding_invoice"),
                    F("cbc:IssueDate", "preceding_invoice_date"),
                ],
            ),
            X(&[
                F("cbc:CustomizationID", "specification"),
                F("cbc:ProfileID", "process"),
                F("cbc:UBLVersionID", "syntax_version"),
                F("cbc:UUID", "id"),
            ]),
            S("seller", "cac:AccountingSupplierParty/cac:Party", PARTY),
            S("buyer", "cac:AccountingCustomerParty/cac:Party", PARTY),
            S("payee", "cac:PayeeParty", PARTY),
            S("tax_representative", "cac:TaxRepresentativeParty", PARTY),
            S(
                "delivery",
                "cac:Delivery",
                &[
                    F("cbc:ActualDeliveryDate", "delivery_date"),
                    F("cac:DeliveryParty/cac:PartyName/cbc:Name", "name"),
                    F("cac:DeliveryLocation/cbc:ID", "location_id"),
                    S("", "cac:DeliveryLocation/cac:Address", ADDRESS),
                ],
            ),
            lines!($line, $quantity),
            S("allowances", "cac:AllowanceCharge", ALLOWANCE),
            S("tax_total_section", "cac:TaxTotal", TAXES),
            S(
                "prepayment",
                "cac:PrepaidPayment",
                &[
                    F("cbc:ID", "document_reference"),
                    F("cbc:PaidAmount", "paid_amount"),
                    F("cbc:ReceivedDate", "issue_date"),
                    F("cbc:InstructionID", "payment_reference"),
                ],
            ),
            S(
                "totals",
                "cac:LegalMonetaryTotal",
                &[
                    F("cbc:LineExtensionAmount", "lines_total"),
                    F("cbc:AllowanceTotalAmount", "allowances_total"),
                    F("cbc:ChargeTotalAmount", "charges_total"),
                    F("cbc:TaxExclusiveAmount", "total_without_tax"),
                    F("cbc:TaxInclusiveAmount", "total_with_tax"),
                    F("cbc:PrepaidAmount", "paid_amount"),
                    F("cbc:PayableRoundingAmount", "rounding"),
                    F("cbc:PayableAmount", "amount_due"),
                ],
            ),
            S(
                "payment",
                "cac:PaymentMeans",
                &[
                    C("cbc:PaymentMeansCode", "payment_means", "means"),
                    F("cbc:PaymentDueDate", "due_date"),
                    F("cbc:PaymentID", "payment_reference"),
                    F("cbc:InstructionNote", "note"),
                    F("cac:PayeeFinancialAccount/cbc:ID", "account"),
                    F("cac:PayeeFinancialAccount/cbc:Name", "account_name"),
                    F(
                        "cac:PayeeFinancialAccount/cac:FinancialInstitutionBranch/cbc:ID",
                        "bic",
                    ),
                    F("cac:CardAccount/cbc:PrimaryAccountNumberID", "card_number"),
                    F("cac:CardAccount/cbc:NetworkID", "card_network"),
                    F("cac:CardAccount/cbc:HolderName", "card_holder"),
                    F("cac:PaymentMandate/cbc:ID", "mandate"),
                    F(
                        "cac:PaymentMandate/cac:PayerFinancialAccount/cbc:ID",
                        "debited_account",
                    ),
                ],
            ),
            S(
                "payment_terms",
                "cac:PaymentTerms",
                &[
                    F("cbc:Note", "note"),
                    F("cbc:PaymentDueDate", "due_date"),
                    F("cbc:Amount", "amount"),
                ],
            ),
            S(
                "references",
                "cac:AdditionalDocumentReference",
                &[
                    F("cbc:ID", "document_reference"),
                    F("cbc:DocumentTypeCode", "document_type_code"),
                    F("cbc:DocumentType", "document_description"),
                    F("cbc:DocumentDescription", "document_description"),
                    F(
                        "cac:Attachment/cac:ExternalReference/cbc:URI",
                        "external_link",
                    ),
                    File {
                        data: "cac:Attachment/cbc:EmbeddedDocumentBinaryObject",
                        name: Get::Attr("filename"),
                        mime: Get::Attr("mimeCode"),
                    },
                ],
            ),
        ]
    };
}

pub(super) const INVOICE: &[Spec] = document!(
    "cbc:InvoiceTypeCode",
    "cac:InvoiceLine",
    "cbc:InvoicedQuantity"
);

pub(super) const CREDIT_NOTE: &[Spec] = document!(
    "cbc:CreditNoteTypeCode",
    "cac:CreditNoteLine",
    "cbc:CreditedQuantity"
);
