// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Auto filters in a collaborative document. The `autoFilter` key stays one
//! whole value on the sheet's map, read as the source's filter when absent. The
//! filter's `_xlnm._FilterDatabase` name is worked out from that value on every
//! read and never stored, so the two cannot pick different winners.

use crate::xlsx_model::AutoFilter;

use super::*;

pub(super) fn stored_auto_filter<T: ReadTxn>(
    sheet: &MapRef,
    txn: &T,
    fallback: Option<&AutoFilter>,
) -> Result<Option<AutoFilter>, String> {
    match sheet.get(txn, AUTO_FILTER) {
        Some(Out::Any(Any::String(json))) => serde_json::from_str(&json)
            .map_err(|error| format!("sheet auto filter is invalid: {error}")),
        Some(_) => Err("sheet auto filter is not a string".to_string()),
        None => Ok(fallback.cloned()),
    }
}

/// Writes `sheet`'s filter unless the stored one already reads as it. The range
/// is stored unanchored, the one spelling a peer accepts.
pub(super) fn sync_auto_filter(
    txn: &mut TransactionMut<'_>,
    sheet_map: &MapRef,
    sheet: &Sheet,
    fallback: Option<&AutoFilter>,
) -> Result<(), String> {
    let filter = sheet.auto_filter.clone().map(|mut filter| {
        for at in [&mut filter.range.start, &mut filter.range.end] {
            at.abs_row = false;
            at.abs_col = false;
        }
        filter
    });
    if stored_auto_filter(sheet_map, txn, fallback)? != filter {
        let json = serde_json::to_string(&filter)
            .map_err(|error| format!("cannot encode sheet auto filter: {error}"))?;
        sheet_map.try_update(txn, AUTO_FILTER, json);
    }
    Ok(())
}

/// Whether `filter` is one a peer's operation can have written over `source`,
/// the filter this sheet was opened with. That value itself is exempt however
/// odd, because every replica opened it. Anything else holds what the source
/// held or nothing beyond a range, so no XML the source lacked reaches the file.
pub(super) fn validate_stored_auto_filter(
    filter: Option<&AutoFilter>,
    source: Option<&AutoFilter>,
) -> Result<(), String> {
    if filter == source {
        return Ok(());
    }
    if source.is_some_and(|source| source.source_count > 1) {
        return Err("sheet auto filter replaces a repeated source filter".to_string());
    }
    let Some(filter) = filter else {
        return Ok(());
    };
    let from_source = source.filter(|source| {
        source.raw_xml == filter.raw_xml
            && source.source_count == filter.source_count
            && source.filter_columns == filter.filter_columns
            && source.has_sort_state == filter.has_sort_state
    });
    let bare = filter.raw_xml.is_none()
        && filter.source_count == 1
        && filter.filter_columns.is_empty()
        && !filter.has_sort_state;
    if from_source.is_none() && !bare {
        return Err("sheet auto filter holds what its source does not".to_string());
    }
    let anchored = [filter.range.start, filter.range.end]
        .iter()
        .any(|at| at.abs_row || at.abs_col);
    if anchored {
        return Err("sheet auto filter range is anchored".to_string());
    }
    crate::xlsx_ops::validate_auto_filter_range(&filter.range, from_source)
        .map_err(|error| error.to_string())
}

/// Gives every filter that differs from its source the hidden name it carries.
/// A sheet still showing its source's filter keeps whatever the source table
/// holds, so undoing every filter edit restores `definedNames` byte for byte.
pub(super) fn project_filter_names(
    model: &mut WorkbookModel,
    keys: &[String],
    base: &WorkbookBase,
) -> Result<(), String> {
    let WorkbookModel {
        sheets,
        defined_names,
        ..
    } = model;
    for (index, (key, sheet)) in keys.iter().zip(sheets.iter()).enumerate() {
        let source = base_sheet_index(key)
            .and_then(|base_sheet| base.auto_filters.get(base_sheet))
            .and_then(Option::as_ref);
        if sheet.auto_filter.as_ref() == source {
            continue;
        }
        let scope =
            SheetId(u32::try_from(index).map_err(|_| "sheet index is out of range".to_string())?);
        let entry = defined_names.iter().position(|defined| {
            defined.local_sheet == Some(scope)
                && defined.name.eq_ignore_ascii_case(FILTER_DATABASE_NAME)
        });
        match (&sheet.auto_filter, entry) {
            (Some(filter), Some(entry)) => {
                let defined = &mut defined_names[entry];
                defined.formula = crate::xlsx_ops::filter_database_formula(&sheet.name, filter.range);
                defined.hidden = true;
            }
            (Some(filter), None) => defined_names.push(DefinedName {
                name: FILTER_DATABASE_NAME.to_string(),
                formula: crate::xlsx_ops::filter_database_formula(&sheet.name, filter.range),
                local_sheet: Some(scope),
                hidden: true,
            }),
            (None, Some(entry)) => {
                defined_names.remove(entry);
            }
            (None, None) => {}
        }
    }
    Ok(())
}

