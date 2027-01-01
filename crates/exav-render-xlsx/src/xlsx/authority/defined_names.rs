// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use serde::Deserialize;

use super::*;

const EDIT_PREFIX: &str = "set:";
const TOMBSTONE_PREFIX: &str = "del:";
const WORKBOOK_SCOPE: &str = "*";
/// A filter's hidden name. Every replica derives it from the filter, so it has
/// no place in the shared document and no direct edit of it is taken.
pub(crate) const FILTER_DATABASE_NAME: &str = "_xlnm._FilterDatabase";

/// One name's value in the shared document, for a source name edited or a name
/// no source holds. `seq` orders new names and means nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameEdit {
    name: String,
    formula: String,
    hidden: bool,
    seq: u64,
}

/// The edits and tombstones the document holds over the source table, by
/// identity, `{scope}/{folded}`. A live edit outranks a live tombstone, so a
/// name set while a collaborator deleted it stays.
#[derive(Default)]
pub(super) struct NameOverlay {
    edits: BTreeMap<String, NameEdit>,
    tombstones: BTreeSet<String>,
}

fn identity(scope: &str, name: &str) -> String {
    format!("{scope}/{}", name.to_ascii_lowercase())
}

fn scope_key(defined: &DefinedName, keys: &[String]) -> Option<String> {
    match defined.local_sheet {
        None => Some(WORKBOOK_SCOPE.to_string()),
        Some(sheet) => keys.get(sheet.0 as usize).cloned(),
    }
}

fn name_identity(defined: &DefinedName, keys: &[String]) -> Option<String> {
    scope_key(defined, keys).map(|scope| identity(&scope, &defined.name))
}

fn valid_scope(scope: &str) -> bool {
    scope == WORKBOOK_SCOPE
        || base_sheet_index(scope).is_some()
        || scope.starts_with(APPENDED_SHEET_PREFIX)
}

fn parse_identity(key: &str, prefix: &str) -> Result<(String, String), String> {
    let entry = key
        .strip_prefix(prefix)
        .ok_or_else(|| format!("invalid defined name key {key}"))?;
    let (_, folded) = entry
        .split_once('/')
        .filter(|(scope, folded)| valid_scope(scope) && !folded.is_empty())
        .ok_or_else(|| format!("invalid defined name key {key}"))?;
    if folded.eq_ignore_ascii_case(FILTER_DATABASE_NAME) {
        return Err(format!("defined name key {key} is not replicated"));
    }
    Ok((entry.to_string(), folded.to_string()))
}

impl NameOverlay {
    pub(super) fn read<T: ReadTxn>(txn: &T) -> Result<Self, String> {
        let mut overlay = Self::default();
        let Some(names) = txn.get_map(DEFINED_NAMES) else {
            return Ok(overlay);
        };
        for (key, value) in names.iter(txn) {
            if key.starts_with(TOMBSTONE_PREFIX) {
                let (entry, _) = parse_identity(key, TOMBSTONE_PREFIX)?;
                if !matches!(value, Out::Any(Any::Bool(true))) {
                    return Err(format!("defined name tombstone {key} is not true"));
                }
                overlay.tombstones.insert(entry);
                continue;
            }
            let (entry, folded) = parse_identity(key, EDIT_PREFIX)?;
            let Out::Any(Any::String(json)) = value else {
                return Err(format!("defined name {key} is not a string"));
            };
            let edit: NameEdit = serde_json::from_str(&json)
                .map_err(|error| format!("invalid defined name {key}: {error}"))?;
            if edit.name.to_ascii_lowercase() != folded {
                return Err(format!("defined name {key} holds {}", edit.name));
            }
            overlay.edits.insert(entry, edit);
        }
        Ok(overlay)
    }

    fn is_empty(&self) -> bool {
        self.edits.is_empty() && self.tombstones.is_empty()
    }

    /// Turns `names`, the source table, into what it reads as under this
    /// overlay. Source names keep their place and new names follow in `seq`
    /// order, ties broken by identity. A name scoped to a sheet `keys` does not
    /// hold is left out, not removed: it returns with the sheet.
    pub(super) fn apply(
        mut self,
        names: &mut Vec<DefinedName>,
        keys: &[String],
    ) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        let baseline = std::mem::take(names);
        names.reserve(baseline.len() + self.edits.len());
        let mut overridden = HashSet::new();
        for source in baseline {
            let Some(identity) = name_identity(&source, keys) else {
                names.push(source);
                continue;
            };
            if overridden.contains(&identity) {
                return Err(format!(
                    "defined name {} is ambiguous in its source",
                    source.name
                ));
            }
            let tombstoned = self.tombstones.remove(&identity);
            match self.edits.remove(&identity) {
                Some(edit) => {
                    names.push(DefinedName {
                        name: edit.name,
                        formula: edit.formula,
                        local_sheet: source.local_sheet,
                        hidden: edit.hidden,
                    });
                    overridden.insert(identity);
                }
                None if tombstoned => {
                    overridden.insert(identity);
                }
                None => names.push(source),
            }
        }
        if let Some(identity) = self.tombstones.first() {
            return Err(format!("defined name tombstone {identity} has no source"));
        }
        let mut added = self.edits.into_iter().collect::<Vec<_>>();
        added.sort_by(|(left, a), (right, b)| (a.seq, left).cmp(&(b.seq, right)));
        for (identity, edit) in added {
            let (scope, _) = identity
                .split_once('/')
                .ok_or_else(|| format!("invalid defined name identity {identity}"))?;
            let local_sheet = if scope == WORKBOOK_SCOPE {
                None
            } else {
                let Some(index) = keys.iter().position(|key| key == scope) else {
                    continue;
                };
                Some(SheetId(u32::try_from(index).map_err(|_| {
                    "defined name scope is out of range".to_string()
                })?))
            };
            names.push(DefinedName {
                name: edit.name,
                formula: edit.formula,
                local_sheet,
                hidden: edit.hidden,
            });
        }
        Ok(())
    }

    fn next_seq(&self) -> u64 {
        self.edits
            .values()
            .map(|edit| edit.seq.saturating_add(1))
            .max()
            .unwrap_or(0)
    }
}

fn is_filter_name(defined: &DefinedName) -> bool {
    defined.name.eq_ignore_ascii_case(FILTER_DATABASE_NAME)
}

/// Whether two tables hold the same names once the derived filter names are
/// left out.
pub(super) fn same_except_filter_names(left: &[DefinedName], right: &[DefinedName]) -> bool {
    left.iter()
        .filter(|name| !is_filter_name(name))
        .eq(right.iter().filter(|name| !is_filter_name(name)))
}

fn by_identity<'a>(
    names: &'a [DefinedName],
    keys: &[String],
) -> BTreeMap<String, (usize, &'a DefinedName)> {
    let mut table = BTreeMap::new();
    for (index, defined) in names.iter().enumerate() {
        if !is_filter_name(defined)
            && let Some(identity) = name_identity(defined, keys)
        {
            table.entry(identity).or_insert((index, defined));
        }
    }
    table
}

/// Writes what moved between two projections, each read against its own sheet
/// keys. A name the projection leaves out is in neither, so it is never touched,
/// and nothing stored is derived from a position in the table.
pub(super) fn sync_defined_names(
    txn: &mut TransactionMut<'_>,
    baseline: &[DefinedName],
    (before, before_keys): (&[DefinedName], &[String]),
    (after, after_keys): (&[DefinedName], &[String]),
) -> Result<(), String> {
    let stored = NameOverlay::read(txn)?;
    let names = txn.get_or_insert_map(DEFINED_NAMES);
    let sources = by_identity(baseline, before_keys);
    let before = by_identity(before, before_keys);
    let after = by_identity(after, after_keys);
    for identity in before.keys().filter(|key| !after.contains_key(*key)) {
        names.remove(txn, &format!("{EDIT_PREFIX}{identity}"));
        if sources.contains_key(identity) {
            names.try_update(txn, format!("{TOMBSTONE_PREFIX}{identity}"), true);
        }
    }
    let mut changed = after
        .iter()
        .filter(|(identity, (_, defined))| {
            before
                .get(*identity)
                .is_none_or(|(_, previous)| previous != defined)
        })
        .collect::<Vec<_>>();
    changed.sort_by_key(|(_, (index, _))| *index);
    let mut next = stored.next_seq();
    for (identity, (_, defined)) in changed {
        let seq = match stored.edits.get(identity) {
            Some(edit) => edit.seq,
            None if sources.contains_key(identity) => 0,
            None => {
                let seq = next;
                next = next.saturating_add(1);
                seq
            }
        };
        let edit = NameEdit {
            name: defined.name.clone(),
            formula: defined.formula.clone(),
            hidden: defined.hidden,
            seq,
        };
        let json = serde_json::to_string(&edit)
            .map_err(|error| format!("cannot encode defined name: {error}"))?;
        names.insert(txn, format!("{EDIT_PREFIX}{identity}"), json);
        names.remove(txn, &format!("{TOMBSTONE_PREFIX}{identity}"));
    }
    Ok(())
}

/// See [`WorkbookAuthority::dormant_defined_names`].
pub(super) fn dormant_names<T: ReadTxn>(
    txn: &T,
    keys: &[String],
) -> Result<Vec<DefinedName>, String> {
    let shown = keys.iter().map(String::as_str).collect::<HashSet<_>>();
    NameOverlay::read(txn)?
        .edits
        .into_iter()
        .filter(|(identity, _)| {
            identity
                .split_once('/')
                .is_some_and(|(scope, _)| scope != WORKBOOK_SCOPE && !shown.contains(scope))
        })
        .enumerate()
        .map(|(index, (_, edit))| -> Result<DefinedName, String> {
            let sheet = u32::try_from(keys.len() + index)
                .map_err(|_| "defined name scope is out of range".to_string())?;
            Ok(DefinedName {
                name: edit.name,
                formula: edit.formula,
                local_sheet: Some(SheetId(sheet)),
                hidden: edit.hidden,
            })
        })
        .collect()
}

/// The stored keys of every name scoped to one of `sheets`.
pub(super) fn scoped_name_keys<T: ReadTxn>(
    names: &MapRef,
    txn: &T,
    sheets: &[&str],
) -> Vec<String> {
    names
        .keys(txn)
        .filter(|key| {
            key.strip_prefix(EDIT_PREFIX)
                .and_then(|entry| entry.split_once('/'))
                .is_some_and(|(scope, _)| sheets.contains(&scope))
        })
        .map(str::to_string)
        .collect()
}

