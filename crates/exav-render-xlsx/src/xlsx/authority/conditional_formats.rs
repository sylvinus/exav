// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Conditional formats in a collaborative document. The blob each sheet was
//! seeded with stays the baseline every replica opened, and an edit is one key
//! on the sheet's map: `cf:{client}:{clock}:{n}` holds a rule a replica added,
//! and is that rule's id, and `cf:{id}` set to `false` removes a baseline rule.
//! Group, order and priority are worked out from those on every read and never
//! stored. No operation edits a rule in place, so a key has one writer's value.

use serde::Deserialize;
use crate::xlsx_model::{ConditionalFormatRule, DifferentialFormat};

use super::*;

pub(super) const RULE_PREFIX: &str = "cf:";
const MAX_RULE_ENTRY_BYTES: usize = 64 * 1024;

/// `(client, clock, n)`: the clock this client had before the batch wrote, and
/// the rule's place in that batch.
type RuleId = (u64, u64, u64);

/// One added rule in the shared document. `seq` orders rules and means nothing
/// else, so two replicas may pick the same one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddedRule {
    sqref: String,
    #[serde(rename = "type")]
    rule_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operator: Option<String>,
    formulas: Vec<String>,
    format: DifferentialFormat,
    seq: u64,
}

impl AddedRule {
    /// What a peer has to accept, so the author is held to it before writing.
    fn validate(&self) -> Result<(), String> {
        let range = CellRange::parse_a1(&self.sqref)
            .map_err(|_| format!("invalid conditional format range {}", self.sqref))?;
        if range.to_a1() != self.sqref
            || self.sqref.contains('$')
            || range.end.row >= MAX_ROWS
            || range.end.col >= MAX_COLS
        {
            return Err(format!(
                "noncanonical or out of bounds conditional format range {}",
                self.sqref
            ));
        }
        let cleaned = crate::xlsx_ops::validate_conditional_format(
            &self.rule_type,
            self.operator.as_deref(),
            &self.formulas,
            &self.format,
        )
        .map_err(|error| error.to_string())?;
        if cleaned != self.formulas {
            return Err("conditional format formulas are not in stored form".to_string());
        }
        Ok(())
    }

    fn encode(&self) -> Result<String, String> {
        let json = serde_json::to_string(self)
            .map_err(|error| format!("cannot encode conditional format: {error}"))?;
        if json.len() > MAX_RULE_ENTRY_BYTES {
            return Err("conditional format exceeds its size limit".to_string());
        }
        Ok(json)
    }

    fn decode(key: &str, json: &str) -> Result<Self, String> {
        if json.len() > MAX_RULE_ENTRY_BYTES {
            return Err(format!("conditional format {key} exceeds its size limit"));
        }
        let rule: Self = serde_json::from_str(json)
            .map_err(|error| format!("invalid conditional format {key}: {error}"))?;
        rule.validate()?;
        if rule.encode()? != json {
            return Err(format!("conditional format {key} is not in stored form"));
        }
        Ok(rule)
    }

    fn into_rule(self, id: RuleId, priority: u32) -> (String, ConditionalFormatRule) {
        let rule = ConditionalFormatRule {
            id: rule_key(id),
            rule_type: self.rule_type,
            operator: self.operator,
            formulas: self.formulas,
            priority,
            dxf_id: None,
            format: self.format,
            raw_xml: None,
        };
        (self.sqref, rule)
    }
}

fn rule_key((client, clock, index): RuleId) -> String {
    format!("{RULE_PREFIX}{client}:{clock}:{index}")
}

fn parse_rule_key(key: &str) -> Option<RuleId> {
    let mut parts = key.strip_prefix(RULE_PREFIX)?.split(':');
    let mut number = || parts.next()?.parse::<u64>().ok();
    let id = (number()?, number()?, number()?);
    (rule_key(id) == key).then_some(id)
}

/// The rules a sheet's map holds over its baseline.
#[derive(Default)]
pub(super) struct RuleOverlay {
    added: BTreeMap<RuleId, AddedRule>,
    removed: BTreeSet<String>,
}

impl RuleOverlay {
    pub(super) fn read<T: ReadTxn>(sheet: &MapRef, txn: &T) -> Result<Self, String> {
        let mut overlay = Self::default();
        for (key, value) in sheet.iter(txn) {
            let Some(entry) = key.strip_prefix(RULE_PREFIX) else {
                continue;
            };
            if entry.contains(':') {
                let id = parse_rule_key(key)
                    .ok_or_else(|| format!("invalid conditional format key {key}"))?;
                let Out::Any(Any::String(json)) = value else {
                    return Err(format!("conditional format {key} is not a string"));
                };
                overlay.added.insert(id, AddedRule::decode(key, &json)?);
            } else {
                if entry.is_empty() || !matches!(value, Out::Any(Any::Bool(false))) {
                    return Err(format!("invalid conditional format removal {key}"));
                }
                overlay.removed.insert(entry.to_string());
            }
        }
        Ok(overlay)
    }

    /// Turns `groups`, a sheet's baseline, into what it reads as under this
    /// overlay. Baseline rules keep their priority, and added rules follow the
    /// highest one of the whole baseline in `seq` order, so removing a rule
    /// renumbers nothing. The sum saturates: two adds each legal on their own
    /// must not fail their merge.
    pub(super) fn apply(
        self,
        mut groups: Vec<ConditionalFormatting>,
    ) -> Result<Vec<ConditionalFormatting>, String> {
        if self.added.is_empty() && self.removed.is_empty() {
            return Ok(groups);
        }
        let baseline = groups
            .iter()
            .flat_map(|group| &group.rules)
            .map(|rule| (rule.id.as_str(), rule.editable()))
            .collect::<HashMap<_, _>>();
        for id in &self.removed {
            match baseline.get(id.as_str()) {
                Some(true) => {}
                Some(false) => return Err(format!("conditional format {id} is not editable")),
                None => return Err(format!("conditional format {id} has no source rule")),
            }
        }
        let first = groups
            .iter()
            .flat_map(|group| &group.rules)
            .map(|rule| rule.priority)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        for group in &mut groups {
            group.rules.retain(|rule| !self.removed.contains(&rule.id));
        }
        let mut places = HashMap::new();
        for (index, group) in groups.iter().enumerate() {
            places.entry(group.sqref.clone()).or_insert(index);
        }
        let mut added = self.added.into_iter().collect::<Vec<_>>();
        added.sort_by_key(|(id, rule)| (rule.seq, *id));
        for (index, (id, entry)) in added.into_iter().enumerate() {
            let offset = u32::try_from(index).unwrap_or(u32::MAX);
            let (sqref, rule) = entry.into_rule(id, first.saturating_add(offset));
            let place = *places.entry(sqref.clone()).or_insert_with(|| {
                groups.push(ConditionalFormatting {
                    sqref,
                    rules: Vec::new(),
                });
                groups.len() - 1
            });
            groups[place].rules.push(rule);
        }
        groups.retain(|group| !group.rules.is_empty());
        Ok(groups)
    }

    fn next_seq(&self) -> u64 {
        self.added
            .values()
            .map(|rule| rule.seq.saturating_add(1))
            .max()
            .unwrap_or(0)
    }
}

/// What a sheet's rules read as with no overlay.
pub(super) fn baseline_conditional_formats<T: ReadTxn>(
    sheet: &MapRef,
    txn: &T,
    fallback: &[ConditionalFormatting],
) -> Result<Vec<ConditionalFormatting>, String> {
    match sheet.get(txn, CONDITIONAL_FORMATS) {
        Some(Out::Any(Any::String(json))) => serde_json::from_str(&json)
            .map_err(|error| format!("sheet conditional formats are invalid: {error}")),
        Some(_) => Err("sheet conditional formats are not a string".to_string()),
        None => Ok(fallback.to_vec()),
    }
}

/// Hands out the ids of one batch. An operation previews a rule under an id of
/// its own, which can equal a removed baseline rule's, so an id is never taken
/// from there. The clock moves on with every batch that writes a rule, also
/// across an undo and a reopen under the same client id.
pub(super) struct RuleIds {
    client: u64,
    clock: u64,
    next: u64,
}

impl RuleIds {
    pub(super) fn new(client: u64, clock: u32) -> Self {
        Self {
            client,
            clock: u64::from(clock),
            next: 0,
        }
    }

    fn mint(&mut self) -> String {
        let key = rule_key((self.client, self.clock, self.next));
        self.next += 1;
        key
    }
}

fn plain_sqref(sqref: &str) -> Result<String, String> {
    let mut range = CellRange::parse_a1(sqref)
        .map_err(|_| format!("invalid conditional format range {sqref}"))?;
    for at in [&mut range.start, &mut range.end] {
        at.abs_row = false;
        at.abs_col = false;
    }
    Ok(range.to_a1())
}

fn rules_by_id(groups: &[ConditionalFormatting]) -> BTreeMap<&str, (&str, &ConditionalFormatRule)> {
    groups
        .iter()
        .flat_map(|group| {
            group
                .rules
                .iter()
                .map(move |rule| (rule.id.as_str(), (group.sqref.as_str(), rule)))
        })
        .collect()
}

/// Writes what moved between the stored projection and `sheet`. Rules are
/// compared whole, because a batch that removes a baseline rule and then adds
/// one previews the new rule under the removed rule's id.
pub(super) fn sync_conditional_formats(
    txn: &mut TransactionMut<'_>,
    sheet_map: &MapRef,
    sheet: &Sheet,
    fallback: &[ConditionalFormatting],
    ids: &mut RuleIds,
) -> Result<(), String> {
    let stored = RuleOverlay::read(sheet_map, txn)?;
    let mut seq = stored.next_seq();
    let projected = stored.apply(baseline_conditional_formats(sheet_map, txn, fallback)?)?;
    let before = rules_by_id(&projected);
    let after = rules_by_id(&sheet.conditional_formats);
    for (id, rule) in &before {
        if after.get(id) == Some(rule) {
            continue;
        }
        if parse_rule_key(id).is_none() {
            sheet_map.try_update(txn, format!("{RULE_PREFIX}{id}"), false);
        } else if after.contains_key(id) {
            return Err(format!("conditional format {id} cannot change"));
        } else {
            sheet_map.remove(txn, id);
        }
    }
    let mut added = after
        .iter()
        .filter(|(id, rule)| before.get(*id) != Some(*rule))
        .map(|(_, rule)| *rule)
        .collect::<Vec<_>>();
    added.sort_by_key(|(_, rule)| rule.priority);
    for (sqref, rule) in added {
        let entry = AddedRule {
            sqref: plain_sqref(sqref)?,
            rule_type: rule.rule_type.clone(),
            operator: rule.operator.clone(),
            formulas: rule.formulas.clone(),
            format: rule.format.clone(),
            seq,
        };
        entry.validate()?;
        sheet_map.insert(txn, ids.mint(), entry.encode()?);
        seq = seq.saturating_add(1);
    }
    Ok(())
}

