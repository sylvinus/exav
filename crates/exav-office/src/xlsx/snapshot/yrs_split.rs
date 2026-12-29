// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use exav_office_base::shim::yrs::block::{
    BLOCK_GC_REF_NUMBER, BLOCK_ITEM_ANY_REF_NUMBER, BLOCK_ITEM_BINARY_REF_NUMBER,
    BLOCK_ITEM_DELETED_REF_NUMBER, BLOCK_ITEM_DOC_REF_NUMBER, BLOCK_ITEM_EMBED_REF_NUMBER,
    BLOCK_ITEM_FORMAT_REF_NUMBER, BLOCK_ITEM_JSON_REF_NUMBER, BLOCK_ITEM_STRING_REF_NUMBER,
    BLOCK_ITEM_TYPE_REF_NUMBER, BLOCK_SKIP_REF_NUMBER, HAS_ORIGIN, HAS_PARENT_SUB,
    HAS_RIGHT_ORIGIN,
};
use exav_office_base::shim::yrs::types::{
    TYPE_REFS_ARRAY, TYPE_REFS_DOC, TYPE_REFS_MAP, TYPE_REFS_TEXT, TYPE_REFS_UNDEFINED,
    TYPE_REFS_XML_ELEMENT, TYPE_REFS_XML_FRAGMENT, TYPE_REFS_XML_HOOK, TYPE_REFS_XML_TEXT,
};

const MAX_CLIENT_ID: u64 = (1_u64 << 53) - 1;
const MAX_CLOCK: u32 = i32::MAX as u32;
const MAX_NESTING: u8 = 64;
pub(crate) const SHEET_ORDER_MAX_ITEMS: usize = 16_384;

#[cfg(any())]
thread_local! {
    pub(crate) static WHOLE_UPDATE_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(64 * 1024 * 1024 - 12) };
    static ADMISSION_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SplitError {
    InvalidLimit,
    Malformed,
    UnsupportedContent(u8),
    UnsupportedType(u8),
    UnsupportedMap,
    JsonLengthMismatch,
    MissingDependency,
    RetainedDeletion,
    OversizedStruct,
    SharedText,
    SheetOrderLimit,
}

impl SplitError {
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::InvalidLimit => "invalid_limit",
            Self::Malformed => "malformed",
            Self::UnsupportedContent(_) => "unsupported_content",
            Self::UnsupportedType(_) => "unsupported_type",
            Self::UnsupportedMap => "multi_key_map",
            Self::JsonLengthMismatch => "json_length_mismatch",
            Self::MissingDependency => "missing_dependency",
            Self::RetainedDeletion => "retained_deletion",
            Self::OversizedStruct => "oversized_struct",
            Self::SharedText => "shared_text_is_not_supported",
            Self::SheetOrderLimit => "sheet_order_exceeds_item_or_clock_limit",
        }
    }
}

#[derive(Default)]
struct Client {
    clock: u32,
    ranges: Vec<(u32, u32, u8)>,
    delete_offset: Option<usize>,
    delete_count: u32,
}

struct Struct<'a> {
    len: u32,
    kind: u8,
    dependencies: [Option<(u64, u32)>; 3],
    root: Option<&'a str>,
    key: Option<&'a str>,
    sheet_keys: bool,
}

pub(crate) fn split_update_v1(
    update: &[u8],
    max_part_bytes: usize,
) -> Result<Vec<Vec<u8>>, SplitError> {
    split_update_v1_parts(update, usize::MAX, max_part_bytes)
}

pub(crate) fn split_update_v1_bounded(
    update: &[u8],
    max_records: usize,
    max_part_bytes: usize,
) -> Result<Vec<Vec<u8>>, SplitError> {
    if max_records == 0 || max_part_bytes == 0 {
        return Err(SplitError::InvalidLimit);
    }
    if max_part_bytes < 2 {
        return Err(SplitError::OversizedStruct);
    }
    let parts = split_update_v1_parts(update, max_records, max_part_bytes)?;
    let mut bounded = Vec::new();
    for part in parts {
        let mut cursor = UpdateCursor::default();
        while let Some(part) = cursor.next_oversized(&part, max_records, max_part_bytes)? {
            bounded.push(part.bytes);
        }
    }
    if bounded.is_empty() {
        bounded.push(vec![0, 0]);
    }
    Ok(bounded)
}

pub(crate) fn whole_update_limit() -> usize {
    #[cfg(any())]
    {
        WHOLE_UPDATE_LIMIT.get()
    }
    #[cfg(not(any()))]
    {
        64 * 1024 * 1024 - 12
    }
}

pub(crate) fn split_fallback_v1_bounded(
    update: &[u8],
    max_records: usize,
    max_bytes: usize,
) -> Result<Vec<Vec<u8>>, SplitError> {
    let mut scanner = Scanner::new(update);
    scanner.allow_maps = true;
    let clients = scanner.count()?;
    for _ in 0..clients {
        let count = scanner.count()?;
        scanner.client()?;
        scanner.clock()?;
        for _ in 0..count {
            scanner.block()?;
        }
    }
    let clients = scanner.count()?;
    let mut oversized_deletion = false;
    for _ in 0..clients {
        scanner.client()?;
        let count = scanner.count()?;
        for _ in 0..count {
            let (start, end) = scanner.delete_range()?;
            oversized_deletion |= (end - start) as usize > max_records;
        }
    }
    if scanner.pos != update.len() {
        return Err(SplitError::Malformed);
    }
    if !oversized_deletion
        && update.len() <= whole_update_limit()
        && CausalState::default().admit(update).is_ok()
    {
        return Ok(vec![update.to_vec()]);
    }
    let mut cursor = UpdateCursor::default();
    let mut clients: BTreeMap<u64, VecDeque<Vec<u8>>> = BTreeMap::new();
    let mut deletes = Vec::new();
    while let Some(part) = cursor.next_oversized(update, 1, max_bytes)? {
        if part.bytes[0] == 0 {
            deletes.push(part.bytes);
        } else {
            let mut scanner = Scanner::new(&part.bytes);
            scanner.count()?;
            scanner.count()?;
            let client = scanner.client()?;
            clients.entry(client).or_default().push_back(part.bytes);
        }
    }
    let mut causal = CausalState::default();
    let mut parts = Vec::new();
    let mut ready: BTreeSet<(usize, u64)> = clients.keys().map(|&client| (0, client)).collect();
    let mut waiting: BTreeMap<(u64, u32), Vec<u64>> = BTreeMap::new();
    while let Some((round, client)) = ready.pop_first() {
        let queue = clients.get_mut(&client).ok_or(SplitError::Malformed)?;
        let part = queue.front().ok_or(SplitError::Malformed)?;
        match causal.admit(part) {
            Ok(()) => {
                parts.push(queue.pop_front().ok_or(SplitError::Malformed)?);
                if queue.is_empty() {
                    clients.remove(&client);
                } else {
                    ready.insert((round + 1, client));
                }
                let clock = causal.clocks[&client];
                while let Some((&dependency, _)) =
                    waiting.range((client, 0)..(client, clock)).next()
                {
                    for dependent in waiting.remove(&dependency).ok_or(SplitError::Malformed)? {
                        ready.insert((round + usize::from(dependent <= client), dependent));
                    }
                }
            }
            Err(SplitError::MissingDependency) => {
                let dependency = causal.waiting_on(part)?;
                waiting.entry(dependency).or_default().push(client);
            }
            Err(error) => return Err(error),
        }
    }
    if !clients.is_empty() {
        return Err(SplitError::MissingDependency);
    }
    for part in deletes {
        causal.admit(&part)?;
        parts.push(part);
    }
    if parts.is_empty() {
        parts.push(vec![0, 0]);
    }
    Ok(parts)
}

fn split_update_v1_parts(
    update: &[u8],
    max_records: usize,
    max_part_bytes: usize,
) -> Result<Vec<Vec<u8>>, SplitError> {
    if max_records == 0 || max_part_bytes == 0 {
        return Err(SplitError::InvalidLimit);
    }
    let mut scanner = Scanner::new(update);
    let client_count = scanner.count()?;
    let mut clients: HashMap<u64, Client> = HashMap::new();
    let mut previous_client = None;
    let mut parts = Vec::new();
    let mut has_deleted_structs = false;
    for _ in 0..client_count {
        let struct_count = scanner.count()?;
        let client = scanner.client()?;
        let mut clock = scanner.clock()?;
        if struct_count == 0 || previous_client.is_some_and(|previous| previous <= client) {
            return Err(SplitError::Malformed);
        }
        if clock != 0 {
            return Err(SplitError::MissingDependency);
        }
        previous_client = Some(client);
        clients.insert(client, Client::default());
        let mut run_start = scanner.pos;
        let mut run_clock = clock;
        let mut run_count = 0;
        for _ in 0..struct_count {
            let struct_start = scanner.pos;
            let block = scanner.block()?;
            if block.kind == BLOCK_SKIP_REF_NUMBER {
                return Err(SplitError::MissingDependency);
            }
            has_deleted_structs |= matches!(
                block.kind,
                BLOCK_GC_REF_NUMBER | BLOCK_ITEM_DELETED_REF_NUMBER
            );
            for (index, dependency) in block.dependencies.into_iter().enumerate() {
                let Some((dependency_client, dependency_clock)) = dependency else {
                    continue;
                };
                let known = clients
                    .get(&dependency_client)
                    .ok_or(SplitError::MissingDependency)?;
                if dependency_clock >= known.clock {
                    return Err(SplitError::MissingDependency);
                }
                let end = known
                    .ranges
                    .partition_point(|(start, _, _)| *start <= dependency_clock);
                let kind = known.ranges[..end]
                    .last()
                    .filter(|(start, len, _)| dependency_clock - *start < *len)
                    .map(|(_, _, kind)| *kind);
                if (index == 2 && kind != Some(BLOCK_ITEM_TYPE_REF_NUMBER))
                    || (index < 2 && kind == Some(BLOCK_GC_REF_NUMBER))
                {
                    return Err(SplitError::MissingDependency);
                }
            }
            let next_clock = clock.checked_add(block.len).ok_or(SplitError::Malformed)?;
            if next_clock > MAX_CLOCK {
                return Err(SplitError::Malformed);
            }
            let candidate_count = run_count + 1;
            let candidate_size = run_size(client, run_clock, candidate_count)
                .checked_add(scanner.pos - run_start)
                .ok_or(SplitError::Malformed)?;
            if run_count != 0
                && (candidate_size > max_part_bytes || run_count as usize == max_records)
            {
                parts.push(encode_run(
                    client,
                    run_clock,
                    run_count,
                    &update[run_start..struct_start],
                ));
                run_start = struct_start;
                run_clock = clock;
                run_count = 0;
            }
            run_count += 1;
            let known = clients.get_mut(&client).ok_or(SplitError::Malformed)?;
            if matches!(block.kind, BLOCK_GC_REF_NUMBER | BLOCK_ITEM_TYPE_REF_NUMBER) {
                if let Some((start, len, kind)) = known.ranges.last_mut()
                    && *kind == block.kind
                    && *start + *len == clock
                {
                    *len += block.len;
                } else {
                    known.ranges.push((clock, block.len, block.kind));
                }
            }
            clock = next_clock;
            known.clock = clock;
        }
        parts.push(encode_run(
            client,
            run_clock,
            run_count,
            &update[run_start..scanner.pos],
        ));
    }
    let delete_start = scanner.pos;
    let delete_clients = scanner.count()?;
    for _ in 0..delete_clients {
        let client = scanner.client()?;
        let count = scanner.count()?;
        let known = clients
            .get_mut(&client)
            .ok_or(SplitError::MissingDependency)?;
        if count == 0 || known.delete_offset.is_some() {
            return Err(SplitError::Malformed);
        }
        known.delete_offset = Some(scanner.pos);
        known.delete_count = count;
        let mut previous_end = None;
        for _ in 0..count {
            let (start, end) = scanner.delete_range()?;
            if end > known.clock {
                return Err(SplitError::MissingDependency);
            }
            if previous_end.is_some_and(|previous| start <= previous) {
                return Err(SplitError::Malformed);
            }
            previous_end = Some(end);
        }
    }
    if scanner.pos != update.len() {
        return Err(SplitError::Malformed);
    }
    if delete_clients != 0 || has_deleted_structs {
        validate_deletions(update, &clients)?;
    }
    let delete_set = &update[delete_start..];
    if let Some(last) = parts.last_mut()
        && last
            .len()
            .checked_add(delete_set.len() - 1)
            .is_some_and(|len| len <= max_part_bytes)
    {
        last.pop();
        last.extend_from_slice(delete_set);
    } else if delete_clients != 0 || parts.is_empty() {
        let mut last = Vec::with_capacity(1 + delete_set.len());
        last.push(0);
        last.extend_from_slice(delete_set);
        parts.push(last);
    }
    Ok(parts)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct UpdateCursor {
    position: usize,
    phase: u8,
    clients: u32,
    client: Option<(u64, u32, u32)>,
    delete: Option<(u32, u32)>,
}

pub(crate) struct UpdatePart {
    pub(crate) bytes: Vec<u8>,
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) records: usize,
}

impl UpdateCursor {
    pub(crate) fn next(
        &mut self,
        update: &[u8],
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Option<UpdatePart>, SplitError> {
        self.next_inner(update, max_records, max_bytes, false, false)
    }

    pub(crate) fn next_admitted(
        &mut self,
        update: &[u8],
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Option<UpdatePart>, SplitError> {
        self.next_inner(update, max_records, max_bytes, false, true)
    }

    fn next_oversized(
        &mut self,
        update: &[u8],
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Option<UpdatePart>, SplitError> {
        self.next_inner(update, max_records, max_bytes, true, false)
    }

    fn next_inner(
        &mut self,
        update: &[u8],
        max_records: usize,
        max_bytes: usize,
        allow_oversized: bool,
        refuse_text: bool,
    ) -> Result<Option<UpdatePart>, SplitError> {
        if max_records == 0 || max_bytes == 0 {
            return Err(SplitError::InvalidLimit);
        }
        let mut next = *self;
        let mut scanner = Scanner::new(update);
        scanner.allow_maps = true;
        scanner.pos = next.position;
        if !allow_oversized {
            scanner.limit = scanner.pos.saturating_add(max_bytes).min(update.len());
            scanner.refuse_text = refuse_text;
            if refuse_text {
                scanner.allocation_left = max_bytes;
            }
            scanner.measured = refuse_text;
        }
        if next.phase == 0 {
            next.clients = scanner.count()?;
            next.phase = 1;
        }
        loop {
            if next.client.is_none() {
                if next.clients == 0 {
                    if next.phase == 1 {
                        next.clients = scanner.count()?;
                        next.phase = 2;
                        continue;
                    }
                    if scanner.pos != update.len() {
                        return Err(SplitError::Malformed);
                    }
                    next.position = scanner.pos;
                    *self = next;
                    return Ok(None);
                }
                next.client = Some(if next.phase == 1 {
                    let count = scanner.count()?;
                    let client = scanner.client()?;
                    (client, scanner.clock()?, count)
                } else {
                    let client = scanner.client()?;
                    (client, 0, scanner.count()?)
                });
                next.clients -= 1;
            }
            let (client, clock, remaining) = next.client.ok_or(SplitError::Malformed)?;
            if remaining == 0 {
                return Err(SplitError::Malformed);
            }
            if next.phase == 2 {
                let (start, end) = match next.delete.take() {
                    Some(range) => range,
                    None => scanner.delete_range()?,
                };
                let length = (end - start) as usize;
                let records = length.min(max_records);
                let mut bytes = vec![0, 1];
                write_var(&mut bytes, client);
                write_var(&mut bytes, 1);
                write_var(&mut bytes, u64::from(start));
                write_var(&mut bytes, records as u64);
                if bytes.len() > max_bytes && !allow_oversized {
                    return Err(SplitError::OversizedStruct);
                }
                next.position = scanner.pos;
                if records < length {
                    next.delete = Some((start + records as u32, end));
                } else {
                    next.client = (remaining > 1).then_some((client, 0, remaining - 1));
                }
                *self = next;
                return Ok(Some(UpdatePart { bytes, records }));
            }
            let start = scanner.pos;
            let mut end = start;
            let mut count = 0u32;
            let mut next_clock = clock;
            while count < remaining && (count as usize) < max_records {
                let length = if next.phase == 1 {
                    let overhead = run_size(client, clock, count + 1);
                    if !allow_oversized {
                        scanner.limit = start
                            .saturating_add(max_bytes.saturating_sub(overhead))
                            .min(update.len());
                    }
                    match scanner.block() {
                        Ok(block) => block.len,
                        Err(SplitError::OversizedStruct) if count != 0 => break,
                        Err(failure) => return Err(failure),
                    }
                } else {
                    scanner.delete_range()?;
                    0
                };
                let size = if next.phase == 1 {
                    run_size(client, clock, count + 1)
                } else {
                    2 + var_len(client) + var_len(u64::from(count + 1))
                };
                let oversized = size.saturating_add(scanner.pos - start) > max_bytes;
                if oversized && (count != 0 || !allow_oversized) {
                    if count == 0 {
                        return Err(SplitError::OversizedStruct);
                    }
                    break;
                }
                end = scanner.pos;
                count += 1;
                next_clock = next_clock
                    .checked_add(length)
                    .ok_or(SplitError::Malformed)?;
                if next_clock > MAX_CLOCK {
                    return Err(SplitError::Malformed);
                }
                if oversized {
                    break;
                }
            }
            let bytes = if next.phase == 1 {
                encode_run(client, clock, count, &update[start..end])
            } else {
                let mut bytes = vec![0, 1];
                write_var(&mut bytes, client);
                write_var(&mut bytes, u64::from(count));
                bytes.extend_from_slice(&update[start..end]);
                bytes
            };
            next.position = end;
            next.client = (count < remaining).then_some((client, next_clock, remaining - count));
            *self = next;
            return Ok(Some(UpdatePart {
                bytes,
                records: count as usize,
            }));
        }
    }

    pub(crate) fn is_complete(&mut self, update: &[u8]) -> Result<bool, SplitError> {
        if self.client.is_some() || self.delete.is_some() || self.clients != 0 || self.phase == 0 {
            return Ok(false);
        }
        let mut scanner = Scanner::new(update);
        scanner.pos = self.position;
        if self.phase == 1 {
            let count = scanner.count()?;
            if count != 0 {
                return Ok(false);
            }
        }
        if scanner.pos != update.len() {
            return Err(SplitError::Malformed);
        }
        self.phase = 2;
        self.position = scanner.pos;
        Ok(true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SnapshotParent {
    Root(std::sync::Arc<str>),
    Nested(u64, u32),
}

impl SnapshotParent {
    pub(crate) fn branch(&self) -> exav_office_base::shim::yrs::BranchID {
        match self {
            Self::Root(name) => exav_office_base::shim::yrs::BranchID::Root(name.clone()),
            Self::Nested(client, clock) => {
                exav_office_base::shim::yrs::BranchID::Nested(exav_office_base::shim::yrs::ID::new(exav_office_base::shim::yrs::block::ClientID::new(*client), *clock))
            }
        }
    }
}

pub(crate) type SnapshotKeys = BTreeSet<(SnapshotParent, std::sync::Arc<str>)>;

type SnapshotLocations = BTreeMap<(u64, u32), (u32, SnapshotParent, Option<std::sync::Arc<str>>)>;

#[derive(Default)]
pub(crate) struct CausalState {
    clocks: BTreeMap<u64, u32>,
    kinds: BTreeMap<(u64, u32), (u32, u8)>,
    locations: SnapshotLocations,
    keys: SnapshotKeys,
    order_items: usize,
    order_clocks: usize,
}

#[derive(Default)]
struct AdmissionCheckpoint {
    clocks: BTreeMap<u64, Option<u32>>,
    keys: Vec<(SnapshotParent, std::sync::Arc<str>)>,
}

impl CausalState {
    pub(crate) fn drain(&mut self, max_records: usize, max_bytes: usize) -> (bool, usize, usize) {
        let mut records = 0;
        let mut bytes = 0;
        while records < max_records {
            let cost = if !self.locations.is_empty() {
                96
            } else if !self.kinds.is_empty() {
                std::mem::size_of::<((u64, u32), (u32, u8))>()
            } else if !self.clocks.is_empty() {
                std::mem::size_of::<(u64, u32)>()
            } else {
                break;
            };
            if cost > max_bytes.saturating_sub(bytes) {
                break;
            }
            if self.locations.pop_first().is_none() && self.kinds.pop_first().is_none() {
                self.clocks.pop_first();
            }
            records += 1;
            bytes += cost;
        }
        (self.is_empty(), records, bytes)
    }

    pub(crate) fn final_clock(&self) -> Option<(u64, u32)> {
        if self.kinds.is_empty() && self.locations.is_empty() {
            self.clocks
                .first_key_value()
                .map(|(&client, &clock)| (client, clock))
        } else {
            None
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.kinds.is_empty() && self.clocks.is_empty() && self.locations.is_empty()
    }

    pub(crate) fn take_keys(&mut self) -> SnapshotKeys {
        std::mem::take(&mut self.keys)
    }

    fn waiting_on(&self, update: &[u8]) -> Result<(u64, u32), SplitError> {
        let mut scanner = Scanner::new(update);
        scanner.allow_maps = true;
        if scanner.count()? != 1 || scanner.count()? != 1 {
            return Err(SplitError::Malformed);
        }
        let client = scanner.client()?;
        let clock = scanner.clock()?;
        let known = self.clocks.get(&client).copied().unwrap_or_default();
        if clock > known {
            return Ok((client, clock - 1));
        }
        if clock != known {
            return Err(SplitError::MissingDependency);
        }
        for (client, clock) in scanner.block()?.dependencies.into_iter().flatten() {
            if clock >= self.clocks.get(&client).copied().unwrap_or_default() {
                return Ok((client, clock));
            }
        }
        Err(SplitError::MissingDependency)
    }

    pub(crate) fn admit(&mut self, update: &[u8]) -> Result<(), SplitError> {
        #[cfg(any())]
        ADMISSION_ATTEMPTS.set(ADMISSION_ATTEMPTS.get() + 1);
        let mut checkpoint = AdmissionCheckpoint::default();
        let order_items = self.order_items;
        let order_clocks = self.order_clocks;
        let result = self.admit_inner(update, &mut checkpoint);
        if result.is_err() {
            self.order_items = order_items;
            self.order_clocks = order_clocks;
            for (client, clock) in checkpoint.clocks {
                let start = clock.unwrap_or_default();
                while let Some((&key, _)) = self
                    .locations
                    .range((client, start)..=(client, u32::MAX))
                    .next()
                {
                    self.locations.remove(&key);
                }
                while let Some((&key, _)) = self
                    .kinds
                    .range((client, start)..=(client, u32::MAX))
                    .next()
                {
                    self.kinds.remove(&key);
                }
                if let Some(clock) = clock {
                    self.clocks.insert(client, clock);
                } else {
                    self.clocks.remove(&client);
                }
            }
            for key in checkpoint.keys {
                self.keys.remove(&key);
            }
        }
        result
    }

    fn admit_inner(
        &mut self,
        update: &[u8],
        checkpoint: &mut AdmissionCheckpoint,
    ) -> Result<(), SplitError> {
        let mut scanner = Scanner::new(update);
        scanner.allow_maps = true;
        let clients = scanner.count()?;
        for _ in 0..clients {
            let count = scanner.count()?;
            let client = scanner.client()?;
            let mut clock = scanner.clock()?;
            if count == 0 || clock != self.clocks.get(&client).copied().unwrap_or_default() {
                return Err(SplitError::MissingDependency);
            }
            checkpoint
                .clocks
                .entry(client)
                .or_insert_with(|| self.clocks.get(&client).copied());
            for _ in 0..count {
                let block = scanner.block()?;
                if block.kind == BLOCK_SKIP_REF_NUMBER {
                    return Err(SplitError::MissingDependency);
                }
                for (index, dependency) in block.dependencies.into_iter().enumerate() {
                    let Some((dependency_client, dependency_clock)) = dependency else {
                        continue;
                    };
                    if dependency_clock
                        >= self
                            .clocks
                            .get(&dependency_client)
                            .copied()
                            .unwrap_or_default()
                    {
                        return Err(SplitError::MissingDependency);
                    }
                    let kind = self
                        .kinds
                        .range(..=(dependency_client, dependency_clock))
                        .next_back()
                        .filter(|((known_client, start), (len, _))| {
                            *known_client == dependency_client && dependency_clock - *start < *len
                        })
                        .map(|(_, &(_, kind))| kind);
                    if (index == 2 && kind != Some(BLOCK_ITEM_TYPE_REF_NUMBER))
                        || (index < 2 && kind == Some(BLOCK_GC_REF_NUMBER))
                    {
                        return Err(SplitError::MissingDependency);
                    }
                }
                let location = if let Some(root) = block.root {
                    Some((SnapshotParent::Root(root.into()), block.key.map(Into::into)))
                } else if let Some((parent, clock)) = block.dependencies[2] {
                    Some((
                        SnapshotParent::Nested(parent, clock),
                        block.key.map(Into::into),
                    ))
                } else {
                    block.dependencies[..2]
                        .iter()
                        .flatten()
                        .find_map(|&(parent, at)| {
                            self.locations
                                .range(..=(parent, at))
                                .next_back()
                                .filter(|((client, start), (len, _, _))| {
                                    *client == parent && at - *start < *len
                                })
                                .map(|(_, (_, parent, key))| (parent.clone(), key.clone()))
                        })
                };
                if let Some((parent, key)) = location {
                    if matches!(&parent, SnapshotParent::Root(name) if name.as_ref() == "xlsx:sheet-order")
                    {
                        if key.is_some()
                            || !matches!(
                                block.kind,
                                BLOCK_ITEM_ANY_REF_NUMBER
                                    | BLOCK_ITEM_DELETED_REF_NUMBER
                                    | BLOCK_GC_REF_NUMBER
                            )
                            || (block.kind == BLOCK_ITEM_ANY_REF_NUMBER && !block.sheet_keys)
                        {
                            return Err(SplitError::UnsupportedContent(block.kind));
                        }
                        self.order_items += usize::from(block.kind != BLOCK_GC_REF_NUMBER);
                        let clocks = if block.kind == BLOCK_ITEM_ANY_REF_NUMBER {
                            1
                        } else {
                            block.len as usize
                        };
                        self.order_clocks = self.order_clocks.saturating_add(clocks);
                        if self.order_items > SHEET_ORDER_MAX_ITEMS
                            || self.order_clocks > SHEET_ORDER_MAX_ITEMS
                        {
                            return Err(SplitError::SheetOrderLimit);
                        }
                    }
                    if let Some(key) = &key {
                        let entry = (parent.clone(), key.clone());
                        if self.keys.insert(entry.clone()) {
                            checkpoint.keys.push(entry);
                        }
                    }
                    self.locations
                        .insert((client, clock), (block.len, parent, key));
                }
                if matches!(block.kind, BLOCK_GC_REF_NUMBER | BLOCK_ITEM_TYPE_REF_NUMBER) {
                    self.kinds.insert((client, clock), (block.len, block.kind));
                }
                clock = clock
                    .checked_add(block.len)
                    .filter(|clock| *clock <= MAX_CLOCK)
                    .ok_or(SplitError::Malformed)?;
                self.clocks.insert(client, clock);
            }
        }
        let clients = scanner.count()?;
        for _ in 0..clients {
            let client = scanner.client()?;
            let count = scanner.count()?;
            if count == 0 {
                return Err(SplitError::Malformed);
            }
            for _ in 0..count {
                let (start, end) = scanner.delete_range()?;
                if end > self.clocks.get(&client).copied().unwrap_or_default() {
                    return Err(SplitError::MissingDependency);
                }
                if self
                    .kinds
                    .range((client, start)..(client, end))
                    .any(|(_, &(_, kind))| kind == BLOCK_ITEM_TYPE_REF_NUMBER)
                {
                    return Err(SplitError::RetainedDeletion);
                }
            }
        }
        if scanner.pos != update.len() {
            return Err(SplitError::Malformed);
        }
        Ok(())
    }
}

#[cfg_attr(not(any()), allow(dead_code))]
pub(crate) struct SplitParts {
    pub(crate) parts: Vec<Vec<u8>>,
    pub(crate) fallback: Option<SplitError>,
}

#[cfg_attr(not(any()), allow(dead_code))]
pub(crate) fn split_or_whole_v1(update: &[u8], max_part_bytes: usize) -> SplitParts {
    match split_update_v1(update, max_part_bytes) {
        Ok(parts) => SplitParts {
            parts,
            fallback: None,
        },
        Err(error) => SplitParts {
            parts: vec![update.to_vec()],
            fallback: Some(error),
        },
    }
}

fn run_size(client: u64, clock: u32, count: u32) -> usize {
    2 + var_len(u64::from(count)) + var_len(client) + var_len(u64::from(clock))
}

fn encode_run(client: u64, clock: u32, count: u32, structs: &[u8]) -> Vec<u8> {
    let mut part = Vec::with_capacity(run_size(client, clock, count) + structs.len());
    part.push(1);
    write_var(&mut part, u64::from(count));
    write_var(&mut part, client);
    write_var(&mut part, u64::from(clock));
    part.extend_from_slice(structs);
    part.push(0);
    part
}

fn var_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 128 {
        len += 1;
        value >>= 7;
    }
    len
}

fn write_var(bytes: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        bytes.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
}

fn validate_deletions(update: &[u8], clients: &HashMap<u64, Client>) -> Result<(), SplitError> {
    let mut scanner = Scanner::new(update);
    let count = scanner.count()?;
    for _ in 0..count {
        let count = scanner.count()?;
        let client = scanner.client()?;
        let mut clock = scanner.clock()?;
        let known = clients.get(&client).ok_or(SplitError::Malformed)?;
        let mut deletes = Scanner::new(update);
        deletes.pos = known.delete_offset.unwrap_or(update.len());
        let mut remaining = known.delete_count;
        let mut range = None;
        for _ in 0..count {
            let block = scanner.block()?;
            let end = clock + block.len;
            while range.is_none_or(|(_, end)| end <= clock) && remaining != 0 {
                range = Some(deletes.delete_range()?);
                remaining -= 1;
            }
            let deleted = matches!(
                block.kind,
                BLOCK_GC_REF_NUMBER | BLOCK_ITEM_DELETED_REF_NUMBER
            );
            let overlaps = range.is_some_and(|(start, stop)| start < end && stop > clock);
            let covered = range.is_some_and(|(start, stop)| start <= clock && stop >= end);
            if (deleted && !covered) || (!deleted && overlaps) {
                return Err(SplitError::RetainedDeletion);
            }
            clock = end;
        }
    }
    Ok(())
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    allow_maps: bool,
    limit: usize,
    refuse_text: bool,
    allocation_left: usize,
    measured: bool,
}

impl<'a> Scanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            allow_maps: false,
            limit: bytes.len(),
            refuse_text: false,
            allocation_left: usize::MAX,
            measured: false,
        }
    }

    fn byte(&mut self) -> Result<u8, SplitError> {
        let byte = *self.bytes.get(self.pos).ok_or(SplitError::Malformed)?;
        if self.pos >= self.limit {
            return Err(SplitError::OversizedStruct);
        }
        self.pos += 1;
        #[cfg(any())]
        if self.measured {
            crate::xlsx::snapshot::step::scan(1);
        }
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], SplitError> {
        let end = self.pos.checked_add(len).ok_or(SplitError::Malformed)?;
        let bytes = self.bytes.get(self.pos..end).ok_or(SplitError::Malformed)?;
        if end > self.limit {
            return Err(SplitError::OversizedStruct);
        }
        self.pos = end;
        #[cfg(any())]
        if self.measured {
            crate::xlsx::snapshot::step::scan(len);
        }
        Ok(bytes)
    }

    fn var(&mut self) -> Result<u64, SplitError> {
        let mut value = 0_u64;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            let payload = u64::from(byte & 0x7f);
            if shift >= 64 || payload > (u64::MAX >> shift) {
                return Err(SplitError::Malformed);
            }
            value |= payload << shift;
            if byte & 0x80 == 0 {
                if shift != 0 && payload == 0 {
                    return Err(SplitError::Malformed);
                }
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn var_u32(&mut self) -> Result<u32, SplitError> {
        u32::try_from(self.var()?).map_err(|_| SplitError::Malformed)
    }

    fn count(&mut self) -> Result<u32, SplitError> {
        let count = self.var_u32()?;
        if count as usize > self.bytes.len() - self.pos {
            return Err(SplitError::Malformed);
        }
        Ok(count)
    }

    fn client(&mut self) -> Result<u64, SplitError> {
        let client = self.var()?;
        if client > MAX_CLIENT_ID {
            return Err(SplitError::Malformed);
        }
        Ok(client)
    }

    fn clock(&mut self) -> Result<u32, SplitError> {
        let clock = self.var_u32()?;
        if clock > MAX_CLOCK {
            return Err(SplitError::Malformed);
        }
        Ok(clock)
    }

    fn id(&mut self) -> Result<(u64, u32), SplitError> {
        Ok((self.client()?, self.clock()?))
    }

    fn buffer(&mut self) -> Result<&'a [u8], SplitError> {
        let len = self.var_u32()? as usize;
        self.take(len)
    }

    fn string(&mut self) -> Result<&'a str, SplitError> {
        std::str::from_utf8(self.buffer()?).map_err(|_| SplitError::Malformed)
    }

    fn signed_var(&mut self) -> Result<(), SplitError> {
        let first = self.byte()?;
        let mut value = u64::from(first & 0x3f);
        let mut byte = first;
        let mut shift = 6;
        while byte & 0x80 != 0 {
            byte = self.byte()?;
            let payload = u64::from(byte & 0x7f);
            if shift >= 63 || payload > (i64::MAX as u64 >> shift) {
                return Err(SplitError::Malformed);
            }
            value |= payload << shift;
            if byte & 0x80 == 0 && payload == 0 {
                return Err(SplitError::Malformed);
            }
            shift += 7;
        }
        if first & 0x40 != 0 && value == 0 {
            return Err(SplitError::Malformed);
        }
        Ok(())
    }

    fn any(&mut self, depth: u8) -> Result<(), SplitError> {
        if depth >= MAX_NESTING {
            return Err(SplitError::Malformed);
        }
        match self.byte()? {
            127 | 126 | 121 | 120 => {}
            125 => self.signed_var()?,
            124 => {
                self.take(4)?;
            }
            123 | 122 => {
                self.take(8)?;
            }
            119 => {
                self.string()?;
            }
            tag @ (118 | 117) => {
                let count = usize::try_from(self.var()?).map_err(|_| SplitError::Malformed)?;
                if tag == 118 && count > 1 && !self.allow_maps {
                    return Err(SplitError::UnsupportedMap);
                }
                if count > self.bytes.len() - self.pos {
                    return Err(SplitError::Malformed);
                }
                if tag == 118 {
                    let allocation = count.checked_mul(256).ok_or(SplitError::OversizedStruct)?;
                    if allocation > self.allocation_left {
                        return Err(SplitError::OversizedStruct);
                    }
                    self.allocation_left -= allocation;
                }
                let mut keys = BTreeSet::new();
                for _ in 0..count {
                    if tag == 118 {
                        let key = self.string()?;
                        #[cfg(any())]
                        if self.measured {
                            crate::xlsx::snapshot::step::allocate(256);
                        }
                        if !keys.insert(key) {
                            return Err(SplitError::Malformed);
                        }
                    }
                    self.any(depth + 1)?;
                }
            }
            116 => {
                self.buffer()?;
            }
            _ => return Err(SplitError::Malformed),
        }
        Ok(())
    }

    fn block(&mut self) -> Result<Struct<'a>, SplitError> {
        let info = self.byte()?;
        let kind = info & 0x0f;
        let mut dependencies = [None; 3];
        let mut root = None;
        let mut key = None;
        let mut sheet_keys = true;
        let len = if info == BLOCK_GC_REF_NUMBER || info == BLOCK_SKIP_REF_NUMBER {
            self.var_u32()?
        } else {
            if info & 0x10 != 0 {
                return Err(SplitError::UnsupportedContent(kind));
            }
            if info & HAS_ORIGIN != 0 {
                dependencies[0] = Some(self.id()?);
            }
            if info & HAS_RIGHT_ORIGIN != 0 {
                dependencies[1] = Some(self.id()?);
            }
            if info & (HAS_ORIGIN | HAS_RIGHT_ORIGIN) == 0 {
                match self.var_u32()? {
                    0 => dependencies[2] = Some(self.id()?),
                    1 => {
                        root = Some(self.string()?);
                    }
                    _ => return Err(SplitError::Malformed),
                }
                if info & HAS_PARENT_SUB != 0 {
                    key = Some(self.string()?);
                }
            }
            match kind {
                BLOCK_ITEM_DELETED_REF_NUMBER => self.var_u32()?,
                BLOCK_ITEM_JSON_REF_NUMBER => {
                    let count = self.count()?;
                    for _ in 0..count {
                        self.string()?;
                    }
                    return Err(SplitError::JsonLengthMismatch);
                }
                BLOCK_ITEM_BINARY_REF_NUMBER => {
                    self.buffer()?;
                    1
                }
                BLOCK_ITEM_STRING_REF_NUMBER => {
                    if self.refuse_text {
                        return Err(SplitError::SharedText);
                    }
                    u32::try_from(self.string()?.encode_utf16().count())
                        .map_err(|_| SplitError::Malformed)?
                }
                BLOCK_ITEM_EMBED_REF_NUMBER => {
                    if self.refuse_text {
                        return Err(SplitError::SharedText);
                    }
                    self.json()?;
                    1
                }
                BLOCK_ITEM_FORMAT_REF_NUMBER => {
                    if self.refuse_text {
                        return Err(SplitError::SharedText);
                    }
                    self.string()?;
                    self.json()?;
                    1
                }
                BLOCK_ITEM_TYPE_REF_NUMBER => {
                    let type_ref = self.byte()?;
                    if self.refuse_text && matches!(type_ref, TYPE_REFS_TEXT | TYPE_REFS_XML_TEXT) {
                        return Err(SplitError::SharedText);
                    }
                    match type_ref {
                        TYPE_REFS_ARRAY
                        | TYPE_REFS_MAP
                        | TYPE_REFS_TEXT
                        | TYPE_REFS_XML_FRAGMENT
                        | TYPE_REFS_XML_HOOK
                        | TYPE_REFS_XML_TEXT
                        | TYPE_REFS_DOC
                        | TYPE_REFS_UNDEFINED => {}
                        TYPE_REFS_XML_ELEMENT => {
                            self.string()?;
                        }
                        kind => return Err(SplitError::UnsupportedType(kind)),
                    }
                    1
                }
                BLOCK_ITEM_ANY_REF_NUMBER => {
                    let len = self.count()?;
                    for _ in 0..len {
                        if self.bytes.get(self.pos) == Some(&119) {
                            self.byte()?;
                            sheet_keys &= self.string()?.len() <= 64;
                        } else {
                            sheet_keys = false;
                            self.any(0)?;
                        }
                    }
                    len
                }
                BLOCK_ITEM_DOC_REF_NUMBER => {
                    self.string()?;
                    self.any(0)?;
                    1
                }
                _ => return Err(SplitError::UnsupportedContent(kind)),
            }
        };
        if len == 0 {
            return Err(SplitError::Malformed);
        }
        Ok(Struct {
            len,
            kind,
            dependencies,
            root,
            key,
            sheet_keys,
        })
    }

    fn delete_range(&mut self) -> Result<(u32, u32), SplitError> {
        let clock = self.clock()?;
        let len = self.var_u32()?;
        let end = clock.checked_add(len).ok_or(SplitError::Malformed)?;
        if len == 0 || end > MAX_CLOCK {
            return Err(SplitError::Malformed);
        }
        Ok((clock, end))
    }

    fn json(&mut self) -> Result<(), SplitError> {
        let mut scanner = Scanner::new(self.string()?.as_bytes());
        scanner.allow_maps = self.allow_maps;
        let mut json = Json { scanner };
        json.value(0)?;
        json.space();
        if json.scanner.pos != json.scanner.bytes.len() {
            return Err(SplitError::Malformed);
        }
        Ok(())
    }
}

struct Json<'a> {
    scanner: Scanner<'a>,
}

impl Json<'_> {
    fn peek(&self) -> Option<u8> {
        self.scanner.bytes.get(self.scanner.pos).copied()
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.scanner.pos += 1;
            true
        } else {
            false
        }
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.scanner.pos += 1;
        }
    }

    fn quoted(&mut self) -> Result<(), SplitError> {
        if !self.consume(b'"') {
            return Err(SplitError::Malformed);
        }
        loop {
            match self.scanner.byte()? {
                b'"' => return Ok(()),
                b'\\' => match self.scanner.byte()? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        let code = self.hex()?;
                        if (0xd800..=0xdbff).contains(&code) {
                            if self.scanner.take(2)? != b"\\u"
                                || !(0xdc00..=0xdfff).contains(&self.hex()?)
                            {
                                return Err(SplitError::Malformed);
                            }
                        } else if (0xdc00..=0xdfff).contains(&code) {
                            return Err(SplitError::Malformed);
                        }
                    }
                    _ => return Err(SplitError::Malformed),
                },
                0..=31 => return Err(SplitError::Malformed),
                _ => {}
            }
        }
    }

    fn hex(&mut self) -> Result<u16, SplitError> {
        let bytes = self.scanner.take(4)?;
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(SplitError::Malformed);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| SplitError::Malformed)?;
        u16::from_str_radix(text, 16).map_err(|_| SplitError::Malformed)
    }

    fn digits(&mut self) -> Result<(), SplitError> {
        let start = self.scanner.pos;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.scanner.pos += 1;
        }
        if self.scanner.pos == start {
            return Err(SplitError::Malformed);
        }
        Ok(())
    }

    fn number(&mut self) -> Result<(), SplitError> {
        let start = self.scanner.pos;
        self.consume(b'-');
        if !self.consume(b'0') {
            self.digits()?;
        }
        if self.consume(b'.') {
            self.digits()?;
        }
        if self.consume(b'e') || self.consume(b'E') {
            if !self.consume(b'+') {
                self.consume(b'-');
            }
            self.digits()?;
        }
        let text = std::str::from_utf8(&self.scanner.bytes[start..self.scanner.pos])
            .map_err(|_| SplitError::Malformed)?;
        let value = text.parse::<f64>().map_err(|_| SplitError::Malformed)?;
        if !value.is_finite() {
            return Err(SplitError::Malformed);
        }
        Ok(())
    }

    fn value(&mut self, depth: u8) -> Result<(), SplitError> {
        if depth >= MAX_NESTING {
            return Err(SplitError::Malformed);
        }
        self.space();
        match self.peek() {
            Some(b'"') => self.quoted()?,
            Some(b'-' | b'0'..=b'9') => self.number()?,
            Some(b'n' | b't' | b'f') => {
                let expected: &[u8] = match self.peek() {
                    Some(b'n') => b"null",
                    Some(b't') => b"true",
                    _ => b"false",
                };
                if self.scanner.take(expected.len())? != expected {
                    return Err(SplitError::Malformed);
                }
            }
            Some(open @ (b'[' | b'{')) => {
                self.scanner.pos += 1;
                let close = if open == b'[' { b']' } else { b'}' };
                self.space();
                if self.consume(close) {
                    return Ok(());
                }
                loop {
                    if open == b'{' {
                        self.quoted()?;
                        self.space();
                        if !self.consume(b':') {
                            return Err(SplitError::Malformed);
                        }
                    }
                    self.value(depth + 1)?;
                    self.space();
                    if self.consume(close) {
                        break;
                    }
                    if !self.consume(b',') {
                        return Err(SplitError::Malformed);
                    }
                    if open == b'{' && !self.scanner.allow_maps {
                        return Err(SplitError::UnsupportedMap);
                    }
                    self.space();
                }
            }
            _ => return Err(SplitError::Malformed),
        }
        Ok(())
    }
}

