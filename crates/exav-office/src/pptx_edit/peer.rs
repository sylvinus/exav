// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};
use exav_office_base::shim::sha2::{Digest, Sha256};
use exav_office_base::shim::yrs::{ReadTxn, Transact};

use crate::pptx_edit::{DeckSession, UndoCaptureMode, decode_update_v1, doc_with_client_id, hydrate_doc};

#[derive(Debug, thiserror::Error, Serialize)]
#[serde(rename_all = "camelCase")]
#[error("{code}: {message}")]
#[doc(hidden)]
pub struct PeerError {
    pub code: String,
    pub message: String,
}

impl PeerError {
    pub(crate) fn new(code: &str, message: impl ToString) -> Self {
        Self {
            code: code.into(),
            message: message.to_string(),
        }
    }
}

impl From<crate::pptx_edit::EditError> for PeerError {
    fn from(error: crate::pptx_edit::EditError) -> Self {
        Self::new("engine", error)
    }
}

impl From<crate::pptx_edit::ProposalError> for PeerError {
    fn from(error: crate::pptx_edit::ProposalError) -> Self {
        let code = if matches!(error, crate::pptx_edit::ProposalError::PictureMediaTooLarge { .. }) {
            "proposalPictureMediaTooLarge"
        } else {
            "proposal"
        };
        Self::new(code, error)
    }
}

impl From<serde_json::Error> for PeerError {
    fn from(error: serde_json::Error) -> Self {
        Self::new("invalidJson", error)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[doc(hidden)]
pub struct PeerFont {
    pub family: String,
    pub bold: bool,
    pub italic: bool,
    pub fallback: bool,
    pub fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PeerIdentity {
    schema_version: u32,
    client_id: String,
    source_fingerprint: String,
    baseline_fingerprint: String,
    version_nonce: String,
    epoch: String,
    allocator_counter: String,
    proposal_counter: String,
    capture_policy: String,
    fonts: Vec<PeerFont>,
}

pub(crate) struct PeerOpening {
    identity: PeerIdentity,
    fonts_registered: bool,
}

fn counter(value: &str) -> Result<u64, PeerError> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| PeerError::new("identity", "invalid u64 string"))?;
    if parsed.to_string() != value {
        return Err(PeerError::new("identity", "noncanonical u64 string"));
    }
    Ok(parsed)
}

fn fingerprint(session: &DeckSession) -> Result<String, PeerError> {
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&session.snapshot()?)?)
    ))
}

impl PeerIdentity {
    pub(crate) fn parse(json: &str) -> Result<Self, PeerError> {
        let identity: Self = serde_json::from_str(json)?;
        if identity.schema_version != 1 || identity.capture_policy != "manual" {
            return Err(PeerError::new(
                "schema",
                "unsupported peer identity or capture policy",
            ));
        }
        crate::pptx_edit::validate_client_id(counter(&identity.client_id)?)?;
        for value in [
            &identity.version_nonce,
            &identity.epoch,
            &identity.allocator_counter,
            &identity.proposal_counter,
        ] {
            counter(value)?;
        }
        for hash in std::iter::once(&identity.source_fingerprint)
            .chain(std::iter::once(&identity.baseline_fingerprint))
            .chain(identity.fonts.iter().map(|font| &font.fingerprint))
        {
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err(PeerError::new("identity", "invalid fingerprint"));
            }
        }
        Ok(identity)
    }
}

impl DeckSession {
    #[doc(hidden)]
    pub fn open_replay_baseline(
        source: &[u8],
        client_id: Option<u64>,
        initial_update: Option<&[u8]>,
    ) -> Result<Self, PeerError> {
        let session = if let Some(update) = initial_update {
            if update.len() > crate::pptx_edit::MAX_UPDATE_BYTES {
                return Err(PeerError::new(
                    "initialUpdate",
                    "update exceeds the engine limit",
                ));
            }
            decode_update_v1(update).map_err(|error| PeerError::new("initialUpdate", error))?;
            let client_id = {
                let incoming = doc_with_client_id(crate::pptx_edit::BOOTSTRAP_CLIENT_ID);
                hydrate_doc(&incoming, update)?;
                let vector = incoming.transact().state_vector();
                match client_id {
                    Some(id) if vector.get(&exav_office_base::shim::yrs::ClientID::new(id)) != 0 => {
                        return Err(PeerError::new(
                            "clientIdReuse",
                            "initial update already uses this client id",
                        ));
                    }
                    Some(id) => id,
                    None => (1..=crate::pptx_edit::MAX_SAFE_CLIENT_ID)
                        .find(|id| vector.get(&exav_office_base::shim::yrs::ClientID::new(*id)) == 0)
                        .ok_or_else(|| PeerError::new("clientIdReuse", "no unused client id"))?,
                }
            };
            Self::open_from_update_with_source(update, source, client_id)
                .map_err(|error| PeerError::new("initialUpdateSource", error))?
        } else {
            Self::open(source, client_id.unwrap_or(1))?
        };
        if !session.package().has_parts() || session.has_pending_updates() {
            return Err(PeerError::new(
                "baseline",
                "a complete save-capable baseline is required",
            ));
        }
        session.set_undo_capture_mode(UndoCaptureMode::Manual);
        Ok(session)
    }

    fn verify_pristine(&self) -> Result<(), PeerError> {
        if self.epoch() != self.baseline_epoch
            || self.id_counter.load(Ordering::Relaxed) != 0
            || self.undo.borrow().diagnostics() != (0, 0)
            || self.proposals.borrow().counters().1 != 0
            || self.has_pending_updates()
            || !self.package().has_parts()
        {
            return Err(PeerError::new(
                "baseline",
                "peer hydration requires an unedited save-capable baseline without history or proposals",
            ));
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn peer_identity(&self, fonts: Vec<PeerFont>) -> Result<String, PeerError> {
        self.verify_pristine()?;
        self.undo.borrow().assert_replay_capture()?;
        let identity = PeerIdentity {
            schema_version: 1,
            client_id: self.client_id.to_string(),
            source_fingerprint: crate::pptx_edit::deck::fingerprint_from_doc(&self.doc)?,
            baseline_fingerprint: fingerprint(self)?,
            version_nonce: self.version_nonce.load(Ordering::Relaxed).to_string(),
            epoch: self.epoch().to_string(),
            allocator_counter: self.id_counter.load(Ordering::Relaxed).to_string(),
            proposal_counter: self.proposals.borrow().counters().0.to_string(),
            capture_policy: "manual".into(),
            fonts,
        };
        let json = serde_json::to_string(&identity)?;
        PeerIdentity::parse(&json)?;
        let mut replay = self.replay_state.borrow_mut();
        if !replay.can_capture() {
            return Err(PeerError::new(
                "stage",
                "peer is already opening or replaying",
            ));
        }
        replay.ready = true;
        Ok(json)
    }

    #[doc(hidden)]
    pub fn open_peer_deck(
        source: &[u8],
        identity: &str,
        initial_update: Option<&[u8]>,
    ) -> Result<Self, PeerError> {
        let identity = PeerIdentity::parse(identity)?;
        if format!("{:x}", Sha256::digest(source)) != identity.source_fingerprint {
            return Err(PeerError::new(
                "sourceMismatch",
                "source fingerprint differs",
            ));
        }
        let session = Self::open_replay_baseline(
            source,
            Some(counter(&identity.client_id)?),
            initial_update,
        )?;
        session.replay_state.borrow_mut().opening = Some(PeerOpening {
            identity,
            fonts_registered: false,
        });
        Ok(session)
    }

    #[doc(hidden)]
    pub fn register_peer_fonts(&self, fonts: Vec<PeerFont>) -> Result<(), PeerError> {
        let mut state = self.replay_state.borrow_mut();
        let opening = state
            .opening
            .as_mut()
            .ok_or_else(|| PeerError::new("stage", "deck open must precede font registration"))?;
        if opening.fonts_registered || opening.identity.fonts != fonts {
            return Err(PeerError::new(
                "fontOrder",
                "font and fallback inputs differ or were already registered",
            ));
        }
        opening.fonts_registered = true;
        Ok(())
    }

    #[doc(hidden)]
    pub fn adopt_peer_identity(&self) -> Result<(), PeerError> {
        self.verify_pristine()?;
        self.undo.borrow().assert_replay_capture()?;
        let mut state = self.replay_state.borrow_mut();
        let opening = state
            .opening
            .as_ref()
            .ok_or_else(|| PeerError::new("stage", "no staged deck open"))?;
        let identity = &opening.identity;
        if !opening.fonts_registered {
            return Err(PeerError::new(
                "stage",
                "font registration must precede adoption",
            ));
        }
        if identity.baseline_fingerprint != fingerprint(self)?
            || counter(&identity.epoch)? != self.epoch()
            || counter(&identity.allocator_counter)? != self.id_counter.load(Ordering::Relaxed)
        {
            return Err(PeerError::new(
                "baselineMismatch",
                "reconstructed baseline differs",
            ));
        }
        let nonce = counter(&identity.version_nonce)?;
        let proposals = counter(&identity.proposal_counter)?;
        self.version_nonce.store(nonce, Ordering::Relaxed);
        self.proposals.borrow_mut().adopt_counter(proposals);
        state.opening = None;
        state.ready = true;
        Ok(())
    }
}

