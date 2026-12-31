// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};
use exav_render_ooxml::shim::yrs::{ReadTxn, Transact};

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
}

