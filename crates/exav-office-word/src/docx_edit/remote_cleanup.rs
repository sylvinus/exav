// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Updates are applied as they are: there are no peers.

use exav_office_base::shim::yrs::error::UpdateError;
use exav_office_base::shim::yrs::{IdSet, TransactionMut, Update};

#[derive(Default)]
pub(crate) struct RemoteDeletions;

impl RemoteDeletions {
}

