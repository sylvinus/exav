//! Runtime configuration for the ICAP server.

use std::time::Duration;

/// The IANA-registered ICAP port, and the port exav binds when ICAP is enabled
/// without an explicit address. Matches `Port 1344` in `c-icap.conf`.
pub(super) const DEFAULT_PORT: u16 = 1344;

use crate::endpoint::InfectionHeader;

/// Everything an operator can tune about the ICAP listener.
///
/// The column on the right of each field names the `c-icap.conf` /
/// `virus_scan.conf` directive it corresponds to, so an existing configuration
/// can be translated across without guessing.
#[derive(Debug, Clone)]
pub(crate) struct IcapConfig {
    /// `host:port` to bind. c-icap `Port`.
    pub listen: String,
    /// Service names this server answers on, i.e. the path in
    /// `icap://host:1344/<service>`. c-icap `Service` + `ServiceAlias`.
    ///
    /// Multiple names are the norm: a c-icap deployment reaches the same
    /// module through its own name and through every alias, and the clients
    /// pointing at those aliases are not going to be reconfigured just because
    /// the server behind them changed.
    pub services: Vec<String>,
    /// Bytes advertised in the `Preview` header of an `OPTIONS` response: how
    /// much of a body a client should send before pausing for a verdict. `None`
    /// leaves the header out.
    pub preview_size: Option<usize>,
    /// Whether an `OPTIONS` response carries `Transfer-Preview: *`, asking the
    /// client to preview every object. Without it RFC 3507 has the client send
    /// every object whole.
    pub transfer_preview: bool,
    /// Concurrent connections accepted, and the value advertised as
    /// `Max-Connections`. c-icap `MaxServers` x `ThreadsPerChild`.
    pub max_connections: usize,
    /// How long a request waits for a scan worker when every one is busy,
    /// before it is answered `503`; `None` for as long as it takes. Read only
    /// under the worker pool, where the scans are the workers'.
    pub queue: Option<Duration>,
    /// Seconds a client may cache the `OPTIONS` answer (`Options-TTL`). `None`
    /// leaves the header out, which RFC 3507 reads as never expiring.
    pub options_ttl: Option<u32>,
    /// Requests served on one connection before it is closed. c-icap
    /// `MaxKeepAliveRequests`.
    pub keepalive_requests: u64,
    /// How long a connection may sit without sending anything. c-icap
    /// `KeepAliveTimeout`.
    pub idle_timeout: Duration,
    /// How long a connection stays open, from accept; `None` for no limit. Once
    /// it has passed no new request is read, and one that began is answered.
    pub session: Option<Duration>,
    /// The most the writes of one request's answer (its `100 Continue` and its
    /// response) may wait for the client, in all; `None` for no limit beyond
    /// `idle_timeout` on each write.
    pub reply: Option<Duration>,
    /// The most time one request may take to arrive in full, from its first
    /// byte to the end of its body; `None` for no limit. `idle_timeout` bounds
    /// each read, this bounds all of them.
    pub request_read: Option<Duration>,
    /// How much of an over-limit body is read and thrown away so that the
    /// stream reaches the next request boundary.
    ///
    /// A verdict is only useful once it is delivered, and answering while the
    /// client is still sending resets the connection with the answer still in
    /// flight. Reading the tail buys delivery, and this bounds what it may
    /// cost. Past it, exav answers and closes: the client sees the block, but
    /// the connection is not reused.
    pub max_drain_bytes: u64,
    /// Ceiling on the ICAP head plus the encapsulated HTTP headers of one
    /// request. Nothing legitimate approaches it; it exists so a client that
    /// opens a connection and streams header bytes forever is cut off.
    pub max_header_bytes: usize,
    /// Value of the `Service` header in an `OPTIONS` response.
    pub service_label: String,
    /// Which blocks carry `X-Infection-Found`.
    pub infection_header: InfectionHeader,
    /// What becomes of an object exav could not fully examine.
    ///
    /// Not an ICAP setting (`--partial-as` answers the same question for the
    /// CLI's exit code and the daemon's reply), but the listener needs it in
    /// hand to shape a response, and to say at startup that it is running that
    /// way.
    ///
    /// The nearest c-icap behaviour is unconditional: `virus_scan.MaxObjectSize`
    /// passes an oversized object, and ClamAV calls an encrypted archive clean
    /// unless asked not to. exav starts from the opposite end and makes each of
    /// those a named, logged choice.
    pub partial_as: crate::policy::PartialAs,
    /// The limits outside `ScanOptions` that can change an answer, as text, for
    /// the `ISTag`.
    pub limits: String,
}

impl Default for IcapConfig {
    fn default() -> Self {
        Self {
            listen: format!("0.0.0.0:{DEFAULT_PORT}"),
            // The three names a c-icap deployment of the virus_scan module
            // answers on: the module's own name plus the two aliases in the
            // shipped configuration.
            services: vec![
                "avscan".to_string(),
                "srv_clamav".to_string(),
                "virus_scan".to_string(),
            ],
            preview_size: Some(4096),
            transfer_preview: true,
            max_connections: 100,
            queue: Some(crate::endpoint::DEFAULT_QUEUE),
            options_ttl: Some(3600),
            keepalive_requests: 100,
            idle_timeout: Duration::from_secs(600),
            session: None,
            reply: None,
            request_read: Some(crate::daemon::DEFAULT_COMMAND_READ),
            max_drain_bytes: crate::daemon::MAX_DRAIN_BYTES,
            max_header_bytes: 64 * 1024,
            service_label: format!("exav/{} ICAP service", super::VERSION),
            infection_header: InfectionHeader::default(),
            partial_as: crate::policy::PartialAs::default(),
            limits: String::new(),
        }
    }
}

impl IcapConfig {
    /// Whether `name` is one of the configured service names.
    ///
    /// Case-sensitive, like c-icap: a service name is a path, and treating
    /// `/AVSCAN` as `/avscan` would answer on a name no operator configured.
    pub(super) fn serves(&self, name: &str) -> bool {
        self.services.iter().any(|s| s == name)
    }
}

#[cfg(test)]
mod tests {
    use super::InfectionHeader;

    #[test]
    fn the_infection_header_policy_parses_and_defaults_to_blocks() {
        assert_eq!(InfectionHeader::default(), InfectionHeader::Blocks);
        assert_eq!(
            InfectionHeader::parse("blocks").unwrap(),
            InfectionHeader::Blocks
        );
        assert_eq!(
            InfectionHeader::parse("detections").unwrap(),
            InfectionHeader::Detections
        );
        // No case folding and no abbreviations: a misspelling that quietly
        // selected a policy would change what a client is told about an
        // unscannable object.
        for bad in ["Blocks", "detection", "", "all"] {
            assert!(InfectionHeader::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_drain_bound_is_the_one_the_daemon_uses() {
        // One number for "how much of an abandoned body is worth reading to keep
        // the connection usable", not one per listener.
        assert_eq!(
            super::IcapConfig::default().max_drain_bytes,
            crate::daemon::MAX_DRAIN_BYTES
        );
    }
}
