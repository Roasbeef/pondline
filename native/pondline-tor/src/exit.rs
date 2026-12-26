//! Exit streams, offered for name resolution and for nothing else.
//!
//! Pondline's mailbox traffic is onion-only (spec section 6.1). Resolving a
//! published name is the one traffic that cannot be: it asks a DNS resolver
//! over TCP, or a web origin over HTTPS, and neither is an onion service
//! (ADR-017, ADR-001's exit-stream addendum). This module is the whole of
//! that exception, and it is built so that the exception cannot widen by
//! accident:
//!
//! - It is a separate verb, `RESOLVE-CONNECT`. The `CONNECT` parser in
//!   `connect` is untouched and still refuses every host that is not a v3
//!   onion, so no existing path can reach clearnet.
//! - The line has no isolation group. Each exit stream gets a token of its
//!   own from `isolation`, which is never stored or used again. No `CONNECT`
//!   line can name it, so an exit stream never shares a circuit with a
//!   mailbox stream or with another exit stream.
//! - The host is an IPv4 literal or a strictly validated DNS name, and the
//!   port is 53 or 443. An onion host is refused by name, so a caller that
//!   confuses the two verbs gets `onion-host` and not a quiet exit
//!   connection.
//!
//! # Handshake
//!
//! ```text
//! RESOLVE-CONNECT <host>:<port>\n
//! ```
//!
//! The reply is `OK\n` and then raw bytes, or `ERR <code>\n` and a close,
//! exactly as for `CONNECT`. The codes particular to this verb are
//! `onion-host`, `bad-host`, `bad-port`, `exit-disabled` and
//! `forbidden-target`; the others are `connect`'s. As there, every refusal
//! that depends only on the line happens before the Tor client is touched.
//!
//! IPv6 literals are refused in this version. The default resolvers are
//! IPv4 and a name reaches IPv6 origins through the exit's own resolution.

use std::net::Ipv4Addr;

use crate::connect::Refusal;

/// The verb that opens an exit stream.
pub const VERB: &str = "RESOLVE-CONNECT";

/// The only ports an exit stream may reach: DNS over TCP, and HTTPS for the
/// well-known fallback.
pub const PORTS: [u16; 2] = [53, 443];

/// The longest DNS name, in bytes, without a trailing dot (RFC 1035).
const MAX_NAME_BYTES: usize = 253;

/// The longest DNS label, in bytes.
const MAX_LABEL_BYTES: usize = 63;

/// Whether this sidecar opens exit streams at all. It is an operator
/// choice, set by `--no-exit-streams` (ADR-001's exit-stream addendum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitPolicy {
    /// `RESOLVE-CONNECT` is served.
    Allowed,
    /// `RESOLVE-CONNECT` is refused with `exit-disabled`.
    Refused,
}

/// A parsed, validated exit request.
#[derive(Debug, PartialEq, Eq)]
pub struct ExitTarget {
    /// An IPv4 literal or a DNS name, never an onion name.
    pub host: String,
    /// 53 or 443.
    pub port: u16,
}

/// True for a DNS name this sidecar will send to an exit: lowercase
/// letters, digits and interior hyphens in labels of 1 to 63 bytes, at
/// least two labels, 253 bytes at most, and a last label with a letter in
/// it. The last rule keeps `1.2.3` and `1.2.3.4.5` from being read as a
/// name by a resolver that accepts shorthand addresses. No trailing dot, no
/// underscore, no uppercase: one spelling per name.
pub fn is_dns_name(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_NAME_BYTES {
        return false;
    }

    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let tld_has_letter = labels
        .last()
        .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_lowercase()));

    labels.len() >= 2 && labels.iter().all(label_ok) && tld_has_letter
}

/// True for the shape `a.b.c.d` that `Ipv4Addr` parses, which is strict:
/// four decimal octets, no leading zeros, nothing else.
fn is_ipv4_literal(host: &str) -> bool {
    host.parse::<Ipv4Addr>().is_ok()
}

/// True when the host ends in `.onion`, judged ignoring case and before any
/// other check, so a malformed onion name is still reported as one.
fn is_onion_suffix(host: &str) -> bool {
    host.len() >= ".onion".len()
        && host.as_bytes()[host.len() - ".onion".len()..].eq_ignore_ascii_case(b".onion")
}

/// Parses an exit handshake line, without its newline.
///
/// The host is judged before the rest of the line, so an onion host is
/// reported as `onion-host` even when the port is also wrong.
pub fn parse_line(line: &str) -> Result<ExitTarget, Refusal> {
    let tokens: Vec<&str> = line.split(' ').collect();
    if tokens.first() != Some(&VERB) {
        return Err(Refusal::BadRequest);
    }

    let (host, port) = tokens
        .get(1)
        .and_then(|t| t.rsplit_once(':'))
        .ok_or(Refusal::BadRequest)?;
    if is_onion_suffix(host) {
        return Err(Refusal::OnionHost);
    }
    if !is_ipv4_literal(host) && !is_dns_name(host) {
        return Err(Refusal::BadHost);
    }

    // The port is matched as text, so "053" and "+53" are not 53.
    let port = PORTS
        .into_iter()
        .find(|allowed| allowed.to_string() == port)
        .ok_or(Refusal::BadPort)?;

    // There is no group field. A third token is a client trying to name
    // one, and is refused rather than ignored.
    if tokens.len() != 2 {
        return Err(Refusal::BadRequest);
    }

    Ok(ExitTarget {
        host: host.to_owned(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";

    #[test]
    fn accepts_an_ipv4_resolver_on_53() {
        let target = parse_line("RESOLVE-CONNECT 1.1.1.1:53").expect("valid line");
        assert_eq!(target.host, "1.1.1.1");
        assert_eq!(target.port, 53);
    }

    #[test]
    fn accepts_a_dns_name_on_443() {
        let target = parse_line("RESOLVE-CONNECT example.com:443").expect("valid line");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);

        assert!(parse_line("RESOLVE-CONNECT xn--bcher-kva.example:443").is_ok());
        assert!(parse_line("RESOLVE-CONNECT a-b.c1.example.org:53").is_ok());
    }

    #[test]
    fn refuses_onion_hosts() {
        let line = format!("RESOLVE-CONNECT {ONION}:443");
        assert_eq!(parse_line(&line), Err(Refusal::OnionHost));

        // Any `.onion` name, valid or not, in any case, and even when the
        // port is also wrong.
        for line in [
            "RESOLVE-CONNECT abc.onion:443",
            "RESOLVE-CONNECT ABC.ONION:443",
            "RESOLVE-CONNECT bad_name.onion:443",
            "RESOLVE-CONNECT example.onion:80",
        ] {
            assert_eq!(parse_line(line), Err(Refusal::OnionHost), "{line:?}");
        }
    }

    #[test]
    fn refuses_other_ports() {
        for port in [
            "0", "22", "80", "853", "8443", "5", "65535", "99999", "", "053", "+53",
        ] {
            let line = format!("RESOLVE-CONNECT example.com:{port}");
            assert_eq!(parse_line(&line), Err(Refusal::BadPort), "{line:?}");
        }
    }

    #[test]
    fn refuses_malformed_hosts() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long_name = format!("{}.com", "a.".repeat(130));
        for host in [
            "",
            "localhost",
            "example",
            "Example.com",
            "example.com.",
            ".example.com",
            "exa..mple.com",
            "-a.example.com",
            "a-.example.com",
            "ex_ample.com",
            "exämple.com",
            "1.2.3",
            "1.2.3.4.5",
            "01.1.1.1",
            "256.1.1.1",
            "1.1.1.1.1",
            "[2606:4700:4700::1111]",
            "2606:4700:4700::1111",
            "user@example.com",
            &long_label,
            &long_name,
        ] {
            let line = format!("RESOLVE-CONNECT {host}:53");
            assert_eq!(parse_line(&line), Err(Refusal::BadHost), "{line:?}");
        }
    }

    /// The group field of `CONNECT` does not exist here: a client that
    /// supplies one, however plausible, is refused and never ignored.
    #[test]
    fn refuses_a_group_field() {
        for line in [
            "RESOLVE-CONNECT 1.1.1.1:53 g",
            "RESOLVE-CONNECT 1.1.1.1:53 resolve",
            "RESOLVE-CONNECT 1.1.1.1:53 ",
            "RESOLVE-CONNECT 1.1.1.1:53 a b",
        ] {
            assert_eq!(parse_line(line), Err(Refusal::BadRequest), "{line:?}");
        }
    }

    #[test]
    fn refuses_other_verbs_and_malformed_lines() {
        for line in [
            "",
            "RESOLVE-CONNECT",
            "RESOLVE-CONNECT 1.1.1.1",
            "RESOLVE-CONNECT  1.1.1.1:53",
            "resolve-connect 1.1.1.1:53",
            "CONNECT 1.1.1.1:53",
            "CONNECT example.com:443 g",
            "RESOLVE_CONNECT 1.1.1.1:53",
            "RESOLVE-CONNECTX 1.1.1.1:53",
            "RESOLVE-CONNECT exa mple.com:53",
        ] {
            assert_eq!(parse_line(line), Err(Refusal::BadRequest), "{line:?}");
        }
    }

    /// The onion verb must stay closed to exit targets whatever this
    /// module accepts.
    #[test]
    fn the_connect_verb_still_refuses_exit_targets() {
        for line in [
            "CONNECT 1.1.1.1:53 g",
            "CONNECT example.com:443 g",
            "CONNECT example.com:443 resolve",
        ] {
            assert_eq!(
                crate::connect::parse_line(line),
                Err(Refusal::NotOnion),
                "{line:?}"
            );
        }
        assert_eq!(
            crate::connect::parse_line("RESOLVE-CONNECT 1.1.1.1:53"),
            Err(Refusal::BadRequest)
        );
    }
}
