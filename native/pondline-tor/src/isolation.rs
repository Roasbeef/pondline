//! Which streams may share a circuit.
//!
//! Arti never puts two streams with different isolation tokens on one
//! circuit, so the choice of token decides what an exit, a rendezvous point
//! or a mailbox can link. There are two rules, one for each verb:
//!
//! - **An onion stream uses its group's token.** Streams with the same group
//!   name may share circuits. Streams with different names never do.
//! - **An exit stream uses a token that nothing else has used or will use.**
//!   If exit streams shared one, both DNS resolvers and the web request
//!   could ride one circuit, and one hostile exit could block them all and
//!   link a daemon's lookups (ADR-001, "one circuit for each exit stream").
//!
//! # How the two are kept apart
//!
//! No token leaves this module. What leaves is a route, which already holds
//! its token and can do one thing: open one stream. [`OnionRoute::connect`]
//! takes a [`Target`] and [`ExitRoute::connect`] takes an [`ExitTarget`], so
//! neither kind can open the other's stream.
//!
//! [`ExitRoute::fresh`] takes no argument, so it has no group table and no
//! earlier token to take one from. An [`ExitRoute`] cannot be copied, and
//! `connect` consumes it, so it opens one stream and is gone. The table of
//! groups is the only place a token is kept, and no exit token enters it.
//! A full table therefore has no effect on exit streams.
//!
//! A route also says whether Arti may treat its target as an onion service.
//! An exit route says no, so a host that slipped past the parser still
//! could not become an onion connection.

use std::collections::HashMap;
use std::sync::Mutex;

use arti_client::config::BoolOrAuto;
use arti_client::{DataStream, IsolationToken, StreamPrefs, TorClient};
use tor_rtcompat::PreferredRuntime;

use crate::connect::Target;
use crate::exit::ExitTarget;

/// The most distinct isolation groups remembered at once. Each group costs
/// one token in a map, so the map is bounded.
pub const MAX_GROUPS: usize = 1024;

/// The named groups of onion streams, and the token each has.
#[derive(Default)]
pub struct OnionGroups {
    tokens: Mutex<HashMap<String, IsolationToken>>,
}

impl OnionGroups {
    /// The route for one onion stream in a group. The same name always gives
    /// the same token and a different name a different one. With
    /// [`MAX_GROUPS`] names already known, a new name gets `None`.
    pub fn route(&self, group: &str) -> Option<OnionRoute> {
        let mut tokens = self.tokens.lock().ok()?;
        let token = match tokens.get(group) {
            Some(token) => *token,
            None if tokens.len() >= MAX_GROUPS => return None,
            None => {
                let token = IsolationToken::new();
                tokens.insert(group.to_owned(), token);
                token
            }
        };

        let mut prefs = StreamPrefs::new();
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        prefs.set_isolation(token);
        Some(OnionRoute(prefs))
    }
}

/// The way one onion stream will be opened.
pub struct OnionRoute(StreamPrefs);

impl OnionRoute {
    /// Opens the stream.
    pub async fn connect(
        self,
        client: &TorClient<PreferredRuntime>,
        target: &Target,
    ) -> arti_client::Result<DataStream> {
        client
            .connect_with_prefs((target.host.as_str(), target.port), &self.0)
            .await
    }
}

/// The way one exit stream will be opened. It is never copied, and
/// `connect` consumes it, so its token is used for one stream.
pub struct ExitRoute(StreamPrefs);

impl ExitRoute {
    /// A route with a token of its own. `IsolationToken::new` never returns
    /// the same token twice in one process.
    pub fn fresh() -> ExitRoute {
        let mut prefs = StreamPrefs::new();
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(false));
        prefs.set_isolation(IsolationToken::new());
        ExitRoute(prefs)
    }

    /// Opens the stream.
    pub async fn connect(
        self,
        client: &TorClient<PreferredRuntime>,
        target: &ExitTarget,
    ) -> arti_client::Result<DataStream> {
        client
            .connect_with_prefs((target.host.as_str(), target.port), &self.0)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The isolation token in the preferences that Arti will be given.
    /// Arti has no accessor for it, so this reads its `Debug` text, and
    /// fails if that text ever stops naming exactly one token.
    fn token(prefs: &StreamPrefs) -> String {
        let text = format!("{prefs:?}");
        let found: Vec<&str> = text.split("IsolationToken(").skip(1).collect();
        assert_eq!(found.len(), 1, "one token in {text}");
        let digits = found[0].split(')').next().expect("a closing bracket");
        assert!(digits.parse::<u64>().is_ok(), "a number in {text}");
        digits.to_owned()
    }

    fn onion(groups: &OnionGroups, name: &str) -> String {
        token(&groups.route(name).expect("room for the group").0)
    }

    fn exit() -> String {
        token(&ExitRoute::fresh().0)
    }

    #[test]
    fn a_group_name_keeps_its_token_and_names_differ() {
        let groups = OnionGroups::default();
        let a = onion(&groups, "a");
        assert_eq!(onion(&groups, "a"), a);
        assert_ne!(onion(&groups, "b"), a);
        assert_eq!(onion(&groups, "a"), a);
    }

    /// Every exit stream has its own token, and it is no group's. That
    /// holds for groups made before, between and after the exit streams,
    /// for names a client might guess, and when the group table is full.
    #[test]
    fn every_exit_stream_has_a_token_nothing_else_has() {
        let groups = OnionGroups::default();
        let mut onions = HashSet::new();
        let mut exits = Vec::new();

        for name in ["exit", "resolve", "RESOLVE-CONNECT", "g", "0", "", "1"] {
            onions.insert(onion(&groups, name));
            exits.push(exit());
        }
        for n in onions.len()..MAX_GROUPS {
            onions.insert(onion(&groups, &format!("fill-{n}")));
        }
        assert_eq!(onions.len(), MAX_GROUPS);

        // The table is full: a new name is refused, a known one still works,
        // and exit streams are unaffected.
        assert!(groups.route("one-more").is_none());
        assert!(onions.contains(&onion(&groups, "exit")));
        for _ in 0..2 * MAX_GROUPS {
            exits.push(exit());
        }
        assert!(groups.route("one-more").is_none());

        let distinct: HashSet<&String> = exits.iter().collect();
        assert_eq!(distinct.len(), exits.len());
        assert!(exits.iter().all(|token| !onions.contains(token)));
    }

    /// Only an onion route may be treated as an onion service.
    #[test]
    fn only_an_onion_route_reaches_onion_services() {
        let groups = OnionGroups::default();
        let onion = format!("{:?}", groups.route("g").expect("room").0);
        let exit = format!("{:?}", ExitRoute::fresh().0);

        assert!(onion.contains("connect_to_onion_services: Explicit(true)"));
        assert!(exit.contains("connect_to_onion_services: Explicit(false)"));
    }
}
