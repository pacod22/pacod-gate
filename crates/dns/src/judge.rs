use std::sync::Arc;

use pacod_gate_policy::{Action, BlockAnswer, Cause, Decision, Policy, Route, stays_local};
use pacod_gate_wire::{Header, Name, Question, Records, qtype};

/// The policy for one client.
pub(crate) struct Judge {
    pub(crate) policy: Option<Arc<Policy>>,
    pub(crate) group: u8,
}

/// What a CNAME chain in an answer from another server means.
pub(crate) enum Finding {
    /// Nothing to object to.
    Fine,
    /// It leads to a blocked name.
    Blocked(BlockAnswer),
    /// It leads to a name that does not exist for this client.
    Missing(Name),
    /// It leads to a name that this program answers itself, or asks another server for.
    Continue(Name),
}

impl Judge {
    pub(crate) fn route(&self, name: &Name, qtype: u16, redirect: bool) -> Route {
        match &self.policy {
            Some(policy) => policy.route(self.group, name, qtype, redirect),
            None if stays_local(name, qtype) => Route::Missing(None),
            None => {
                let answer = BlockAnswer::Null;
                Route::Decided(Decision { action: Action::Allow, cause: Cause::Default, answer })
            }
        }
    }

    /// Examines the answer to a question that had this route.
    pub(crate) fn examine(&self, route: &Route, qtype: u16, message: &[u8]) -> Finding {
        let targets = || {
            let (header, question) = (Header::parse(message).ok()?, Question::parse(message).ok()?);
            let answers = Records::new(message, question.end, header.counts[1].into()).flatten();
            let targets = answers.filter(|record| record.rtype == qtype::CNAME);
            Some(targets.filter_map(|record| Name::parse(message, record.data.start).ok()))
        };
        for (target, _) in targets().into_iter().flatten() {
            let found = self.route(&target, qtype, false);
            match (route, found) {
                // Even a zone that the client may see: a public name that leads to a device in the own
                // network is how web pages attack it.
                (Route::Decided(_), Route::Missing(_) | Route::Local { zone: Some(_), .. } | Route::Forward { .. }) => {
                    return Finding::Missing(target);
                }
                // Whoever allows a name by an own rule or an allowing list means the page behind it. And
                // a strict group allows a name, not the servers it points to.
                (Route::Decided(asked), Route::Decided(decision)) => {
                    let blocks = decision.action == Action::Block && decision.cause != Cause::Default;
                    if asked.cause == Cause::Default && blocks {
                        return Finding::Blocked(decision.answer);
                    }
                }
                // The server of a zone is trusted, but it does not know who may see what.
                (Route::Forward { .. }, Route::Missing(_)) => return Finding::Missing(target),
                (Route::Forward { server, .. }, Route::Forward { server: other, .. }) if *server == other => {}
                (Route::Forward { .. }, Route::Local { zone: Some(_), .. } | Route::Forward { .. }) => {
                    return Finding::Continue(target);
                }
                _ => {}
            }
        }
        Finding::Fine
    }
}
