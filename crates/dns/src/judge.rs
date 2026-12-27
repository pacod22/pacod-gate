use std::cell::RefCell;
use std::sync::Arc;

use pacod_gate_policy::{Action, BlockAnswer, Cause, Decision, Matches, Route, stays_local};
use pacod_gate_wire::{Header, Name, Question, Records, qtype};

use crate::guard::Objection;
use crate::server::Active;
use crate::steering::Steered;

const ALLOWED: Route =
    Route::Decided(Decision { action: Action::Allow, cause: Cause::Default, answer: BlockAnswer::Null });

/// The policy for one client.
pub(crate) struct Judge<'a> {
    /// Policy, names and all that belongs to them.
    pub(crate) active: Arc<Active>,
    pub(crate) group: u8,
    /// Nothing is blocked for this group at the moment.
    pub(crate) paused: bool,
    /// The gateway itself asks: it must get the real address.
    pub(crate) direct: bool,
    /// Where each step is noted, for an explanation.
    pub(crate) steps: Option<&'a RefCell<Vec<Step>>>,
}

/// A name that was judged on the way to an answer.
#[derive(Clone, Debug)]
pub struct Step {
    /// The name: the one in the question, or one that it leads to.
    pub name: Name,
    /// What the policy says, also while it is paused.
    pub route: Route,
    /// Everything that applies to a public name, also what is overruled.
    pub matches: Matches,
    /// It is blocked, but this does not count, because a rule or an allowing list names the name
    /// that leads here.
    pub overruled: bool,
}

/// What a CNAME chain in an answer from another server means.
pub(crate) enum Finding {
    /// Nothing to object to.
    Fine,
    /// It leads to a blocked name.
    Blocked(Decision),
    /// It contains an address that must not be there.
    Address(Objection),
    /// It leads to a name that does not exist for this client.
    Missing(Name),
    /// It leads to a name that this program answers itself, or asks another server for.
    Continue(Name),
}

impl Judge<'_> {
    pub(crate) fn route(&self, name: &Name, qtype: u16, redirect: bool) -> Route {
        let mut route = self.policy_route(name, qtype, redirect);
        // Public names must not pay for the names of devices, not even with a copy of the route.
        if self.active.names.is_some() && matches!(route, Route::Missing(Some(_)) | Route::Local { zone: Some(_), .. })
        {
            self.device(name, &mut route);
        }
        if let Some(steps) = self.steps {
            let matches = match (&route, &self.active.policy) {
                (Route::Decided(_), Some(policy)) => policy.matches(self.group, name, qtype),
                _ => Matches::default(),
            };
            steps.borrow_mut().push(Step { name: *name, route, matches, overruled: false });
        }
        match route {
            // Zones, own records and redirections stay as they are: they are no filter.
            Route::Decided(decision) if self.paused && decision.action == Action::Block => ALLOWED,
            _ => route,
        }
    }

    /// Whether the client is led to the gateway instead, or must not have the host at all.
    pub(crate) fn steer(&self, name: &Name, route: &Route) -> Option<Steered> {
        let steering = self.active.steering.as_deref()?;
        // A name that does not exist for this client stays missing.
        if self.paused || self.direct || matches!(route, Route::Missing(_)) {
            return None;
        }
        steering.find(name, self.group, self.active.served.as_deref())
    }

    fn policy_route(&self, name: &Name, qtype: u16, redirect: bool) -> Route {
        match &self.active.policy {
            Some(policy) => policy.route(self.group, name, qtype, redirect),
            None if stays_local(name, qtype) => Route::Missing(None),
            None => ALLOWED,
        }
    }

    /// A device with this name or address, if the policy finds nothing in a zone. Own records win, for all
    /// types. A hidden zone looks like a missing name, so both zones must be visible: the one of the question
    /// and the one of the names.
    #[cold]
    fn device(&self, name: &Name, route: &mut Route) {
        let (Some(names), Some(policy)) = (&self.active.names, &self.active.policy) else { return };
        let zone = match *route {
            Route::Missing(Some(zone)) => zone,
            // It exists only because of names below it.
            Route::Local { zone: Some(zone), node } if policy.records(node, self.group).next().is_none() => zone,
            _ => return,
        };
        let sees = |zone| policy.sees(zone, self.group);
        if sees(zone)
            && sees(names.zone())
            && let Some(target) = names.find(name, zone)
        {
            *route = Route::Device { zone, target };
        }
    }

    /// The answer of the group to blocked queries.
    pub(crate) fn block_answer(&self) -> BlockAnswer {
        self.active.policy.as_ref().map(|policy| policy.block_answer(self.group)).unwrap_or_default()
    }

    /// Examines the answer to a question for `name` that had this route.
    pub(crate) fn examine(&self, name: &Name, route: &Route, qtype: u16, message: &[u8]) -> Finding {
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
                (
                    Route::Decided(_),
                    Route::Missing(_)
                    | Route::Local { zone: Some(_), .. }
                    | Route::Device { .. }
                    | Route::Forward { .. },
                ) => {
                    return Finding::Missing(target);
                }
                // Whoever allows a name by an own rule or an allowing list means the page behind it. And
                // a strict group allows a name, not the servers it points to.
                (Route::Decided(asked), Route::Decided(decision)) => {
                    let blocks = decision.action == Action::Block && decision.cause != Cause::Default;
                    if asked.cause == Cause::Default && blocks {
                        return Finding::Blocked(decision);
                    }
                    if let Some(steps) = self.steps.filter(|_| blocks)
                        && let Some(step) = steps.borrow_mut().last_mut()
                    {
                        step.overruled = true;
                    }
                }
                // The server of a zone is trusted, but it does not know who may see what.
                (Route::Forward { .. }, Route::Missing(_)) => return Finding::Missing(target),
                (Route::Forward { server, .. }, Route::Forward { server: other, .. }) if *server == other => {}
                (
                    Route::Forward { .. },
                    Route::Local { zone: Some(_), .. } | Route::Device { .. } | Route::Forward { .. },
                ) => {
                    return Finding::Continue(target);
                }
                _ => {}
            }
        }
        // The servers of own zones may name own devices.
        if let Route::Decided(asked) = route {
            // Private addresses stay out also during a pause, and for allowed names: this is no filter
            // but protects the devices in this network.
            let networks = !self.paused && asked.cause == Cause::Default;
            if let Some(objection) = self.active.guard.object(name, message, networks) {
                return Finding::Address(objection);
            }
        }
        Finding::Fine
    }
}
