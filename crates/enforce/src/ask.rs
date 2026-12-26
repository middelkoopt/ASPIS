// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One question: may this person do all of these things to this object? It
//! goes to the policy decision point in batches, one call at a time.

use alloc::{collections::BTreeSet, format, string::String, vec::Vec};
use core::num::NonZeroU64;

use aspis_authzen::{
    Channel, Context, Decision, MAX_EVALUATIONS, Principal, Refused, Resource, Semantic, Token,
    TreeKey, WriteError, decisions, evaluations_naming,
};
use aspis_call::session::MethodSet;
use aspis_object_id::ObjectId;
use aspis_token::AccessToken;
use idl_rt::meta::InterfaceMeta;

use crate::{
    limits::AGAIN,
    paths::principal,
    pdp::{Away, Pdp},
};

/// The question whether somebody may know that an object is there (ADR 0072,
/// rule 3). It comes before all others.
const DISCOVER: &str = "aspis.catalog/1/discover";

/// For whom a question is asked.
#[derive(Clone, Copy)]
pub(crate) struct Who<'a> {
    pub subject: ObjectId,
    pub token: Option<&'a AccessToken>,
    /// The realm that issued it, as a URL.
    pub issuer: &'a str,
}

/// What yes rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Yes {
    pub paths: BTreeSet<TreeKey>,
    /// Those of the principals that an attribute of the object named.
    pub named: BTreeSet<TreeKey>,
    /// The oldest tree that a part of the answer came from.
    pub epoch: u64,
    /// The first of the dates at which the answer ends by itself.
    pub expires: Option<u64>,
}

/// Why no.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum No {
    /// The object isn't to be known.
    Hidden,
    /// Something of the rest isn't allowed. With so many seconds, if a fresh
    /// login would do: the most since the last one.
    Denied(Option<u64>),
    /// The question can't be written, or its answer can't be read.
    Unclear,
}

/// A question that is on its way.
#[derive(Debug)]
pub(crate) struct Question {
    /// Every action, `discover` first.
    actions: Vec<String>,
    /// How many of them were answered.
    done: usize,
    /// How many go into one call.
    batch: usize,
    /// The first no, as the actions are ordered. The rest is asked all the
    /// same, so that the time tells nobody which one it was.
    no: Option<No>,
    yes: Yes,
}

impl Question {
    pub fn new(meta: &InterfaceMeta, granted: &MethodSet) -> Self {
        let methods = meta.methods.iter().enumerate();
        let granted = methods.filter(|(i, _)| granted.contains(*i));
        let action = |(_, m): (usize, &idl_rt::meta::MethodMeta)| {
            format!("{}/{}/{}", meta.name, meta.major, m.name)
        };
        let mut actions = alloc::vec![String::from(DISCOVER)];
        actions.extend(granted.map(action));
        Self {
            actions,
            done: 0,
            batch: MAX_EVALUATIONS,
            no: None,
            yes: Yes {
                paths: BTreeSet::new(),
                named: BTreeSet::new(),
                epoch: u64::MAX,
                expires: None,
            },
        }
    }

    /// Asks the next batch, in one call. A yes from a tree older than `tree`
    /// doesn't count (`Asked::at_least`). Gives the answer when the last batch
    /// was asked.
    ///
    /// `room` is for the text, which is gone afterwards.
    pub fn ask(
        &mut self,
        pdp: &mut dyn Pdp,
        room: &mut [u8],
        who: &Who<'_>,
        resource: &dyn Resource,
        tree: NonZeroU64,
    ) -> Result<Option<Result<Yes, No>>, Away> {
        let result = self.batch(pdp, room, who, resource, tree);
        room.fill(0);
        match result {
            Ok(()) => {}
            // As many as fit, down to one.
            Err(Away::Limit) if self.batch > 1 => self.batch /= 2,
            Err(Away::Limit | Away::Refused) => return Ok(Some(Err(No::Unclear))),
            Err(away) => return Err(away),
        }
        if self.done < self.actions.len() {
            return Ok(None);
        }
        Ok(Some(match self.no {
            Some(no) => Err(no),
            None => Ok(self.yes.clone()),
        }))
    }

    fn batch(
        &mut self,
        pdp: &mut dyn Pdp,
        room: &mut [u8],
        who: &Who<'_>,
        resource: &dyn Resource,
        tree: NonZeroU64,
    ) -> Result<(), Away> {
        let rest = self.actions.get(self.done..).unwrap_or_default();
        let part = rest.get(..self.batch.min(rest.len())).unwrap_or_default();
        let questions: Vec<(&str, &dyn Resource)> =
            part.iter().map(|a| (a.as_str(), resource)).collect();
        let scopes = who.token.map_or("", |t| t.scopes().as_str());
        let scopes: Vec<_> = scopes.split(' ').filter(|s| !s.is_empty()).collect();
        let context = Context {
            token: who.token.map(|t| Token {
                iss: who.issuer,
                scopes: &scopes,
                exp: t.end(),
                acr: Some(t.login().text()),
                auth_time: Some(t.authenticated()),
            }),
            // A session that another node uses isn't opened here yet.
            channel: Channel::Local,
            min_epoch: Some(tree),
        };
        let named = &mut self.yes.named;
        let text = evaluations_naming(
            room,
            Principal(who.subject),
            &context,
            Semantic::DenyOnFirstDeny,
            &questions,
            &mut |id| {
                named.insert(principal(&id));
            },
        )
        .map_err(|e| match e {
            WriteError::Limit | WriteError::Full => Away::Limit,
            _ => Away::Refused,
        })?;
        let answer = pdp.evaluations(text)?;
        let asked = context.asked().at_least(tree);
        let answers = decisions(answer, &asked, questions.len(), Semantic::DenyOnFirstDeny)
            .map_err(|e| match e {
                // It has another tree than it said a moment ago.
                Refused::Epoch => Away::Overloaded(AGAIN),
                _ => Away::Refused,
            })?;
        for (i, answer) in answers.enumerate() {
            match answer {
                Decision::Permit(permit) => {
                    self.yes.paths.extend(permit.policies);
                    self.yes.paths.extend(permit.depends);
                    self.yes.epoch = self.yes.epoch.min(permit.epoch.get());
                    self.yes.expires = match (self.yes.expires, permit.expires) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                }
                Decision::Deny(denial) => {
                    let first = self.done == 0 && i == 0;
                    let no = if first {
                        No::Hidden
                    } else {
                        No::Denied(denial.step_up.and_then(|s| s.max_age))
                    };
                    self.no.get_or_insert(no);
                }
            }
        }
        self.done += questions.len();
        Ok(())
    }
}
