// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service whose directories are gone with the process, which is what a
//! production build is (ADR 0078, rule 11).

use aspis_call::MAX_INLINE;
use aspis_driver::server::offer_lifecycle;
use aspis_driver::{Process, limit};
use aspis_names::server::{Directories, LIMITS, Names, Roles, SERVED};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_session::{Kernel as _, Parts, Stop};
use idl_rt::cap::CapArg;

use crate::{ENDPOINT, TREE};

/// Serves until something stops the server.
pub fn serve(p: &mut Process<'_, '_>) -> Stop {
    let Some(tree) = TREE.take() else {
        panic!("the tree was taken before");
    };
    tree.start(p.caller.kernel.now());
    let eventcounts = core::array::from_fn(|_| p.make(Object::Eventcount));
    let (kernel, space) = (p.caller.kernel, p.caller.space);
    let mut directories = Directories::new(tree, eventcounts, kernel, space);

    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: None,
    };
    let mut names = match Names::start(parts, p.caller, Roles) {
        Ok(n) => n,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = names.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    offer_lifecycle(p, &mut names, &SERVED);
    p.ready();

    let mut buf = [0; MAX_INLINE];
    #[cfg(aspis_test_build)]
    if let Some(mut m) = crate::meter::Meter::started(p) {
        return m.serve(p, &mut names, &mut directories, &mut buf);
    }
    names.run(&mut directories, &mut buf)
}
