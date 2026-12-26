// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A loss of power at every write of a run of the authorization service (C30a;
//! ADR 0077, rule 3), for the boot test's run `authz-power`.
//!
//! QEMU logged every write and every flush of that run's disk
//! (`aspis-power-loss`). [`replay`] cuts the power at each write, with all that
//! no flush covered whole, with one write of it torn, and with each of them
//! whole, torn or gone. At each cut [`look`] mounts the volume with the store's
//! own code and starts the service's own library on it ([`world`]).
//!
//! **What is judged,** at each cut:
//!
//! - The volume mounts, and the service serves the realm, or finds that there is
//!   none yet. It never finds damage.
//! - It signs the stored body, and the signature verifies.
//! - The whole tree, every record, and the audit log hold up to that body, and
//!   nothing else takes any room.
//! - The epoch is that of the last flush or the one after, and never below one
//!   that a client was told of before the cut. Its body is the one that the run
//!   told of, so no epoch has two.
//!
//! At each flush the service then also does the work that it left, and all of
//! this holds after it too.
//!
//! It isn't the same as pulling a plug: what a real disk does with writes that
//! no flush covered is modeled here, by sectors, and the key service is a
//! stand-in, which has the test node's committed key.

pub mod fill;
pub mod look;
pub mod replay;
pub mod world;
