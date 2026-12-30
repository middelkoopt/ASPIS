// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the realm's tree says of people and groups. Which groups somebody is
//! in, and who the administrators are, is `aspis-policy`'s to say.

use alloc::{string::String, vec::Vec};
use core::ops::ControlFlow;

use aspis_object_id::{Class, ObjectId};
use aspis_policy::{
    Depends, No, People, Records, administrators,
    records::{Place, read},
};
use aspis_tree::{
    Hash, Path, Prefix, hash,
    key::Key,
    record::{Entry, GroupRecord, PrincipalKind, PrincipalRecord, PrincipalState, check},
};
use aspis_tree_replica::{Damaged, tree::Held};
use aspis_x509::RealmDomain;

use crate::numbers::MAX_TYPED;

/// The number of the tree of principals and groups (ADR 0084, rule 1).
const PRINCIPALS: u8 = 2;
/// The bits of a path for a principal's authority and sequence number, which
/// are the first of its ID: 16 octets and 8, after the tree's number.
const NAMED: u16 = 8 * (1 + 16 + 8);

/// What is at the path of a principal or a group.
pub(crate) enum At<'a> {
    /// A person, with the hash of their record.
    Person(PrincipalRecord<'a>, Hash),
    /// A group, likewise.
    Group(GroupRecord<'a>, Hash),
    /// It was revoked.
    Removed,
    /// Nothing.
    Absent,
    /// Something else: a node or a service, or what can't be read.
    Other,
}

/// What is at the path of a principal or a group.
pub(crate) fn at<'a>(records: &'a dyn Records, id: &ObjectId) -> Result<At<'a>, Damaged> {
    let path = Key::Principal(*id).path();
    Ok(match records.get(&path)? {
        Held::Absent => At::Absent,
        Held::Revoked { .. } => At::Removed,
        Held::Record(octets) => match check(&path, octets) {
            Ok(Entry::Principal(record)) if record.kind == PrincipalKind::PERSON => {
                At::Person(record, hash::record(octets))
            }
            Ok(Entry::Group(record)) => At::Group(record, hash::record(octets)),
            _ => At::Other,
        },
    })
}

/// The state of a person. None if there is no such person.
pub(crate) fn state(records: &dyn Records, id: &ObjectId) -> Result<Option<PrincipalState>, No> {
    Ok(match at(records, id)? {
        At::Person(record, _) => Some(record.state),
        _ => None,
    })
}

/// Whether somebody is a person who may act.
pub(crate) fn is_active(records: &dyn Records, id: &ObjectId) -> Result<bool, No> {
    Ok(state(records, id)? == Some(PrincipalState::ACTIVE))
}

/// A person's name. None if they have none, or aren't there.
pub(crate) fn name(records: &dyn Records, id: &ObjectId) -> Result<Option<String>, No> {
    Ok(match at(records, id)? {
        At::Person(record, _) => record.name.as_deref().map(String::from),
        _ => None,
    })
}

/// Hands out every principal and every group, in the order of their IDs, from
/// after one on.
pub(crate) fn walk<'a>(
    records: &'a dyn Records,
    after: Option<&ObjectId>,
    each: &mut dyn FnMut(ObjectId, Entry<'a>) -> ControlFlow<()>,
) -> Result<(), Damaged> {
    let all = Path::new(PRINCIPALS, [0; 32])
        .and_then(|path| Prefix::new(&path, 8))
        .ok_or(Damaged)?;
    let after = after.map(|id| Key::Principal(*id).path());
    records.walk(all, after, &mut |place| {
        let Place::Record { path, octets } = place else {
            return ControlFlow::Continue(());
        };
        match (Key::parse(&path), check(&path, octets)) {
            (Some(Key::Principal(id)), Ok(entry)) => each(id, entry),
            _ => ControlFlow::Continue(()),
        }
    })
}

/// The person with this name, and their state. **It takes the same steps
/// whether somebody has the name or not:** it looks at everybody, and compares
/// each name whole. Two people with one name, which the provider never makes,
/// count as nobody.
pub(crate) fn person_named(
    records: &dyn Records,
    typed: &[u8],
) -> Result<Option<(ObjectId, PrincipalState)>, Damaged> {
    let mut found = None;
    let mut count = 0_u32;
    walk(records, None, &mut |id, entry| {
        if let Entry::Principal(record) = entry
            && record.kind == PrincipalKind::PERSON
        {
            let name = record.name.as_deref().unwrap_or_default();
            if is_same(typed, name.as_bytes()) {
                found = Some((id, record.state));
                count += 1;
            }
        }
        ControlFlow::Continue(())
    })?;
    Ok(found.filter(|_| count == 1))
}

/// Whether any person has this name, suspended or not.
pub(crate) fn has_person(records: &dyn Records, name: &str) -> Result<bool, Damaged> {
    has(records, |entry| {
        matches!(entry, Entry::Principal(record)
            if record.kind == PrincipalKind::PERSON && record.name.as_deref() == Some(name))
    })
}

/// Whether any group has this name.
pub(crate) fn has_group(records: &dyn Records, name: &str) -> Result<bool, Damaged> {
    has(
        records,
        |entry| matches!(entry, Entry::Group(record) if *record.name == *name),
    )
}

/// Whether there is a principal or a group like this.
fn has(records: &dyn Records, is_it: impl Fn(&Entry<'_>) -> bool) -> Result<bool, Damaged> {
    let mut found = false;
    walk(records, None, &mut |_, entry| {
        found = is_it(&entry);
        if found {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    Ok(found)
}

/// Whether the two are one name. It takes as long for every name.
fn is_same(typed: &[u8], name: &[u8]) -> bool {
    let differ = (0..MAX_TYPED).fold(0, |differ, n| {
        let octet = |of: &[u8]| of.get(n).copied().unwrap_or(0);
        core::hint::black_box(differ | octet(typed) ^ octet(name))
    });
    // An empty name is a missing one.
    (differ == 0) & (typed.len() == name.len()) & !name.is_empty()
}

/// Whether somebody is an administrator who may act: a person, active, and in
/// the group at any of the levels that count.
pub(crate) fn is_administrator(records: &dyn Records, id: &ObjectId) -> Result<bool, No> {
    if !is_active(records, id)? {
        return Ok(false);
    }
    let answer = administrators::group(records).and_then(|group| {
        let mut people = People::new(records);
        Ok(people.about(id)?.all.contains(&group))
    });
    match answer {
        Err(No::Denied(_) | No::Limit) => Ok(false),
        answer => answer,
    }
}

/// Whether this is the administrators' group, or in it at any level, whatever
/// its state is. **If nobody can say, it is:** a realm without that group,
/// one above it that is gone, or more levels than count.
pub(crate) fn is_of_administrators(records: &dyn Records, id: &ObjectId) -> Result<bool, No> {
    let group = match administrators::group(records) {
        Ok(group) if group != *id => group,
        Err(No::Damaged) => return Err(No::Damaged),
        _ => return Ok(true),
    };
    let mut people = People::new(records);
    let above = if id.class() == Class::GROUP {
        people.group(id)
    } else {
        people.about(id).map(|principal| &principal.all)
    };
    match above {
        Ok(above) => Ok(above.contains(&group)),
        Err(No::Damaged) => Err(No::Damaged),
        Err(_) => Ok(true),
    }
}

/// Every person who is in the administrators' group at any level, whatever
/// their state is. Somebody of whom that can't be said isn't among them.
pub(crate) fn people_of_administrators(records: &dyn Records) -> Result<Vec<ObjectId>, No> {
    let group = match administrators::group(records) {
        Ok(group) => group,
        Err(No::Damaged) => return Err(No::Damaged),
        Err(_) => return Ok(Vec::new()),
    };
    let mut found = Vec::new();
    let mut damaged = false;
    let mut people = People::new(records);
    walk(records, None, &mut |id, entry| {
        if let Entry::Principal(record) = entry
            && record.kind == PrincipalKind::PERSON
        {
            // As in `too_deep`.
            people.depends = Depends::new();
            match people.about(&id) {
                Ok(principal) if principal.all.contains(&group) => found.push(id),
                Err(No::Damaged) => damaged = true,
                _ => {}
            }
        }
        ControlFlow::Continue(())
    })?;
    if damaged {
        return Err(No::Damaged);
    }
    Ok(found)
}

/// Every principal and every group that has more groups above it than count,
/// or groups that can't be read.
pub(crate) fn too_deep(records: &dyn Records) -> Result<Vec<ObjectId>, No> {
    let mut found = Vec::new();
    let mut damaged = false;
    let mut people = People::new(records);
    walk(records, None, &mut |id, entry| {
        // Each one's paths are counted for themselves, and each group is read
        // once for all.
        people.depends = Depends::new();
        let above = match entry {
            Entry::Group(_) => people.group(&id).map(|_| ()),
            _ => people.about(&id).map(|_| ()),
        };
        match above {
            Ok(()) => {}
            Err(No::Damaged) => damaged = true,
            Err(_) => found.push(id),
        }
        ControlFlow::Continue(())
    })?;
    if damaged {
        return Err(No::Damaged);
    }
    Ok(found)
}

/// Whether any principal or group is directly in this one.
pub(crate) fn has_members(records: &dyn Records, group: &ObjectId) -> Result<bool, Damaged> {
    let group = group.octets();
    has(records, |entry| {
        let groups = match entry {
            Entry::Principal(record) => &record.groups,
            Entry::Group(record) => &record.groups,
            _ => return false,
        };
        groups.iter().any(|id| id == group)
    })
}

/// **Whether an administrator who may act can also log in,** by what `can`
/// says of each.
pub(crate) fn somebody_can(
    records: &dyn Records,
    can: &dyn Fn(&ObjectId) -> bool,
) -> Result<bool, No> {
    let active = administrators::active(records, usize::MAX)?;
    Ok(active.iter().any(can))
}

/// The realm, and its domain name.
pub(crate) fn realm(records: &dyn Records) -> Result<(ObjectId, RealmDomain), Damaged> {
    use aspis_policy::records::At;
    let At::Entry(Entry::Realm(record)) = read(records, &Key::Realm)? else {
        return Err(Damaged);
    };
    let domain = RealmDomain::parse(&record.domain).map_err(|_| Damaged)?;
    Ok((ObjectId::from_octets(record.realm), domain))
}

/// The service whose sequence number is `place` higher than the realm's, under
/// the same authority, if it is there and may act. Its random part is in no
/// other place than the tree. **The storage server gives no number twice,** so
/// there is one at the most, and two are none.
pub(crate) fn service_at(
    records: &dyn Records,
    realm: &ObjectId,
    place: u64,
) -> Result<Option<ObjectId>, Damaged> {
    let Some(sequence) = realm.sequence().checked_add(place) else {
        return Ok(None);
    };
    let mut first = [0; 32];
    let parts = realm.authority().octets().into_iter();
    let parts = parts.chain(sequence.to_be_bytes());
    for (to, octet) in first.iter_mut().zip(parts) {
        *to = octet;
    }
    let under = Path::new(PRINCIPALS, first)
        .and_then(|path| Prefix::new(&path, NAMED))
        .ok_or(Damaged)?;
    let (mut found, mut count) = (None, 0_u32);
    records.walk(under, None, &mut |at| {
        if let Place::Record { path, octets } = at
            && let Some(Key::Principal(id)) = Key::parse(&path)
        {
            count += 1;
            found = match check(&path, octets) {
                Ok(Entry::Principal(record))
                    if record.kind == PrincipalKind::SERVICE
                        && record.state == PrincipalState::ACTIVE =>
                {
                    Some(id)
                }
                _ => None,
            };
        }
        ControlFlow::Continue(())
    })?;
    Ok(found.filter(|_| count == 1))
}
