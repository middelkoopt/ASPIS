<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Founding a realm

*2026-12-26, updated 2026-12-31. For the person who founds a realm: how to do it, what to write down, where to keep it, and what is lost without it. It follows [0094](../decisions/0094-the-realm-ceremony-on-one-node.md).*

**What you get is a trial realm.** It can never become a real one, because its certificates have a number that is kept for examples. The disk of such a test build isn't well protected against guessing either. Don't keep anything in it that you can't lose. Nobody outside ASPIS has reviewed how its secrets are protected.

**Nobody can log in to a realm that was founded this way yet.** The programs for that are built, and run in test images alone. The realm is there, its node serves it, and the first administrator's code stays good until it is used. To try a login, take [the trial realm](../guide/using-aspis.md#try-it-first), which one command founds and starts.

## Before you begin

You need:

- a Mac with this repository, and what the [README](../../README.md#status) lists under "Building";
- some time with nobody looking over your shoulder. In the one run with real keys that was measured, the founding took just under five minutes after the last answer. How long the keys take varies, and building ASPIS comes before it;
- **paper and a pen;**
- two safe places that aren't the Mac: one for the paper with the recovery key, and one for a USB drive.

Think of these beforehand:

- **The realm's name.** It has the form of a domain name, such as `realm.example`. It is in every certificate. **It can never be changed.** A new name means a new realm.
- **The first administrator's name,** which that person will type to log in, such as `alice`. It has 1 to 63 lowercase letters, digits and hyphens. This is one person, not a role that several share.
- **A passphrase for the node's disk.** It has 15 to 128 characters, at least five of them different. Five or more random words are good. Don't use one that you use elsewhere.

## How to do it

In the Mac's Terminal, in the repository's folder:

```text
cargo xtask found --test-build
```

Use a plain Terminal window, not a session of `screen` or `tmux`. Such a session goes on when its window is closed, and can keep what was shown for whoever opens it again. The command first tries out whether the terminal can take back what it showed, and refuses if it can't.

To give the disk another name or place, add `--disk path/to/name.img`. A file that is there already is never touched: the command refuses.

1. **It asks for the names, whether the Mac's clock is right, and the passphrase.** You type the realm's name and the passphrase twice. The passphrase isn't shown.
2. **It says which files it will make.** Type `found` to go on. Anything else stops it, and nothing was written.
3. **A new node starts and makes the realm.** The window shows its steps. You have nothing to do.
4. **It shows two secrets, once.** Write both down on the paper:
   - **the recovery key:** 64 digits from 0 to 9 and a to f, in 8 groups;
   - **the first code:** 32 of the same, in 8 groups of 4, with hyphens.
5. **It asks for both, one after the other.** Type them from your paper, not from the window. They aren't shown while you type. Spaces, hyphens and capitals don't matter. After five wrong tries for one of them there is no realm. This is the only check of what you wrote: nobody can tell you either of them again.
6. **It says that the realm exists,** where its files are, and how to start the node.

Close the Terminal window afterwards, because a terminal may keep what it showed.

**You can stop at any time before you have typed both secrets back,** with Control-C or by closing the window. Then there is no realm, and both files are deleted. After that the command finishes by itself in a moment, also if the window is closed.

If the Mac itself stops in the middle, there is no realm either, and files that end in `.founding` are left. Start again: the next founding with the same file name deletes them. If the Mac stops at the very last step, the realm is there and only the name of its disk is missing. The command then says so, and how to give it the name.

## What you have now, and where it belongs

| What | Where it is | Where to keep it |
|---|---|---|
| The node's disk | `build/realm.img`, unless you chose another name | **Leave it there. Don't rename or move it.** The node takes a disk with another name for another machine, and locks its keys |
| The root key's disk | `build/realm.img-root-key`, beside it | Copy it to a USB drive, check the copy, and delete the one on the Mac. Keep the drive in the first safe place |
| The recovery key | On your paper | In the second safe place, **never together with the root key's disk** |
| The first code | On your paper | On a paper of its own. Give it to the first administrator. Whoever types it first becomes that person |
| The passphrase of the node's disk | In your head | On paper too, away from the Mac |

**Why two places:** the root key's disk and the recovery key open nothing alone. Together they are the realm. Whoever has both can make certificates that every node of the realm trusts, for as long as the realm exists. When copies of crashed servers' memory are made, they will open those too, and with them maybe the node's disk ([0098](../decisions/0098-encrypted-copies-of-crashed-servers.md), rule 12). The key service, which holds the node's own keys, is never copied.

## Starting the node

```text
cargo xtask run --test-build --ask-passphrase --args test.boot --disk build/realm.img
```

It asks for the passphrase of the disk at each start. **Keep this node running** when the realm has more nodes one day: while it is off, nobody can be given access, and after 10 minutes, unless the realm chose another time, the others let nobody in, and end all access that is open and their connections to each other ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rules 7 and 9). This start can't found a realm: the program that does that isn't on the disk any more.

## What is lost without it

| Lost | What that means |
|---|---|
| The passphrase of the node's disk | **Everything on that disk, and with it the realm,** as long as no other node has a copy of its rules. See [A forgotten passphrase](a-forgotten-passphrase.md) |
| The recovery key, or the root key's disk | The realm goes on for now. But it can never get new certificate authorities, a new key for its rules or a new list of revoked certificates. That list ends after 366 days. The emergency way in that is planned won't work either. **Found a new realm soon,** while the old one still works |
| The recovery key **and** the root key's disk, to somebody else | That person can pose as the realm. Found a new one, and stop using the old one |
| The first code, before it was used | Nobody can log in to this realm. An emergency way in with the root key's disk and the recovery key is planned before the first production release, and not built. Found a new realm |
| The node's disk | The realm. A copy of the disk doesn't help today, see below. A saved copy of the realm's access rules is planned before the first production release, and isn't built ([0094](../decisions/0094-the-realm-ceremony-on-one-node.md), rule 10) |

Nobody can make any of these again for you. The authors of ASPIS can't either.

## What doesn't work yet

- **Logging in.** See above.
- **A copy of the node's disk as a backup.** A node that starts from a copy, or from a disk that was renamed or moved, notices it and locks the realm's keys. The way to unlock them isn't built.
- **A new list of revoked certificates.** The realm's first one ends 366 days after the founding. The node can't make the next one yet. The certificate of the key that signs the realm's rules, and those of its two certificate authorities, end after 3 years, and can't be renewed yet either. All of this is due before the first production release.
- **A new certificate for the node.** Its first one ends after 7 days, and nothing renews it yet. A realm with one node doesn't use it for anything.
- **A second node.** No node can join the realm yet.
- **A realm that isn't for trials.** Without `--test-build` the command says so and changes nothing.

## Founding again

A node has one realm for good. If a node with a realm is asked to found one, it refuses, and changes nothing. For a new realm, choose another file name, or delete both files of the old one first. **Deleting them can't be undone.** Keep the old papers apart from the new ones, or destroy them: a recovery key opens only the root key's disk that was made with it.

## If something goes wrong

- **The command says what went wrong,** and that there is no realm. It has then deleted both disks. Nothing has to be cleaned up.
- **If it says that another founding runs,** wait until that one is over. Only one runs at a time.
- **The node's own log** of the last founding is `build/found/founding.log`. Neither secret is in it, and neither is the passphrase. It has the realm's fingerprint, with which a second node will one day check that it joins the right realm.
- **If it says that a realm is there already,** there is a file with the name that you chose, or with that name and `-root-key` behind it. The command never writes over one. **Don't delete the second one lightly:** it may be the only copy of the root key of a realm whose disk is elsewhere. Move it, or choose another name.
