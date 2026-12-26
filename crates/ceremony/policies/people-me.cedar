// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// Every person of the realm may ask who they are, and what is known of their
// own logins. The provider answers about the one who asks, and nobody else.
permit (
  principal,
  action in [aspis::Action::"aspis.people/1/@me"],
  resource is aspis::people
)
when { principal.kind == "person" };
