// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may find its nodes and operate them: read all that
// a node tells, set its clock, read its log and shut it down.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.node/1/@time", aspis::Action::"aspis.node/1/@set_time", aspis::Action::"aspis.node/1/@network", aspis::Action::"aspis.node/1/@servers", aspis::Action::"aspis.node/1/@logs", aspis::Action::"aspis.node/1/@shutdown"],
  resource is aspis::node
);
