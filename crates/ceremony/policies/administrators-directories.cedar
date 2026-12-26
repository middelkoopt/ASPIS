// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may use the founding node's root directory and all
// that is below it: be told that a directory is there, look names up, list them
// and change them, and ask what a directory is. They may not mount what another
// manager serves.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.directory/1/@lookup", aspis::Action::"aspis.directory/1/@list", aspis::Action::"aspis.directory/1/@change", aspis::Action::"aspis.collection/1/@read", aspis::Action::"aspis.base/1/@describe"],
  resource in aspis::directory::"{{root}}"
);
