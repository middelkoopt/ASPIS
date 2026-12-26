// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may find, read and change the root directory and
// all that is below it. They may mount nothing there: a mount hands a whole
// name over to another server, so it needs a policy of its own.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.directory/1/@lookup", aspis::Action::"aspis.directory/1/@list", aspis::Action::"aspis.directory/1/@change", aspis::Action::"aspis.collection/1/@read", aspis::Action::"aspis.base/1/@describe"],
  resource in aspis::directory::"{{root_directory}}"
);
