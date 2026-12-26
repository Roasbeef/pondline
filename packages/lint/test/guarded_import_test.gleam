//// R23: who may import the modules that open exit streams.
////
//// The rule is only worth having if it fails a build, so the main cases ask
//// for the count of gated findings and not for the rule's name.

import gleam/list
import gleam/option.{None, Some}
import gleam/string
import lint
import lint/finding
import lint/policy

/// A module that uses `imported`, with nothing else a rule could report.
fn importing(line: String) -> String {
  "//// A module.\n\n" <> line <> "\n\nconst x = 1\n"
}

/// How many findings of R23 fail the build for this line at this path.
fn gated(path: String, line: String) -> Int {
  let found =
    lint.check(path, importing(line), policy.default())
    |> list.filter(fn(found) { found.rule == finding.GuardedImport })
  let #(errors, _) = finding.gate(found, finding.error_by_default())

  errors
}

/// The modules that open exit streams, or that such a stream could be made
/// from.
const guarded = [
  "tor/exit", "tor/exit/tls", "tor/internal/handshake",
  "tor/internal/ffi_socket", "tor/internal/ffi_tls", "daemon/resolver/dial",
]

/// Every other module of every package is refused, in whatever way it
/// writes the import.
pub fn every_other_module_is_refused_test() {
  let paths = [
    "packages/daemon/src/daemon/mailbox_client.gleam",
    "packages/daemon/src/daemon/transport.gleam",
    "packages/daemon/src/daemon/carrier.gleam",
    "packages/daemon/src/daemon/scheduler.gleam",
    "packages/daemon/src/pondline.gleam",
    "packages/mailbox/src/mailbox/http.gleam",
    "packages/future/src/future.gleam",
    "/repo/packages/daemon/src/daemon/node.gleam",
  ]

  list.each(paths, fn(path) {
    list.each(guarded, fn(module) {
      let line = "import " <> module
      assert gated(path, line) == 1
      assert gated(path, line <> " as other") == 1
      assert gated(path, line <> ".{open}") == 1
      assert gated(path, line <> ".{type ExitHost}") == 1
      assert gated(path, line <> " as _") == 1
    })
  })
}

/// A name that only starts like one that is allowed is not allowed.
pub fn a_similar_name_is_refused_test() {
  list.each(
    [
      "packages/daemon/src/daemon/resolver_helper.gleam",
      "packages/daemon/src/daemon/other/resolver.gleam",
      "packages/daemon/src/resolver.gleam",
    ],
    fn(path) {
      assert gated(path, "import tor/exit") == 1
    },
  )
}

/// The path is judged with the package, because Gleam lets any package
/// define a module under any name.
pub fn another_package_cannot_borrow_an_allowed_name_test() {
  list.each(
    [
      "packages/mailbox/src/tor/x.gleam",
      "packages/mailbox/src/tor.gleam",
      "packages/mailbox/src/daemon/resolver.gleam",
      "packages/daemon/src/tor/x.gleam",
    ],
    fn(path) {
      assert gated(path, "import tor/exit") == 1
    },
  )
}

pub fn the_resolver_may_open_exit_streams_test() {
  list.each(
    [
      "packages/daemon/src/daemon/resolver.gleam",
      "packages/daemon/src/daemon/resolver/dial.gleam",
      "/repo/packages/daemon/src/daemon/resolver/web.gleam",
    ],
    fn(path) {
      assert gated(path, "import tor/exit") == 0
      assert gated(path, "import tor/exit/tls") == 0
      assert gated(path, "import daemon/resolver/dial") == 0

      // The parts a stream is made of are for `tor` alone.
      assert gated(path, "import tor/internal/handshake") == 1
    },
  )
}

pub fn the_tor_package_may_import_its_own_modules_test() {
  list.each(
    [
      "packages/tor/src/tor.gleam",
      "packages/tor/src/tor/exit/tls.gleam",
      "packages/tor/src/tor/internal/handshake.gleam",
    ],
    fn(path) {
      assert gated(path, "import tor/exit") == 0
      assert gated(path, "import tor/internal/ffi_tls") == 0
      assert gated(path, "import daemon/resolver/dial") == 1
    },
  )
}

/// The rest of `tor`, the resolver's own API, and modules whose names only
/// start like a guarded one are open to everyone.
pub fn other_imports_are_left_alone_test() {
  let path = "packages/daemon/src/daemon/carrier.gleam"

  list.each(
    [
      "tor", "tor/stream", "tor/address", "tor/exits", "tor/exit_policy",
      "tor/internals", "daemon/resolver", "daemon/resolver/dialog",
      "other/tor/exit",
    ],
    fn(module) {
      assert gated(path, "import " <> module) == 0
    },
  )
}

/// A test may import anything, and stays exempt when `--tests` runs the
/// other rules over it. So may the simulation, whose `src` is test code.
pub fn tests_and_harnesses_are_exempt_test() {
  assert policy.harness_packages() == ["sim"]

  list.each(
    [
      "packages/daemon/test/daemon/resolver_test.gleam",
      "packages/mailbox/test/mailbox/onion_test.gleam",
      "packages/sim/src/sim/world.gleam",
    ],
    fn(path) {
      list.each(guarded, fn(module) {
        let found =
          lint.check(
            path,
            importing("import " <> module),
            policy.for_tests_like(policy.default()),
          )
        assert list.filter(found, fn(found) {
            found.rule == finding.GuardedImport
          })
          == []
        assert gated(path, "import " <> module) == 0
      })
    },
  )
}

/// A path outside the tree's layout is not judged. The whole check runs on
/// doctest snippets too.
pub fn a_path_outside_the_layout_is_left_alone_test() {
  assert lint.package_of("snippet.gleam") == None
  assert lint.package_of("packages/tor/src/tor.gleam") == Some("tor")
  assert gated("snippet.gleam", "import tor/exit") == 0
}

/// The finding is at the import, and says who may import the module and
/// why.
pub fn the_finding_says_who_and_why_test() {
  let path = "packages/daemon/src/daemon/mailbox_client.gleam"
  let assert [found] =
    lint.check(
      path,
      importing("import gleam/list\nimport tor/exit"),
      policy.default(),
    )
    |> list.filter(fn(found) { found.rule == finding.GuardedImport })

  assert found.path == path
  assert found.line == 4
  assert string.contains(found.detail, "`import tor/exit`")
  assert string.contains(found.detail, "only for tor and daemon/resolver")
  assert string.contains(found.detail, "ADR-001")
}

/// The table is the rule, so it is pinned: who may open an exit stream is a
/// decision and not a detail.
pub fn the_guards_are_pinned_test() {
  assert list.map(policy.import_guards(), fn(guard) {
      #(guard.module, guard.importers)
    })
    == [
      #("tor/exit", ["tor", "daemon/resolver"]),
      #("tor/internal", ["tor"]),
      #("daemon/resolver/dial", ["daemon/resolver"]),
    ]
  assert finding.parse("R23") == Ok(finding.GuardedImport)
  assert finding.parse("guarded-import") == Ok(finding.GuardedImport)
}
