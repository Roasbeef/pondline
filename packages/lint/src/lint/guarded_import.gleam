//// R23: an import of a guarded module from outside the modules allowed to
//// use it.
////
//// The guards protect one property today. Exit streams carry name
//// resolution and nothing else, and everything else Pondline sends stays on
//// onion services (ADR-001, exit-stream addendum; spec section 6.1). The
//// types help, because an exit stream cannot be passed where an onion
//// stream is expected. But nothing stops a mailbox module from importing
//// `tor/exit` and opening a stream of its own. ADR-001 left that as a
//// convention, and this rule makes it a property of the tree. Which modules
//// are guarded, and why there are three, is data in `policy.import_guards`.
////
//// ## What it reads
////
//// The rule looks at the import's module path alone. An alias, an
//// unqualified list of names and an import of nothing but types are all
//// still the same import. A type-only import is refused too, because only
//// code that handles these streams needs their types.
////
//// An importer is allowed by its module path and by its package. The path
//// alone would not be enough, because Gleam lets any package define a module
//// under any path, so a file `tor/x.gleam` in another package would pass.
////
//// ## Where it applies
////
//// It reads the `src` of every package but the harness packages
//// (`policy.harness_packages`), whose `src` is test code. A test may import
//// anything, because a test has to drive these modules and no test ships.
//// The rule tells a test by its path and not by the policy, so `--tests`
//// does not change the answer. A path outside the tree's layout gets no
//// finding, as with R6.
////
//// A source that does not parse is R0, which gates, so a file cannot pass by
//// being unreadable. Foreign code cannot reach these modules by the back
//// door either, because R6 confines `@external` to `internal/ffi_*` modules.
//// A caller in one of those, or a new dialer built on an ordinary socket, is
//// left to review: a rule about imports cannot see either.

import glance
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import lint/finding
import lint/policy.{type ImportGuard}
import lint/scan.{type Raw, Raw}

/// Every guarded import in a module that its guard does not admit. `path`
/// is the source's own path, `package` the package it belongs to and `own`
/// its module path.
///
/// ## Examples
///
/// ```gleam
/// guarded_import.findings(
///   module,
///   "packages/daemon/src/daemon/store.gleam",
///   Some("daemon"),
///   "daemon/store",
/// )
/// // -> []
/// ```
pub fn findings(
  module: glance.Module,
  path: String,
  package: Option(String),
  own: String,
) -> List(Raw) {
  use name <- for_shipped_source(path, package)
  use imported <- list.flat_map(module.imports)
  let import_ = imported.definition

  // More than one guard could cover an import, and each is judged by
  // itself, so being admitted by one does not excuse another.
  policy.import_guards()
  |> list.filter(fn(guard) {
    under(import_.module, guard.module) && !admits(guard, name, own)
  })
  |> list.map(fn(guard) {
    Raw(
      rule: finding.GuardedImport,
      offset: import_.location.start,
      function: "",
      detail: "`import "
        <> import_.module
        <> "` is only for "
        <> string.join(guard.importers, " and ")
        <> ", because "
        <> guard.protects,
    )
  })
}

/// Runs `continue` with the package of a source that ships: one under a
/// package's `src/`, when that package is not a test harness.
fn for_shipped_source(
  path: String,
  package: Option(String),
  continue: fn(String) -> List(Raw),
) -> List(Raw) {
  case package {
    None -> []
    Some(name) ->
      case
        string.contains(path, "packages/" <> name <> "/src/")
        && !list.contains(policy.harness_packages(), name)
      {
        True -> continue(name)
        False -> []
      }
  }
}

/// Whether a guard admits an importer: its module path is one of the
/// guard's, and it is in the package that path's first segment names.
fn admits(guard: ImportGuard, package: String, own: String) -> Bool {
  list.any(guard.importers, fn(importer) {
    under(own, importer) && under(importer, package)
  })
}

/// Whether a module path is the prefix itself or sits beneath it as a path
/// segment, so `tor/exit` covers `tor/exit/tls` and not `tor/exits`.
fn under(module: String, prefix: String) -> Bool {
  module == prefix || string.starts_with(module, prefix <> "/")
}
