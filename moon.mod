// LunaShield — a multi-language static application security testing (SAST)
// scanner written in MoonBit.
//
// ONE MODULE, not twenty-one. The registry requires the module namespace to
// equal the authenticated username, so the old `sast/*` coordinates could
// never be published. Every package is now a package of this module,
// addressed by its path inside it (`riantr/LunaShield/libs/core-model`).
// The rules are DATA inside this module rather than a second published
// module, so what the registry serves is a SCANNER and not a rule list.
//
// WASM, not native: the registry publishes ONE artifact per version and
// `moonx` runs the WASM one — `moonx --target` accepts no other value. A
// module whose preferred target is native publishes a native artifact, and
// `moonx <module>@latest` then fails with "Prebuilt wasm asset does not
// exist". The native build is still supported and is what the local QA
// harness runs; it is just not the artifact the registry serves.
//
// The async runtime comes from the toolchain: `moonbitlang/core/async` is
// bundled with the compiler, so there is no pin here that could disagree
// with the toolchain that builds the artifact.

name = "riantr/LunaShield"

version = "0.2.2"

// The file with the real content. The registry publishes this file as the
// module's documentation page.

readme = "README.md"

// Where the source lives. `moon publish` warns
// "'repository' field is not set or empty in module manifest" without it,
// and the registry entry is the only place a reader can get from the package
// back to the code.

repository = "https://github.com/riantr/LunaShield"

license = "Apache-2.0"

keywords = [
  "sast",
  "static-analysis",
  "security",
  "scanner",
  "qa",
  "taint",
  "cwe",
  "owasp",
  "tree-sitter",
  "mooncakes",
  "markdown",
  "mermaid",
]

// The one-line summary the registry shows next to the package. It has to
// name what the package ACTUALLY does: the Markdown report with Mermaid
// diagrams is the product's headline output, and a listing that stops at
// "HTML reporting" describes a scanner that this one no longer is.

description = "Multi-language static application security testing (SAST) scanner for MoonBit, C/C++, JavaScript/TypeScript, Python, Java, Go, Rust, PHP and more: 84 built-in data-driven rules with CWE/OWASP mapping, taint analysis, console/JSON/JUnit/SARIF/HTML reporting, and a Markdown report with Mermaid diagrams"

// WASM, not native: the registry publishes ONE artifact per version and
// `moonx --target` accepts no other value. A module whose preferred target
// is native publishes a native artifact, and `moonx <module>@latest` then
// fails with "Prebuilt wasm asset does not exist". The native build is
// still supported and is what the local QA harness runs; it is just not
// the artifact the registry serves.
//
// ALL FOUR BACKENDS are declared. The library half of the module -- the
// parsers, the query engine, the taint analyser, the reporters -- is pure
// and compiles for every one of them. The CLI reaches a filesystem and
// spawns `moon fetch`, and those two live on `native` and `wasm` only, so
// the backends without them get the same analysis over sources handed to
// them directly (`--source`) and say plainly what they cannot do.

preferred_target = "wasm"

supported_targets = "+native+wasm+js+wasm-gc"

// The tree-sitter RUNTIME and the hashing primitives come from the registry.
//
// The GRAMMARS do not, and that is deliberate. The grammar packages as
// published in the registry do not compile with the pinned toolchain -- their
// `binding.mbt` calls `e.to_string()` on a `CompactError` that carries only a
// `Show` impl, and moonc 0.10 does not promote a trait method into a method
// call. That is survivable while the project only BUILDS, because
// `scripts/patch_grammars.py` rewrites the one line in the fetched copy. It
// is not survivable while the project PUBLISHES: the registry verifies a
// published package by building it from source with the dependencies AS
// PUBLISHED, and that build has no patch step. MEASURED 2026-12-01,
// `moon publish --dry-run`: 10 errors, one per grammar, and no publish.
//
// So the grammars are VENDORED under `grammars/ts/`, trimmed to the files the
// scanner uses and patched once -- the same shape as `grammars/moonbit`, which
// has always been vendored for the same reason. The published package then
// needs the runtime from the registry and nothing else, which makes the
// artifact self-contained. `scripts/vendor_grammars.py` regenerates them.
import {
  "mizchi/bit_hash@0.50.0",
  "mizchi/bit_ignore@0.50.0",
  "moonbit-community/treesitter@0.1.1",
}
