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

version = "0.1.0"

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
]

description = "Multi-language static application security testing (SAST) scanner for MoonBit, C/C++, JavaScript/TypeScript, Python, Java, Go, Rust, PHP and more: 84 built-in data-driven rules with CWE/OWASP mapping, taint analysis, and console/JSON/JUnit/SARIF/HTML reporting"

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

// The grammars and the hashing primitives come from the registry. They are
// declared HERE, in the one manifest, because this module has one.
import {
  "mizchi/bit_hash@0.50.0",
  "mizchi/bit_ignore@0.50.0",
  "moonbit-community/treesitter@0.1.1",
  "moonbit-community/tree-sitter-c@0.24.2",
  "moonbit-community/tree-sitter-c-sharp@0.23.5",
  "moonbit-community/tree-sitter-cpp@0.23.4",
  "moonbit-community/tree-sitter-go@0.25.0",
  "moonbit-community/tree-sitter-java@0.23.5",
  "moonbit-community/tree-sitter-javascript@0.25.0",
  "moonbit-community/tree-sitter-json@0.24.8",
  "moonbit-community/tree-sitter-php@0.24.2",
  "moonbit-community/tree-sitter-python@0.23.6",
  "moonbit-community/tree-sitter-rust@0.24.0",
  "moonbit-community/tree-sitter-typescript@0.23.2",
}
