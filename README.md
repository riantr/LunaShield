# LunaShield

[![mooncakes](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fmooncakes.io%2Fapi%2Fv0%2Fmodules%2Friantr%2FLunaShield&query=%24.version&label=mooncakes&prefix=v)](https://mooncakes.io/docs/riantr/LunaShield)
[![release](https://img.shields.io/github/v/release/riantr/LunaShield)](https://github.com/riantr/LunaShield/releases)
[![license](https://img.shields.io/github/license/riantr/LunaShield)](LICENSE)

Multi-language static application security testing (SAST) for MoonBit modules
published on [mooncakes.io](https://mooncakes.io/), written in MoonBit. The
headline output is one Markdown report with embedded Mermaid diagrams — a file
you can read in a pull request, not a server and not a dashboard.

It is for the CI step that has to say something about a tree it did not write:
a published module, a pull request, a vendored dependency. Point it at a
coordinate and it fetches the sources, parses them, matches the rule pack
against the parse trees and writes one report — no dependency to install in
the target project, nothing to change there.

This is a **scanner**, not a list of rules: the tree-sitter parsers, the query
engine, the taint engine and the reporters all ship inside the artifact, and
the 88 rules travel with it as **data**.

**Requirements**: MoonBit 0.10.21 or newer. CI verifies exactly
`0.10.21+06da1ed44` (the `moonbit-version` file in the repository root), and
the published artifact is the `wasm` one — the registry serves **one** artifact
per version and `moonx` runs that one.

```mermaid
flowchart LR
  T["target<br/>coordinate / directory / inline source"] --> D["file discovery<br/>language routing"]
  D --> P["tree-sitter parse<br/>13 languages"]
  P --> Q["query match<br/>88 rules"]
  P --> C["C IR / CFG<br/>MCIL"]
  Q --> T2["taint analysis<br/>taint.json"]
  C --> T2
  T2 --> S["scoring and suppression<br/>sast-ignore"]
  S --> A["aggregation and dedup<br/>fingerprint"]
  A --> R["report<br/>console / json / junit / sarif / html / markdown"]
```

**In one line**: one target in, one CI-ready report out, and an exit code
that says whether the build should be blocked.

---

## Features

* A scanner, not a rule list

  The published artifact is the **module itself**: the parsers, the query
  engine, the taint engine, the reporters, and the embedded rule pack. The
  registry serves one artifact per version and `moonx` runs exactly that one.
  The rules are data and they travel with the artifact, so "install it and
  scan" never asks the user to download anything else.

  The rule pack is a **generated artifact**: `scripts/gen_rulepack.py` holds
  the 88 rule definitions and generates `rules.json`, `manifest.json` and all
  88 fixture directories. The SHA-256 digests in `manifest.json` are computed
  over the **exact bytes**, so the rules inside the published artifact and the
  rules in this repository can be checked against each other.

* 13 languages, 88 rules

  | Language | Rules | Language | Rules |
  |---|---:|---|---:|
  | C | 10 | Python | 12 |
  | C++ | 10 | Java | 10 |
  | JavaScript | 10 | JSON | 10 |
  | TypeScript | 5 | MoonBit | 12 |
  | TSX | 5 | C# | 1 |
  | Go | 1 | Rust | 1 |
  | PHP | 1 | — | — |

  The severity mix of the pack, measured: **high 63 / medium 21 / low 3 / info 1**.
  Every rule carries a CWE number and an OWASP mapping, and both are printed
  in the report.

* Four backends, all of them usable

  The module declares `supported_targets = "+native+wasm+js+wasm-gc"`, and all
  four were **measured** to `moon check` with 0 errors and `moon test` fully
  green:

  | Backend | `moon check` | `moon test` | What it can do |
  |---|---|---|---|
  | `native` | 329 warnings / **0 errors** | **479 / 479** | everything: directory scans, `moon fetch`, report files |
  | `wasm` | 329 warnings / **0 errors** | **479 / 479** | everything, and this is the artifact the registry serves |
  | `js` | 11 warnings / **0 errors** | **392 / 392** | inline sources only (`--source`) |
  | `wasm-gc` | 10 warnings / **0 errors** | **391 / 391** | inline sources only (`--source`) |

  The difference comes from **upstream**: `moonbitlang/core/async/fs` and
  `.../process` exist on `native` and `wasm` only (the toolchain declares
  every file of those packages as `["native", "wasm"]`). So the scanner is
  split in two — a pure analysis core that compiles for every backend, and the
  filesystem and process layer that compiles only for the two that have them:

  ```mermaid
  flowchart TB
    subgraph PURE["pure analysis core · every backend"]
      SC["scan.mbt<br/>parse / query / taint / aggregate"]
      CO["coord.mbt<br/>coordinate or path"]
      EM["embedded rule pack<br/>rules_json / taint_json"]
    end
    subgraph FS["native + wasm only"]
      TR["tree.mbt<br/>discover / read / cache"]
      LB["langc_bridge.mbt<br/>C IR pass (MCIL)"]
      CM["src/command/backend.mbt<br/>read and write files / moon fetch"]
    end
    SC --> TR
    SC --> LB
    SC --> CM
    CO --> CM
    EM --> SC
  ```

  `wasm-gc` has one more **upstream** limit: `moonbitlang/core/async` provides
  `run_async_main` on `native`, `js` and `wasm`, and **not** on `wasm-gc`. So
  `wasm-gc` gets the synchronous entry point `run_sync.mbt` — it still scans
  the sources it is given and prints the report, it just cannot await
  asynchronous I/O.

* Deterministic output

  The same input twice produces **byte-identical** output. Measured: **nine**
  scans of the `tests/fixtures` tree — six **native**, two **wasm**, and the
  **published 0.4.10 artifact** the registry serves — give the same SHA-256 for
  `findings.json`:
  `7B2993CDA144964E35978C96DF52873DFCD26055DE911626A7FF4C64FD46CD74`. Nine
  builds, one digest.

  **That digest moves with the release, and with TWO things, not one: the
  analyzer version the report carries, and the tree, because the rule pack's
  own fixtures live in it.** MEASURED over this same tree: the **0.4.9**
  artifact the registry served until this release hashed to
  `108CD0843F9F9DD1B9C9D080899BED0B61D9E7DC762069A550EE861D92A11F28`, and
  this tree's 0.4.10 builds — and the **published 0.4.10 artifact** — hash to
  the `7B2993CD…` above. The **same 86** findings, and the digest over the
  finding rows is the **same**
  `1468056359BA876E5231A90E04BA9E7A861C7696CC90EA964DC76A4B0D319E33` in both —
  the version string is the only difference between the two reports.

  **The fixture SET moved again in 0.4.12, so every digest above is the fixture
  set of its own release.** Two rules were added, and the same tree is now
  **259** files and **88** findings where it was 253 and 86 — a digest is a
  fact about a tree, and this one changed. Measured with **this** build over
  the same tree: `findings.json` is **29,329 B** and hashes to
  `9ADB6C2685BA8D4B2F0D17326F2E9F60F3BAF707B5B2C02926CA747D1C645546`, over the
  same 88 findings whose row digest — `rule_id|path|line|column|fingerprint`,
  joined with `\n` — is
  `5E8A38B241E558EA21B740A1CADF0D4682FEDDCA10E9A31A211491F34D01A4EC`. The row
  digest is the one that **does not** carry the version: the 0.4.12 build and
  this one write it identically, and their `findings.json` files differ in
  **exactly one byte**, the version string.

  **And the rule pack's CONTENT did not move with this release**:
  `rules_sha256` is
  `6dd3d723d1f12801e985fbbf3b35cb5daa93d4de5f50e8ed858aa38ba514ae3e` and
  `taint_sha256` is
  `b4b7a5624422e63734718144c9c3cbcc2ba824e754f701205141226cfb64df6f`, the same
  two digests 0.4.12 published. Only the version in `manifest.json` moved,
  beside the digests that prove the content did not.

  **A QA round against `riantr/moonbit_causalnex` changed the pack's content
  after 0.4.14**: `MB002` now carries `"snippet_capture": "call"`, so its
  snippet — and therefore its fingerprint — is the call text, not the constant
  `@fs`. `rules_sha256` is now
  `126fbe0a5693ecf960cd0773d63cc69e701267a368e25a6a131be1a0cb64290d` (`taint_sha256`
  is unchanged). Over the same `tests/fixtures` tree the same **88** findings
  now have the row digest
  `879C7FB3EF52EEE0A62677640DE7AEA4745237BDE0916F0BDB1867372B5EF3DE` and a
  `findings.json` of **29,371 B** (with the version string still `0.4.14`,
  SHA-256 `E883782936C7264368C7B277D473C56B412627CC31F9028653AC063213E2FF5C`).
  The count did not move; the `MB002` fingerprints did.

  The published 0.4.8 artifact agrees with neither, because the pack changed
  between them: MEASURED over this same tree, `riantr/LunaShield@0.4.8`, run
  through `moonx`, hashes to
  `720D61B25243B65C494D12FA339DAE1557F70B7066436FBEB9931E3EAEE4568B` and
  reports **85** findings against this tree's **86**. The difference is
  exactly `MB002`: the 0.4.8 pack names one API of the read family, this one
  names five, and the two word the finding differently. A local build of the
  `v0.4.8` tag hashes to the **same** `720D61B2…`, so the file the registry
  served for 0.4.8 and the tag agree.

  **And the read family shows up on a real tree, not only on a fixture.**
  MEASURED over the published module (`riantr/LunaShield@0.4.8`, 467 files
  scanned, 115 skipped): the published 0.4.8 artifact reports **131** findings
  and this tree's build reports **138**. Comparing them finding by finding —
  same `(path, line, column, rule)`, not the same text — the **7** added are
  all `MB002`, the **0** removed, and **130** of the **131** shared carry the
  same message; the one that differs is the `MB002` message, worded
  `an fs read with an untrusted path` against the 0.4.8 pack's
  `fs.read_file with untrusted path`. The seven are this project's **own**
  reads, at that module's own line numbers:
  `apps/rules-validate/main.mbt:61`, `libs/cache/cache.mbt:209`,
  `libs/orchestrator/tree.mbt:51`, `libs/source-file/discover.mbt:196`,
  `libs/source-file/read.mbt:42`, `src/command/backend.mbt:17` and
  `tests/integration/pipeline.mbt:29`. **They are the blind spot the 12-08
  corpus round measured on this tree** — the `@fs` read family was invisible to
  `MB002` in the scanner's own source — and 0.4.9 is not blind to it. Back
  then there was **one** finding per file because the rule's snippet was the
  constant `@fs`, so two reads in one file shared a fingerprint and the dedupe
  kept one. That was written down in [the QA ledger](docs/qa/LUNASHIELD_REPORT.md)
  and has since been repaired: `MB002` now names `"snippet_capture": "call"`,
  so its snippet (and fingerprint) is the call text — `@fs.read_file(args[1])`
  and `@fs.read_file(args[2])` are two findings — while the primary location
  stays where it was for the taint analysis.

  Measured on the trees of their time, the older releases read. The
  **published 0.4.8** artifact over the tree it was published with hashes to
  `5AFEAF992116C21E1B9429910E5605FBB85646F723CE3249063D82EF8EEBAB33`, the
  **published 0.4.7** artifact over the 0.4.7 tree hashes to
  `3FF533D1C8E158C65AE6C5F9C4D56537FBB6C5CE57D5E9E73DB12D0865C16502` — the
  same **28,103 B** as 0.4.8's and differing in exactly **one byte**, at
  offset 16, the version string ('7' against '8'), because that release moved
  neither the rules nor the tree — and the **published 0.4.6** artifact over
  that **same** 0.4.7 tree hashes to
  `D15E7C081BD836EC17E7049ACA01EA56513E28FB5FDE0FB36BFD3899D10AB6BD`, which
  differs from the 0.4.7 one in the version string and in **one** finding, the
  `MB002` on `MB002/negative.mbt`, which 0.4.7 stops reporting because it
  reads the literal-path guard. Over its **own** tree the 0.4.6 artifact
  hashes to
  `FCEA9BBD75D097ED69114B7E26A1BAAE82D40C13BCF316C62B54E7787B99708A` —
  that tree's fixture set was smaller, and the digest is a fact about a tree.
  The older digests were measured when they were current, on the trees of
  their time —
  `862441C54B86DF3A5CBC79B1A329F46D884F4E9AA7F717156EDA26BD63EE1A21` under
  0.4.5 and
  `C5DC88CFA897DF8F0F6CABDEFF7BAB16C1CAE10518D5067B7C22762825DD1140` under
  0.4.4.

  The means are: a sort key that covers every field, no timestamps, paths
  normalized relative and POSIX, shard hashes computed with FNV-1a over UTF-8
  (so they agree across platforms), and the rule pack version written into the
  cache key.

* Incremental scanning, and a repeat scan that costs almost nothing

  `--incremental` keeps the per-file results in a cache directory
  (`.lunashield-cache` by default, `--cache-dir <dir>` to move it) and reuses
  them while the file's **bytes** are unchanged: the cache key is
  `sha256(path | content_hash | rules_digest | analyzer_version)`, so a rule
  pack or an analyzer version that moves invalidates every entry, and a file
  whose content is the same is served from the cache whatever its mtime says.
  Measured here with the native binary over the 259-file fixture tree, on this
  machine — the **median of three runs** per state, because the wall time of a
  scan moves by tens of percent between runs, while the cache counters are
  exact:

  | Run | Time | Cache |
  |---|---:|---|
  | cold (empty cache) | 5,016 ms | 0 hit / 259 miss |
  | nothing changed | 364 ms | 259 hit / 0 miss |
  | one file changed | 605 ms | 258 hit / 1 miss |
  | restored | 253 ms | 259 hit / 0 miss |

  "One file changed" is a change of the file's **content**: a fixture gained a
  trailing comment line, and the run after it put back the exact original
  bytes (checked byte for byte). Touching the mtime alone moves nothing — the
  last paragraph of this bullet is about why.

  So the cost of a scan follows the **churn** and not the size of the tree.
  Over a published module (`riantr/moonbit_markdown@0.1.4`, 56 files scanned
  and 17 skipped) the same run reads 11,295 ms cold and 251 ms warm, with
  `cache: 56 hit, 0 miss`. That module is **slower** than the 259-file fixture
  tree while holding a quarter of the files, and the reason is **bytes**: the
  fixture tree is 17,841 B in total, the module is 1,980,049 B in 73 files, one
  of which is 1,305,197 B on its own.

  **The cache is a shortcut, never a second opinion.** Measured over the same
  four runs — cold, nothing changed, one file changed, restored — the
  **findings** are identical every time (the same 88 findings, the same
  fingerprints, and the same digest over them: SHA-256
  `879C7FB3EF52EEE0A62677640DE7AEA4745237BDE0916F0BDB1867372B5EF3DE` over
  the findings of the `tests/fixtures` tree, each finding reduced to
  `rule_id|path|line|column|fingerprint` and the 88 lines joined with `\n`,
  UTF-8). What moves is `bytes_scanned`, because a file whose size moved has
  a different size. The same tree twice is byte-identical; a changed tree is
  not, and it should not be.

  The cache is **opt-in**. `--fast-cache` is the shortcut inside the shortcut:
  it trusts `(size, mtime)` and does not read the file at all, which is a probe
  and not a content proof — a file rewritten to the same size inside one mtime
  tick would be served from the cache.

* A host-side predicate whitelist

  The conditions inside a rule are not executable code. The predicates are a
  **fixed set**: 8 base predicates plus 8 `*_ignore_case` variants, 16 in
  total. A rule author can choose one; they cannot write code.

  Seven rules add a **native tree-sitter predicate** to the query itself —
  `MB010`, and since 0.4.3 also `PY009` and `PY010`, since 0.4.12
  `CFG010`, `PY011` and `MB011`, and `MB012`. It is still not
  arbitrary code: it is tree-sitter's own `#match?` / `#eq?` / `#not-match?`
  over the matched text. It is there because the host-side predicates are
  **ANDed** and carry no regex, so they cannot express an **OR**. Two things
  about it are measured, not assumed: the predicate has to sit **inside the
  capture list** — `((node) @cap (#match? @cap "…"))` — because written as a
  sibling of the pattern the compiler accepts it and the runtime then
  **silently ignores** it; and a query that fails to compile disables its
  rule **silently**, which is why `rules-validate` compiles every rule
  against the real grammar and the gate fails on it.

* Six report formats over one analysis

  | Format | Artifact | What it is for |
  |---|---|---|
  | `console` | stdout | human reading, with `file:line:col` |
  | `json` | `LunaShield-0.4.18-findings.json` | machines, with fingerprints |
  | `junit` | `LunaShield-0.4.18-junit.xml` | CI test reports |
  | `sarif` | `LunaShield-0.4.18-findings.sarif` | SARIF 2.1.0, with `partialFingerprints` |
  | `html` | `LunaShield-0.4.18-findings.html` | a single-file page |
  | `markdown` | `LunaShield-0.4.18-findings.md` | **one Markdown report with Mermaid diagrams**: numbered sections, tables, diagrams |

  Every report file name carries the **tool name and the analyzer version**:
  `LunaShield-<version>-findings.<ext>` and `LunaShield-<version>-junit.xml`.
  Two versions aimed at the same directory therefore cannot overwrite each
  other's report, and a report copied away from the run still says which tool
  and version wrote it. (Earlier releases used the bare names `findings.json`,
  `findings.md`, ...; the historical measurements above keep the name those
  artifacts actually had.)

  Measured on the `tests/fixtures` tree of the Example below (265 files, 90
  findings), with all six formats produced in one run from the **module
  root** (`scan tests/fixtures --format
  console,json,junit,sarif,html,markdown --out out`):
  `LunaShield-0.4.18-findings.json` 43,055 B,
  `LunaShield-0.4.18-findings.sarif` 38,762 B,
  `LunaShield-0.4.18-findings.md` 30,544 B,
  `LunaShield-0.4.18-junit.xml` 16,271 B,
  `LunaShield-0.4.18-findings.html` 10,909 B.

  Four of those five sizes are a property of the **tree**.
  `LunaShield-0.4.18-findings.md` is not: it prints the target in its title,
  in §1 and in §10, so its byte count follows the length of the path it was
  given — the same tree scanned under an **absolute** path yields a larger
  `LunaShield-0.4.18-findings.md` (**30,697 B**, measured) and the **same**
  other four. The size above is the one for the **relative** target of the
  example.

* The Markdown report

  `--format markdown` produces **one** Markdown file (`LunaShield-0.4.18-findings.md`), with the
  same shape as `riantr/LunaFlow`'s: numbered sections state the facts, tables
  give the numbers, Mermaid diagrams give the structure. It is part of the
  **default format set** and it is **always a file** — a diagram is worth
  nothing in a terminal.

  **It never lands in the tree that was scanned.** A scanner that writes into
  the tree it just read has changed that tree: the report is a new, untracked
  file in someone's repository, and the **next** scan reads a different tree,
  so two runs of the same code stop producing the same bytes. So with no
  `--out` the report lands in the current directory **when the current
  directory is outside the tree**, and in the system's temporary directory
  when it is inside — under a directory named after the tree — with stdout
  saying where it went and why. An **inline `--source` scan** has no scanned
  tree to protect, but it still does not write into the caller's working
  directory by default: it goes to `lunashield/inline/LunaShield-0.4.18-findings.md` under the
  system temporary directory and says so. MEASURED (2026-12-13) on a one-file
  tree, the same command run twice, and on an inline source:

  ```text
  # the current directory is OUTSIDE the tree that is scanned
  $ scan tree
  ...
  report: ./LunaShield-0.4.18-findings.md

  # the current directory IS the tree that is scanned
  $ scan .
  ...
  report: C:\Users\<you>\AppData\Local\Temp/lunashield/tree/LunaShield-0.4.18-findings.md
  note: the report was not written into the scanned tree; pass --out <dir> to choose the place

  # an inline --source scan (no target, no scanned tree)
  $ scan --source 'a.js=eval(userInput);' --format console,markdown --fail-on never
  ...
  report: C:\Users\<you>\AppData\Local\Temp/lunashield/inline/LunaShield-0.4.18-findings.md
  note: the report was written to the temporary directory instead of the current directory; pass --out <dir> to choose the place
  ```

  After all three runs the scanned directory and the caller's working
  directory held **no** `LunaShield-0.4.18-findings.md`. `--out <dir>` is how you name the place,
  and it is obeyed as given, without the tree test. If the environment names
  no temporary directory at all, the report goes to **stdout** with a note
  saying so rather than into the tree or cwd — the tree is the one place it
  may not go.

  A **coordinate** is fetched under the working directory, so the working
  directory is outside it and the report lands beside you:

  ```sh
  $ scan riantr/moonbit_markdown@0.1.4
  LunaShield 0.4.18
  files: 52 scanned, 21 skipped, 11 raw hits, 555516 bytes
  rules: 88 enabled
  skipped_by_reason: unregistered-language 10, project-metadata 7, test-file 4 (pass --include-tests to scan test paths)
  unregistered_by_extension: mbti 6, md 2, (none) 1, mmd 1 (pass --list-skipped to list them)
  findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
  funnel: 11 raw hits -> 4 refuted pruned -> 1 findings
  confidence: 1 confirmed, 0 refuted, 0 unverified
  ...
  report: ./LunaShield-0.4.18-findings.md
  ```

  Ten sections: acquisition and version pinning / ingestion statistics / the
  funnel / severity distribution / where the findings are / the findings /
  the rules that fired / the skipped files / method summary / reproduction
  command. The skipped-files section carries a second table under it,
  **8.1**, that breaks the `unregistered-language` group down **by
  extension** — one number of skips cannot be read. A MoonBit module's own
  manifests (`moon.mod`, `moon.pkg`, `moon.work`) are **not** in that group:
  they are skipped with the stable reason `project-metadata`, because a build
  manifest is not a source file in a language the scanner does not know.
  Three diagrams inside:

  ```mermaid
  flowchart LR
    classDef stage fill:#fff9c4,stroke:#f9a825
    classDef result fill:#c8e6c9,stroke:#1b5e20,stroke-width:2px
    f0["discovered 73"]:::stage --> f1["scanned 52"]:::stage --> f2["raw hits 11"]:::stage --> f3["findings 1"]:::result
  ```

  ```mermaid
  pie title Findings by severity
    "high" : 1
  ```

  ```mermaid
  flowchart LR
    classDef rule fill:#e1bee7,stroke:#4a148c
    classDef high fill:#ffcdd2,stroke:#b71c1c,stroke-width:2px
    r0["JS003"]:::rule --> n0["build_pdf.js:392:36"]:::high
  ```

  The third diagram is shown as its **first row**; the run draws one row per
  finding, and under the default `strict` this run has **one** finding
  (`JS003` at `build_pdf.js:392:36`) — the `MB001` / `MB002` / `MB012` hits
  on the same tree are refuted and pruned before the report.

  **Finding text is untrusted input.** A `|` in a snippet breaks a table row
  and a `<script>` in a snippet becomes live HTML in a Markdown viewer, so the
  table cells and the Mermaid labels are escaped **separately** — which is why
  raw source snippets never appear unescaped in the report.

  **Paths are relative.** The paths the scanner resolves itself (a coordinate
  is fetched into an absolute path under the working directory) are written
  relative to the working directory: the same tree scanned on two machines has
  to produce the same bytes, and an absolute path pins the report to one
  machine. A path that is not under the working directory is left alone — it
  has no relative form that would mean anything.

* Gate-friendly

  - **Exit codes**: 0 clean / 1 the `--fail-on` gate fired / 2 configuration
    or rule error / 3 unrecoverable error. The console says which one before
    exiting: `gate: N finding(s) >= <threshold> (--fail-on <threshold>; C confirmed + U unverified) -> exit 1`
    when the gate fires, and `error: ... -> exit 2` for a usage or load error.
    The **confirmed / unverified** breakdown names what kind of claim tripped
    the gate: `unverified` covers unresolved flows and rules the taint analysis
    has no opinion about, so a CI log shows when `--fail-on-confidence high`
    or a declared sanitizer would clear it. Because `--taint report` lowers
    **confidence** only and does **not** lower severity, refuted findings still
    trip a `--fail-on high` run in that mode; the gate line then also names
    how many, e.g.
    `gate: 1 finding >= high (--fail-on high; 0 confirmed + 1 unverified; 1 refuted (severity unchanged -- use --taint strict to prune)) -> exit 1`.
    When the gate fires and **none** of the gated findings is high
    confidence (for example an `unresolved-input` flow whose severity is
    `high` but whose confidence is `medium`), a following `hint:` line names
    the flag that clears it: `hint: 0 of 1 gated finding is high confidence;
    rerun with --profile ci (--fail-on-confidence high) to gate on
    high-confidence findings only`. The default mode is `--taint strict`,
    which prunes the refuted hits outright; `--profile ci` additionally
    requires `--fail-on-confidence high`.
    With `--format json` on stdout (and no console format or `--out`) the gate
    line is suppressed so the JSON stays parseable.
  - **Audit fields**: JSON top-level carries `taint_mode`, `rules_sha256`,
    `rules_count`, `target_version` (for a local path, the `moon.mod` version
    of the scanned tree), `gate` (`fail_on`, `fail_on_confidence`, `findings`,
    `fired`, `exit_code`) and `scanned_by_language`; `stats.parse_warnings`
    counts the parse warnings (also listed under `warnings`), and
    `stats.files_fully_parsed` / `stats.files_with_parse_errors` state how many
    scanned files parsed cleanly. A C file whose MCIL front end failed names
    the IR rules it skipped in its warning (`IR rules skipped: C009, C010`).
    Markdown §1.1 names the analyzer version, the received argv (with
    `--source` payloads masked) and the rule pack/digest/taint mode, while
    §1.2 names the requested target, resolved version, tree manifest version
    and pinning strategy; §2 carries the ingestion counts, gate and a §2.1
    files-by-language table.
  - **Scope of a zero**: the console headline is
    `files: N scanned, M skipped, K raw hits, B bytes` followed by
    `rules: N enabled`, `skipped_by_reason` counts (including `test-file`: test
    code and fixture trees are skipped by default, `--include-tests` scans
    them; when `test-file` is present the line ends with `(pass --include-tests
    to scan test paths)`, and Markdown §8 repeats the hint) and
    `confidence: N confirmed, R refuted, U unverified`. When raw
    hits, pruning and findings differ the console also prints the funnel
    (`funnel: K raw hits -> P refuted pruned -> F findings`), and when a file
    carried a parse error it prints `parsed: N fully parsed, M with parse
    errors`. The default console then prints `refuted_pruned: N` followed by
    up to five compact `refuted_hit: path:line:col RULE [severity] (pruned;
    reason: <reason>)` lines (and `refuted_hit: ... and N more (pass
    --show-refuted to list them)` when there are more), so what was excluded
    is visible without enabling the full audit; `--show-refuted` keeps the
    complete detailed `refuted:` lines. When the scanned set includes test
    paths (`--include-tests`), the console prints a `test_paths: N findings, R
    refuted (hits in test code or fixtures; refuted test hits are background
    only)` line, and the Markdown report marks the test-path rows under §6 and
    §6.1 with a count, so test evidence is never read as production evidence. A
    zero-finding verdict is never a bare zero: it states how much was read, how
    many rules could apply, and what was skipped. `--self-check` is the
    runnable positive control for the scanner itself (see
    [The self-check](#the-self-check)).
  - **Suppression**: inline directives are `// sast-ignore` (same line) and
    `// sast-ignore-next-line` (next line), optionally scoped by rule ids
    separated by commas or spaces (`// sast-ignore-next-line MB002`) and
    optionally carrying a reason after `--`
    (`// sast-ignore-next-line MB002 -- reviewed: constant path`). The legacy
    `// sast-ignore: JS001,JS003` prefix spelling is still accepted. A
    directive that names an unknown rule id produces a parse warning and
    suppresses **nothing** — a typo cannot silently hide a finding. Every
    suppressed hit is an audit record (path, line, rule, directive text,
    reason): the console prints `suppressed: N` plus one `suppressed_hit:`
    line per hit, JSON carries `stats.suppressed` and `suppressed_findings`,
    and Markdown lists them in §6.2.
  - **Sharding**: `--shard i/n` (0-based, `0 <= i < n`)
  - **Incremental**: `--incremental --cache-dir <dir>`; `--fast-cache` trusts
    `(size, mtime)`
  - **Baseline**: `--baseline <report.json>` reports only what is new, writes
    `baselineState` into SARIF and prints `baseline_suppressed: N` (console
    and JSON `stats.baseline_suppressed`) when the baseline suppressed hits.
    Matching is on **`(primary.path, fingerprint)`**: the fingerprint is
    still `sha256(rule_id + "|" + normalized snippet)` (so a formatting-only or
    line-move edit is not a new finding), and the path keeps the same snippet
    in two different files from suppressing each other. A minimal hand-written
    baseline entry with no `primary.path` keeps the fingerprint-only meaning.
    `--write-baseline <path>` writes this run's JSON report straight to
    `<path>` (creating parent directories) so it can be passed to `--baseline`
    on a later run without a separate `--format json` step; it prints
    `baseline: <path>` when written
  - **Fault tolerance**: a syntax error produces a ParseWarning instead of
    stopping the scan; binary (NUL), oversized and invalid-UTF-8 files are
    skipped by category and named in the report; a single-file target is
    scanned directly rather than skipped, and an unsupported or skipped target
    file is refused with exit 2 (never a 0-scanned clean run)

* Taint analysis

  `--taint off|report|strict` — three levels. `taint.json` is a **hand-written**
  specification (format version `1.0.0`, which is a different thing from the
  package version `0.4.18`) that declares the sources, sinks and propagation
  rules per language.

  **The default mode is `strict`**: a hit the analysis **refutes**
  (`sanitized` / `no-source` / `operator-trust`) is pruned from the findings
  before the gate, and the console shows the funnel
  (`funnel: K raw hits -> P refuted pruned -> F findings`). The pruned hits
  are still listed in JSON `refuted_findings` (and Markdown §6.1) with
  location, rule, original confidence, trust (`untrusted` / `operator` /
  `none` / `unknown`) and reason (`no-source` / `operator-trust` /
  `sanitized`); the console lists a compact summary of up to five
  `refuted_hit:` lines by default, and `--show-refuted` prints the full audit
  lines. A hit the analysis leaves **unresolved** is `medium` and **kept**,
  with its reason on the finding line (`(confidence: medium; reason: ...)`)
  and in JSON `taint_reason` / `taint_detail`: `unresolved-input` (an exported
  parameter reaches an untrusted-only sink) or `unmodelled-guard` (with a
  following `  hint:` line naming the guard and the annotation that clears
  it). The Markdown findings table carries a **Verdict** column
  (`confirmed` / `unresolved` / `sanitized` / `no-source` /
  `not-applicable`) beside Confidence, so an unresolved flow is read as
  `unresolved` rather than as a `medium` severity. A repository can declare
  what an exported function's parameter is worth with the optional
  `exported_param_trust` field on a language block (`unknown` is the
  conservative default, `operator` treats exported parameters as the
  operator's own, `untrusted` treats them as attacker-facing).

  `--taint off` is the explicit **read-only preview** (findings and
  confidence unchanged): the summary layers `confidence: N confirmed, R
  refuted, U unverified`, and when strict would prune hits it prints
  `note: N finding(s) are refuted by --taint strict (confidence: low); rerun with --taint strict to see the confirmed set`.
  `--taint report` changes **confidence only, never severity**: a refuted
  `high` finding stays `high` (and still exits 1 under the default
  `--fail-on high`). `--profile ci` requires `--fail-on-confidence high` on
  top of the chosen taint mode (it does not weaken the default `strict`).

  **A repository can declare its own taint configuration.** `--taint-extra
  <path>` names a JSON manifest in the same schema as `taint.json` whose
  sources, sanitizers, sinks and per-language `exported_param_trust` are
  merged over the active manifest (per language; a duplicate name / rule id is
  replaced by the extra entry, and an `exported_param_trust` in the extra
  overrides the base one). That is how a project declares a guard predicate
  such as `program_matches` as a sanitizer, a CLI source as `operator`-trusted,
  or its exported helper parameters as `operator`-trusted (a local tool whose
  callers pass its own configuration paths), without forking the official pack.
  The extra file is validated against the rule pack and its bytes join the
  cache digest.

  **Guards are modelled.** When a call that checks the sink's value sits in
  the condition of an `if` whose body leaves the function (`if !guard(x) {
  return }`) between the source and the sink, the flow is **not** confirmed:
  if the manifest (or `--taint-extra`) declares `guard` as a sanitizer the
  flow is `sanitized` and pruned; otherwise the verdict is `unresolved` with
  reason `unmodelled-guard` and confidence `medium` (kept by `strict`, counted
  as `unverified`). The output names the reason on the finding itself —
  `(confidence: medium; reason: unmodelled-guard)` on the console (with a
  following `  hint: ...` line for the guard) and `taint_reason` /
  `taint_detail` on every JSON finding, where `unresolved-input` is the other
  unresolved reason — and the hint names the guard and the `callee_contains`
  entry that would clear it. This closes the measured case
  where `if !program_matches(m, program) { ... exit; return }` before
  `@process.run(program, ...)` was reported as `confirmed`.

  Treating a **function parameter as a
  taint source** is a deliberate, conservative setting, so `eval(x)` inside a
  function still reports `high`; a file that shows no attacker input of its
  own classifies parameters as `operator`-trusted, which still reaches
  code-execution sinks (they accept any source) and only the path sinks
  demand `untrusted`. A read call (`MB002`, medium) and a write/remove call
  (`MB012`, high) are now **separate rules**: an operator-chosen path read is
  normal CLI behaviour, while an untrusted path reaching a write or remove is
  the high-severity case.

  **A call's callee is only a source when it is a getter.** The identifier
  source rules match by name (`cmd`, `user_path`, ...); when the matching node
  is the **callee** of a call, it counts as a source only if its name **ends
  with** the source word — `get_user_path()` returns a path, while
  `cmd_learn(...)` or `cmd_infer(...)` is a verb whose name merely contains
  `cmd` and is not attacker input. MEASURED on `riantr/moonbit_causalnex`:
  those CLI handlers anchored the whole file as carrying an untrusted source,
  promoting a private helper's operator-trust parameter to untrusted and
  confirming the write at `run.mbt:220`; with the callee narrowed, the same
  write is refuted as `operator-trust` and pruned, and the getter probes in
  `scripts/qa/taint` stay confirmed.

  **Exported functions are not assumed safe.** `--taint strict` prunes only
  flows it **refutes** (`sanitized` / `no-source`). When a sink that requires
  an untrusted source receives the parameter of an **exported** function — a
  function with an explicit visibility marker: `pub` / `pub(all)` (MoonBit,
  Rust), `public` (Java, C#, PHP), `export` (JavaScript, TypeScript), or an
  upper-case Go function name — and the file shows no untrusted source of its
  own, the verdict is **`unresolved`** (reason `unresolved-input`, trust
  `unknown`): the confidence is `medium`, the finding counts under
  `unverified`, and `--taint strict` **keeps** it, because a caller in another
  file may pass attacker input. Python and C have no visibility keyword, so
  their function parameters keep the operator-trust policy; that limit is
  stated rather than implied. The `untrusted` vs `operator` distinction is a
  **policy, not a fact**: it encodes whose input this tool treats as an
  attacker's (the operator's argv/env as the operator's own file; code sinks
  accept any source), and it lives as data in
  `rulepacks/official/taint.json`.

  **Literal constants are folded for the "not a string literal" predicates.**
  `let path = "/safe"; @fs.read_file(path)` is not reported: a local binding
  whose only assignment is a string literal (in the enclosing function or the
  file root, before the use, and never reassigned to anything else) is
  folded when evaluating predicates such as `not_has_prefix arg "\""`. The
  folding applies **only** to that literal-shape check; a predicate that
  compares an identifier name (`text_equals name "apiKey"`) still reads the
  identifier, so hardcoded-secret rules keep firing.

---

## What you get

The module is a library plus an executable, so "what you get" is a set of
**data structures and reports**, not a running service:

| You call | You get back | Shape |
|---|---|---|
| `scan <target>` | the console report and the Markdown report | stdout + `LunaShield-0.4.18-findings.md` |
| `scan analyze <target>` | the same scan — the verb is optional | stdout + `LunaShield-0.4.18-findings.md` |
| `scan --dir <dir>` | the same scan — `--dir` is the other spelling of the target slot | stdout + `LunaShield-0.4.18-findings.md` |
| `scan --format json` | machine-readable findings with fingerprints | `LunaShield-0.4.18-findings.json` |
| `scan --format sarif` | SARIF 2.1.0 with `partialFingerprints` | `LunaShield-0.4.18-findings.sarif` |
| `scan --format junit` | a CI test report | `LunaShield-0.4.18-junit.xml` |
| `scan --format html` | a single-file page | `LunaShield-0.4.18-findings.html` |
| `scan --format markdown` | **one Markdown report with Mermaid diagrams** | `LunaShield-0.4.18-findings.md` |
| `scan --source <path>=<text>` | the same analysis, with no filesystem at all | stdout |
| `scan --shard i/n` | the shard's findings; the merged report is byte-identical to a single run | `LunaShield-0.4.18-findings.json` |
| `scan --incremental --cache-dir <dir>` | per-file results reused from the cache, so a repeat scan follows the churn and not the size of the tree | cache directory |
| `scan --baseline <report.json>` | only the findings that are new | `baselineState` in SARIF |
| `moonx riantr/LunaShield@latest <target>` | the same, from the published wasm artifact | stdout + `LunaShield-0.4.18-findings.md` |

Every one of those is a **pure function or an explicit data value**. There is
no hidden global state and no network: the same inputs give the same bytes,
which is why `moon test` can assert on them and why the gate can check the
repository's own claims.

The report is the human artefact — ten sections, Mermaid diagrams, `file:line`
on every claim. The JSON is the machine artefact: fingerprints, and counters a
CI gate can read without parsing prose.

---

## Install

### Scan a registry module with `moonx` (recommended)

```sh
moonx riantr/LunaShield@latest <author>/<module>@<version>
```

`moonx` hands the **target coordinate** to the program as argv[1]; the
program runs `moon fetch` itself, the sources land in
`./.repos/<author>/<module>/<version>/`, and the scan runs there.

```mermaid
sequenceDiagram
  participant U as user
  participant X as moonx
  participant S as LunaShield(wasm)
  participant M as moon
  U->>X: moonx riantr/LunaShield@latest riantr/target@0.1.0
  X->>S: fetch and instantiate the wasm artifact
  S->>M: moon fetch riantr/target@0.1.0
  M-->>S: .repos/riantr/target/0.1.0/
  S->>S: discover → parse → query → taint → aggregate
  S-->>U: report + exit code
```

### Install it as a dependency of your own project

```sh
moon add riantr/LunaShield@0.4.18
```

`moon.mod` then carries the dependency:

```toml
import {
  "riantr/LunaShield@0.4.18",
}
```

and a package that uses it imports it **without** a version — a version is the
module's business, not a package's:

```toml
import {
  "riantr/LunaShield/libs/report",
}
```

The executable package is `riantr/LunaShield/apps/scan`; the root package
`riantr/LunaShield` is the one `moonx` resolves.

### Run it from a checkout

```sh
moon run apps/scan -- <target> [options]
```

---

## Target resolution: coordinate or path

`moonx` passes a **coordinate**; a local user passes a **path**. The two have
to be told apart, and they are told apart in **two steps, and the order
matters**:

```mermaid
flowchart TD
  A["the target slot"] --> B{"does this path<br/>exist under cwd?"}
  B -- yes --> P["scan as a directory<br/>used as given"]
  B -- no --> C{"does it look like a coordinate<br/>author/module@version?"}
  C -- no --> P2["error<br/>neither a directory nor a coordinate"]
  C -- yes --> D["moon fetch<br/>into .repos/…"]
  D --> E{"did it arrive?"}
  E -- yes --> P
  E -- no --> F["error<br/>cannot fetch …"]
```

**Why the filesystem comes first**: a relative path like `w/src` and a
coordinate like `riantr/LunaShield` are indistinguishable by characters — both
are two segments a registry name accepts. Only the filesystem can tell: a
directory that is *there* is a directory.

**Then the characters**: a registry name allows letters, digits, `-` and `_`.
So `C:\src` (it carries `:`), `a/b/c` (two `/`) and `./x` (it starts with `.`)
are **never** treated as coordinates, and neither is a version string that is
not `@latest` and not `MAJOR.MINOR.PATCH[+build]`.

**A version string with build metadata is the normal case**, not an
exception: every `moonbitlang/core` release the registry serves has a shape
like `0.1.20261126+3c0520448`. Dropping the part after the `+` turns the
coordinate into a **path** — the directory does not exist, zero files are
scanned, and the tool reports a clean bill of health for a target it never
read. **A scanner that never read the target must not say the target is
clean.** So a target that is neither a directory nor a coordinate is an
**error** (exit code 2), not an empty scan.

The version comes from the **filesystem**, not from parsing the fetch log: the
directories under `.repos/<author>/<module>/` are the versions that were
actually fetched, and the newest one is what `@latest` resolved to. The fetch
is quiet and there is no log to parse — **a log that gets parsed is a log that
can be wrong**.

---

## CLI reference

```
moonx riantr/LunaShield@latest <target> [flags]
```

**Pin the scanner version when the run has to be reproducible.**
`moonx riantr/LunaShield@0.4.18 <target>` names the exact artifact;
`@latest` is resolved through the registry index at run time, so it can fail
transiently (and a later release silently changes the rule pack). `@latest`
stays accepted for convenience, and report §10 names the pinned version that
produced the report.

**The flags come AFTER the coordinate** — that is the contract, and it is what
the peer analyzer publishes too. `moonx` reads its own options before the
package, and everything after the package is the program's own argument list;
`moonx` has no `--format` and no `--out` of its own. MEASURED on the published
0.4.7: the two orders happen to agree —
`moonx riantr/LunaShield@0.4.7 . --format markdown --out <dir>` and
`moonx riantr/LunaShield@0.4.7 --format markdown --out <dir> .` produce
byte-identical Markdown reports over the same tree
(`E5959BB633281D6C8D27599E02B56099BA7245021425E229689DF0BECE4C6EEA`) — because
the program's target slot is the first argument that is not an option. What
does fail is the invocation with **no** target:
`moonx riantr/LunaShield@0.4.7 --format markdown --out <dir>` exits **2** and
prints the program's usage text, because there is nothing left to scan. So a
flag that "moonx does not accept" is usually a missing target, not a flag in
the wrong place.

This is the same shape `riantr/LunaFlow@latest` publishes, so the two analyzers
take the same invocation:

```
moonx riantr/LunaFlow@latest <target> [flags]
```

| flag | meaning |
|---|---|
| `<target>` | registry coordinate (`author/module[@version]`) or a path — a directory or a single file. **Required**: a scanner that never read a target must not say the target is clean, so an empty target slot is an argument error (exit code 2), not a scan of the current directory. `--dir .` is the explicit spelling of "the current directory". A single-file target is **scanned** (its report path is the file name); if its extension has no registered language, `--lang` excludes it, or the file itself is skipped (binary, invalid UTF-8, too large), the run is refused as an error (exit 2), never silently skipped with exit 0. |
| `analyze` | an optional leading **verb**: `scan analyze <target>` is the same as `scan <target>`. It is a verb only when a target follows it, so `scan analyze --format json` still scans a directory named `analyze`; a target that is really named `analyze` is written `./analyze`. |
| `--dir <dir>` | a tree to analyse, where it stands. It is the older spelling of the target slot and it takes the same coordinate or path. A target and `--dir` cannot be combined. |
| `--lang <csv>` | the languages to scan (default: all thirteen). |
| `--rules <path>` | a rule pack directory or a `rules.json` (default: the rule pack **embedded in the artifact**, so the published WASM module scans without a pack on disk). |
| `--source <path>=<text>` | scan an inline source; repeatable. A source given this way needs no filesystem, so it works on every backend. With no `--out`, its markdown report goes to the system temporary directory (`lunashield/inline/LunaShield-0.4.18-findings.md`), never into the caller's working directory. |
| `--format <csv>` | `console`, `json`, `junit`, `sarif`, `html`, `markdown` (default: `console,markdown`). The markdown report is written as a **FILE**, never to stdout — a diagram is worth nothing in a terminal — except on the backends with no filesystem (`js`, `wasm-gc`) and when no temporary directory exists, where it goes to stdout because there is nowhere else for it to go. |
| `--out <dir>` | where the reports are written (default: stdout, except the markdown report, which goes to the current directory only when that directory is outside the scanned tree; when it is inside, and always for inline `--source`, it goes to the system's temporary directory — never into the tree or the caller's cwd — and says where). Inside `<dir>` each file is named `LunaShield-<version>-findings.<ext>` (or `LunaShield-<version>-junit.xml`), so the tool name and version are part of the artifact name. |
| `--fail-on <severity>` | `critical`\|`high`\|`medium`\|`low`\|`info`\|`never` (default: `high`). The scan exits **1** when a finding is at or above it — the one thing the peer tool cannot do, because MoonBit exposes no process-exit entry point there. |
| `--fail-on-confidence <level>` | `high`\|`medium`\|`low` (default: `low`). When set, the severity gate also requires the finding's confidence to be at or above this level, so a `low`-confidence hit no longer fails the build. |
| `--profile <name>` | `ci`: sets `--fail-on-confidence high` unless that flag was given explicitly. It does not change `--taint`: the default is already `strict`. |
| `--show-refuted` | list the complete detailed `refuted:` audit lines on the console (`file:line:col`, rule, confidence, trust, reason, pruned/reported). By default the console prints `refuted_pruned: N` plus up to five compact `refuted_hit:` lines (location, rule, severity, reason) so the excluded hits are visible without the full list. The same audit list is always in JSON `refuted_findings` and Markdown §6.1. |
| `--list-skipped` | include the complete `skipped_files` list in the console and JSON reports. The default JSON carries only `skipped_by_reason` and `unregistered_by_extension` counts; the console's `unregistered_by_extension` line ends with `(pass --list-skipped to list them)`. |
| `--shard <i>/<n>` | scan only shard `i` of `n`. The merged shard report is byte-identical to a single run. |
| `--ignore <pattern>` | an extra **operator** ignore pattern (repeatable), gitignore-style, so a directory name is a rule. Matches are reported under the skip reason `excluded-by-operator`, distinct from `.gitignore`/`.sastignore` matches (`ignored`), so an operator workaround cannot be confused with a repository decision. |
| `--exclude <dir>` | a directory to skip; the other spelling of `--ignore`. Repeatable. The walker **prunes** the directory (it is not entered) and records the directory itself as one `excluded-by-operator` audit entry. |
| `--max-concurrency <n>` | how many files are scanned at once (default: `4`). |
| `--max-bytes <n>` | the per-file size limit in bytes (default: `8388608`, 8 MiB). A file above it is skipped and named as `too-large`; raising the limit brings the file back into the scan. |
| `--incremental` | reuse per-file results from `--cache-dir`, so a repeat scan follows the churn and not the size of the tree. |
| `--cache-dir <dir>` | where the cache lives (default: `.lunashield-cache`). |
| `--fast-cache` | trust `(size, mtime)` and skip reading unchanged files (implies `--incremental`; opt-in, mtime is not a content proof). |
| `--taint <mode>` | `off`\|`report`\|`strict` taint analysis (default: `strict`). `strict` drops only the hits the analysis **refutes** (`sanitized` / `no-source` / `operator-trust`) and keeps `unresolved` hits; `report` annotates the confidence only and does **not** lower severity (so refuted hits still trip the default gate; use `strict` or `--fail-on-confidence high`); `off` is the read-only preview that leaves findings and confidence unchanged. |
| `--taint-extra <path>` | extra taint manifest in the `taint.json` schema, merged over the active manifest (adds sources / sanitizers / sinks per language; a duplicate name or rule id is replaced, and `exported_param_trust` overrides the base value). Lets a repository declare its guard functions and trust classes, and whether its exported function parameters are `operator`, `untrusted`, or `unknown` (`exported_param_trust`, default `unknown` -> `unresolved`). |
| `--include-tests` | scan test code and fixture trees too. By default paths under `tests` / `test` / `fixtures` / `__tests__` / `testdata`, and files named `*_test.*` / `*.test.*` / `*.spec.*` / `test_*.*`, are skipped as `test-file`. An explicit single-file target is always scanned. Hits on test paths are summarised by the console `test_paths:` line and the Markdown §6 / §6.1 notes, and refuted test hits are labelled background only. |
| `--baseline <path>` | a JSON report from an earlier scan; report only the findings that are new. Matching is on `(primary.path, fingerprint)`, so the same snippet in two different files is not suppressed by one entry (a minimal entry with no path still matches by fingerprint alone). |
| `--write-baseline <path>` | write this run's JSON report to `<path>` (usable as `--baseline` later); prints `baseline: <path>`. |
| `--self-check` | run the planted positive/negative controls against the embedded rule pack and exit; needs no target and no filesystem, so it works on all four backends. Exit **0** when every positive control fires and every negative control stays silent, exit **3** when a control fails (an internal failure, not a gate hit). Combining it with a target, `--source`, or `--rules` is an argument error (exit 2). |
| `--help` | print the usage (including `--self-check` and the source-tree gate commands) and exit **0**. |

A path and `--source` cannot be combined — one is a filesystem target
(a directory or a single file), the other is inline source. `--source` is the
route that lets a backend without a filesystem (`js`, `wasm-gc`) do a real
analysis:

```sh
scan --source 'app.py=eval(user_input)' --format console
```

Measured on the `native` backend:

```text
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 16 bytes
rules: 88 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 1 confirmed, 0 refuted, 0 unverified
app.py:1:1 PY001 [high] Dynamic code execution via eval()
warnings: 0
gate: 1 finding >= high (--fail-on high) -> exit 1
```

---

## Aligned with `riantr/LunaFlow`

The two analyzers are peers: the same invocation, the same report skeleton and
the same vocabulary. The table says what is shared and what is not.

| | `riantr/LunaFlow` | `riantr/LunaShield` |
|---|---|---|
| invocation | `moonx riantr/LunaFlow@latest <target> [flags]` | `moonx riantr/LunaShield@latest <target> [flags]` |
| the verb | `LunaFlow analyze <coord>` | `scan analyze <target>` — optional, and the same scan without it |
| the target slot | a coordinate or a path | a coordinate or a path |
| `--dir <dir>` | the older spelling of the target slot | the same, and it takes the same coordinate or path |
| `--exclude <dir>` | a directory to skip, repeatable | the same (`--ignore` is the other spelling), reported as `excluded-by-operator` |
| report title | `# LunaFlow analysis report — <target>` | `# LunaShield security report — <target>` |
| §1 | Requested coordinate / Resolved version / Pinning strategy / Source root | **1.1 Analyzer and invocation** (analyzer version, received argv, rule pack, taint mode) and **1.2 Target** (requested target / resolved version / tree manifest version / pinning strategy / source root) |
| §9 | `Capability \| Engine \| Precision statement` | the same three columns, one row per capability |
| §10 | a `text` block with the command that reproduces the run | the same, with the effective `--taint`, `--fail-on`, `--fail-on-confidence`, other non-default flags, and the actual `--out <dir>` when one was named |

**The differences are deliberate.** Each one is either a place where this tool
is strictly better, or a place where the two tools measure different things:

* **The target slot is required here.** An empty target is an argument error
  (exit code 2), not a scan of the current directory: *a scanner that never
  read a target must not report the target as clean*. `--dir .` is the
  explicit spelling of "the current directory".
* **The exit code means something here.** LunaFlow cannot exit non-zero —
  MoonBit exposes no process-exit entry point in the packages available
  there — so a caller must read its output, not its exit code. LunaShield
  exits **1** when a finding is at or above `--fail-on`, and that is what the
  CI gate uses.
* **The findings table is never truncated.** LunaFlow caps a table at
  `--max-findings` and spills the rest into a `_findings.jsonl` sidecar;
  LunaShield renders every finding it has.
* **§3–§8 are different domains.** LunaFlow reports control flow, data flow,
  value ranges and slicing; LunaShield reports the security funnel, the
  severities, the findings, the rules that fired and the files that were
  skipped. The section numbers and the skeleton around them are the same; the
  middle of the document is not, because the two analyse different things.
* **The artifacts are named differently** — `LunaShield-0.4.18-findings.md`
  here (the tool name and version are in every report file name), a report
  plus a trace, a findings sidecar and a summary there — and the markdown
  report is always a **file**: a Mermaid diagram is worth nothing in a terminal.

---

## Example

A registry module:

```sh
$ scan riantr/moonbit_markdown@0.1.4 --format console --fail-on never
LunaShield 0.4.18
files: 52 scanned, 21 skipped, 11 raw hits, 555516 bytes
rules: 88 enabled
skipped_by_reason: unregistered-language 10, project-metadata 7, test-file 4 (pass --include-tests to scan test paths)
unregistered_by_extension: mbti 6, md 2, (none) 1, mmd 1 (pass --list-skipped to list them)
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 11 raw hits -> 4 refuted pruned -> 1 findings
confidence: 1 confirmed, 0 refuted, 0 unverified
refuted_pruned: 4
refuted_hit: src/mdcli/io_native.mbt:65:13 MB002 [medium] (pruned; reason: no-source)
refuted_hit: src/mdcli/io_native.mbt:92:5 MB012 [high] (pruned; reason: no-source)
refuted_hit: src/mdcli/io_native.mbt:108:5 MB012 [high] (pruned; reason: no-source)
refuted_hit: src/mdcli/io_native.mbt:134:13 MB001 [high] (pruned; reason: no-source)
build_pdf.js:392:36 JS003 [high] DOM XSS via innerHTML assignment
warnings: 0
```

A local tree. This one uses `tests/fixtures/` — it is produced by the rule
generator and it is **under version control**, so anybody can reproduce the
numbers below (scanning the repository root does not work: `skipped` drifts
with the local build output):

```sh
$ scan tests/fixtures --format console --fail-on never
LunaShield 0.4.18
files: 265 scanned, 0 skipped, 90 raw hits, 18280 bytes
parsed: 256 fully parsed, 9 with parse errors (warnings name the IR rules skipped)
rules: 88 enabled
findings: 90 (critical 0, high 64, medium 22, low 3, info 1)
confidence: 35 confirmed, 0 refuted, 55 unverified
C001/positive.c:1:1 C001 [high] Command injection via system()
C002/positive.c:1:1 C002 [high] Format string from external input
... (90 findings, covering 13 languages)
warnings: 9
```

Those 9 warnings are MCIL parse warnings, and they are **the fixture's fault,
not the front end's**: the `C001`–`C006` fixtures are a **single statement**
(`system(user_input);`), not a C function, so the MCIL front end has no body
to read, and each warning names the IR rules it skipped
(`IR rules skipped: C009, C010`). The `C009` and `C010` fixtures are complete
functions, they parse cleanly, and they are the two IR rules' own cases. **A
warning does not stop the scan**, and the rules still produce their findings.

The same target, the first lines of the Markdown report (measured output,
`--format markdown --out out --fail-on never`):

```markdown
# LunaShield security report — riantr/moonbit_markdown@0.1.4

> Multi-language static application security testing: tree-sitter parsing, data-driven rules with CWE and OWASP mapping, and optional taint analysis.

## 1. Acquisition and version pinning

### 1.1 Analyzer and invocation

| Item | Value |
| --- | --- |
| Analyzer | LunaShield 0.4.18 |
| Invocation | `riantr/moonbit_markdown@0.1.4 --format markdown --out out --fail-on never` |
| Rule pack | embedded in the artifact |
| Rule pack SHA-256 | `48d77bcbecd965bb2d3fc28cfc8390449d56242bfa81a38e9d9e7a3e1eed0464` |
| Rules enabled | 88 |
| Taint mode | strict |

_A launcher such as `moonx` resolves the analyzer coordinate (`riantr/LunaShield@latest`) before the scanner process starts; this table records the analyzer version that actually ran and the argv the scanner received. `--source` payloads are masked as `<path>=<source>`._

### 1.2 Target

| Item | Value |
| --- | --- |
| Requested target | `riantr/moonbit_markdown@0.1.4` |
| Resolved version | `0.1.4` |
| Tree manifest version | `0.1.4` |
| Pinning strategy | explicit version `0.1.4`; no resolution step |
| Source root | `./.repos/riantr/moonbit_markdown/0.1.4` |
```

The **analyzer** and the **target** pin differently: `moonx
riantr/LunaShield@latest .` resolves the analyzer before the scanner process
starts, while the target `.` is a local path with no version. Two tables say
which is which; the findings table (§6) carries both a **Confidence** column
(`high`/`medium`/`low`) and a **Verdict** column
(`confirmed`/`unresolved`/`sanitized`/`no-source`/`not-applicable`), so an
unresolved flow reads as `unresolved` even when its severity and confidence
are both `medium`:

```markdown
| Rule | Severity | Confidence | Verdict | CWE | OWASP | Location | Message | Snippet |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `JS003` | high | high | confirmed | 79 | A03:2021 | `build_pdf.js:392:36` | DOM XSS via innerHTML assignment | `innerHTML` |
```

Section 9 is a table of **what was attempted, what did it, and where the claim
stops** — the same three columns `riantr/LunaFlow` publishes. It has six
rows; the first two of them:

```markdown
| Capability | Engine | Precision statement |
| --- | --- | --- |
| Parsing | tree-sitter grammars, one per registered language | every file whose extension a grammar claims is parsed; a file no grammar claims is SKIPPED and reported in section 8, never counted as clean; test and fixture paths are skipped by default as `test-file` unless `--include-tests` is given; the console and JSON summary report `files_fully_parsed` and `files_with_parse_errors` |
| Rule matching | data-driven tree-sitter queries plus host-side predicates, and for seven rules a native #match? inside the query | a match survives only if the rule's predicates accept it; the pack encodes patterns, and a pattern is not a proof |
```

The other four rows are the C front end (MCIL), taint analysis, scoring and
suppression, and fingerprints — each with the same kind of limit.

Section 10 is the command that reproduces the run, with the analysis
parameters that were in effect (including the defaults `--taint strict
--fail-on high --fail-on-confidence low`) and the actual output directory
when `--out` was named:

````markdown
```text
moonx riantr/LunaShield@0.4.18 riantr/moonbit_markdown@0.1.4 --format markdown --out out --taint strict --fail-on never --fail-on-confidence low
```

_The command carries the analysis parameters that were in effect and the actual output directory when the run named one. Without `--out`, the Markdown report is written to the current directory when that directory is outside the scanned tree, otherwise to the system temporary directory (a backend with no filesystem writes it to stdout)._
````

A SARIF result looks like this:

```json
{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
 "runs":[{"tool":{"driver":{"name":"LunaShield","version":"0.4.18",
 "informationUri":"https://github.com/riantr/LunaShield",
 "rules":[{"id":"JS003","shortDescription":{"text":"DOM XSS via innerHTML assignment"}}]}},
 "results":[{"ruleId":"JS003","level":"error",
 "message":{"text":"DOM XSS via innerHTML assignment"},
 "locations":[{"physicalLocation":{"artifactLocation":{"uri":"build_pdf.js"},
 "region":{"startLine":392,"startColumn":36,"byteOffset":18052}}}],
 "partialFingerprints":{"primaryLocationLineHash":"1907bee0b0b597439b6599f777d883620db37f36292c644ff01e0fca96e785bf"}}]}]}
```

That run finds **one** thing — a DOM XSS in `build_pdf.js`, shown above. The
other raw hits on the same tree are the `MB001` / `MB002` / `MB012` sites in
`src/mdcli/io_native.mbt`, each refuted as `no-source` by `--taint strict`
(the file has no untrusted input of its own) and pruned before the report —
the funnel line says `11 raw hits -> 4 refuted pruned -> 1 findings`, the
console's `refuted_hit:` summary names each pruned location and reason (up to
five, with `--show-refuted` for the full audit lines), and Markdown §6.1
lists the same four audit rows.

---

## Layout

This repository is a **single MoonBit module**, `riantr/LunaShield`. The
registry requires the module namespace to equal the authenticated username, so
the twenty-one `sast/*` coordinates of the pre-merge layout could never be
published (`moon.mod` says so at the top) — they were merged into one module,
and the registry serves **one artifact per version**, which has to be the
scanner itself.

```
main.mbt                 root executable package (the one moonx resolves)
moon.mod / moon.pkg      module manifest and root package
src/command/             CLI implementation: scan.mbt (argument parsing) / coord.mbt
                         (coordinate vs path) / args.mbt (argv) / run.mbt (async entry) /
                         run_sync.mbt (sync entry) / backend.mbt and backend_stub.mbt
                         (the filesystem layer)
libs/core-model/         shared types: Finding / RawHit / Severity
libs/rule/               the rule model and its parser
libs/config/             configuration and command-line defaults
libs/source-file/        file discovery and reading (text.mbt is pure, read/discover need fs)
libs/lang-registry/      the registry of 13 languages
libs/lang-c/             the C IR / CFG backend
libs/parser/             the tree-sitter wrapper
libs/query-engine/       query compilation and matching
libs/scoring/            severity and scoring
libs/cache/              the incremental cache
libs/taint/              taint analysis
libs/dataflow/           the CFG + worklist engine (not wired into the scan yet)
libs/report/             Console/JSON/JUnit/SARIF/HTML/Markdown
libs/orchestrator/       pipeline orchestration (scan.mbt is the pure core, tree.mbt the
                         filesystem layer)
libs/daemon/             the resident daemon protocol
apps/scan/               the CLI executable entry
apps/scan-daemon/        the resident daemon executable entry
apps/rules-validate/     the rule pack acceptance tool
grammars/mcil/           the vendored MCIL (C IR) grammar
grammars/moonbit/        the vendored MoonBit tree-sitter binding
grammars/ts/             11 vendored community tree-sitter grammars (trimmed, patched, with
                         their upstream licences)
rulepacks/official/      the 88 rules (generated) + the embedded constants + the self-check
tests/fixtures/          88 rule fixture directories (positive / negative / expected.json)
tests/integration/       integration tests
tests/cram/              CLI end-to-end tests (65 cases)
scripts/                 the acceptance gates and the tooling
```

`src/command` is the **application layer** and it does not live under `libs/`:
the coverage gate measures library code, and the CLI's behaviour is covered
by the cram end-to-end suite. `src/command` is a **library** package rather
than an entry point because the module has **two** entry points — `apps/scan`
and the root package — and two main packages cannot import each other. Both
entries are thin forwarders.

**Why the grammars are vendored**: the community grammars on the registry
**do not compile under the pinned toolchain** — their `binding.mbt` calls
`e.to_string()` on a `CompactError` that only has a `Show` impl, and moonc
0.10 no longer promotes a trait method into a method call. During an ordinary
build `scripts/patch_grammars.py` fixes that one line; **publishing does
not**: when the registry verifies a published package it rebuilds it from
source against the **published** dependencies, and that path has no patch step
(measured on 2026-12-01: before the vendoring, `moon publish --dry-run`
reported 10 errors, one per grammar). So the grammars are trimmed, patched
and committed with their upstream licences under `grammars/ts/`, and
`scripts/vendor_grammars.py` regenerates them — the published package then
needs the tree-sitter **runtime** as its only dependency, and the artifact is
self-contained.

---

## Capabilities and boundaries

A tool that does not say where its evidence stops is a tool whose silence is
worth nothing. This is where this one stops — the limits are the ones the
code enforces, not aspirations.

| Capability | Current scope |
|---|---|
| Languages | 13 — C, C++, C#, Go, Java, JavaScript, JSON, MoonBit, PHP, Python, Rust, TypeScript, TSX. MoonBit literate files (`.mbt.md`) are scanned as MoonBit: only code inside a compiled fence (`mbt check` / `moonbit check`, the two fences the MoonBit toolchain itself compiles — measured against the pinned toolchain) is analysed, with the original file's line, column and byte offsets preserved; prose and display-only fences (`mbt`, `moonbit`, `* nocheck`) are not. A file whose extension no grammar claims is **skipped and reported**, never counted as clean. |
| Rules | 88, all enabled, each with a CWE number and an OWASP mapping, all carried as **data** inside the artifact. Severity mix: **high 63 / medium 21 / low 3 / info 1**. |
| Rule conditions | a fixed whitelist of **16** host-side predicates (8 base plus 8 `*_ignore_case` variants), **ANDed** — no OR and no regex among them. Seven rules (`MB010`, `MB012`, `PY009`, `PY010`, `CFG010`, `PY011`, `MB011`) add tree-sitter's own `#match?` / `#not-match?` inside the query, and that is where an OR comes from. A rule author chooses a predicate; they cannot write code. |
| Untrusted arguments | six rules read an argument that is **not a string literal** as **untrusted** — `C006` (`fopen`), `MB001` (`@process.run`, CWE-426 untrusted executable path — the call takes an argv array and does **not** go through a shell), `JS010` (`fs.readFile`), `MB002` (the `@fs` **read** family, medium) and `MB012` (the `@fs` **write/remove** family, high) and `PY012` (`os.system`) — so a **literal** argument is never reported: a path the program wrote itself cannot be traversed. Local `let`/`const` string constants are folded for that literal check, so `let path = "/safe"; @fs.read_file(path)` is not flagged, while a reassigned or parameter-bound name is not folded. `MB002` is the one that had no such predicate, and it has it now. MEASURED on the 67-tree Workbuddy sweep: **five** of its findings sat on literal paths — `@fs.read_file("grammar/grammar.json")` and four like it — and all five were visible in the report. The convention cannot tell a value computed **from a request** from a value computed **from a constant**. MEASURED on a sweep of 42 projects (1173 files): it produced **19** findings, and **19** of them were false — every one a value the program built itself, or an argument of its own command line. The taint analysis is the designed answer, and it separates the two: the value a function **built** is not a source, the value the **caller** supplied is. It now also says **whose** value that is. MEASURED on the **70**-tree Workbuddy corpus: the MoonBit path-traversal rule (`MB002`) fired **41** times there and **all 41** were false positives — every one a path the person who ran the program had named themselves, on their own command line — and the whole path family (`MB002`, `JS010`, `C006`, `CPP005`) fired **45**: **42** false positives and **3** sites in the peer's own fixture directories. and the analysis had no way to say so, because it read "a value that entered a function" as an attacker's value **by definition**. The **trust anchor** is the repair, and it is measured rather than asserted: with it, `--taint strict` prunes **26** findings on that corpus, and **every one of the 26** was a false positive — **0** true positives lost, **0** findings added, and the default mode's finding count is unchanged (**159 → 159**). MEASURED on the same sweep, `--taint strict` removes **one** finding, and that one **is** a false positive; on the 43-tree sweep the analysis's refusals went from **9** to **1** and then to **2**, and **both** of the two are false positives. The reason is its reach: the analysis sees that the value **crossed a function boundary**, and the false positives that are left are built by the **caller** — one hop further out than an intra-function analysis can take — or by a **rule** whose premise the value does not meet. MEASURED on the 43-tree sweep: of the **26** findings whose rule is a taint sink, **24** are kept alive by the caller, the rule, the manifest, or the analysis's flow-insensitivity, **one** was already refused, and **one** was kept alive by a **name** — MoonBit's `var_path` matched the local of a match arm — and that one is now refused. The numbers are in [the QA ledger](docs/qa/LUNASHIELD_REPORT.md). `MB002` names the whole `@fs` **read** family with one predicate — `read_file`, `read_text`, `read_binary`, `read_file_to_bytes`, `read_lines`; the MoonBit **write/remove** side has its own high-severity rule, `MB012` (`@fs.write_*` / `@fs.remove`), and the other languages still have no write-side path rule; MEASURED on the 69-tree Workbuddy sweep, `@fs.read_text` alone is called **38** times in **22** files across **11** trees, and **32** of those calls take a path that is not a literal — the shape the rule now reports and did not report before. A **directory listing** is not a file read and is not in the rule: its two spellings are `read_dir` and `readdir`, and the first matches the prefix, so a second predicate keeps the rule meaning the same thing under both. |
| Secret material | `CFG010` fires on a JSON key whose NAME is a secret **word** — `secret`, `private key`, `passphrase`, `api key`, `access key`, `client key`, `server key`, `master key`, `premaster` — and `PY011` / `MB011` fire on a **PEM private key** written into a Python or MoonBit **source file**. MEASURED on `riantr/moonbit_openssl@0.1.0`: `vectors/tls12.json` holds **ten** secret-named fields and the published pack reported **one** of them (`master_secret_hex`), because the rule's word list was `secret` alone; and three PEM private keys sat in `tools/gen_rsa_vectors.py` with **no** rule at all. The word list is a **word list**, not a judgement: a key named `vaultRef` holds a reference, not a secret, and stays unreported. The word must be a **word**: the characters around it may not be letters, so the NuGet package identifier `Microsoft.Extensions.Configuration.UserSecrets` is **not** secret material — MEASURED on the 70-tree WorkBuddy corpus, the version without the boundary reported exactly that, in **two** files, and the boundary drops both while keeping `secret`, `SECRET`, `apiKey`, `api_key`, `API_KEY` and `PRIVATE_KEY`. The spelling is folded, because the corpus spells the same word three ways. The PEM rules match the **header AND the base64 that follows it**: the body is not matched exactly — it changes with every key — but base64 after the header is what separates a key from a **marker**, and the marker is the constant every PEM reader holds. MEASURED on `riantr/moonbit_openssh@0.2.4`: `src/keyfile/encode.mbt` has `pub const MARK_BEGIN : String = "-----BEGIN OPENSSH PRIVATE KEY-----\n"` and five more files hold the same string; the header-only rule reported **all six**, and not one of them was key material — a rule that cannot tell a marker from a key is a rule that gets switched off. The limit now runs the other way: a key assembled by **concatenation**, with the header in one literal and the body in another, is not reported, because the rule reads one literal at a time. |
| Python `assert` and MD5 | `PY010` fires only when the `assert` names a security word (`admin`, `auth`, `permission`, `role`, `token`, `credential`, `acl`, `csrf`). It is a **word list**, not a judgement: an authorization assert that names none of them is **not reported**, and a numeric assert that happens to say `role_count` is. `PY009` fires only on `hashlib.md5(...)` and honours `usedforsecurity=False`; an **aliased** import (`import hashlib as h`) is **not** reported, and neither is a `md5` of the user's own class — that is the trade the binding buys. `PY012` fires on `os.system(...)` whose argument is not a string literal (either quote style), closing the classic Python command sink; `os.popen` and other wrappers are not covered yet — `scripts/qa/lang_selftest.py` reports uncovered languages and sink gaps. |
| Taint | intra-function confirmation only: a source-to-sink path is looked for **inside one function**, by variable name, in source order. No CFG, no path sensitivity, no inter-procedural reasoning. **The default mode is `strict`**: it prunes the hits the analysis refutes (`sanitized` / `no-source` / `operator-trust`) before the gate, and the console prints the funnel (`funnel: K raw hits -> P refuted pruned -> F findings`); `report` annotates the confidence and prunes nothing, and `off` is the explicit read-only preview. `strict` and `report` keep the refuted audit list in JSON `refuted_findings` and Markdown §6.1. A **guard** between source and sink (`if !program_matches(x) { exit }`) whose function is not declared as a sanitizer is `unresolved` with reason `unmodelled-guard` (confidence medium, kept by `strict`); a repository declares its own sanitizers / sources with `--taint-extra <path>` (merged over the active manifest per language, a duplicate name or rule id replaced), and may declare what an exported function's parameter is worth with `exported_param_trust` on a language block (`unknown` default, `operator`, or `untrusted`). **A function's parameters are sources, and the file says whose**: a value that enters a function from outside was chosen by the caller, so the analysis follows it through the **copies** the function makes of it — `command = user` (Python), `const c = user` (JavaScript), `char *copy = path` (C), `let c = u` (MoonBit) — as **many hops** as there are (`a = user; b = a`), into a **call** that receives it (`memcpy(name, path, len)` may write into `name`), and into an **indexed** copy (`name[n] = path[n]`, which names the array). A **sanitizer** neutralizes a source only when it is applied to the value that **reaches the sink**, so escaping a copy does not clear the raw value that is passed on. A **call** carries a tainted value into one of its **positional** arguments — `memcpy(name, path, len)` may write into `name` — but a **labelled** argument (`args=[..]`, `key=value`) names its parameter, so a value inside it does not land in a sibling: MEASURED, `@process.run(git, args=[.. url ..])` marked the command the program had built itself as carrying the caller's value. That is a false negative the rule buys on purpose, and it is the only shape this round loses: `f(dst, src=tainted)` no longer marks `dst`. A call's **callee** is a source only when its name **ends with** the source word (a getter such as `get_user_path()`), so a handler named `cmd_learn(...)` does not anchor a file as untrusted input. MoonBit's calls are calls too — the grammar spells them `apply_expression`, and until they were recognised the **sanitizer** was never seen: MEASURED, `let c = escape_shell(user); @process.run(c, args=[])` was confirmed on a value the program had escaped. And the **manifest** names the sources per language, by the convention that language spells them — `user_path` in the snake_case languages, `userPath` in the camelCase ones — so a user-controlled path is a source in every language that has the convention. The manifest also says **who** controls each source and **what** a sink needs: a source carries a trust class (`untrusted` or `operator`), a sink carries one too (`any` or `untrusted`), and both are **data** — a word the analysis does not know is a hard error, not a silent default. The four **path** sinks (`JS010`, `MB002`, `C006`, `CPP005`) demand an attacker's value; the code-execution sinks take any source's word for it, because a value that is **executed** is executed whoever wrote it — MEASURED on the peer scanner's own labelled corpus, where `eval(process.argv[1])` is one of its four VULNERABLE files and the operator's command line has to keep confirming it. And a parameter's trust is the **trust anchor**: a file that shows an attacker input of its own (`req.query`, `request.args`, a socket) has a way for an attacker's value to arrive, so what enters its functions is the attacker's; a file that shows none has only the operator's own command line to pass on, so what enters its functions is the operator's. **The anchor costs recall, and the cost is named here rather than left to be discovered**: a helper that receives an attacker's value **from another file** and shows no attacker input of its own is read as the operator's, so a path sink refuses it. MEASURED on a two-file probe — `a-caller.js` reads `req.query` and hands it to `b-helper.js`, which calls `fs.readFile` — the published **0.4.10** reports that finding and this build does not. The two shapes look the same from inside the helper, and the analysis reads one file at a time. MEASURED: before the parameters were sources, `def handle(user): command = user; eval(command)` reported **nothing** under `--taint strict` while the same code with the parameter named `user_input` reported the finding — the spelling of a parameter decided whether a real vulnerability was seen; and on the 43-tree sweep the analysis's refusals fell from **9** to **1** and then to **2**, and **both** of the two are false positives. |
| Finding confidence | the confidence is a **verdict of the taint analysis**: `high` when a source reaches the sink (confirmed), `medium` when the verdict is `unresolved` (an exported function's parameter at a sink that demands an untrusted source with no untrusted source in the file, or a source-to-sink path with an unmodelled guard — kept by `--taint strict`), `low` when the flow is refuted (`sanitized` / `no-source` / `operator-trust`) or a sanitizer neutralized it, and `high` when the analysis has no opinion (a rule that is not a sink, or a language with no configuration). The JSON report carries it, the Markdown report has both a Confidence column and a Verdict column (`confirmed` / `unresolved` / `sanitized` / `no-source` / `not-applicable`, so an unresolved flow is not read as medium severity), and the **console** prints confidence only when it is not `high` and lists up to five compact `refuted_hit:` lines by default (`--show-refuted` prints the full audit lines). The `confidence: N confirmed, R refuted, U unverified` line is printed on every run. In an explicit `--taint off` run the taint manifest is computed as a **read-only preview**: the console adds the `refuted_findings` audit list and the `note: ... refuted by --taint strict` line, while the reported finding set and its confidence stay exactly what they were — the preview never changes the gate result; with `--taint strict` (the default) the refuted hits are pruned and counted in the funnel line. Because that preview exists even in a default run, the Markdown report states under the findings table that in a `--taint off` run the column is the analyzer's structural baseline and **not** a taint confirmation; with `--taint report` / `strict` the note says the column is the taint verdict. MEASURED on the 43-tree sweep before the preview landed, the `--taint off` console output was **byte-for-byte identical** to the previous release's, tree by tree — and identical again to the previous round's and to this round's (**43 / 43** trees, measured with the scanner built from `391124d` and the one this round produces), so a change to the taint engine or to the manifest did not move the default finding set. **This tree** changed the rule pack again — `MB002` names the whole `@fs` **read** family — and this time the qoder corpus **does** move. MEASURED against the **0.4.8** rule pack over the same 43 trees in the default mode, tree by tree, by SHA-256: **20** trees are identical and **23** differ, and the difference is **61** new `MB002` findings and **0** removed. MEASURED on the **69**-tree Workbuddy corpus: strict **97 → 116** and report **116 → 140**, every new finding `MB002`, none removed. A rule that names more of a family moves the output — that is the point of measuring it rather than asserting it. The **67**-tree Workbuddy sweep of the 12-06 round moved **2** of **67**, and both differences are exactly the rows the two repairs name. **And the version bump itself moves nothing.** MEASURED on the 0.4.9 build over the same 43 qoder trees: **43 / 43** trees carry the **same findings**, and their console output is **byte-identical** once the version banner is normalised — the only byte that differs is the version banner itself, `0.4.8` against `0.4.9`. MEASURED on the Workbuddy corpus, which has grown to **70** trees since the 12-08 round: over the **69** trees that round measured, strict is **116** and report is **140** — **row for row identical**, nothing added, nothing removed — and the **70th** tree, `moonbit_Checkmarx`, brings **11** strict and **13** report findings of its own — a measurement of the tree at that sweep, and the tree is **live**: it changed at 00:08 on 2026-12-10 and again at 07:55, and the same build measures **15** and **19** over it now. **And a file that holds several matches of one rule reports its strongest claim**, so the report mode cannot show a weaker claim in place of a confirmed one: the representative used to be the **first** match in the file, and a file whose first match the analysis could not confirm reported that one and **dropped the confirmed one**. MEASURED on the 70-tree corpus, where the shape appears **three** times: the report tables move **3** rows in **3** files — each a **low** row replaced by the **high** one in the same file — the strict tables are identical row for row, and the default output is **byte-for-byte identical** over **70 / 70** Workbuddy trees and **43 / 43** qoder trees. The third instance is the sharpest: on `moonbit_Checkmarx/examples/flow/types.js` the build without the repair reported the `parseInt` case — the one the taint analysis had **sanitized** — and hid the raw case it had **confirmed**, and the **peer scanner's own report** on the same file names the raw one. **This landed after 0.4.9**: the published 0.4.9 artifact still reports the first match. **The trust anchor moves the report mode's representative on two files.** MEASURED on the 70-tree corpus: `--taint report` holds at **159** findings, **24** sites drop from `high` to `low`, and **2** files report a **different line** for the same rule — `moonbit_Checkmarx/store.mbt` from line 97 to line 57, and `moonbit_ProcMon/cmd/main/main.mbt` from line 559 to line 218 — because the line that used to represent the file was the **confirmed** one and no longer is, and a tie keeps the first in the canonical order. The default output does not move: `--taint off` is **159 → 159** with **0** rows added, **0** removed and **0** moved. |
| File reading | a file larger than **8 MiB** is skipped, and so is a binary (a NUL byte) or an invalid-UTF-8 file — each with its own reason in report §8; the `unregistered-language` group is broken down **by extension** in §8.1, and MoonBit manifests (`moon.mod` / `moon.pkg` / `moon.work`) are skipped as `project-metadata` instead of `unregistered-language`. A UTF-8 BOM and CRLF line endings are read normally, an empty file is scanned, and a non-BMP character never aborts the read. A **single-file target** is scanned directly (not skipped); if no registered language claims it, `--lang` excludes it, or the file is skipped as binary/invalid-UTF-8/too-large, the run is refused with exit 2. Operator exclusions (`--ignore`/`--exclude`) carry their own `excluded-by-operator` reason and prune matched directories. Dependency and build directories (`.repos`, `_build`, `.moon`, `.lunashield-cache` among them) are ignored by default. The console and JSON summary carry `skipped_by_reason` counts and `unregistered_by_extension` counts (the console line ends with `(pass --list-skipped to list them)`, and when `test-file` is present the `skipped_by_reason` line ends with `(pass --include-tests to scan test paths)`; Markdown §8 adds the same hint); the full `skipped_files` list is opt-in (`--list-skipped`). When test paths are scanned, a `test_paths:` line and the Markdown §6 / §6.1 notes state how many findings and refuted hits sit on test paths. The size limit is a setting: `--max-bytes` raises it, so a file the default limit drops can be scanned anyway. A syntax error produces a parse warning and the scan continues; at most **20** parse warnings are kept per file. **Test code is skipped by default**: a path with a `test` / `tests` / `fixtures` / `__tests__` / `testdata` segment, or a file named `*_test.*` / `*.test.*` / `*.spec.*` / `test_*.*`, is skipped with reason `test-file` unless `--include-tests` is given (an explicit single-file target is always scanned). The console and JSON summary carry `files_fully_parsed` and `files_with_parse_errors` (a file with any parse warning counts as not fully parsed), and a MCIL warning names the IR rules it skipped. |
| Ignore files | the **root-level** `.gitignore` and `.sastignore` are read; a **nested** `.gitignore` is not. Their matches are reported as `ignored`, while operator `--ignore`/`--exclude` matches are reported separately as `excluded-by-operator` (and a matched directory is pruned and listed once by its directory path). Dependency and build directories (`.repos`, `_build`, `.mooncakes`, `node_modules`, `target`, `.git`) are excluded by name and never descended into. A checkout therefore holds files the published package does not, and the counts differ — see [The self-check](#the-self-check). |
| C rules (MCIL) | the IR-level rules read a **plain C source** through the vendored MCIL front end, and since 0.4.3 that means real C. **Eight** front-end changes make that possible: a typedef that lives in a header becomes an **opaque type** — the analysis needs the structure, not the types — a `#define` that continues onto the next line is skipped with its directive, a token's location is taken **after** the whitespace, so a finding points at the line of its **own** statement instead of the line above it, a **UTF-8 BOM** is skipped as the whitespace it is, the body of an **`#if 0`** is skipped as the **dead code** it is — the preprocessor never compiles it, so the scanner must not analyse it either — the C11 **`_Noreturn`** specifier is accepted, as the function attribute it means, and a **`__declspec`** in a **block-scope** declaration is accepted, as the attribute it means. MEASURED on `riantr/Workbuddy/moonbit_winappdbg`: `win32_shim.c` declares `__declspec(align(16)) CONTEXT ctx;`, the front end failed there with "Unexpected token KwDeclspec", and the whole file — **730** lines — got no IR analysis at all. And since **0.4.12** the **macros** are expanded before either front end reads the file: `libs/c-preproc` expands the object-like and function-like macros, the `#` and `##` operators and the variadic tail, removes the directives, and keeps the **line count** of the file, so both front ends read the same program and a finding still points at the line the developer has to look at. MEASURED on `riantr/moonbit_openssh@0.2.4` (68 C/H files): before it, **5** failed to parse at all — a macro that expands to a statement is an incomplete statement — and the other **63** carried syntax errors; after it, **68** of **68** parse and **none** carries a warning. The platform C preprocessor (`gcc -E`) is still NOT run, so a macro that lives in an **included header** is not expanded: a real limit, stated rather than implied. **Comment-aware and MSVC-aware**: `libs/c-preproc` also skips `//` and `/* ... */` comments (an apostrophe in a comment no longer swallows the rest of the line), and blanks the common MSVC calling-convention / export macros (`__stdcall`, `__cdecl`, `__fastcall`, `__thiscall`, `__vectorcall`, `WINAPI`, `WINAPIV`, `APIENTRY`, `CALLBACK`, `NTAPI`, `PASCAL`, `STDMETHODCALLTYPE`, `STDMETHODVCALLTYPE`, `STDAPICALLTYPE` and that family) to spaces of the same length, so `typedef BOOL (WINAPI *fn)(...)` parses. MEASURED on the **LunaPack** tree (`runtime/tests/*.c`, which uses `WINAPI`, `STDMETHODCALLTYPE` and `CALLBACK`, scanned with `--include-tests` because test paths are skipped by default): before it, **65** parse warnings over the 99 scanned files; after it, **0** warnings and **99 of 99** files fully parsed (default scan: 67 scanned, 99 skipped — `test-file` 43 — 209 raw hits, 33 findings: 11 high / 7 medium / 15 info, all unverified; with `--include-tests`: 99 scanned, 292 raw hits -> 91 refuted pruned -> 34 findings, 1 confirmed — `C006` at `runtime/tests/launcher.c:209` — and 33 unverified). And a MCIL warning now names the IR rules that file skipped (`; IR rules skipped: C009, C010`), and the console prints `parsed: N fully parsed, M with parse errors`. The two IR rules are about the **pointer value**, not about the name: `C009` (unchecked `malloc`) and `C010` (use after `free`) follow that value through the CFG — a `NULL` comparison on a path that reaches the use cancels the finding, **and so does its negation, `if (!p)`: for a pointer that is the same check written the other way round**, **and so does the plain truthiness test, `if (p)`: C compares a pointer with null implicitly when it is used as a condition, so the comparison is never written down**, `free(p); return NULL;` is not a use after free, and `*out = malloc(...)` is an unchecked result even though the pointer is in no local variable. Every statement's instructions carry **that statement's own location**, so a finding points at the line of the code it is about — an allocation inside a `return` included. Two limits stay: an IR finding carries no snippet, so the per-`(path, fingerprint)` dedupe leaves **one** finding per file and rule. The same collapse happens to a tree-sitter rule whose **primary capture is a constant** — `MB008`'s is the string `"C"`, `MB001`'s is `@process`, `MB002`'s is `@fs`, `JS001`'s is `eval` — so the second and later occurrences in one file are dropped. The tree-sitter C grammar is a **separate** vendored component, but it reads the **same** preprocessed text as the MCIL front end, so the two cannot disagree about what the program is. The IR pass exists on `native` and `wasm` only. |
| MoonBit grammar | the vendored grammar carries three local patches: hyphenated package names, the **ASI** decision on a line that starts with `!`, and **CRLF line endings**. Since 0.4.1 a CRLF checkout parses — before it the automatic-semicolon scanner accepted only `\n`, so every CRLF file reported a syntax error that was not in the source, and the MoonBit rules matched nothing at all. The ASI patch is the same shape: upstream removes the semicolon when a line starts with `!` followed by `(`, `!` or `=`, and that is right for `!=` — a **binary** operator — and wrong for `!(x)` and `!!(x)`, which are **prefix** expressions and start a statement of their own. With the semicolon left out, a `!(...)` line after a block was glued to the block and the whole file was reported as a syntax error that was not in the source. The **MoonBit compiler** is the authority and it splits the two, so the patch follows the compiler. A bare `try { ... }` with **no** `catch` clause is still not accepted. |
| Reports | six formats, one analysis. The findings table is **never truncated** — every finding is rendered. The Markdown report's diagrams draw the first **12** findings and say so; the skipped-files table names **8** examples per reason. |
| Sharding | `--shard i/n` splits by a FNV-1a hash of the relative path, so the shards agree across platforms. The merged shard report is **byte-identical** to a single run. |
| Baselines | `--baseline <report.json>` matches on `(primary.path, fingerprint)`, so a formatting-only edit does not count as a new finding while the same snippet in two different files does not suppress the other (a minimal entry without a path keeps the fingerprint-only meaning). A run with a baseline reports how many hits it suppressed (`baseline_suppressed: N` on the console, `stats.baseline_suppressed` in JSON) and keeps `baselineState` in SARIF. `--write-baseline <path>` writes this run's JSON report to `<path>` so it can be passed to `--baseline` directly (the console prints `baseline: <path>`). |
| Dataflow | the CFG + worklist engine (`libs/dataflow`) is **not wired into the scan** — it is in the tree, and nothing calls it. |
| Backends | `native` and `wasm` do everything. `js` and `wasm-gc` have no filesystem and no process, so they scan only the sources handed to them with `--source`. |
| Not implemented | it is **not** a compiler (it parses source, it does not build it), **not** a proof (a file without a finding is not a proof that the file is safe), and **not** a claim of zero false positives — the fixture rates in [Verification](#verification) are for the current rule set, and they move when the rules move. |

---

## Per-language rule and sink coverage

A zero-finding language is not evidence of clean code unless that language's
rules and sinks are known to work. `scripts/qa/lang_selftest.py` prints the
per-language coverage matrix, and with `--scan <exe>` runs every rule's
`positive.*` and `negative.*` fixture as a **per-language self-test probe**:

```sh
python scripts/qa/lang_selftest.py \
    --scan _build/native/debug/build/apps/scan/scan.exe
```

Measured on this tree (all 88 rules passed their positive and negative probes):

| Language | Rules | Taint sources | Sanitizers | Taint sinks | Self-test |
|---|---:|---:|---:|---:|---:|
| C | 10 | 7 | 3 | 5 | 10 / 10 |
| C++ | 10 | 6 | 3 | 6 | 10 / 10 |
| C# | 1 | 0 | 0 | 0 | 1 / 1 |
| Go | 1 | 0 | 0 | 0 | 1 / 1 |
| Java | 10 | 8 | 5 | 3 | 10 / 10 |
| JavaScript | 10 | 10 | 5 | 5 | 10 / 10 |
| JSON | 10 | 0 | 0 | 0 | 10 / 10 |
| MoonBit | 12 | 5 | 3 | 4 | 12 / 12 |
| PHP | 1 | 0 | 0 | 0 | 1 / 1 |
| Python | 12 | 11 | 5 | 5 | 12 / 12 |
| Rust | 1 | 0 | 0 | 0 | 1 / 1 |
| TSX | 5 | 5 | 2 | 2 | 5 / 5 |
| TypeScript | 5 | 7 | 4 | 3 | 5 / 5 |

**Reported gaps.** The script lists any language with rules but no taint
configuration (or no sinks) under `GAPS` instead of letting it pass silently:
currently C#, Go, JSON, PHP and Rust have rules but no taint manifest block,
so taint analysis reports `not-applicable` for them. The Python probe that
found `os.system(cmd)` unreported is now covered by `PY012`; `os.popen` and
other wrappers remain uncovered and are where the next rule should start.

## Verification

`scripts/verify.sh` is the **single authority of the gate**: 14 steps, a
fixed order, and CI runs the very same script.

| Step | What it does |
|---:|---|
| 1 | resolve dependencies (a best-effort check populates `.mooncakes`) |
| 2 | apply the grammar compatibility patch (idempotent; the grammars are vendored, this is the backstop) |
| 3 | grammar compatibility gate (fails if any vendored binding is unpatched) |
| 4 | `moon check` — **all four backends** |
| 5 | `moon test` — **all four backends** |
| 6 | `moon fmt --check` + the Mermaid syntax of this README's diagrams |
| 7 | rules-validate acceptance (exit codes 0 / 2, with line and column diagnostics) |
| 8 | cram end-to-end (**65 cases**) |
| 9 | the golden rule pack check (88 rules, detection ≥ 90 %, false positives ≤ 10 %) |
| 10 | the line coverage gate (`libs/**` aggregate ≥ 90 %, every file ≥ 75 %) |
| 11 | shard equivalence (the merged report is **byte-identical** to a single run) |
| 12 | the WASM target build (produces `scan.wasm`) |
| 13 | the C IR regression (MCIL CFG baseline and the IR-only rules) |
| 14 | the resident daemon (cache reuse, determinism, the gate, the baseline, shutdown) |

Measured on the current tree: `scripts/check_golden.py` reports a **detection
rate of 100 % (88/88) and a false-positive rate of 0 %** on the negative
cases. The coverage gate: `libs/**` aggregates **90.6 %** (4148/4577, floor
90 %) and every file is ≥ 75 % (floor 75 %). The unit suite is **479 / 479** on
`native` and `wasm`, **392 / 392** on `js` and **391 / 391** on `wasm-gc`;
`moon check` is **329 / 329 / 11 / 10 warnings and 0 errors** on the four
backends.

**These counts move with the tree, so a release re-measures them instead of
carrying them forward.** MEASURED when this paragraph was last stale: the
**0.4.10** tag reports **320 / 320** on `native` and `wasm`, **246 / 246** on
`js` and **245 / 245** on `wasm-gc`, while the paragraph then said 316 / 316,
242 / 242 and 241 / 241 — the **4** it was short by were added before that
release and the number was never re-measured. The 0.4.11 round added **9** (the
trust anchor's four shapes and the two manifest-vocabulary errors), so
**320 + 9 = 329**. The 0.4.12 round adds **64**, and the composition is
checkable rather than asserted: **20** macro tests and **35** branch tests in
`libs/c-preproc`, **7** report-destination tests in
`src/command/destination_test.mbt`, and **2** in `libs/lang-c/analyze_test.mbt`
— **64** exactly, which is `393 − 329`. The two `lang-c` tests are not part of
the `js` and `wasm-gc` suites, so those two read `255 + 62 = 317` and
`254 + 62 = 316`. The post-0.4.14 QA round adds **14**: **4** taint
declaration-source tests (the MoonBit declaration/local cases, the Python
`keyword_argument` case and the parameter case), **5** literate-extraction
tests, **1** registry `.mbt.md` test, **1** orchestrator literate test, **1**
rule `snippet_capture` parse test, **1** query-engine `snippet_capture` test
and **1** Markdown confidence-note test — **14** exactly, which is `407 − 393`.
The non-BMP reader fix adds **3**: **1** literate-reading test in
`libs/source-file/literate_test.mbt` (a `.mbt.md` that carries a character
outside the BMP used to abort the scan in `Option::unwrap[Char]`), **1**
C-preprocessor test in `libs/c-preproc/preproc_test.mbt` (a C file with an
emoji aborted at `strip_cr`), and **1** MCIL-lexer test in
`libs/lang-c/analyze_test.mbt` (the same file aborted at `Lexer::peek`) —
**3** exactly, which is `410 − 407`, and brings the suite to **410 / 410**.
The orchestrator test and the `lang-c` test are filesystem-side and not part
of the `js` and `wasm-gc` suites, so those two read `317 + 15 = 332` and
`316 + 15 = 331`. Since then the taint/skip/baseline round and this round's
two `moon_mod_version` tests in `libs/report/context_test.mbt` bring the
current suite to **417 / 417** on `native` and `wasm`, **339 / 339** on `js`
and **338 / 338** on `wasm-gc`. The pyroduct round adds **18**: **7**
suppression tests (3 in `libs/scoring/scoring_test.mbt`, 2 in
`libs/orchestrator/scan_core_test.mbt`, 1 in `libs/report/render_test.mbt` and
1 in `libs/cache/cache_test.mbt`), **8** exported-function taint tests in
`libs/taint/taint_exported_test.mbt` and **3** constant-folding tests in
`libs/query-engine/engine_test.mbt` — **18** exactly, which is `435 − 417`.
The cache test lives in a `native`/`wasm`-only package, so the `js` and
`wasm-gc` suites read `339 + 17 = 356` and `338 + 17 = 355`.
The tesseract round adds **7**: **2** `--exclude` pruning / default
`.repos` exclusion tests in `libs/source-file/source_file_test.mbt`, **4**
single-file-target / `--exclude`-pruning tests in
`libs/orchestrator/scan_integration_test.mbt`, and **1** `--self-check`
positive/negative-control test in `src/command/scan_test.mbt` — **7** exactly,
which is `442 − 435`. The six filesystem-side tests do not compile on `js` and
`wasm-gc`, so those suites read `356 + 1 = 357` and `355 + 1 = 356`.
The post-0.4.16 QA round adds **19**: **8** comment-aware / MSVC-aware
C-preprocessor tests in `libs/c-preproc/preproc_test.mbt`, **6** guard
modelling tests in `libs/taint/taint_guard_test.mbt`, **1** extra-manifest
merge test in `libs/taint/taint_merge_test.mbt`, **2** `--taint-extra`
orchestrator tests in `libs/orchestrator/taint_extra_test.mbt`, **1** console
guard-reason test in `libs/report/render_test.mbt` and **1** `test-file` skip
test in `libs/source-file/source_file_test.mbt` — **19** exactly, which is
`461 − 442`. That last test is filesystem-side and does not compile on `js`
and `wasm-gc`, so those suites read `357 + 18 = 375` and `356 + 18 = 374`.
The causalnex-QA follow-up round adds **6**: **1** `is_test_path` predicate
test in `libs/core-model/testpath_test.mbt`, **1** `project-metadata`
discovery test in `libs/source-file/source_file_test.mbt`, **1** console and
Markdown test-path summary test in `libs/report/render_test.mbt` and **3**
callee-source tests in `libs/taint/taint_declaration_test.mbt` — **6**
exactly, which is `467 − 461`. The `project-metadata` discovery test is
filesystem-side and does not compile on `js` and `wasm-gc`, so those suites
read `375 + 5 = 380` and `374 + 5 = 379`.
The MAKED-QA follow-up round adds **12**: **2** baseline tests in
`libs/core-model/baseline_test.mbt` (the same snippet in another file is not
suppressed; a minimal path-less entry still matches), **3** `exported_param_trust`
tests in `libs/taint/taint_exported_test.mbt` (operator, untrusted, explicit
unknown), **1** unknown-trust rejection test in `libs/taint/taint_merge_test.mbt`,
**2** console tests in `libs/report/render_test.mbt` (skipped test paths point at
`--include-tests`; the default refuted summary is capped and the detail stays
opt-in) and **4** Markdown tests in `libs/report/markdown_test.mbt` (§1.1/§1.2 split
and Invocation, the Verdict column on an unresolved finding, the skipped test-file
hint, and the reproduction note's default output location) — **12** exactly,
which is `479 − 467`. Every one of them is in a pure package, so the `js` and
`wasm-gc` suites read `380 + 12 = 392` and `379 + 12 = 391`.

Steps 4 and 5 run all four backends because the module declares four backends
in `moon.mod` — **a backend that does not compile is a backend the
declaration is wrong about**.

Step 6 parses this README's diagrams with the **official** Mermaid parser, so
a diagram that would not render is caught before it is pushed. The parser is
not vendored (it is a 2 MB npm tarball); the gate **says so and skips** the
check when it is absent, because a gate that cannot run says so out loud
rather than passing quietly. Step 9 renders a report and parses the diagrams
in it with the same parser.

**What the CI actually runs**: `windows-latest` and `ubuntu-latest`, with the
toolchain pinned to `0.10.21+06da1ed44` and `moon` to `0.1.20261117` — the
workflow installs the pinned toolchain, checks that the installed version
matches, and then calls `bash scripts/verify.sh`. One failing platform does
not hide the other's result (`fail-fast: false`).

**The MoonBit grammar is checked against a real tree, not only the fixtures.**
Measured on the **git checkout** of `riantr/moonbit_doubleML` at tag `v0.158.0`
— 247 `.mbt` files, every one of them CRLF, the shape a Windows clone with
`core.autocrlf=true` produces — the published **0.4.5** artifact reports **0
parse warnings** and all 247 files parse. The published **0.4.0** artifact
reports **1,138** warnings across **245** files on that same tree: the
automatic-semicolon scanner accepted only `\n`, so on CRLF it never inserted a
semicolon, every line was glued to the next one, and the scanner reported
syntax errors that were **not in the source** — with the MoonBit rules
matching nothing, because the trees were broken. The fixture tree cannot catch
that class of bug, because every fixture in this repository is LF. The
registry's package of that version is a **different** tree — 218 `.mbt` files,
all LF, no Python files — because the repository itself carries mixed line
endings and the registry serves the blobs as they are.

**What is NOT verified, stated plainly**:

- **No production-load claim.** The numbers in this README are measurements of
  *this* tree and *this* machine. They are not a benchmark, and no comparison
  against another scanner is claimed.
- **The fixture rates are the current rule set's rates.** 100 % detection and
  0 % false positives are measured over 88 synthetic fixture directories, one
  positive and one negative **file** each — the negative file may hold several
  cases, as `PY009` and `PY010` do. They are not a sample of real code, and
  they say nothing about a rule the pack does not have.
- **A real tree reports false positives the fixture gate cannot see.** Measured on
  the **git checkout** of `riantr/moonbit_doubleML` at tag `v0.158.0` — 247
  `.mbt` files and 36 Python files — the published **0.4.2** artifact reports
  **15** findings there, and **all 15** were false positives against the rules'
  own stated intent: 14 were `PY010` (an `assert` inside a numerical validation
  script, while the rule says "assert used for **security** check") and one was
  `PY009` (`hashlib.md5` used as a content fingerprint in a duplicate-code
  detector). The pack of that release had exactly **one** rule with **no condition at
  all**, and it was `PY010`: a rule that fires on every `assert` in a codebase
  has a precision that is a property of the codebase, not of the rule. The
  published **0.4.5** artifact reports **1** on that same checkout — the 14
  numeric asserts are gone because `PY010` now needs a security word in the
  `assert`, and the one that remains is the MD5 fingerprint, which is
  **accepted**: no rule on this evidence can tell a content fingerprint from a
  password digest, and one that claims to is lying. The fixture gate cannot
  measure this class of thing, because each fixture is a handful of
  hand-written lines. **The registry's package of that version is a different
  tree** — 218 `.mbt` files, no Python files — and the published 0.4.5 reports
  **0** findings on it, as does this tree's 0.4.9 build.
- **The C front end is measured on one tree, and the C rules are not covered
  by the fixture gate the way the other rules are.** Measured on
  `riantr/moonbit_openssh@0.2.4` — a tree with **68** C/H files — **60** of
  them failed to parse before 0.4.3 (a typedef that lived in a header was an
  unknown type name), so the C rules fired on **nothing** and the C FFI layer of
  that tree was never read at all. After the front-end fix **63** of the 68
  parse and are analyzed — **61** after 0.4.3, and **63** after 0.4.5, which
  reads the body of an `#if 0` as the dead code it is. The **5** that still fail
  all fail for the same
  reason — a macro that expands to a statement — and each is reported as a
  warning instead of being analyzed. The IR rules then reported **9** `C009`
  and **9** `C010` findings there, and **all 18** were checked by hand against
  the source: **15** were false positives (`if (p == NULL) return -1;` after a
  `malloc` is a **checked** result, and `free(p); return NULL;` is not a use
  after free) and **3** were true positives. After the rules were rewritten to
  follow the pointer value through the CFG, the tree reports **3** `C009`
  findings and **0** `C010`. That is a measurement of **one** tree and **two**
  rules: the C precision is not characterized, the 5 files that fail to parse
  are not analyzed at all, and the 3 findings are 3 files — a second unchecked
  `malloc` in `triple_check/sha256/main.c` is **not** reported, because an IR
  finding carries no snippet and the dedupe is per `(path, fingerprint)`.
- **The same collapse happens to a tree-sitter rule whose snippet capture is a
  constant, and it is not limited to the C rules.** The fingerprint is
  `sha256(rule_id + "|" + snippet)` and the snippet is the primary capture
  unless the rule names a `snippet_capture`, so a rule that captures a
  **constant** gives every one of its findings in a file the same fingerprint,
  and the dedupe keeps **one** of them — the **strongest claim** in the group,
  and the first in the file when the claims are equal.
  MEASURED on the **67**-tree Workbuddy sweep of the 12-06 round, with the
  **0.4.8** rule pack:
  `MB008` (`extern "C"`, snippet `"C"`) matched
  **126** times across **6** files and reported **6** — `winappdbg/ffi.mbt`
  declares **52** `extern "C"` functions and reports **one**; `MB002`
  (`@fs.read_file`, snippet `@fs`) matched **8** times across **4** files and
  reported **4**; `MB001` (`@process.run`, snippet `@process`) matched **3**
  times in **1** file and reported **one**. The cost is a real false negative
  and not only a count: `moonbit_EMET/cmd/emetctl/main.mbt` reads **two**
  user-supplied paths — `@fs.read_file(args[1])` and `@fs.read_file(args[2])` —
  and only the first is ever reported **under that pack**. `MB002` is the rule
  repaired since: it carries `"snippet_capture": "call"`, so the snippet is the
  call text (`@fs.read_file(args[1])` against `@fs.read_file(args[2])`), the
  two reads no longer share a fingerprint, and a scan reports both. `MB008`
  and `MB001` still have a constant snippet; for them the fingerprint is left
  as it is, because the baseline comparison depends on it: `--baseline` matches
  on `(path, fingerprint)` so that a formatting-only edit is not a new finding
  while the same snippet in another file is, and that is a separate decision
  from the dedupe's.
- **A second tree, measured on `riantr/moonbit_openssl@0.1.0`, shows what the
  front end still cannot do.** That tree has **3** C/H files, and the scanner
  reports **11** parse warnings on them, and they split **2** MCIL front-end
  failures against **9** tree-sitter `syntax error`s — the same files, two
  parsers, and the tree-sitter C grammar is the one that reports most of them.
  The **2** MCIL failures are the **macro boundary**: a macro that stands where
  a declaration specifier belongs (`MOONBIT_FFI_EXPORT` in front of a
  definition) is an unknown identifier there, so the front end reads it as a
  type name and then wants a `;`. Removing that one line — and nothing else —
  makes the file parse in **both** parsers, which is how the boundary was
  isolated. The C11 **`_Noreturn`** specifier failed in one of those two files
  before 0.4.6 and is fixed now: that file still fails, but on the macro, one
  line further down. The macro boundary is not fixed, because expanding macros
  is a missing subsystem and not a patch.
- **A file over 8 MiB is skipped, and `--max-bytes` is how the scan reaches it
  anyway.** `DEFAULT_MAX_BYTES` is **8,388,608** bytes. MEASURED on
  `riantr/moonbit_openssl@0.1.0`: the `vectors/nist_test.json` test vector
  is **18,009,307** bytes, so at the default limit it is reported as
  `too-large` and **not** scanned. The skip is **named** in the report's §8,
  so a reader sees it, and `--max-bytes 18009307` brings the file into the
  scan. Before this round the limit was a constant inside the scanner and
  nothing in the CLI could change it, so a tree that keeps its vectors in
  the source directory lost them from the scan.
- **The gate covers the module, not the world.** It proves that this tree
  compiles on four backends, that its own rules fire on its own fixtures and
  that its reports are deterministic. It does not prove that the scanner
  finds a vulnerability in a module it has never seen.
- **The `js` and `wasm-gc` backends are only partly exercised end to end.**
  Their unit suites run, and `--source` works, but a directory scan and
  `moon fetch` need a filesystem those two do not have.
- **The Mermaid check is skipped when the parser is absent.** The gate says
  so rather than passing quietly, but a green run without the parser is not
  the same as a green run with it.

---

## The host contract

The published wasm artifact is **not self-contained**. It asks the host for
every symbol it needs, and the host has to provide each one. MEASURED on the
published **0.4.10** artifact — the file the registry serves,
`~/.moon/registry/cache/assets/riantr/LunaShield/0.4.10/LunaShield.wasm` — by
`scripts/qa/wasm_imports.mjs`, which reads the artifact's own import section;
it is not inferred from the source:

| Import module | Symbols | Provided by |
|---|---:|---|
| `moonbitlang/async` | 96 | the user's own toolchain, its core |
| `__moonbit_fs_unstable` | 4 | the user's own toolchain, its core |
| `wasi_snapshot_preview1` | 4 | the host runtime's WASI |
| `moonbitlang/core` | 1 | the user's own toolchain, its core |

**105** symbols in total. **And the contract belongs to the build that
produced the artifact, not to this tree's source.** MEASURED: this tree's own
`wasm` build — `_build/wasm/debug/build/apps/scan/scan.wasm`, **8,900,910 B** —
asks for **109** symbols in a different shape (`moonbitlang/async` 94,
`__moonbit_fs_unstable` 13, `wasi_snapshot_preview1` 2), and so did the
published **0.4.7** and **0.4.8** artifacts. The published 0.4.8, 0.4.9 and
**0.4.10** artifacts ask for **105** in the **same** shape, and the source
between those publishes changed by more than a version string — it carried the
repairs. So the difference is not in the source at all: the runtime that built
the published artifact hands out `env/get_env_var` from `moonbitlang/core` and
`args_get`/`args_sizes_get` from WASI, where the pinned toolchain routes both
through `__moonbit_fs_unstable`.
So the published artifact's contract is a fact about **that** build, and a
reader's host has to satisfy the contract the published artifact states, not
the one this tree's build states.

That same published file is **5,831,348 B**, where the published 0.4.9 artifact
was **5,831,181 B**. Its SHA-256 is
**f8d75fce45d73841f8512f1bc97028d6992cef2e27c9fa4aac0b6b7069da3707**, while the
registry's own `checksum` for the version is
**28a91a27c16c2ef555c261f2a7f5dfe4f2638a0f0f5ca36596a6df6eae499fef** — the two
are over different files, and the registry's is the one it publishes.

The registry builds the artifact itself, so the published file is **not**
byte-identical to a local build, and its size is a fact about that build and
not about this tree. MEASURED: a local release build of the v0.4.4 source is
**6,257,444 B**, where the published 0.4.4 artifact is **5,841,801 B**. Quote
the registry's own number when you need the size of the published file.

What the host provides is the **user's** toolchain, not this module's pin, so
the floor is the **toolchain version** and not a dependency version.

---

## Quick Start

### Scan a published module — no dependency, no changes

```sh
moonx riantr/LunaShield@latest riantr/moonbit_markdown@latest
```

`moonx` downloads the **prebuilt wasm** that mooncakes built for the published
version, caches it, and runs it — no clone, no local build, and no install
step. The target is a registry coordinate (`author/module[@version]`) or a
path, and it is **required**: an empty target slot is an argument error
(exit code 2), not a scan of the current directory. `--dir .` is the explicit
spelling of "the current directory". For a reproducible QA run, **pin both
versions** (`moonx riantr/LunaShield@0.4.18 riantr/moonbit_markdown@0.1.4`)
instead of resolving `@latest` at run time; `@latest` stays accepted.

### Scan the same target again — for a fraction of the time

```sh
# the second run reuses the per-file results of the first
moonx riantr/LunaShield@latest riantr/moonbit_markdown@latest --incremental
```

`--incremental` is the difference between paying for the whole tree on every
commit and paying only for what changed. Measured here with the native binary
on the same published module: **10,606 ms cold, then 147 ms** with
`cache: 56 hit, 0 miss` — and the findings are identical either way. The
numbers are in [Features](#features); the cache directory is
`.lunashield-cache` unless `--cache-dir` says otherwise.

### Run it from a checkout

```sh
# scan a published module; @latest is resolved once and pinned
moon run apps/scan --target native -- riantr/moonbit_markdown@latest

# a local tree, with the Markdown report written next to it
moon run apps/scan --target native -- tests/fixtures --format markdown --out out

# the same tree again, with the previous run's results reused
moon run apps/scan --target native -- tests/fixtures --incremental

# an inline source: no filesystem, so it works on every backend
moon run apps/scan --target wasm-gc -- --source 'app.py=eval(user_input)' --format console
```

The binary is `_build/native/debug/build/apps/scan/scan.exe`, and the root
package's is `_build/native/debug/build/LunaShield.exe`.

### The self-check

Self-check the tool itself before trusting a clean scan (a zero-finding run
without positive controls is not evidence of coverage):

```sh
scan.exe --self-check
bash scripts/verify.sh
python scripts/gen_rulepack.py --check
python scripts/qa/lang_selftest.py --scan _build/native/debug/build/apps/scan/scan.exe
```

`--self-check` runs in the same mode as the scan, against the embedded rule
pack, on all four backends and without a target or filesystem. It plants five
positive controls — one per rule family: `JS001` (`eval`), `PY001` (`eval`),
`PY012` (`os.system`), `MB001` (`@process.run`) and `C001` (`system()`) — plus
one safe negative control, and prints the scope it read:

```text
self-check: 5/5 positive controls fired, 1/1 negative controls silent
scope: 6 files scanned, 127 bytes, 88 rules enabled, taint off
```

A failing control exits **3** (internal failure), never 1; exit 0 means every
planted positive fired and the negative stayed silent. `--self-check` cannot
be combined with a target, `--source`, or `--rules` (exit 2). `--help` lists
`--self-check` and the two source-tree gate commands. `gen_rulepack.py --check` verifies the
generated rule pack **and** the claims it depends on: the README rule table
matches `rules.json` per language and in total, and every `rule_id` has at
least one `positive.*` fixture. `lang_selftest.py` is the per-language
positive control: it prints the rule/sink coverage matrix, reports uncovered
languages as gaps, and scans every rule's positive and negative fixture
through the built binary. `verify.sh` is the full gate (unit tests on
four backends, cram, golden fixtures, rule validation, sharding, daemon,
formatting, Mermaid, coverage).

The target slot pointed at this module itself:

```sh
moonx riantr/LunaShield@0.4.18 riantr/LunaShield@0.4.10
```

Measured on **this tree's build** scanning the **published 0.4.8 module** — the
tree the registry served for 0.4.8, 582 files (test code is skipped by default
and counted in `skipped`):

```text
LunaShield 0.4.18
files: 167 scanned, 415 skipped, 49 raw hits, 3525874 bytes
parsed: 166 fully parsed, 1 with parse errors (warnings name the IR rules skipped)
rules: 88 enabled
skipped_by_reason: test-file 306, unregistered-language 71, project-metadata 38 (pass --include-tests to scan test paths)
unregistered_by_extension: mbti 35, md 18, (none) 13, sh 4, tsv 1 (pass --list-skipped to list them)
findings: 34 (critical 0, high 28, medium 6, low 0, info 0)
funnel: 49 raw hits -> 15 refuted pruned -> 34 findings
confidence: 26 confirmed, 0 refuted, 8 unverified
refuted_pruned: 15
refuted_hit: apps/rules-validate/main.mbt:61:3 MB002 [medium] (pruned; reason: operator-trust)
refuted_hit: libs/orchestrator/tree.mbt:80:29 MB002 [medium] (pruned; reason: operator-trust)
refuted_hit: libs/source-file/discover.mbt:196:18 MB002 [medium] (pruned; reason: operator-trust)
refuted_hit: scripts/qa/taint/probes/copy/c_positional_write/main.c:4:3 C006 [high] (pruned; reason: operator-trust)
refuted_hit: scripts/qa/taint/probes/copy/js_member_fixed/main.js:4:3 JS001 [high] (pruned; reason: no-source)
refuted_hit: ... and 10 more (pass --show-refuted to list them)
warnings: 31
```

Over the **published 0.4.10 module** (583 files) — the self-check the command
above performs — **this build** reports **34** findings over **167** scanned
files; the one extra file is one more `test-file` skip (308 against 307):

```text
LunaShield 0.4.18
files: 167 scanned, 416 skipped, 49 raw hits, 3534292 bytes
parsed: 166 fully parsed, 1 with parse errors (warnings name the IR rules skipped)
rules: 88 enabled
skipped_by_reason: test-file 307, unregistered-language 71, project-metadata 38 (pass --include-tests to scan test paths)
unregistered_by_extension: mbti 35, md 18, (none) 13, sh 4, tsv 1 (pass --list-skipped to list them)
findings: 34 (critical 0, high 28, medium 6, low 0, info 0)
funnel: 49 raw hits -> 15 refuted pruned -> 34 findings
confidence: 26 confirmed, 0 refuted, 8 unverified
refuted_pruned: 15
refuted_hit: apps/rules-validate/main.mbt:61:3 MB002 [medium] (pruned; reason: operator-trust)
refuted_hit: libs/orchestrator/tree.mbt:80:29 MB002 [medium] (pruned; reason: operator-trust)
refuted_hit: libs/source-file/discover.mbt:196:18 MB002 [medium] (pruned; reason: operator-trust)
refuted_hit: scripts/qa/taint/probes/copy/c_positional_write/main.c:4:3 C006 [high] (pruned; reason: operator-trust)
refuted_hit: scripts/qa/taint/probes/copy/js_member_fixed/main.js:4:3 JS001 [high] (pruned; reason: no-source)
refuted_hit: ... and 10 more (pass --show-refuted to list them)
warnings: 31
```

The 31 warnings are **29** `unknown rule id ... in sast-ignore directive`
warnings from source comments that embed directive text (the strict
suppression parser reports each unknown id as a warning and suppresses
nothing) and **2** MoonBit syntax errors on the taint probe
`scripts/qa/taint/probes/generic/mb_generic/main.mbt` — the fixture MCIL
warnings are gone because `tests/` is skipped as `test-file`. The flags are in
[CLI reference](#cli-reference).

**A checkout is not the package.** The published **0.4.10** module is **583
files**, where the published 0.4.8 one held **582**; the registry leaves out
the dot-files, the CI workflows, and everything a
**nested** `.gitignore` excludes. This scanner reads only the **root-level**
`.gitignore` and `.sastignore`, so a checkout holds files the package does not
— on this module `libs/source-file/testdata/secret.js` and
`libs/source-file/testdata/ignored/skip.js` are skipped by default as
`test-file` (the `testdata` segment); with `--include-tests` and `--taint off`
they surface as two `JS001` findings, while under the default `strict` they
are refuted `no-source` and pruned — and files the root
`.gitignore` matches reach §8 as `ignored` skips; operator
`--ignore`/`--exclude` matches are recorded separately as
`excluded-by-operator`. `_build/`, `.mooncakes/`, `.repos/`,
`node_modules/`, `target/` and `.git/` are excluded **by name** (the walker
never descends into them), so they contribute none. The
counts above are the ones a user of the published module gets.

---

## Gates and drift detectors

- `moon test` pins the fixture's findings: the C, Python, JavaScript and
  MoonBit rule families, the fingerprint of a finding, and the suppression
  comments.
- `moon test` also pins the **grammar patches**, one regression per patch:
  the MoonBit automatic semicolon before a line that starts with `!(`, the
  UTF-8 BOM in the C lexer, and the body of an `#if 0` as dead code. Each
  test fails against the unpatched grammar — MEASURED: all three fail on the
  pre-fix sources and pass on the fixed ones.
- `scripts/verify.sh` fails on a formatter drift, an unpatched vendored
  grammar, a failing backend, a coverage drop below 90 %, a shard mismatch, a
  golden regression or a Mermaid diagram that does not parse.
- `scripts/check_golden.py` measures every rule against its own fixture
  directory: detection ≥ 90 % and false positives ≤ 10 %, with the positive
  and the negative case matched against `expected.json`.
- `scripts/check_sharded.py` proves that the merged shard report is
  byte-identical to a single run.
- `scripts/check_daemon.py` covers the resident daemon: cache reuse,
  determinism, the exit-code gate, the baseline and the shutdown.
- `scripts/gen_rulepack.py --check` fails if any generated file has drifted —
  the rules, the manifest, the embedded constants and every fixture. The
  manifest's digests are computed over the exact bytes, so an editor that
  rewrites the line endings breaks the check.
- `scripts/vendor_grammars.py --check` verifies what is committed under
  `grammars/ts/`.
- `scripts/qa/wasm_imports.mjs` reads a wasm artifact's import section and
  prints the host contract above. It is a **QA helper, not a gate step**: point
  it at `_build/wasm/debug/build/apps/scan/scan.wasm` and it prints the table
  from the artifact's own bytes. Point it at the **published** artifact
  instead — the `LunaShield.wasm` the registry serves, which lands in the local
  registry cache under
  `~/.moon/registry/cache/assets/<namespace>/<module>/<version>/` — and it
  prints the same table.
- `scripts/qa/check_mermaid.mjs` parses this README's diagrams and a
  rendered report's diagrams with the official Mermaid parser.
- Determinism: two runs produce byte-identical
  `LunaShield-0.4.18-findings.json` and `LunaShield-0.4.18-findings.md`, and
  so does a run with a warm incremental cache — the cache changes the time,
  never the result.

---

## Used By

- `apps/scan` — the executable in this module, the command line over the same
  library.
- `src/command` — the CLI implementation, shared by `apps/scan` and the root
  package that `moonx` resolves.
- `scripts/` — the acceptance gates, the rule pack generator and the QA
  helpers.
- `tests/` — the unit tests, the cram end-to-end suite and the 88 golden
  fixture directories.

Outside this repository: **none that the registry knows about.** The registry
lists 0 dependents for `riantr/LunaShield`, and nothing is claimed here that
cannot be named.

---

## Attribution and licence

- Licence: MIT (see `LICENSE`).
- The 11 community tree-sitter grammars under `grammars/ts/` are vendored
  from `moonbit-community` with their **upstream licences** kept beside
  them, and each carries the patch that makes it compile under the pinned
  toolchain.
- The vendored MCIL front end under `grammars/mcil/` is MoonBit's own C IR
  code, and it carries **local patches** — an unknown type name is an opaque
  type, a `#define` that continues onto the next line is skipped with its
  directive, a token's location is taken after the whitespace, and a
  `__declspec` in a block-scope declaration is accepted. Each one is
  documented, with the measurement that motivated it, in
  `grammars/mcil/README.md`.
- The vendored MoonBit tree-sitter binding under `grammars/moonbit/` carries
  the same one-line compatibility patch.
- The rule pack is **generated**, not hand-written: `scripts/gen_rulepack.py`
  is the source of truth for `rules.json`, `manifest.json`, the embedded
  constants and every fixture, and `manifest.json` holds SHA-256 digests over
  the exact file bytes.
- `scripts/vendor_grammars.py --check` verifies what is committed under
  `grammars/ts/`. Each vendored grammar directory carries its own `README.md`
  naming the upstream package and version, the files that were kept, the
  patch that was applied, and the upstream licence beside it.
