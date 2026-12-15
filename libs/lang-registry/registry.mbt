///|
/// A registered language: scan key, file extensions and the grammar entry point.
///
/// `make_language` is stored explicitly because the TypeScript package exports
/// two different functions (`language_typescript` / `language_tsx`) while every
/// other package exports `language()`. Never infer the constructor from the id.
pub struct LanguageSpec {
  id : String
  extensions : Array[String]
  make_language : () -> @treesitter.Language
}

///|
/// Process-wide grammar cache. Materializing a grammar re-reads its tables, and
/// a scan resolves the same grammar once per file, so the handle is kept for the
/// lifetime of the process. Keyed by registration id, which is also the scan key.
let language_cache : Map[String, @treesitter.Language] = Map([])

///|
/// Number of grammar tables materialized since process start. Resident daemons
/// expose this so a client can prove the second scan reused the cache instead
/// of paying the table-construction cost again.
let grammar_load_count : Ref[Int32] = Ref::new(0)

///|
pub fn grammar_loads() -> Int32 {
  grammar_load_count.val
}

///|
/// Materialize the grammar for this registration (cached per id).
pub fn LanguageSpec::language(self : LanguageSpec) -> @treesitter.Language {
  match language_cache.get(self.id) {
    Some(l) => l
    None => {
      let l = (self.make_language)()
      language_cache.set(self.id, l)
      grammar_load_count.val += 1
      l
    }
  }
}

///|
fn spec(
  id : String,
  extensions : Array[String],
  make_language : () -> @treesitter.Language,
) -> LanguageSpec {
  { id, extensions, make_language, }
}

///|
/// Parse the lowercase extension of a POSIX-style path, without the dot.
/// Returns `None` for dotfiles and paths without an extension.
///
/// A REGISTERED extension may contain a dot (`mbt.md` is MoonBit literate
/// Markdown): the longest such suffix wins over the last-dot extension, or
/// `README.mbt.md` would resolve to `md` and be skipped as unregistered.
pub fn extension_of(path : String) -> String? {
  let base : String = match path.rev_find("/") {
    Some(i) => path[i + 1:].to_owned()
    None => path
  }
  let lower = base.to_lower()
  let mut best : String? = None
  let mut best_len = 0
  for s in all_language_specs() {
    for e in s.extensions {
      if e.contains(".") &&
        lower.length() > e.length() + 1 &&
        lower.has_suffix("." + e) &&
        e.length() > best_len {
        best = Some(e)
        best_len = e.length()
      }
    }
  }
  match best {
    Some(e) => Some(e)
    None =>
      match base.rev_find(".") {
        Some(0) => None
        Some(i) => Some(base[i + 1:].to_owned().to_lower())
        None => None
      }
  }
}

///|
/// Normalize a user-supplied extension: strip one leading dot, lowercase.
pub fn normalize_extension(ext : String) -> String {
  let trimmed = match ext.strip_prefix(".") {
    Some(rest) => rest.to_owned()
    None => ext
  }
  trimmed.to_lower()
}

///|
/// All registered languages: the six MVP grammars plus MoonBit (P4).
/// MoonBit uses a locally vendored binding (see `grammars/moonbit`), so its
/// constructor is `@tsmb.language` rather than a mooncakes package export.
pub fn all_language_specs() -> Array[LanguageSpec] {
  [
    spec("javascript", ["js", "jsx", "mjs", "cjs"], () => @tsjs.language()),
    spec("typescript", ["ts"], () => @tsts.language_typescript()),
    spec("tsx", ["tsx"], () => @tsts.language_tsx()),
    spec("python", ["py"], () => @tspy.language()),
    spec("java", ["java"], () => @tsjava.language()),
    spec("json", ["json"], () => @tsjson.language()),
    // MoonBit source files are `.mbt`, and a MoonBit LITERATE file is
    // `.mbt.md` (the toolchain treats it as MoonBit source whose code lives
    // in fenced blocks). An extension that no real file uses routes every
    // MoonBit file to `unregistered-language`, which silently disables all
    // ten MB rules instead of failing loudly.
    spec("moonbit", ["mbt", "mbt.md"], () => @tsmb.language()),
    spec("csharp", ["cs"], () => @tscs.language()),
    spec("go", ["go"], () => @tsgo.language()),
    spec("rust", ["rs"], () => @tsrust.language()),
    spec("php", ["php"], () => @tsphp.language_php_only()),
    spec("c", ["c", "h"], () => @tsc.language()),
    spec("cpp", ["cpp", "cc", "cxx", "hpp", "hh", "hxx"], () => @tspp.language()),
  ]
}

///|
/// All scan keys, in registration order.
pub fn language_ids() -> Array[String] {
  all_language_specs().map(fn(s) { s.id })
}

///|
/// All extensions, in registration order.
pub fn all_extensions() -> Array[String] {
  let out : Array[String] = []
  for s in all_language_specs() {
    for e in s.extensions {
      out.push(e)
    }
  }
  out
}

///|
/// Look up a registration by scan key (`javascript`, `typescript`, ...).
pub fn spec_by_id(id : String) -> LanguageSpec? {
  for s in all_language_specs() {
    if s.id == id {
      return Some(s)
    }
  }
  None
}

///|
/// Look up a registration by extension. Accepts `js` or `.js`, any case.
pub fn spec_by_extension(ext : String) -> LanguageSpec? {
  let want = normalize_extension(ext)
  for s in all_language_specs() {
    for e in s.extensions {
      if e == want {
        return Some(s)
      }
    }
  }
  None
}

///|
/// Look up a registration by file path using its extension.
pub fn spec_by_path(path : String) -> LanguageSpec? {
  match extension_of(path) {
    Some(ext) => spec_by_extension(ext)
    None => None
  }
}
