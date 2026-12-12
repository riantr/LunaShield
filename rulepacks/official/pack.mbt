///|
/// Version of this rule pack. Keep in sync with `manifest.json` and the
/// module's `moon.mod`; consumers can pin the MoonBit module version to get a
/// frozen rules snapshot.
pub const PACK_VERSION : String = "0.4.10"

///|
/// Number of rules in `rules.json` at publication time.
pub const RULE_COUNT : Int32 = 84

///|
/// The rule pack's own snapshot version, as the manifest records it. This is
/// the PACK version and not the taint spec format version: that one is the
/// `"version"` field inside `taint.json` and stays `1.0.0`.
pub const MANIFEST_VERSION : String = "0.4.10"
