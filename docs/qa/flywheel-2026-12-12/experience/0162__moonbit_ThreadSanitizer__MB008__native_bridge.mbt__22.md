# moonbit_ThreadSanitizer MB008 native/bridge.mbt:22

TREE: moonbit_ThreadSanitizer
RULE: MB008
PATH: native/bridge.mbt
LINE: 22
COLUMN: 8
CONFIDENCE: high
CLASS: other
VERDICT: by design
SLOT: hold

only integers cross the boundary, so there is no unsafe memory surface behind the declaration

The round read this site's code and judged that nothing is wrong here: the site is deliberate, or the rule is reporting the tool's own architecture. Nothing is owed.
