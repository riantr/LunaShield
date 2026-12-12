# moonbit_KuiwanCodeSecurity MB002 sast-mbt/libs/cache/cache.mbt:209

TREE: moonbit_KuiwanCodeSecurity
RULE: MB002
PATH: sast-mbt/libs/cache/cache.mbt
LINE: 209
COLUMN: 14
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the key component is a SHA-256 hex and the dir is the --cache-dir option; both are tool-controlled

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
