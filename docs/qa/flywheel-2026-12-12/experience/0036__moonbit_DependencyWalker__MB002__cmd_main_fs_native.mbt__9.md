# moonbit_DependencyWalker MB002 cmd/main/fs_native.mbt:9

TREE: moonbit_DependencyWalker
RULE: MB002
PATH: cmd/main/fs_native.mbt
LINE: 9
COLUMN: 13
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

every call site passes the operator's --file / --pkg paths

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
