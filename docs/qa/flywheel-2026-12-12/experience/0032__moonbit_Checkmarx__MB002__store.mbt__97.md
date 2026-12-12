# moonbit_Checkmarx MB002 store.mbt:97

TREE: moonbit_Checkmarx
RULE: MB002
PATH: store.mbt
LINE: 97
COLUMN: 16
CONFIDENCE: high
CLASS: other
VERDICT: false positive
SLOT: act

the id is filtered to ascii alphanumerics plus _ and - and rejected otherwise, so traversal is impossible; the scanner did not model the guard

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
