# moonbit_Checkmarx MB002 injection_wbtest.mbt:16

TREE: moonbit_Checkmarx
RULE: MB002
PATH: injection_wbtest.mbt
LINE: 16
COLUMN: 54
CONFIDENCE: high
CLASS: other
VERDICT: false positive
SLOT: act

every call site passes a literal; the file read is the deliberately vulnerable example, the READ is not the defect

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
