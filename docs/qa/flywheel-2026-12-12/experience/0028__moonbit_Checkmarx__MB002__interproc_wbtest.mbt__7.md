# moonbit_Checkmarx MB002 interproc_wbtest.mbt:7

TREE: moonbit_Checkmarx
RULE: MB002
PATH: interproc_wbtest.mbt
LINE: 7
COLUMN: 25
CONFIDENCE: high
CLASS: other
VERDICT: false positive
SLOT: act

the only callers pass the literal "examples/interproc"

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
