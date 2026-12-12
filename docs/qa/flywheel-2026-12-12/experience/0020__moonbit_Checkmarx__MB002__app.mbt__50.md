# moonbit_Checkmarx MB002 app.mbt:50

TREE: moonbit_Checkmarx
RULE: MB002
PATH: app.mbt
LINE: 50
COLUMN: 16
CONFIDENCE: high
CLASS: other
VERDICT: false positive
SLOT: act

the root is the CLI scan target, args[1]; a CLI reading the directory the user named is not traversal

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
