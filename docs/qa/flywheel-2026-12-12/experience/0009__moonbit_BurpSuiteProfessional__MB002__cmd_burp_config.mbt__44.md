# moonbit_BurpSuiteProfessional MB002 cmd/burp/config.mbt:44

TREE: moonbit_BurpSuiteProfessional
RULE: MB002
PATH: cmd/burp/config.mbt
LINE: 44
COLUMN: 26
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the path is the operator's own --config flag, read by the operator's own process at start-up

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
