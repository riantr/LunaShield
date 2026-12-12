# moonbit_BurpSuiteProfessional CFG007 config/burp.example.json:24

TREE: moonbit_BurpSuiteProfessional
RULE: CFG007
PATH: config/burp.example.json
LINE: 24
COLUMN: 9
CONFIDENCE: high
CLASS: other
VERDICT: false positive
SLOT: act

the wildcard host sits in an Exclude rule, which is the DENY direction; scope.mbt answers out-of-scope requests with 403

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
