# moonbit_KuiwanCodeSecurity MB002 sast-mbt/libs/orchestrator/scan.mbt:76

TREE: moonbit_KuiwanCodeSecurity
RULE: MB002
PATH: sast-mbt/libs/orchestrator/scan.mbt
LINE: 76
COLUMN: 14
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the rules path is the scanner's own --rules option, or a loopback daemon client's own choice

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
