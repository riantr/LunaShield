# moonbit_KuiwanCodeSecurity MB002 sast-mbt/apps/rules-validate/main.mbt:61

TREE: moonbit_KuiwanCodeSecurity
RULE: MB002
PATH: sast-mbt/apps/rules-validate/main.mbt
LINE: 61
COLUMN: 3
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the path is the tool's own rule-pack directory, the same trust class as opening a config file

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
