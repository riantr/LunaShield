# moonbit_KuiwanCodeSecurity MB002 p0-spike/p0-e2e/cmd/main/main.mbt:73

TREE: moonbit_KuiwanCodeSecurity
RULE: MB002
PATH: p0-spike/p0-e2e/cmd/main/main.mbt
LINE: 73
COLUMN: 21
CONFIDENCE: low
CLASS: product
VERDICT: false positive
SLOT: act

the path is args[1] of a spike CLI whose usage banner says "p0-e2e <file.js>"

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
