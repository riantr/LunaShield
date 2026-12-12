# moonbit_KuiwanCodeSecurity JS001 benchmarks/owasp-subset/safe/safe-01.js:1

TREE: moonbit_KuiwanCodeSecurity
RULE: JS001
PATH: benchmarks/owasp-subset/safe/safe-01.js
LINE: 1
COLUMN: 1
CONFIDENCE: low
CLASS: bench
VERDICT: false positive
SLOT: act

the peer's own FP benchmark declares this file safe: the value comes from a configuration object; the taint layer already refuses it, the AST-only view does not

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
