# moonbit_KuiwanCodeSecurity MB002 sast-mbt/tests/integration/pipeline.mbt:29

TREE: moonbit_KuiwanCodeSecurity
RULE: MB002
PATH: sast-mbt/tests/integration/pipeline.mbt
LINE: 29
COLUMN: 14
CONFIDENCE: high
CLASS: other
VERDICT: false positive
SLOT: act

a reusable integration-test helper reading fixture paths the tests chose

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
