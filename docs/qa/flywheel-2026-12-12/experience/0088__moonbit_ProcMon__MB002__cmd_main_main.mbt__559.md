# moonbit_ProcMon MB002 cmd/main/main.mbt:559

TREE: moonbit_ProcMon
RULE: MB002
PATH: cmd/main/main.mbt
LINE: 559
COLUMN: 19
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the path is assembled from @fs.tmpdir() and a literal filename, so it carries no external data at all

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
