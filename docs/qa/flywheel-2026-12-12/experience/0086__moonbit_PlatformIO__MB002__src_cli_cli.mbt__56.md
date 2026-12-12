# moonbit_PlatformIO MB002 src/cli/cli.mbt:56

TREE: moonbit_PlatformIO
RULE: MB002
PATH: src/cli/cli.mbt
LINE: 56
COLUMN: 14
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the root is the operator's --project-dir and the file is that project's own platformio.ini

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
