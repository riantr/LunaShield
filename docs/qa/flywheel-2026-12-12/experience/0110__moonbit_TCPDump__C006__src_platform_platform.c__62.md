# moonbit_TCPDump C006 src/platform/platform.c:62

TREE: moonbit_TCPDump
RULE: C006
PATH: src/platform/platform.c
LINE: 62
COLUMN: 13
CONFIDENCE: high
CLASS: product
VERDICT: false positive
SLOT: act

the fopen path comes from the operator's --read flag; no captured packet reaches it

The round read this site's code and judged the scanner's verdict wrong here. The Model owes the change, not the scanned project.
