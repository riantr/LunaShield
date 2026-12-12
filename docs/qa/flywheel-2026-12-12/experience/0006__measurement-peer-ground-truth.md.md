# The peer's own ground truth

CLASS: measurement
SLOT: cobeing

One tree in the corpus carries a labelled set: the sibling scanner's own
false-positive subset, ten files declared safe and four declared vulnerable,
with a script that measures the false-positive rate in two policies.

Against that labelled set this scanner scores ten false positives and four
true positives in the AST-only view, and zero false positives and four true
positives in the view that prunes what the analysis refuses. The peer's own
gate asks for the second rate to be strictly lower than the first and to be
at most one in ten, and both hold.

This is the only labelled ground truth in the corpus. Every other verdict
this round reached came from reading the code.
