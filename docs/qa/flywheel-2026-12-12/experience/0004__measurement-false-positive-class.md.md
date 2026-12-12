# The size of the false-positive class

CLASS: measurement
SLOT: feedback

One rule accounts for most of the noise: the path-traversal rule for the
MoonBit filesystem reads. It fired 41 times over the corpus. All 41 sites
were read, by two readers working independently, and all 41 are wrong.

The engine confirmed 32 of them with its highest confidence. The reason is
in the engine's own model: a value that enters a function from outside is
treated as untrusted by definition, so a parameter that the caller filled
from its own command line is read as an attacker's value.
