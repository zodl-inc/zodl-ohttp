# Expected `/metrics` text

`metrics_exposition.txt`: the expected output of the relay simulator's test
`the_metrics_exposition_is_unchanged` (the series of the test network `golden`), compared byte for
byte with what its text encoder writes.

Written by prometheus 0.13.4 (`METRICS_GOLDEN_WRITE=1`, refused under `CI`). SHA-256:
`0f2ba6673ff3db77ec8ad704b3a67b75f7fed964eac8d121a80778e86510dbf1`.

The prometheus 0.14.0 update (without default features) left it unchanged: its CI runs the same
comparison on 0.14.0.

A dependency update must leave it as it is: a change here is a change of the exposition, reviewed
as such.
