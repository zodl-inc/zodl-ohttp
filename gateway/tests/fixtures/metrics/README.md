# Expected `/metrics` texts

The expected outputs of `tests/metrics_exposition.rs`, compared byte for byte with what the
gateway's text encoder writes:

- `gateway.txt`: the gateway's registry after the test's fixed set of updates (the series of the
  test network `golden`, and the series without labels).
- `types.txt`: a registry with every metric type, escaped label values, NaN and both infinities.

Written by prometheus 0.13.4 (`METRICS_GOLDEN_WRITE=1`, refused under `CI`). SHA-256:

| File | SHA-256 |
|---|---|
| `gateway.txt` | `0facb5469ed6fef838cc67f66196c2c890e740dcaf70b1e35f5957ab964f96dc` |
| `types.txt` | `4a06e1dc00dc09c2aef1b5c48a40efa94734e739bf8cdedfe9a41032c62d822c` |

The prometheus 0.14.0 update (without default features) left them unchanged: its CI runs the same
comparison on 0.14.0.

A dependency update must leave them as they are: a change here is a change of the exposition,
reviewed as such.
