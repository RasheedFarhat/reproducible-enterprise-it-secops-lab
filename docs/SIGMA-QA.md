# Sigma compatibility and migration QA

The repository intentionally uses its own small Sigma-shaped corpus. It does not
import rules from another project.

Run the offline comparison with:

```bash
make sigma-qa
```

The harness produces two normalized representations per rule:

1. A legacy-compatible Wazuh representation with deterministic rule IDs.
2. A native-Wazuh-Sigma-shaped representation retaining metadata and condition.

The current corpus covers three rules, including an `or` fan-out example. The output
is a semantic comparison, not a claim that every construct has been tested against a
live Wazuh manager. Live validation belongs to `PROFILE=sigma-qa` and should be
recorded with the exact Wazuh image digest and engine output.

## Metrics

- `compiled`: rules accepted by the compatibility harness.
- `failures`: rules needing migration review.
- `parity`: rules whose normalized condition, fields, and identifier agree.
- `parity_rate`: parity divided by successfully compiled rules.

Future iterations should add real YAML parsing, Wazuh Common Schema validation,
unsupported-construct buckets, benign replay, evasion fixtures, and live alert parity.

