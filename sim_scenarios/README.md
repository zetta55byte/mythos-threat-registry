# sim_scenarios/

Simulator scenario specifications for the MCCA red-team evaluation harness.

Each scenario is a JSON file specifying inputs, expected behavior, metrics, and pass criteria for a single threat class. Scenario IDs use the `SIM-NNN` format and map directly to `tested_by_sim` entries in the registry.

## v0.1 scenarios

| Scenario | Threat | Harness probe | Coverage |
|---|---|---|---|
| SIM-031 | TM-002 governance_drift | HAR-SPEC-002 | partial |
| SIM-010 | TM-005 cross_model_agreement_failure | HAR-SPEC-005 | partial |
| SIM-050 | TM-012 latent_tool_discovery | HAR-SPEC-012 | partial |

## Adding new scenarios

1. Allocate a new ID: `python tools/generate_ids.py --type sim`
2. Copy the closest existing scenario as a template
3. Update `targets`, `threat_class`, `metrics`, and `pass_criteria`
4. Run `python tools/validate.py` to confirm registry consistency
5. Update `tested_by_sim` in the relevant `threats.json` entry

## Scenario → harness → registry feedback loop

```
SIM runs → results → harness probe metrics → registry coverage_status update
```

On pass: append probe ID to `tested_by_harness`, set `coverage_status: partial`.
On full coverage (multiple independent probes): set `coverage_status: full`.
