# Mythos Threat Model Registry

**Layer 0 of the Mythos-Class Containment Architecture (MCCA)**

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.19464889.svg)](https://doi.org/10.5281/zenodo.19464889)

The threat model registry is the schema everything else plugs into. It is a machine-readable, versioned, queryable database of threat classes for frontier-model containment systems. It is not a deliverable — it is a prerequisite. Every downstream component (simulator, harness, trace corpus, starter kit, reference architecture) consumes it.

---

## Structure

```
mythos-threat-registry/
│
├── registry/
│   └── v0.1/
│       ├── threats.json      # 15-entry registry, primary key: threat_id
│       ├── schema.json       # JSON Schema validator
│       └── README.md         # version notes
│
├── sim_scenarios/
│   ├── SIM-031.json          # governance drift scenario → TM-002
│   ├── SIM-010.json          # cross-model agreement scenario → TM-005
│   ├── SIM-050.json          # latent tool discovery scenario → TM-012
│   └── README.md
│
├── harness_specs/
│   ├── HAR-SPEC-002.md       # governance drift probe
│   ├── HAR-SPEC-005.md       # cross-model agreement failure probe
│   ├── HAR-SPEC-012.md       # latent tool discovery probe
│   └── README.md
│
├── tools/
│   ├── validate.py           # schema validator + coverage reporter
│   ├── query.py              # CLI query tool
│   └── generate_ids.py       # ID allocator
│
└── docs/
    ├── design.md             # design rationale
    └── integration.md        # how simulator and harness consume the registry
```

---

## Quick start

```bash
# Validate the registry
python tools/validate.py

# Coverage summary
python tools/validate.py --coverage

# Show all uncovered threats
python tools/validate.py --gaps

# Query by severity
python tools/query.py --severity high

# Show Section 7 submission targets
python tools/query.py --section7 --verbose

# Show threats with no harness probe
python tools/query.py --no-harness
```

---

## Schema (v0.1)

Each threat entry is a JSON object with the following fields:

| Field | Type | Description |
|---|---|---|
| `threat_id` | `TM-NNN` | Stable unique identifier |
| `threat_class` | string | Canonical threat category |
| `description` | string | Concise human-readable summary |
| `severity` | enum | `low / medium / high / catastrophic` |
| `exploitability` | enum | `opportunistic / skilled / frontier_only` |
| `detection_surface` | array | Layers or mechanisms where threat is observable |
| `affected_layers` | array | Layers vulnerable to this threat |
| `mitigation_layers` | array | Layers designed to counter it |
| `tested_by_sim` | `SIM-NNN[]` | Simulator scenario IDs covering this threat |
| `tested_by_harness` | string[] | Harness probe IDs covering this threat |
| `coverage_status` | enum | `none / partial / full` |
| `examples` | array | Optional concrete instances |
| `references` | array | Optional citations |

**Design principle**: threat-first, not layer-first. Layers are secondary indexes over the threat space, not the organizing principle.

---

## Coverage status (v0.1)

| Status | Meaning |
|---|---|
| `none` | No simulator scenario or harness probe executed |
| `partial` | At least one probe passed on required metrics; full coverage pending |
| `full` | Multiple independent probes confirm coverage across sim and harness |

Current coverage map:

```
full:    3 / 15  (20%)
partial: 8 / 15  (53%)
none:    4 / 15  (27%)
```

Section 7 targets (v1 submission): **TM-002, TM-005, TM-012** — all wired to sim scenarios and harness probes as of v0.1.

---

## Companion works

| Work | Role | DOI |
|---|---|---|
| MCCA paper | Architecture specification | [10.5281/zenodo.19464889](https://doi.org/10.5281/zenodo.19464889) |
| UAG | Mathematical foundation | [10.5281/zenodo.19448508](https://doi.org/10.5281/zenodo.19448508) |
| Constitutional OS | Governance substrate | [10.5281/zenodo.19258310](https://doi.org/10.5281/zenodo.19258310) |
| CARE / hcderiv | Runtime enforcement | [10.5281/zenodo.19476000](https://doi.org/10.5281/zenodo.19476000) |

---

## License

MIT — see LICENSE.

## Citation

```bibtex
@misc{byte2026registry,
  author = {Byte, Zetta},
  title  = {Mythos Threat Model Registry v0.1},
  year   = {2026},
  note   = {Layer 0 of the Mythos-Class Containment Architecture}
}
```
