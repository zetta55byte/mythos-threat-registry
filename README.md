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
└── tools/
    ├── validate.py           # schema validator + coverage reporter
    └── query.py              # CLI query tool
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
