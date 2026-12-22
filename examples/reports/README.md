# Report and evidence-bundle examples

These files are synthetic examples for external tools. They contain no real research data.

## Contents

- `example-bundle/` - a complete portable evidence bundle created by the BioSecLab bundle writer:
  - `manifest.json` - versioned bundle manifest (`bioseclab.evidence_bundle`, schema version 1.0) that lists every included file with its SHA-256 digest and size.
  - `reports/workflow.report.json` - versioned report envelope; the JSON envelope is the source of truth.
  - `reports/workflow.report.html` - readable HTML rendering of the same envelope.
  - `evidence/evidence-index.json` - evidence references, states, and tool identity.
  - `standards/attestation.intoto.json` - in-toto Statement v1 for the report artifacts.
  - `standards/sbom.cdx.json` - CycloneDX 1.5 SBOM mapped from imported workflow tool and container metadata.
  - `standards/sbom.spdx.json` - SPDX 2.3 document mapped from the same metadata.
  - `standards/provenance.ro-crate.json` - RO-Crate 1.1 JSON-LD subset for workflow provenance.
  - The bundle is unsigned. Its manifest declares `signatures.signed = false`.
  - Original artifact bytes are not included because no artifact was explicitly selected.
- `sarif.example.json` - SARIF 2.1.0 output for a synthetic Sentinel finding.
- `validate_examples.py` - standard-library-only validator. It does not import BioSecLab code.

## Verify without BioSecLab Python code

```bash
python3 -I examples/reports/validate_examples.py
```

The script checks the committed JSON Schema files in `schemas/v1/`, validates the example
report envelope and bundle manifest against those schemas, recomputes every listed bundle
file digest, and checks the basic fields of the external standard files.

You can also verify the bundle with the BioSecLab offline verifier (no database or network):

```bash
uv run bioseclab report verify-bundle examples/reports/example-bundle
```

## What these examples do not mean

- Passing schema validation or digest verification does not prove that content is benign,
  scientifically correct, or compliant.
- SBOM, RO-Crate, in-toto, and SARIF files are derived projections within their intended
  scope. They are not complete inventories, certifications, or vulnerability assessments.
- A valid signature authenticates a relationship to a key under a trust model only.
