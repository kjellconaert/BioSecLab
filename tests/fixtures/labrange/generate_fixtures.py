"""Regenerate the deterministic LabRange synthetic fixture catalogue.

Run from the repository root:

    uv run python tests/fixtures/labrange/generate_fixtures.py

All generated files are synthetic, use the fixed default seed, and contain no timestamps.
"""

from __future__ import annotations

from pathlib import Path

from bioseclab.modules.labrange import generate_labrange_fixtures

ROOT = Path(__file__).resolve().parent


def main() -> None:
    catalogue = generate_labrange_fixtures(ROOT)
    print(
        f"Generated {len(catalogue.fixtures)} synthetic LabRange fixtures "
        f"(catalogue {catalogue.catalogue_id}@{catalogue.version}, seed {catalogue.seed})."
    )


if __name__ == "__main__":
    main()
