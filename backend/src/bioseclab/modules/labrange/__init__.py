"""LabRange: deterministic synthetic fixture catalogue for demonstrations and tests."""

from bioseclab.modules.labrange.catalogue import (
    LabRangeService,
    default_labrange_root,
    load_catalogue,
    verify_catalogue,
)
from bioseclab.modules.labrange.errors import LabRangeCatalogueError, LabRangeError
from bioseclab.modules.labrange.generator import (
    CATALOGUE_ID,
    GENERATOR_NAME,
    STANDARD_INPUT_FILES,
    default_examples_root,
    generate_labrange_fixtures,
)
from bioseclab.modules.labrange.models import (
    CLEANUP_POLICY,
    DEFAULT_LABRANGE_SEED,
    LABRANGE_CATALOGUE_SCHEMA_VERSION,
    LABRANGE_NOTICE,
    LABRANGE_VERSION,
    FixtureEntry,
    LabRangeCatalogue,
    LabRangeVerificationReport,
)

__all__ = [
    "CATALOGUE_ID",
    "CLEANUP_POLICY",
    "DEFAULT_LABRANGE_SEED",
    "GENERATOR_NAME",
    "LABRANGE_CATALOGUE_SCHEMA_VERSION",
    "LABRANGE_NOTICE",
    "LABRANGE_VERSION",
    "STANDARD_INPUT_FILES",
    "FixtureEntry",
    "LabRangeCatalogue",
    "LabRangeCatalogueError",
    "LabRangeError",
    "LabRangeService",
    "LabRangeVerificationReport",
    "default_examples_root",
    "default_labrange_root",
    "generate_labrange_fixtures",
    "load_catalogue",
    "verify_catalogue",
]
