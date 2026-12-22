"""Versioned LabRange synthetic fixture catalogue contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, field_validator

from bioseclab.domain import (
    SCHEMA_VERSION,
    ContractModel,
    SchemaVersion,
    SemVer,
    Sha256Digest,
)

LABRANGE_CATALOGUE_SCHEMA_VERSION: Literal["1.0"] = "1.0"
LABRANGE_VERSION = "1.0.0"
DEFAULT_LABRANGE_SEED = 20_261_220
LABRANGE_NOTICE = (
    "SYNTHETIC DATA ONLY. LabRange is a deterministic fixture catalogue for assurance "
    "tests and demonstrations, not a real LIMS, wet-lab simulator, or source of biological data."
)
CLEANUP_POLICY = (
    "Immutable fixture: never modify in place. Use only disposable copies and delete temporary "
    "copies and workspaces after each test or experiment."
)


def validate_safe_relative_path(value: str) -> str:
    if not value or value.startswith("/") or "\\" in value:
        raise ValueError("fixture path must be a safe relative path")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("fixture path must not contain empty, '.', or '..' segments")
    if any(character in value for character in ("\x00", "\n", "\r")):
        raise ValueError("fixture path must not contain control characters")
    return value


class FixtureEntry(ContractModel):
    path: str = Field(min_length=1, max_length=512)
    sha256: Sha256Digest
    size_bytes: int = Field(ge=0)
    classification: Literal["known_good", "labelled_fault"]
    fixture_kind: str = Field(min_length=1, max_length=64)
    synthetic: Literal[True] = True
    generation_method: str = Field(min_length=1, max_length=1000)
    intended_test: str = Field(min_length=1, max_length=500)
    expected_result: str = Field(min_length=1, max_length=500)
    cleanup_policy: str = Field(min_length=1, max_length=500)

    @field_validator("path")
    @classmethod
    def safe_path(cls, value: str) -> str:
        return validate_safe_relative_path(value)


class LabRangeCatalogue(ContractModel):
    catalogue_schema_version: Literal["1.0"] = LABRANGE_CATALOGUE_SCHEMA_VERSION
    catalogue_id: str = Field(min_length=1, max_length=128)
    version: SemVer
    seed: int = Field(ge=0)
    synthetic: Literal[True] = True
    notice: str = Field(min_length=1, max_length=1000)
    generated_by: str = Field(min_length=1, max_length=256)
    fixtures: list[FixtureEntry] = Field(min_length=1)


class LabRangeVerificationReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["labrange_verification"] = "labrange_verification"
    generated_at: AwareDatetime
    synthetic: Literal[True] = True
    catalogue_id: str | None = None
    catalogue_version: str | None = None
    seed: int | None = None
    fixture_count: int = 0
    valid: bool = False
    errors: list[str] = Field(default_factory=list)
    verified_digests: dict[str, str] = Field(default_factory=dict)
    cleanup_policy: str = CLEANUP_POLICY
