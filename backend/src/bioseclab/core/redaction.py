"""Configurable redaction helpers for logs, reports, manifests, and export bundles.

The default ``SecretRedactor()`` redacts credential-like values only, preserving the
behaviour used by intake, audit, jobs, and earlier module services. Reporting paths use
``build_redactor(settings)``, which enables the additional sample identifier, sensitive
metadata, host path, and environment redaction rules plus optional operator-supplied
regular expressions.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bioseclab.config import Settings

REDACTED = "[REDACTED]"
REDACTED_SAMPLE_ID = "[REDACTED_SAMPLE_ID]"
REDACTED_SENSITIVE = "[REDACTED_SENSITIVE_METADATA]"
REDACTED_HOST_PATH = "[REDACTED_HOST_PATH]"
REDACTED_ENV = "[REDACTED_ENV]"

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"credential|authorization|cookie)"
)

_SECRET_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        REDACTED,
    ),
    (
        re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{6,}"),
        rf"\1 {REDACTED}",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
            r"private[_-]?key|authorization)\s*([:=])\s*([^\s,;]+)"
        ),
        rf"\1\2{REDACTED}",
    ),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|"
            r"PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*)\s*([:=])\s*([^\s,;]+)"
        ),
        rf"\1\2{REDACTED}",
    ),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{10,}\b"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
)

_SAMPLE_ID_KEY_PATTERN = re.compile(
    r"(?i)^(sample(?:[_-]?(?:id|name|identifier))?|specimen(?:[_-]?id)?|"
    r"subject(?:[_-]?id)?|patient(?:[_-]?(?:id|name))?|donor(?:[_-]?id)?|"
    r"participant(?:[_-]?id)?|accession(?:[_-]?id)?|individual(?:[_-]?id)?)$"
)

_SAMPLE_ID_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:SYN|SAMPLE|SMP|SUBJECT|PATIENT|DONOR|SPECIMEN|PARTICIPANT)"
            r"[-_][A-Za-z0-9][A-Za-z0-9_-]{1,}\b"
        ),
        REDACTED_SAMPLE_ID,
    ),
    (
        re.compile(r"(?i)\b(?:sample|subject|patient|donor|participant)[_-]?id\s*[:=]\s*\S+"),
        REDACTED_SAMPLE_ID,
    ),
)

_SENSITIVE_METADATA_KEY_PATTERN = re.compile(
    r"(?i)^(sample[_-]?metadata|clinical[_-]?metadata|patient[_-]?metadata|"
    r"sensitive[_-]?metadata|participant[_-]?metadata|metadata[_-]?sensitive|"
    r"clinical|phenotype|phenotypes|diagnosis|diagnoses|medical[_-]?history|mrn|ssn|"
    r"date[_-]?of[_-]?birth|dob|consent|clinical[_-]?notes?|patient[_-]?notes?|"
    r"treatment|medication|ethnicity|race|sex|gender|age|phone|email|address|contact)$"
)

_HOST_PATH_KEY_PATTERN = re.compile(
    r"(?i)^(host[_-]?path|source[_-]?path|original[_-]?path|local[_-]?path|"
    r"absolute[_-]?path|working[_-]?directory|workdir|home[_-]?directory|hostname|"
    r"host[_-]?name|storage[_-]?key)$"
)

_HOST_PATH_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\\\\[A-Za-z0-9_.-]+\\[^\s\"'<>|,;()\[\]{}]+"), REDACTED_HOST_PATH),
    (re.compile(r"\b[A-Za-z]:\\(?:[^\s\"'<>|,;()\[\]{}]+)"), REDACTED_HOST_PATH),
    (
        re.compile(
            r"(?<![\w:])/(?:home|Users|root|tmp|var|etc|opt|srv|mnt|media|private|data|"
            r"scratch|work)(?:/[^\s\"'<>|,;()\[\]{}]*)?"
        ),
        REDACTED_HOST_PATH,
    ),
)

_ENV_KEY_PATTERN = re.compile(
    r"(?i)^(environment[_-]?variables|env[_-]?vars|env|host[_-]?environment|"
    r"runtime[_-]?environment|system[_-]?environment|shell[_-]?environment|"
    r"environment|process[_-]?environment)$"
)

_ENV_TEXT_PATTERN = re.compile(r"(?m)(?<![\w])([A-Z][A-Z0-9_]{2,})=(?:\"[^\"]*\"|'[^']*'|[^\s]+)")


@dataclass(frozen=True)
class RedactionPolicy:
    """Configurable redaction switches for a ``SecretRedactor``."""

    redact_secrets: bool = True
    redact_sample_ids: bool = False
    redact_sensitive_metadata: bool = False
    redact_host_paths: bool = False
    redact_environment: bool = False

    POLICY_VERSION = "1.0"

    def summary(self, *, custom_pattern_count: int = 0) -> dict[str, Any]:
        return {
            "policy_version": self.POLICY_VERSION,
            "secrets": self.redact_secrets,
            "sample_ids": self.redact_sample_ids,
            "sensitive_metadata": self.redact_sensitive_metadata,
            "host_paths": self.redact_host_paths,
            "environment": self.redact_environment,
            "custom_pattern_count": custom_pattern_count,
        }


DEFAULT_POLICY = RedactionPolicy()


def _key_replacement(key: str, policy: RedactionPolicy) -> str | None:
    if policy.redact_secrets and _SENSITIVE_KEY_PATTERN.search(key):
        return REDACTED
    if policy.redact_sample_ids and _SAMPLE_ID_KEY_PATTERN.fullmatch(key.strip()):
        return REDACTED_SAMPLE_ID
    if policy.redact_sensitive_metadata and _SENSITIVE_METADATA_KEY_PATTERN.fullmatch(key.strip()):
        return REDACTED_SENSITIVE
    if policy.redact_host_paths and _HOST_PATH_KEY_PATTERN.fullmatch(key.strip()):
        return REDACTED_HOST_PATH
    if policy.redact_environment and _ENV_KEY_PATTERN.fullmatch(key.strip()):
        return REDACTED_ENV
    return None


class SecretRedactor:
    """Redacts secret-like mapping keys and configurable text patterns."""

    def __init__(
        self,
        extra_patterns: Iterable[re.Pattern[str]] = (),
        *,
        policy: RedactionPolicy | None = None,
    ) -> None:
        self._policy = policy or DEFAULT_POLICY
        self._extra_patterns = tuple(extra_patterns)
        self._secret_patterns = _SECRET_TEXT_PATTERNS + tuple(
            (p, REDACTED) for p in self._extra_patterns
        )

    @property
    def policy(self) -> RedactionPolicy:
        return self._policy

    @property
    def custom_pattern_count(self) -> int:
        return len(self._extra_patterns)

    def policy_summary(self) -> dict[str, Any]:
        return self._policy.summary(custom_pattern_count=len(self._extra_patterns))

    def redact_text(self, text: str) -> str:
        result = text
        if self._policy.redact_environment:
            result = _ENV_TEXT_PATTERN.sub(rf"\1={REDACTED_ENV}", result)
        if self._policy.redact_secrets:
            for pattern, replacement in self._secret_patterns:
                result = pattern.sub(replacement, result)
        if self._policy.redact_sample_ids:
            for pattern, replacement in _SAMPLE_ID_TEXT_PATTERNS:
                result = pattern.sub(replacement, result)
        if self._policy.redact_host_paths:
            for pattern, replacement in _HOST_PATH_TEXT_PATTERNS:
                result = pattern.sub(replacement, result)
        return result

    def redact_value(self, value: Any, *, depth: int = 0) -> Any:
        if depth > 32:
            return REDACTED
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, Mapping):
            redacted: dict[str, Any] = {}
            for key, item in value.items():
                key_str = str(key)
                replacement = _key_replacement(key_str, self._policy)
                if replacement is not None:
                    redacted[key_str] = replacement
                else:
                    redacted[key_str] = self.redact_value(item, depth=depth + 1)
            return redacted
        if isinstance(value, list | tuple):
            return [self.redact_value(item, depth=depth + 1) for item in value]
        return value

    def redact_mapping(self, data: Mapping[str, Any] | None) -> dict[str, Any]:
        if not data:
            return {}
        result = self.redact_value(data)
        return dict(result) if isinstance(result, dict) else {}


DEFAULT_REDACTOR = SecretRedactor()


def redact_text(text: str) -> str:
    return DEFAULT_REDACTOR.redact_text(text)


def redact_mapping(data: Mapping[str, Any] | None) -> dict[str, Any]:
    return DEFAULT_REDACTOR.redact_mapping(data)


def compile_extra_patterns(raw: str) -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    for line in raw.splitlines():
        token = line.strip()
        if not token:
            continue
        try:
            patterns.append(re.compile(token))
        except re.error as exc:
            raise ValueError(f"Invalid redaction extra pattern: {exc}") from exc
    return patterns


def build_redactor(settings: Settings) -> SecretRedactor:
    """Build the reporting-capable redactor from application settings."""
    policy = RedactionPolicy(
        redact_secrets=True,
        redact_sample_ids=settings.redaction_sample_ids,
        redact_sensitive_metadata=settings.redaction_sensitive_metadata,
        redact_host_paths=settings.redaction_host_paths,
        redact_environment=settings.redaction_environment,
    )
    return SecretRedactor(
        extra_patterns=compile_extra_patterns(settings.redaction_extra_patterns),
        policy=policy,
    )
