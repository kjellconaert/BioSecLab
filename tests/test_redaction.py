from __future__ import annotations

from bioseclab.core.redaction import REDACTED, SecretRedactor, redact_mapping, redact_text


def test_redact_text_common_secret_patterns() -> None:
    assert "topsecret" not in redact_text("password=topsecret user=alice")
    assert REDACTED in redact_text("token: abc123")
    assert "abcdef123456" not in redact_text("Authorization: Bearer abcdef123456")
    assert "ghp_abcdefghijklmnop" not in redact_text("token ghp_abcdefghijklmnop")
    assert "AKIAABCDEFGHIJKLMNOP" not in redact_text("key AKIAABCDEFGHIJKLMNOP")
    private_key = "-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----"
    assert "MIIEsecret" not in redact_text(private_key)
    assert "prefixed-secret" not in redact_text("DB_PASSWORD=prefixed-secret")
    assert "prefixed-token" not in redact_text("SERVICE_API_TOKEN: prefixed-token")


def test_redact_mapping_nested_and_case_insensitive_keys() -> None:
    data = {
        "sample": "S1",
        "API_KEY": "key-value",
        "nested": {
            "password": "pw",
            "list": [{"secret_token": "tok-value-xyz"}, "token=inline-secret", 7],
        },
        "count": 3,
    }
    redacted = redact_mapping(data)
    assert redacted["sample"] == "S1"
    assert redacted["API_KEY"] == REDACTED
    assert redacted["nested"]["password"] == REDACTED
    assert redacted["nested"]["list"][0]["secret_token"] == REDACTED
    assert redacted["nested"]["list"][1] == f"token={REDACTED}"
    assert redacted["nested"]["list"][2] == 7
    assert redacted["count"] == 3
    serialized = str(redacted)
    for secret in ("key-value", "pw", "tok-value-xyz", "inline-secret"):
        assert secret not in serialized
    prefixed = redact_mapping({"DB_PASSWORD": "db-pass", "SERVICE_TOKEN": "svc-tok"})
    assert prefixed == {"DB_PASSWORD": REDACTED, "SERVICE_TOKEN": REDACTED}


def test_custom_redactor_extra_pattern() -> None:
    import re

    redactor = SecretRedactor(extra_patterns=[re.compile(r"CUSTOM-[0-9]+")])
    assert redactor.redact_text("value CUSTOM-12345") == f"value {REDACTED}"
