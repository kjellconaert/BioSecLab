"""Airgap Scientific Gate errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class GateError(BioSecLabError):
    code = "GATE_ERROR"


class GatePolicyError(GateError):
    code = "GATE_POLICY_ERROR"


class GateStateError(GateError):
    code = "GATE_STATE_ERROR"


class GateCryptoError(GateError):
    code = "GATE_CRYPTO_ERROR"
