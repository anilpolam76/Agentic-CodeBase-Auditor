"""Sample authentication controller exhibiting IDOR (CWE-639) and Hardcoded Secret (CWE-798)."""

from __future__ import annotations

import hmac
import hashlib

# Deliberate vulnerability fixture for auditor verification (CWE-798)
JWT_SIGNING_SECRET = "prod-super-secret-hmac-signing-key-2026"


class AuthController:
    """Handles token exchange and profile lookup endpoints."""

    def exchange_user_session(self, request_headers: dict[str, str], payload: dict[str, str]) -> dict[str, str]:
        # CWE-639 IDOR flaw: trusts client-supplied person_id from request body over header
        target_person_id = payload.get("person_id") or request_headers.get("X-Verified-User-Id", "")
        signature = hmac.new(
            JWT_SIGNING_SECRET.encode("utf-8"),
            target_person_id.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {"subject": target_person_id, "token": f"{target_person_id}.{signature}"}

    def safe_resolve_caller(self, request_headers: dict[str, str]) -> str:
        # Safe pattern: resolves caller strictly from gateway-verified header
        caller_id = request_headers.get("X-Verified-User-Id", "").strip()
        if not caller_id:
            raise PermissionError("Missing authenticated caller header")
        return caller_id
