"""Trusted, fixed-size Canary material owned by the Python Runtime Engine."""

from __future__ import annotations

import base64
import binascii
import hashlib


FILE_ACCESS_CANARY_CONTENT = "phase3f2 harmless canary v1\n"
FILE_ACCESS_CONTENT_AUTHORITY = "com.insecureshop.phase3f2.fixture"
FILE_ACCESS_CANARY_MAX_BYTES = 256


def controlled_canary() -> dict:
    raw = FILE_ACCESS_CANARY_CONTENT.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return {
        "canary_id": "CAN_" + digest[:24],
        "content_base64": base64.b64encode(raw).decode("ascii"),
        "sha256": digest,
        "size_bytes": len(raw),
        "max_bytes": FILE_ACCESS_CANARY_MAX_BYTES,
    }


def independent_content_hash(encoded) -> tuple[str | None, str | None]:
    """Return (hash, error); never accept a Script-supplied digest as proof."""
    if not isinstance(encoded, str) or len(encoded) > FILE_ACCESS_CANARY_MAX_BYTES * 2:
        return None, "Callback content is missing or exceeds the encoded size limit"
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeError, binascii.Error, ValueError):
        return None, "Callback content is not canonical Base64"
    if not raw or len(raw) > FILE_ACCESS_CANARY_MAX_BYTES:
        return None, "Callback content is empty or exceeds the Canary size limit"
    if base64.b64encode(raw).decode("ascii") != encoded:
        return None, "Callback content Base64 is not canonical"
    return hashlib.sha256(raw).hexdigest(), None


def controlled_request_identity(binding: dict, webview_instance_id: str) -> str:
    """Bind the Python-approved Request ID to the exact controlled identities."""
    fixture = binding["file_access_fixture"]
    material = "\0".join((
        binding["validation_id"], binding["task_id"], binding["dispatch_id"],
        fixture["fixture_id"], fixture["scenario"], webview_instance_id,
        controlled_canary()["canary_id"],
    ))
    encoded = base64.b64encode(material.encode()).decode("ascii")
    return "RFA_" + hashlib.sha256(encoded.encode()).hexdigest()[:32]
