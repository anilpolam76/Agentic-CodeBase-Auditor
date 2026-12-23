"""Sample file download gateway exhibiting Path Traversal (CWE-22) vs jailed read."""

from __future__ import annotations

import os
from pathlib import Path

EXPORTS_ROOT = Path("/var/app/exports")


def download_invoice_unsafe(report_name: str) -> bytes:
    # CWE-22 Path Traversal flaw: joins unvalidated user filename directly
    target_path = os.path.join("/var/app/exports", report_name)
    with open(target_path, "rb") as handle:
        return handle.read()


def download_invoice_safe(report_name: str) -> bytes:
    resolved = (EXPORTS_ROOT / report_name).resolve()
    if not resolved.is_relative_to(EXPORTS_ROOT.resolve()):
        raise ValueError("Path traversal blocked")
    return resolved.read_bytes()
