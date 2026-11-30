"""Shared helpers for scanner findings and sensitive-data handling."""
from modules.security.findings import normalize_findings, sanitize_secrets

__all__ = ["normalize_findings", "sanitize_secrets"]
