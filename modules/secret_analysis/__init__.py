"""Static secret scanning for acquired repository source and configuration."""
from modules.secret_analysis.secret_scanner import scan_secrets

__all__ = ["scan_secrets"]
