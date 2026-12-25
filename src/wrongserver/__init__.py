"""Find out if your app gives its password to a fake server."""

from wrongserver.check import CannotStart, check
from wrongserver.verdict import Answer, Report

__all__ = ["Answer", "CannotStart", "Report", "check"]
__version__ = "0.1.0"
