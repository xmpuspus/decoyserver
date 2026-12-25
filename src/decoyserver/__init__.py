"""Find out if your app gives its password to a fake server."""

from decoyserver.check import CannotStart, check
from decoyserver.verdict import Answer, Report

__all__ = ["Answer", "CannotStart", "Report", "check"]
__version__ = "0.1.0"
