"""
BrowserDig - Cross-platform browser forensics sweeper

A minimal-dependency tool for analyzing browser artifacts from offline sources.
Supports Chromium family, Firefox, and Safari browsers with rule-based analysis.
"""

from ._version import __version__
__author__ = "BrowserDig Team"

from .core.timeline import UnifiedEvent
from .core.exceptions import BaseError, InputError, ParsingError, RuleError, OutputError
from .browsers.base import BaseBrowserParser

__all__ = [
    "UnifiedEvent",
    "BaseBrowserParser", 
    "BaseError",
    "InputError",
    "ParsingError", 
    "RuleError",
    "OutputError"
]