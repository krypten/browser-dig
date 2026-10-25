"""
Input handling module for BrowserDig

Handles browser profile detection and safe ZIP extraction.
"""

from .detector import BrowserDetector
from .unzip import SafeUnzipper

__all__ = ["BrowserDetector", "SafeUnzipper"]