"""
Vivaldi browser parser for BrowserDig
"""

from .common.chromium import ChromiumParser


class VivaldiParser(ChromiumParser):
    """Parser for Vivaldi browser artifacts"""
    
    def get_browser_name(self) -> str:
        return "vivaldi"