"""
Brave browser parser for BrowserDig
"""

from .common.chromium import ChromiumParser


class BraveParser(ChromiumParser):
    """Parser for Brave browser artifacts"""
    
    def get_browser_name(self) -> str:
        return "brave"