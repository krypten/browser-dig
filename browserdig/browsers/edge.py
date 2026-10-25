"""
Microsoft Edge parser for BrowserDig
"""

from .common.chromium import ChromiumParser


class EdgeParser(ChromiumParser):
    """Parser for Microsoft Edge browser artifacts"""
    
    def get_browser_name(self) -> str:
        return "edge"