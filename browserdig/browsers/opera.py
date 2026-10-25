"""
Opera browser parser for BrowserDig
"""

from .common.chromium import ChromiumParser


class OperaParser(ChromiumParser):
    """Parser for Opera browser artifacts"""
    
    def get_browser_name(self) -> str:
        return "opera"