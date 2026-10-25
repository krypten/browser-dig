"""
Google Chrome parser for BrowserDig
"""

from .common.chromium import ChromiumParser


class ChromeParser(ChromiumParser):
    """Parser for Google Chrome browser artifacts"""
    
    def get_browser_name(self) -> str:
        return "chrome"