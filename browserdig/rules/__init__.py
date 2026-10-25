"""
Default rules package for BrowserDig

Contains built-in detection rules for common IOCs and suspicious patterns.
"""

from .defaults import DefaultRulesLoader, load_default_rules, get_default_rules_path

__all__ = ['DefaultRulesLoader', 'load_default_rules', 'get_default_rules_path']