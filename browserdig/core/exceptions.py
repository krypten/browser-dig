"""
Exception hierarchy for BrowserDig

Defines all custom exceptions used throughout the application.
"""


class BaseError(Exception):
    """Base exception for BrowserDig"""
    pass


class InputError(BaseError):
    """Invalid input or file access errors"""
    pass


class ParsingError(BaseError):
    """Errors during artifact parsing"""
    pass


class RuleError(BaseError):
    """Rule loading or evaluation errors"""
    pass


class OutputError(BaseError):
    """Output generation errors"""
    pass