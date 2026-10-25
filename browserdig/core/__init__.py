"""
Core processing module for BrowserDig

Contains timeline engine, rule engine, findings aggregation, and output management.
"""

from .timeline import UnifiedEvent, TimelineEngine
from .exceptions import BaseError, InputError, ParsingError, RuleError, OutputError
from .utils import SQLiteHelper
from .findings import FindingsAggregator, FindingSummary, CorrelatedFinding
from .rules import Rule, Finding, RuleEngine
from .report_utils import ReportDeduplicator, URLAnalysis
from .consecutive_deduplicator import ConsecutiveDeduplicator

__all__ = [
    "UnifiedEvent",
    "TimelineEngine", 
    "BaseError",
    "InputError",
    "ParsingError",
    "RuleError", 
    "OutputError",
    "SQLiteHelper",
    "FindingsAggregator",
    "FindingSummary",
    "CorrelatedFinding",
    "Rule",
    "Finding",
    "RuleEngine",
    "ReportDeduplicator",
    "URLAnalysis",
    "ConsecutiveDeduplicator"
]