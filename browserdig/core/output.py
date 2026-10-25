"""
Output management for BrowserDig

Handles JSONL, CSV, and other output format generation.
"""

import json
import csv
import os
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional
from .timeline import UnifiedEvent
from .rules import Finding


class OutputManager:
    """
    Manages output generation in various formats.
    """
    
    # Selected fields for CSV output to keep it manageable
    CSV_FIELDS = [
        'timestamp_utc',
        'browser', 
        'profile',
        'artifact',
        'event_type',
        'url',
        'domain',
        'title',
        'file_name',
        'cookie_name',
        'login_username_hint',
        'rule_hits'
    ]
    
    # Timeline CSV fields for consolidated timeline
    TIMELINE_CSV_FIELDS = [
        'timestamp_utc',
        'browser',
        'event_type', 
        'url',
        'domain',
        'title',
        'file_name',
        'rule_hits'
    ]
    
    def write_jsonl(self, events: List[UnifiedEvent], path: Path) -> None:
        """
        Write events in JSONL format (one JSON object per line).
        
        Args:
            events: List of UnifiedEvent objects to write
            path: Output file path
        """
        try:
            with open(path, 'w', encoding='utf-8') as f:
                for event in events:
                    # Convert event to dict and write as JSON line
                    event_dict = event.to_dict()
                    json_line = json.dumps(event_dict, ensure_ascii=False, separators=(',', ':'))
                    f.write(json_line + '\n')
        except Exception as e:
            raise IOError(f"Failed to write JSONL output to {path}: {e}")
    
    def write_csv(self, events: List[UnifiedEvent], path: Path, 
                  fields: Optional[List[str]] = None) -> None:
        """
        Write selected event fields to CSV format.
        
        Args:
            events: List of UnifiedEvent objects to write
            path: Output file path
            fields: List of field names to include (defaults to CSV_FIELDS)
        """
        if fields is None:
            fields = self.CSV_FIELDS
            
        try:
            with open(path, 'w', encoding='utf-8', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fields)
                writer.writeheader()
                
                for event in events:
                    event_dict = event.to_dict()
                    # Filter to only requested fields
                    row = {field: event_dict.get(field, '') for field in fields}
                    
                    # Convert list fields to comma-separated strings for CSV
                    if 'rule_hits' in row and isinstance(row['rule_hits'], list):
                        row['rule_hits'] = ','.join(row['rule_hits'])
                    
                    writer.writerow(row)
        except Exception as e:
            raise IOError(f"Failed to write CSV output to {path}: {e}")
    
    def write_timeline_csv(self, events: List[UnifiedEvent], path: Path) -> None:
        """
        Write consolidated timeline in CSV format with essential fields.
        
        Args:
            events: List of UnifiedEvent objects to write (should be sorted chronologically)
            path: Output file path
        """
        self.write_csv(events, path, fields=self.TIMELINE_CSV_FIELDS)
    
    def write_findings_json(self, findings: List[Finding], path: Path) -> None:
        """
        Write findings with complete metadata in JSON format.
        
        Args:
            findings: List of Finding objects to write
            path: Output file path
        """
        try:
            findings_data = []
            
            for finding in findings:
                finding_dict = {
                    'rule_id': finding.rule_id,
                    'rule_name': finding.rule_name,
                    'level': finding.level,
                    'rationale': finding.rationale,
                    'event': finding.event.to_dict()
                }
                findings_data.append(finding_dict)
            
            # Create complete findings report with metadata
            report = {
                'metadata': {
                    'total_findings': len(findings),
                    'risk_levels': self._get_risk_level_counts(findings),
                    'generated_at': self._get_current_timestamp()
                },
                'findings': findings_data
            }
            
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
                
        except Exception as e:
            raise IOError(f"Failed to write findings JSON to {path}: {e}")
    
    def write_events_json(self, events: List[UnifiedEvent], path: Path) -> None:
        """
        Write events in standard JSON format (as array).
        
        Args:
            events: List of UnifiedEvent objects to write
            path: Output file path
        """
        try:
            events_data = [event.to_dict() for event in events]
            
            report = {
                'metadata': {
                    'total_events': len(events),
                    'event_types': self._get_event_type_counts(events),
                    'browsers': self._get_browser_counts(events),
                    'generated_at': self._get_current_timestamp()
                },
                'events': events_data
            }
            
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
                
        except Exception as e:
            raise IOError(f"Failed to write events JSON to {path}: {e}")
    
    def _get_risk_level_counts(self, findings: List[Finding]) -> Dict[str, int]:
        """Get count of findings by risk level."""
        counts = {}
        for finding in findings:
            level = finding.level
            counts[level] = counts.get(level, 0) + 1
        return counts
    
    def _get_event_type_counts(self, events: List[UnifiedEvent]) -> Dict[str, int]:
        """Get count of events by type."""
        counts = {}
        for event in events:
            event_type = event.event_type
            counts[event_type] = counts.get(event_type, 0) + 1
        return counts
    
    def _get_browser_counts(self, events: List[UnifiedEvent]) -> Dict[str, int]:
        """Get count of events by browser."""
        counts = {}
        for event in events:
            browser = event.browser
            counts[browser] = counts.get(browser, 0) + 1
        return counts
    
    def _get_current_timestamp(self) -> str:
        """Get current timestamp in RFC3339 format."""
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    
    def write_domain_report(self, events: List[UnifiedEvent], findings: List[Finding], path: Path) -> None:
        """
        Write comprehensive domain analysis report.
        
        Args:
            events: List of UnifiedEvent objects
            findings: List of Finding objects
            path: Output file path
        """
        try:
            from .findings import FindingsAggregator
            
            # Generate domain analysis
            aggregator = FindingsAggregator()
            domain_analysis = aggregator.generate_domain_analysis(events, findings)
            
            # Create comprehensive report
            report = {
                'metadata': {
                    'report_type': 'domain_analysis',
                    'total_events': len(events),
                    'total_findings': len(findings),
                    'generated_at': self._get_current_timestamp()
                },
                'summary': domain_analysis['domain_summary'],
                'all_domains': domain_analysis['domains'],
                'suspicious_domains': domain_analysis['suspicious_domains'],
                'top_level_domains': domain_analysis['top_level_domains'],
                'statistics': {
                    'total_unique_domains': domain_analysis['total_domains'],
                    'domains_with_findings': len([d for d in domain_analysis['domains'] if d['findings_count'] > 0]),
                    'suspicious_domain_count': len(domain_analysis['suspicious_domains'])
                }
            }
            
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
                
        except Exception as e:
            raise IOError(f"Failed to write domain report to {path}: {e}")
    
    def write_domain_csv(self, events: List[UnifiedEvent], findings: List[Finding], path: Path) -> None:
        """
        Write domain analysis in CSV format.
        
        Args:
            events: List of UnifiedEvent objects
            findings: List of Finding objects
            path: Output file path
        """
        try:
            from .findings import FindingsAggregator
            
            # Generate domain analysis
            aggregator = FindingsAggregator()
            domain_analysis = aggregator.generate_domain_analysis(events, findings)
            
            # Define CSV fields
            csv_fields = [
                'domain',
                'visit_count',
                'unique_urls',
                'browsers',
                'event_types',
                'artifacts',
                'profiles',
                'first_visit',
                'last_visit',
                'findings_count',
                'risk_levels',
                'tld'
            ]
            
            with open(path, 'w', encoding='utf-8', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=csv_fields)
                writer.writeheader()
                
                for domain_info in domain_analysis['domains']:
                    # Convert lists to comma-separated strings for CSV
                    row = domain_info.copy()
                    for field in ['browsers', 'event_types', 'artifacts', 'profiles', 'risk_levels']:
                        if isinstance(row[field], list):
                            row[field] = ','.join(row[field])
                    
                    writer.writerow(row)
                    
        except Exception as e:
            raise IOError(f"Failed to write domain CSV to {path}: {e}")
    
    def get_domain_summary(self, events: List[UnifiedEvent], findings: List[Finding] = None) -> Dict[str, Any]:
        """
        Get a quick domain summary for terminal output.
        
        Args:
            events: List of UnifiedEvent objects
            findings: Optional list of Finding objects
            
        Returns:
            Dictionary with domain summary information
        """
        try:
            from .findings import FindingsAggregator
            
            aggregator = FindingsAggregator()
            domain_analysis = aggregator.generate_domain_analysis(events, findings or [])
            
            return {
                'total_domains': domain_analysis['total_domains'],
                'top_domains': domain_analysis['domains'][:10],  # Top 10 most visited
                'suspicious_count': len(domain_analysis['suspicious_domains']),
                'tld_distribution': domain_analysis['top_level_domains']
            }
            
        except Exception as e:
            return {
                'total_domains': 0,
                'top_domains': [],
                'suspicious_count': 0,
                'tld_distribution': {},
                'error': str(e)
            }
    
    def load_events_from_jsonl(self, path: Path) -> List[UnifiedEvent]:
        """
        Load events from JSONL file.
        
        Args:
            path: Path to JSONL file
            
        Returns:
            List of UnifiedEvent objects
        """
        events = []
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    try:
                        event_dict = json.loads(line)
                        event = UnifiedEvent.from_dict(event_dict)
                        events.append(event)
                    except json.JSONDecodeError as e:
                        raise ValueError(f"Invalid JSON on line {line_num}: {e}")
                    except Exception as e:
                        raise ValueError(f"Failed to parse event on line {line_num}: {e}")
            
            return events
            
        except Exception as e:
            raise IOError(f"Failed to load events from {path}: {e}")
    
    def load_findings_from_json(self, path: Path) -> List[Finding]:
        """
        Load findings from JSON file.
        
        Args:
            path: Path to findings JSON file
            
        Returns:
            List of Finding objects
        """
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            findings = []
            findings_data = data.get('findings', [])
            
            for finding_dict in findings_data:
                # Reconstruct Finding object
                event_dict = finding_dict.get('event', {})
                event = UnifiedEvent.from_dict(event_dict)
                
                finding = Finding(
                    rule_id=finding_dict.get('rule_id', ''),
                    rule_name=finding_dict.get('rule_name', ''),
                    level=finding_dict.get('level', 'INFO'),
                    rationale=finding_dict.get('rationale', ''),
                    event=event
                )
                findings.append(finding)
            
            return findings
            
        except Exception as e:
            raise IOError(f"Failed to load findings from {path}: {e}")


class TerminalOutput:
    """
    Handles colored terminal output with TERM capability detection.
    """
    
    # ANSI color codes
    COLORS = {
        'reset': '\033[0m',
        'bold': '\033[1m',
        'dim': '\033[2m',
        'red': '\033[31m',
        'green': '\033[32m',
        'yellow': '\033[33m',
        'blue': '\033[34m',
        'magenta': '\033[35m',
        'cyan': '\033[36m',
        'white': '\033[37m',
        'bright_red': '\033[91m',
        'bright_green': '\033[92m',
        'bright_yellow': '\033[93m',
        'bright_blue': '\033[94m',
        'bright_magenta': '\033[95m',
        'bright_cyan': '\033[96m',
        'bright_white': '\033[97m',
    }
    
    # Risk level color mapping
    RISK_COLORS = {
        'CRITICAL': 'bright_red',
        'HIGH': 'red',
        'MEDIUM': 'yellow',
        'LOW': 'green',
        'INFO': 'blue'
    }
    
    def __init__(self):
        """Initialize terminal output with color capability detection."""
        self.supports_color = self._detect_color_support()
    
    def _detect_color_support(self) -> bool:
        """
        Detect if terminal supports color output.
        
        Returns:
            True if terminal supports color, False otherwise
        """
        # Check if output is redirected
        if not sys.stdout.isatty():
            return False
        
        # Check TERM environment variable
        term = os.environ.get('TERM', '').lower()
        
        # Common terminals that support color
        color_terms = [
            'xterm', 'xterm-color', 'xterm-256color',
            'screen', 'screen-256color',
            'tmux', 'tmux-256color',
            'rxvt', 'rxvt-unicode',
            'linux', 'cygwin',
            'ansi', 'vt100', 'vt220'
        ]
        
        # Check if TERM matches known color-supporting terminals
        for color_term in color_terms:
            if color_term in term:
                return True
        
        # Check for explicit color support indicators
        if 'color' in term or '256' in term:
            return True
        
        # Check COLORTERM environment variable
        if os.environ.get('COLORTERM'):
            return True
        
        # Check for Windows Terminal or modern terminals
        if os.environ.get('WT_SESSION') or os.environ.get('TERM_PROGRAM'):
            return True
        
        return False
    
    def colorize(self, text: str, color: str) -> str:
        """
        Apply color to text if color is supported.
        
        Args:
            text: Text to colorize
            color: Color name from COLORS dict
            
        Returns:
            Colorized text or plain text if color not supported
        """
        if not self.supports_color or color not in self.COLORS:
            return text
        
        return f"{self.COLORS[color]}{text}{self.COLORS['reset']}"
    
    def print_header(self, title: str) -> None:
        """Print a formatted header."""
        separator = "=" * len(title)
        print(self.colorize(separator, 'cyan'))
        print(self.colorize(title, 'bold'))
        print(self.colorize(separator, 'cyan'))
        print()
    
    def print_section(self, title: str) -> None:
        """Print a section header."""
        print(self.colorize(f"\n{title}", 'bold'))
        print(self.colorize("-" * len(title), 'dim'))
    
    def print_summary(self, events: List[UnifiedEvent], findings: List[Finding]) -> None:
        """
        Print colored summary of analysis results.
        
        Args:
            events: List of UnifiedEvent objects
            findings: List of Finding objects
        """
        self.print_header("BrowserDig Analysis Summary")
        
        # Basic statistics
        total_events = len(events)
        total_findings = len(findings)
        
        print(f"Total Events: {self.colorize(str(total_events), 'bright_white')}")
        print(f"Total Findings: {self.colorize(str(total_findings), 'bright_white')}")
        
        if not findings:
            print(self.colorize("\n✓ No security findings detected", 'green'))
            return
        
        # Risk level breakdown
        self.print_section("Risk Level Breakdown")
        
        risk_counts = {}
        for finding in findings:
            risk_counts[finding.level] = risk_counts.get(finding.level, 0) + 1
        
        # Sort by severity
        risk_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
        for risk_level in risk_order:
            count = risk_counts.get(risk_level, 0)
            if count > 0:
                color = self.RISK_COLORS.get(risk_level, 'white')
                risk_badge = self.colorize(f"[{risk_level}]", color)
                print(f"{risk_badge} {count} finding{'s' if count != 1 else ''}")
        
        # Top findings
        if findings:
            self.print_section("Top Security Findings")
            
            # Sort findings by severity and show top 5
            risk_priority = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
            sorted_findings = sorted(findings, key=lambda f: risk_priority.get(f.level, 5))
            
            for i, finding in enumerate(sorted_findings[:5], 1):
                color = self.RISK_COLORS.get(finding.level, 'white')
                risk_badge = self.colorize(f"[{finding.level}]", color)
                print(f"{i}. {risk_badge} {finding.rule_name}")
                print(f"   {self.colorize(finding.rationale, 'dim')}")
                
                # Show relevant event details
                event = finding.event
                if event.url:
                    print(f"   URL: {self.colorize(event.url, 'blue')}")
                elif event.file_name:
                    print(f"   File: {self.colorize(event.file_name, 'blue')}")
                print()
        
        # Browser breakdown
        if events:
            self.print_section("Browser Activity")
            
            browser_counts = {}
            for event in events:
                browser_counts[event.browser] = browser_counts.get(event.browser, 0) + 1
            
            for browser, count in sorted(browser_counts.items(), key=lambda x: x[1], reverse=True):
                print(f"{browser.title()}: {self.colorize(str(count), 'bright_white')} events")
        
        # Domain summary
        if events:
            self.print_section("Domain Analysis")
            
            try:
                # Avoid circular import by importing here
                domain_summary = self._get_domain_summary_for_terminal(events, findings)
                
                if 'error' not in domain_summary:
                    total_domains = domain_summary['total_domains']
                    suspicious_count = domain_summary['suspicious_count']
                    
                    print(f"Total Unique Domains: {self.colorize(str(total_domains), 'bright_white')}")
                    
                    if suspicious_count > 0:
                        print(f"Suspicious Domains: {self.colorize(str(suspicious_count), 'red')}")
                    else:
                        print(f"Suspicious Domains: {self.colorize('0', 'green')}")
                    
                    # Show top domains
                    top_domains = domain_summary['top_domains'][:5]
                    if top_domains:
                        print("\nTop Visited Domains:")
                        for i, domain_info in enumerate(top_domains, 1):
                            domain = domain_info['domain']
                            visit_count = domain_info['visit_count']
                            findings_count = domain_info['findings_count']
                            
                            domain_color = 'red' if findings_count > 0 else 'blue'
                            findings_indicator = f" ({self.colorize(f'{findings_count} findings', 'red')})" if findings_count > 0 else ""
                            
                            print(f"  {i}. {self.colorize(domain, domain_color)} - {visit_count} visits{findings_indicator}")
                    
                    # Show TLD distribution
                    tld_dist = domain_summary['tld_distribution']
                    if tld_dist:
                        top_tlds = list(tld_dist.items())[:3]
                        tld_summary = ", ".join([f".{tld} ({count})" for tld, count in top_tlds])
                        print(f"\nTop TLDs: {self.colorize(tld_summary, 'cyan')}")
                        
            except Exception as e:
                print(f"Domain analysis unavailable: {self.colorize(str(e), 'dim')}")
    
    def print_progress(self, message: str, current: int = 0, total: int = 0) -> None:
        """
        Print progress indicator.
        
        Args:
            message: Progress message
            current: Current progress (optional)
            total: Total items (optional)
        """
        if total > 0:
            percentage = (current / total) * 100
            progress_bar = self._create_progress_bar(percentage)
            print(f"\r{message} {progress_bar} {current}/{total} ({percentage:.1f}%)", end='', flush=True)
        else:
            print(f"\r{self.colorize('⏳', 'yellow')} {message}...", end='', flush=True)
    
    def print_status(self, message: str, status: str = 'info') -> None:
        """
        Print status message with appropriate color.
        
        Args:
            message: Status message
            status: Status type ('info', 'success', 'warning', 'error')
        """
        status_colors = {
            'info': 'blue',
            'success': 'green',
            'warning': 'yellow',
            'error': 'red'
        }
        
        status_icons = {
            'info': 'ℹ',
            'success': '✓',
            'warning': '⚠',
            'error': '✗'
        }
        
        color = status_colors.get(status, 'white')
        icon = status_icons.get(status, '•')
        
        print(f"{self.colorize(icon, color)} {message}")
    
    def print_error(self, message: str) -> None:
        """Print error message."""
        self.print_status(message, 'error')
    
    def print_warning(self, message: str) -> None:
        """Print warning message."""
        self.print_status(message, 'warning')
    
    def print_success(self, message: str) -> None:
        """Print success message."""
        self.print_status(message, 'success')
    
    def print_info(self, message: str) -> None:
        """Print info message."""
        self.print_status(message, 'info')
    
    def _get_domain_summary_for_terminal(self, events: List[UnifiedEvent], findings: List[Finding] = None) -> Dict[str, Any]:
        """Get domain summary for terminal display without circular imports."""
        try:
            from .findings import FindingsAggregator
            
            aggregator = FindingsAggregator()
            domain_analysis = aggregator.generate_domain_analysis(events, findings or [])
            
            return {
                'total_domains': domain_analysis['total_domains'],
                'top_domains': domain_analysis['domains'][:10],
                'suspicious_count': len(domain_analysis['suspicious_domains']),
                'tld_distribution': domain_analysis['top_level_domains']
            }
        except Exception as e:
            return {
                'total_domains': 0,
                'top_domains': [],
                'suspicious_count': 0,
                'tld_distribution': {},
                'error': str(e)
            }
    
    def _create_progress_bar(self, percentage: float, width: int = 20) -> str:
        """
        Create a text-based progress bar.
        
        Args:
            percentage: Completion percentage (0-100)
            width: Width of progress bar in characters
            
        Returns:
            Formatted progress bar string
        """
        filled = int(width * percentage / 100)
        bar = '█' * filled + '░' * (width - filled)
        
        if self.supports_color:
            # Color the filled portion
            if percentage < 30:
                color = 'red'
            elif percentage < 70:
                color = 'yellow'
            else:
                color = 'green'
            
            filled_part = self.colorize('█' * filled, color)
            empty_part = self.colorize('░' * (width - filled), 'dim')
            bar = filled_part + empty_part
        
        return f"[{bar}]"
    
    def clear_line(self) -> None:
        """Clear the current line."""
        if self.supports_color:
            print('\r\033[K', end='', flush=True)
        else:
            print('\r' + ' ' * 80 + '\r', end='', flush=True)
    
    def finish_progress(self) -> None:
        """Finish progress display and move to next line."""
        print()  # Move to next line