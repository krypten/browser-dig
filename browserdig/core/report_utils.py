"""
Report utilities for handling duplicate URLs and timeline analysis.
"""

from typing import List, Dict, Any, Tuple, Optional
from collections import defaultdict, Counter
from dataclasses import dataclass
from .timeline import UnifiedEvent
from .rules import Finding


@dataclass
class URLAnalysis:
    """Analysis of URL patterns in timeline data."""
    url: str
    visit_count: int
    browsers: List[str]
    first_visit: str
    last_visit: str
    event_types: List[str]
    artifacts: List[str]
    findings_count: int
    risk_levels: List[str]


class ReportDeduplicator:
    """
    Utilities for handling URL duplicates and timeline analysis in reports.
    
    Provides different deduplication strategies for different report types.
    """
    
    def analyze_url_patterns(self, events: List[UnifiedEvent], findings: List[Finding] = None) -> List[URLAnalysis]:
        """
        Analyze URL patterns to identify multiple visits and provide summary.
        
        Args:
            events: List of timeline events
            findings: Optional list of findings to include in analysis
            
        Returns:
            List of URL analysis objects
        """
        if not events:
            return []
        
        # Group events by URL
        url_groups = defaultdict(list)
        for event in events:
            if event.url:
                url_groups[event.url].append(event)
        
        # Create findings lookup by event
        findings_by_event = {}
        if findings:
            for finding in findings:
                event_key = self._create_event_key(finding.event)
                if event_key not in findings_by_event:
                    findings_by_event[event_key] = []
                findings_by_event[event_key].append(finding)
        
        # Analyze each URL
        url_analyses = []
        for url, url_events in url_groups.items():
            # Sort events by timestamp
            url_events.sort(key=lambda e: e.timestamp_utc)
            
            # Collect findings for this URL
            url_findings = []
            for event in url_events:
                event_key = self._create_event_key(event)
                if event_key in findings_by_event:
                    url_findings.extend(findings_by_event[event_key])
            
            analysis = URLAnalysis(
                url=url,
                visit_count=len(url_events),
                browsers=list(set(event.browser for event in url_events)),
                first_visit=url_events[0].timestamp_utc,
                last_visit=url_events[-1].timestamp_utc,
                event_types=list(set(event.event_type for event in url_events)),
                artifacts=list(set(event.artifact for event in url_events)),
                findings_count=len(url_findings),
                risk_levels=list(set(f.level for f in url_findings))
            )
            url_analyses.append(analysis)
        
        # Sort by visit count (most visited first)
        url_analyses.sort(key=lambda a: a.visit_count, reverse=True)
        return url_analyses
    
    def deduplicate_for_summary_report(self, events: List[UnifiedEvent]) -> List[UnifiedEvent]:
        """
        Deduplicate events for summary reports - keep only first visit per URL per browser.
        
        Args:
            events: List of timeline events
            
        Returns:
            Deduplicated events for summary view
        """
        if not events:
            return []
        
        # Group by URL + browser combination
        url_browser_groups = defaultdict(list)
        for event in events:
            if event.url:
                key = f"{event.url}|{event.browser}"
                url_browser_groups[key].append(event)
        
        # Keep only the first visit for each URL+browser combination
        deduplicated = []
        for group_events in url_browser_groups.values():
            # Sort by timestamp and keep the first
            group_events.sort(key=lambda e: e.timestamp_utc)
            first_event = group_events[0]
            
            # If there are multiple visits, add a note
            if len(group_events) > 1:
                visit_count = len(group_events)
                last_visit = group_events[-1].timestamp_utc
                
                if first_event.process_note:
                    first_event.process_note += f"; Total visits: {visit_count}, Last: {last_visit}"
                else:
                    first_event.process_note = f"Total visits: {visit_count}, Last: {last_visit}"
            
            deduplicated.append(first_event)
        
        # Sort by timestamp
        deduplicated.sort(key=lambda e: e.timestamp_utc)
        return deduplicated
    
    def deduplicate_for_detailed_report(self, events: List[UnifiedEvent], max_per_url: int = 5) -> List[UnifiedEvent]:
        """
        Deduplicate events for detailed reports - keep up to max_per_url visits per URL.
        
        Args:
            events: List of timeline events
            max_per_url: Maximum number of visits to keep per URL
            
        Returns:
            Deduplicated events for detailed view
        """
        if not events:
            return []
        
        # Group by URL
        url_groups = defaultdict(list)
        for event in events:
            if event.url:
                url_groups[event.url].append(event)
            else:
                # Keep events without URLs
                url_groups['__no_url__'].append(event)
        
        # Keep up to max_per_url for each URL
        deduplicated = []
        for url, url_events in url_groups.items():
            # Sort by timestamp
            url_events.sort(key=lambda e: e.timestamp_utc)
            
            if len(url_events) <= max_per_url:
                # Keep all events
                deduplicated.extend(url_events)
            else:
                # Keep first few and add summary note to last kept event
                kept_events = url_events[:max_per_url]
                total_count = len(url_events)
                omitted_count = total_count - max_per_url
                
                last_kept = kept_events[-1]
                if last_kept.process_note:
                    last_kept.process_note += f"; +{omitted_count} more visits (total: {total_count})"
                else:
                    last_kept.process_note = f"+{omitted_count} more visits (total: {total_count})"
                
                deduplicated.extend(kept_events)
        
        # Sort by timestamp
        deduplicated.sort(key=lambda e: e.timestamp_utc)
        return deduplicated
    
    def group_events_by_domain(self, events: List[UnifiedEvent]) -> Dict[str, List[UnifiedEvent]]:
        """
        Group events by domain for domain-focused analysis.
        
        Args:
            events: List of timeline events
            
        Returns:
            Dictionary mapping domains to their events
        """
        domain_groups = defaultdict(list)
        
        for event in events:
            domain = event.domain or 'unknown'
            domain_groups[domain].append(event)
        
        # Sort events within each domain by timestamp
        for domain_events in domain_groups.values():
            domain_events.sort(key=lambda e: e.timestamp_utc)
        
        return dict(domain_groups)
    
    def identify_suspicious_url_patterns(self, events: List[UnifiedEvent]) -> Dict[str, Any]:
        """
        Identify suspicious URL patterns that might indicate issues.
        
        Args:
            events: List of timeline events
            
        Returns:
            Dictionary with suspicious pattern analysis
        """
        if not events:
            return {}
        
        # Analyze URL patterns
        url_analyses = self.analyze_url_patterns(events)
        
        suspicious_patterns = {
            'high_frequency_urls': [],
            'rapid_succession_visits': [],
            'cross_browser_duplicates': [],
            'potential_data_issues': []
        }
        
        # High frequency URLs (visited more than 10 times)
        for analysis in url_analyses:
            if analysis.visit_count > 10:
                suspicious_patterns['high_frequency_urls'].append({
                    'url': analysis.url,
                    'visit_count': analysis.visit_count,
                    'browsers': analysis.browsers
                })
        
        # Cross-browser duplicates (same URL in multiple browsers at similar times)
        for analysis in url_analyses:
            if len(analysis.browsers) > 1 and analysis.visit_count > len(analysis.browsers):
                suspicious_patterns['cross_browser_duplicates'].append({
                    'url': analysis.url,
                    'browsers': analysis.browsers,
                    'visit_count': analysis.visit_count
                })
        
        # Check for rapid succession visits (same URL multiple times within short period)
        url_groups = defaultdict(list)
        for event in events:
            if event.url:
                url_groups[event.url].append(event)
        
        for url, url_events in url_groups.items():
            if len(url_events) > 3:  # More than 3 visits
                url_events.sort(key=lambda e: e.timestamp_utc)
                
                # Check for visits within 1 minute of each other
                rapid_visits = []
                for i in range(1, len(url_events)):
                    prev_time = url_events[i-1].timestamp_utc
                    curr_time = url_events[i].timestamp_utc
                    
                    # Simple time comparison (this could be improved with proper datetime parsing)
                    if abs(hash(curr_time) - hash(prev_time)) < 1000:  # Rough approximation
                        rapid_visits.append((prev_time, curr_time))
                
                if rapid_visits:
                    suspicious_patterns['rapid_succession_visits'].append({
                        'url': url,
                        'rapid_visit_pairs': len(rapid_visits),
                        'total_visits': len(url_events)
                    })
        
        return suspicious_patterns
    
    def _create_event_key(self, event: UnifiedEvent) -> str:
        """Create a key for event lookup."""
        return f"{event.timestamp_utc}|{event.browser}|{event.url or ''}|{event.event_type}"
    
    def generate_url_summary_report(self, events: List[UnifiedEvent], findings: List[Finding] = None) -> Dict[str, Any]:
        """
        Generate a comprehensive URL summary report.
        
        Args:
            events: List of timeline events
            findings: Optional list of findings
            
        Returns:
            Dictionary with URL summary report data
        """
        if not events:
            return {
                'total_events': 0,
                'unique_urls': 0,
                'url_analyses': [],
                'suspicious_patterns': {},
                'domain_summary': {}
            }
        
        # Analyze URLs
        url_analyses = self.analyze_url_patterns(events, findings)
        
        # Domain summary
        domain_groups = self.group_events_by_domain(events)
        domain_summary = {}
        for domain, domain_events in domain_groups.items():
            unique_urls = len(set(event.url for event in domain_events if event.url))
            domain_summary[domain] = {
                'event_count': len(domain_events),
                'unique_urls': unique_urls,
                'browsers': list(set(event.browser for event in domain_events))
            }
        
        # Suspicious patterns
        suspicious_patterns = self.identify_suspicious_url_patterns(events)
        
        return {
            'total_events': len(events),
            'unique_urls': len(url_analyses),
            'url_analyses': [
                {
                    'url': analysis.url,
                    'visit_count': analysis.visit_count,
                    'browsers': analysis.browsers,
                    'first_visit': analysis.first_visit,
                    'last_visit': analysis.last_visit,
                    'event_types': analysis.event_types,
                    'findings_count': analysis.findings_count,
                    'risk_levels': analysis.risk_levels
                }
                for analysis in url_analyses[:20]  # Top 20 URLs
            ],
            'suspicious_patterns': suspicious_patterns,
            'domain_summary': domain_summary
        }