"""
Generic deduplication utilities for handling consecutive duplicate entries in browser data.

Browser databases can contain multiple entries for the same visit due to:
- Page redirects and updates
- Multiple database writes for the same logical visit
- Browser session management
- JavaScript navigation and history manipulation
"""

from typing import List, Dict, Set, Tuple
from collections import defaultdict
from datetime import datetime, timedelta
from .timeline import UnifiedEvent
from .report_utils import ReportDeduplicator


class ConsecutiveDeduplicator(ReportDeduplicator):
    """
    Generic deduplication that handles consecutive duplicate entries across all browsers.
    
    Extends the base ReportDeduplicator with logic for handling duplicate visits
    that appear consecutively in browser databases due to various browser behaviors.
    """
    
    def deduplicate_consecutive_visits(self, events: List[UnifiedEvent], 
                                     time_window_seconds: int = 10,
                                     browser_filter: str = None) -> List[UnifiedEvent]:
        """
        Deduplicate consecutive visits that appear multiple times within a short time window.
        
        All browsers can create multiple database entries for the same logical visit,
        especially for pages with redirects, dynamic content updates, or navigation events.
        
        Args:
            events: List of events to deduplicate
            time_window_seconds: Time window in seconds to consider visits as duplicates
            browser_filter: Optional browser filter (e.g., 'safari', 'chrome'). If None, processes all browsers.
            
        Returns:
            Deduplicated list of events
        """
        if not events:
            return []
        
        # Filter events based on browser and type
        if browser_filter:
            target_visits = [e for e in events if e.browser.lower() == browser_filter.lower() and e.event_type == 'visit']
            other_events = [e for e in events if not (e.browser.lower() == browser_filter.lower() and e.event_type == 'visit')]
        else:
            target_visits = [e for e in events if e.event_type == 'visit']
            other_events = [e for e in events if e.event_type != 'visit']
        
        if not target_visits:
            return events
        
        # Group by URL and browser for processing
        url_browser_groups = defaultdict(list)
        events_without_url = []
        
        for event in target_visits:
            if event.url:
                key = f"{event.url}|{event.browser}"
                url_browser_groups[key].append(event)
            else:
                # Events without URLs are kept as-is (no deduplication)
                events_without_url.append(event)
        
        deduplicated_visits = []
        
        for group_key, url_events in url_browser_groups.items():
            # Sort by timestamp
            url_events.sort(key=lambda e: e.timestamp_utc)
            
            # Group events within time windows
            visit_groups = self._group_by_time_window(url_events, time_window_seconds)
            
            # Keep one representative event per group
            for group in visit_groups:
                representative = self._select_representative_event(group)
                
                # Add metadata about duplicates if there were multiple events
                if len(group) > 1:
                    duplicate_count = len(group) - 1
                    time_span = self._calculate_group_time_span(group)
                    browser_name = representative.browser.title()
                    
                    if representative.process_note:
                        representative.process_note += f"; Merged {duplicate_count} consecutive {browser_name} visits (span: {time_span:.1f}s)"
                    else:
                        representative.process_note = f"Merged {duplicate_count} consecutive {browser_name} visits (span: {time_span:.1f}s)"
                
                deduplicated_visits.append(representative)
        
        # Combine with other events and events without URLs, then sort
        all_events = deduplicated_visits + events_without_url + other_events
        all_events.sort(key=lambda e: e.timestamp_utc)
        
        return all_events
    
    def _group_by_time_window(self, events: List[UnifiedEvent], window_seconds: int) -> List[List[UnifiedEvent]]:
        """Group events by time window."""
        if not events:
            return []
        
        groups = []
        current_group = [events[0]]
        
        for i in range(1, len(events)):
            current_event = events[i]
            first_event_in_group = current_group[0]  # Compare to first event in group, not last
            
            # Calculate time difference from the first event in the current group
            time_diff = self._calculate_time_diff_seconds(first_event_in_group.timestamp_utc, current_event.timestamp_utc)
            
            if time_diff <= window_seconds:
                # Add to current group
                current_group.append(current_event)
            else:
                # Start new group
                groups.append(current_group)
                current_group = [current_event]
        
        # Add the last group
        if current_group:
            groups.append(current_group)
        
        return groups
    
    def _select_representative_event(self, events: List[UnifiedEvent]) -> UnifiedEvent:
        """
        Select the best representative event from a group of duplicates.
        
        Prefers events with:
        1. More complete metadata (title, etc.)
        2. Earlier timestamp (first visit)
        3. Lower rowid (original database entry)
        """
        if len(events) == 1:
            return events[0]
        
        # Score events based on completeness and preference
        scored_events = []
        for event in events:
            score = 0
            
            # Prefer events with complete metadata
            if event.title and event.title.strip():
                score += 10
            if event.domain:
                score += 5
            
            # Prefer earlier timestamps (first visit)
            # Convert to negative score so earlier = higher score
            try:
                dt = datetime.fromisoformat(event.timestamp_utc.replace('Z', '+00:00'))
                timestamp_score = -dt.timestamp()
                score += timestamp_score / 1000000  # Normalize to small value
            except (ValueError, AttributeError):
                pass
            
            # Prefer lower rowid (original entry)
            if event.rowid:
                score += (1000000 - event.rowid) / 1000000  # Normalize
            
            scored_events.append((score, event))
        
        # Return the highest scoring event
        scored_events.sort(key=lambda x: x[0], reverse=True)
        best_event = scored_events[0][1]
        
        # Merge any additional information from other events
        for _, other_event in scored_events[1:]:
            self._merge_event_metadata(best_event, other_event)
        
        return best_event
    
    def _merge_event_metadata(self, target_event: UnifiedEvent, source_event: UnifiedEvent) -> None:
        """Merge metadata from source event into target event."""
        # Merge rule hits
        if source_event.rule_hits:
            target_rule_hits = set(target_event.rule_hits)
            for rule_hit in source_event.rule_hits:
                if rule_hit not in target_rule_hits:
                    target_event.rule_hits.append(rule_hit)
        
        # Fill in missing metadata
        if not target_event.title and source_event.title:
            target_event.title = source_event.title
        
        if not target_event.domain and source_event.domain:
            target_event.domain = source_event.domain
        
        # Merge process notes
        if source_event.process_note:
            if target_event.process_note:
                if source_event.process_note not in target_event.process_note:
                    target_event.process_note += f"; {source_event.process_note}"
            else:
                target_event.process_note = source_event.process_note
    
    def _calculate_time_diff_seconds(self, time1: str, time2: str) -> float:
        """Calculate time difference in seconds between two RFC3339 timestamps."""
        try:
            dt1 = datetime.fromisoformat(time1.replace('Z', '+00:00'))
            dt2 = datetime.fromisoformat(time2.replace('Z', '+00:00'))
            return abs((dt2 - dt1).total_seconds())
        except (ValueError, AttributeError):
            return 0.0
    
    def _calculate_group_time_span(self, events: List[UnifiedEvent]) -> float:
        """Calculate time span of a group of events in seconds."""
        if len(events) <= 1:
            return 0.0
        
        timestamps = [e.timestamp_utc for e in events]
        timestamps.sort()
        
        return self._calculate_time_diff_seconds(timestamps[0], timestamps[-1])
    
    def analyze_consecutive_duplicates(self, events: List[UnifiedEvent], browser_filter: str = None) -> Dict[str, any]:
        """
        Analyze consecutive duplicate patterns to provide insights.
        
        Args:
            events: List of events to analyze
            browser_filter: Optional browser filter (e.g., 'safari', 'chrome'). If None, analyzes all browsers.
            
        Returns:
            Dictionary with duplicate analysis results
        """
        if browser_filter:
            target_visits = [e for e in events if e.browser.lower() == browser_filter.lower() and e.event_type == 'visit']
            analysis_scope = f"{browser_filter.title()} visits"
        else:
            target_visits = [e for e in events if e.event_type == 'visit']
            analysis_scope = "visits"
        
        if not target_visits:
            return {
                'total_visits': 0,
                'analysis_scope': analysis_scope,
                'unique_url_browser_combinations': 0,
                'duplicate_entries': [],
                'duplicate_statistics': {
                    'total_duplicates': 0,
                    'entries_with_duplicates': 0,
                    'max_duplicates_per_entry': 0,
                    'avg_duplicates_per_entry': 0
                },
                'recommendations': []
            }
        
        # Group by URL and browser
        url_browser_groups = defaultdict(list)
        for event in target_visits:
            if event.url:
                if browser_filter:
                    # Single browser analysis
                    url_browser_groups[event.url].append(event)
                else:
                    # Multi-browser analysis - group by URL+browser
                    key = f"{event.url}|{event.browser}"
                    url_browser_groups[key].append(event)
        
        # Analyze duplicates
        duplicate_entries = []
        total_duplicates = 0
        max_duplicates = 0
        
        for group_key, group_events in url_browser_groups.items():
            if len(group_events) > 1:
                # Sort by timestamp
                group_events.sort(key=lambda e: e.timestamp_utc)
                
                # Calculate time span
                time_span = self._calculate_group_time_span(group_events)
                
                # Extract URL and browser info
                if browser_filter:
                    url = group_key
                    browsers = [browser_filter]
                else:
                    url, browser = group_key.split('|', 1)
                    browsers = [browser]
                
                duplicate_info = {
                    'url': url,
                    'browsers': browsers,
                    'visit_count': len(group_events),
                    'time_span_seconds': time_span,
                    'first_visit': group_events[0].timestamp_utc,
                    'last_visit': group_events[-1].timestamp_utc,
                    'rowids': [e.rowid for e in group_events if e.rowid],
                    'titles': list(set(e.title for e in group_events if e.title))
                }
                
                duplicate_entries.append(duplicate_info)
                total_duplicates += len(group_events) - 1
                max_duplicates = max(max_duplicates, len(group_events))
        
        # Sort by visit count (most duplicated first)
        duplicate_entries.sort(key=lambda x: x['visit_count'], reverse=True)
        
        # Generate recommendations
        recommendations = []
        if total_duplicates > 0:
            scope_desc = analysis_scope.lower()
            recommendations.append(f"Found {total_duplicates} duplicate {scope_desc} across {len(duplicate_entries)} URL/browser combinations")
            
            if max_duplicates > 10:
                recommendations.append("Some URLs have excessive duplicates (>10) - consider investigating browser behavior")
            
            rapid_duplicates = [d for d in duplicate_entries if d['time_span_seconds'] < 1 and d['visit_count'] > 3]
            if rapid_duplicates:
                recommendations.append(f"Found {len(rapid_duplicates)} URLs with rapid duplicate visits (<1s apart)")
            
            recommendations.append("Use consecutive deduplication for cleaner reports")
        
        return {
            'total_visits': len(target_visits),
            'analysis_scope': analysis_scope,
            'unique_url_browser_combinations': len(url_browser_groups),
            'duplicate_entries': duplicate_entries[:20],  # Top 20 most duplicated
            'duplicate_statistics': {
                'total_duplicates': total_duplicates,
                'entries_with_duplicates': len(duplicate_entries),
                'max_duplicates_per_entry': max_duplicates,
                'avg_duplicates_per_entry': total_duplicates / len(duplicate_entries) if duplicate_entries else 0
            },
            'recommendations': recommendations
        }
    
    def generate_dedup_report(self, events: List[UnifiedEvent], browser_filter: str = None) -> str:
        """
        Generate a text report about consecutive duplicate analysis.
        
        Args:
            events: List of events to analyze
            browser_filter: Optional browser filter for focused analysis
            
        Returns:
            Formatted text report
        """
        analysis = self.analyze_consecutive_duplicates(events, browser_filter)
        
        title = f"{analysis['analysis_scope'].title()} Duplicate Analysis Report"
        report_lines = [
            title,
            "=" * len(title),
            "",
            f"Total {analysis['analysis_scope'].lower()}: {analysis['total_visits']}",
            f"Unique URL/browser combinations: {analysis['unique_url_browser_combinations']}",
            f"Entries with duplicates: {analysis['duplicate_statistics']['entries_with_duplicates']}",
            f"Total duplicate visits: {analysis['duplicate_statistics']['total_duplicates']}",
            f"Max duplicates per entry: {analysis['duplicate_statistics']['max_duplicates_per_entry']}",
            ""
        ]
        
        if analysis['duplicate_entries']:
            report_lines.extend([
                "Top Duplicated Entries:",
                "-" * 22
            ])
            
            for i, dup in enumerate(analysis['duplicate_entries'][:10], 1):
                browsers_str = ', '.join(dup['browsers'])
                report_lines.append(f"{i}. {dup['url']}")
                report_lines.append(f"   Browser(s): {browsers_str}")
                report_lines.append(f"   Visits: {dup['visit_count']}, Time span: {dup['time_span_seconds']:.1f}s")
                report_lines.append("")
        
        if analysis['recommendations']:
            report_lines.extend([
                "Recommendations:",
                "-" * 15
            ])
            for rec in analysis['recommendations']:
                report_lines.append(f"• {rec}")
            report_lines.append("")
        
        return "\n".join(report_lines)
    
    # Backward compatibility methods
    def deduplicate_safari_visits(self, events: List[UnifiedEvent], time_window_seconds: int = 5) -> List[UnifiedEvent]:
        """Backward compatibility method for Safari-specific deduplication."""
        return self.deduplicate_consecutive_visits(events, time_window_seconds, browser_filter='safari')
    
    def analyze_safari_duplicates(self, events: List[UnifiedEvent]) -> Dict[str, any]:
        """Backward compatibility method for Safari duplicate analysis."""
        analysis = self.analyze_consecutive_duplicates(events, browser_filter='safari')
        # Convert to old format for backward compatibility
        return {
            'total_safari_visits': analysis['total_visits'],
            'unique_urls': analysis['unique_url_browser_combinations'],
            'duplicate_urls': analysis['duplicate_entries'],
            'duplicate_statistics': {
                'total_duplicates': analysis['duplicate_statistics']['total_duplicates'],
                'urls_with_duplicates': analysis['duplicate_statistics']['entries_with_duplicates'],
                'max_duplicates_per_url': analysis['duplicate_statistics']['max_duplicates_per_entry'],
                'avg_duplicates_per_url': analysis['duplicate_statistics']['avg_duplicates_per_entry']
            },
            'recommendations': analysis['recommendations']
        }
    
    def generate_safari_dedup_report(self, events: List[UnifiedEvent]) -> str:
        """Backward compatibility method for Safari deduplication report."""
        analysis = self.analyze_safari_duplicates(events)
        
        title = "Safari Duplicate Analysis Report"
        report_lines = [
            title,
            "=" * len(title),
            "",
            f"Total Safari visits: {analysis['total_safari_visits']}",
            f"Unique URLs: {analysis['unique_urls']}",
            f"URLs with duplicates: {analysis['duplicate_statistics']['urls_with_duplicates']}",
            f"Total duplicate visits: {analysis['duplicate_statistics']['total_duplicates']}",
            f"Max duplicates per URL: {analysis['duplicate_statistics']['max_duplicates_per_url']}",
            ""
        ]
        
        if analysis['duplicate_urls']:
            report_lines.extend([
                "Top Duplicated URLs:",
                "-" * 19
            ])
            
            for i, dup in enumerate(analysis['duplicate_urls'][:10], 1):
                browsers_str = ', '.join(dup['browsers'])
                report_lines.append(f"{i}. {dup['url']}")
                report_lines.append(f"   Browser(s): {browsers_str}")
                report_lines.append(f"   Visits: {dup['visit_count']}, Time span: {dup['time_span_seconds']:.1f}s")
                report_lines.append("")
        
        if analysis['recommendations']:
            report_lines.extend([
                "Recommendations:",
                "-" * 15
            ])
            for rec in analysis['recommendations']:
                report_lines.append(f"• {rec}")
            report_lines.append("")
        
        return "\n".join(report_lines)