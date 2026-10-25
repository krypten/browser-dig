"""
Timeline engine and unified event model for BrowserDig

Provides event normalization and timeline management across different browsers.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Iterator, Dict, Any
from datetime import datetime
from urllib.parse import urlparse


@dataclass
class UnifiedEvent:
    """
    Unified event model that normalizes browser artifacts across different browsers.
    
    All browser-specific data is converted to this common format for analysis.
    """
    timestamp_utc: str
    browser: str
    profile: str
    artifact: str
    event_type: str
    url: Optional[str] = None
    domain: Optional[str] = None
    title: Optional[str] = None
    download_path: Optional[str] = None
    file_name: Optional[str] = None
    file_hash_sha256: Optional[str] = None
    cookie_name: Optional[str] = None
    cookie_domain: Optional[str] = None
    login_username_hint: Optional[str] = None
    storage_key: Optional[str] = None
    process_note: Optional[str] = None
    src_path: str = ""
    rowid: Optional[int] = None
    rule_hits: List[str] = field(default_factory=list)

    def __post_init__(self):
        """Post-initialization validation and normalization."""
        # Extract domain from URL if not provided
        if self.url and not self.domain:
            self.domain = self._extract_domain(self.url)
        
        # Validate event type
        if self.event_type not in TimelineEngine.EVENT_TYPES:
            raise ValueError(f"Invalid event_type: {self.event_type}. Must be one of {TimelineEngine.EVENT_TYPES}")
    
    def _extract_domain(self, url: str) -> Optional[str]:
        """Extract domain from URL."""
        try:
            parsed = urlparse(url)
            return parsed.netloc.lower() if parsed.netloc else None
        except Exception:
            return None

    def to_dict(self) -> Dict[str, Any]:
        """Convert event to dictionary for serialization."""
        return {
            'timestamp_utc': self.timestamp_utc,
            'browser': self.browser,
            'profile': self.profile,
            'artifact': self.artifact,
            'event_type': self.event_type,
            'url': self.url,
            'domain': self.domain,
            'title': self.title,
            'download_path': self.download_path,
            'file_name': self.file_name,
            'file_hash_sha256': self.file_hash_sha256,
            'cookie_name': self.cookie_name,
            'cookie_domain': self.cookie_domain,
            'login_username_hint': self.login_username_hint,
            'storage_key': self.storage_key,
            'process_note': self.process_note,
            'src_path': self.src_path,
            'rowid': self.rowid,
            'rule_hits': self.rule_hits
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'UnifiedEvent':
        """
        Create UnifiedEvent from dictionary.
        
        Args:
            data: Dictionary containing event data
            
        Returns:
            UnifiedEvent instance
        """
        # Handle rule_hits as list or string
        rule_hits = data.get('rule_hits', [])
        if isinstance(rule_hits, str):
            rule_hits = [hit.strip() for hit in rule_hits.split(',') if hit.strip()]
        elif not isinstance(rule_hits, list):
            rule_hits = []
        
        return cls(
            timestamp_utc=data.get('timestamp_utc', ''),
            browser=data.get('browser', ''),
            profile=data.get('profile', ''),
            artifact=data.get('artifact', ''),
            event_type=data.get('event_type', ''),
            url=data.get('url'),
            domain=data.get('domain'),
            title=data.get('title'),
            download_path=data.get('download_path'),
            file_name=data.get('file_name'),
            file_hash_sha256=data.get('file_hash_sha256'),
            cookie_name=data.get('cookie_name'),
            cookie_domain=data.get('cookie_domain'),
            login_username_hint=data.get('login_username_hint'),
            storage_key=data.get('storage_key'),
            process_note=data.get('process_note'),
            src_path=data.get('src_path', ''),
            rowid=data.get('rowid'),
            rule_hits=rule_hits
        )


class TimelineEngine:
    """
    Engine for normalizing events and managing timelines across browsers.
    """
    
    # Supported event types
    EVENT_TYPES = [
        'visit',        # Page visits
        'download',     # File downloads  
        'cookie',       # Cookie creation/modification
        'login',        # Login form data
        'bookmark',     # Bookmark creation
        'extension',    # Extension installation/usage
        'preference'    # Settings changes
    ]
    
    def __init__(self):
        """Initialize the timeline engine."""
        self.events: List[UnifiedEvent] = []
    
    def normalize_event(self, raw_event: Dict[str, Any], browser: str, profile: str, 
                       artifact: str, event_type: str, src_path: str = "") -> UnifiedEvent:
        """
        Convert browser-specific raw event data to unified format.
        
        Args:
            raw_event: Raw event data from browser artifact
            browser: Browser name (chrome, firefox, safari, etc.)
            profile: Profile name or path
            artifact: Artifact type (history, cookies, etc.)
            event_type: Type of event (visit, download, etc.)
            src_path: Source file path
            
        Returns:
            UnifiedEvent instance
        """
        # Convert timestamp to RFC3339 UTC format
        timestamp_utc = self._normalize_timestamp(raw_event.get('timestamp'))
        
        # Create base event
        event = UnifiedEvent(
            timestamp_utc=timestamp_utc,
            browser=browser,
            profile=profile,
            artifact=artifact,
            event_type=event_type,
            src_path=src_path,
            rowid=raw_event.get('rowid')
        )
        
        # Map common fields
        if 'url' in raw_event:
            event.url = raw_event['url']
            # Extract domain if not already provided
            if not event.domain:
                event.domain = event._extract_domain(event.url)
        if 'title' in raw_event:
            event.title = raw_event['title']
        if 'domain' in raw_event:
            event.domain = raw_event['domain']
        
        # Map download-specific fields
        if event_type == 'download':
            event.download_path = raw_event.get('target_path') or raw_event.get('full_path')
            event.file_name = raw_event.get('file_name')
            event.file_hash_sha256 = raw_event.get('hash')
        
        # Map cookie-specific fields
        elif event_type == 'cookie':
            event.cookie_name = raw_event.get('name')
            event.cookie_domain = raw_event.get('host_key') or raw_event.get('domain')
        
        # Map login-specific fields
        elif event_type == 'login':
            event.login_username_hint = raw_event.get('username_value') or raw_event.get('username')
        
        # Map storage-specific fields
        elif event_type in ['extension', 'preference']:
            event.storage_key = raw_event.get('key') or raw_event.get('name')
        
        # Add processing notes
        if 'note' in raw_event:
            event.process_note = raw_event['note']
        
        return event
    
    def _normalize_timestamp(self, timestamp: Any) -> str:
        """
        Normalize various timestamp formats to RFC3339 UTC.
        
        Args:
            timestamp: Timestamp in various formats
            
        Returns:
            RFC3339 formatted UTC timestamp string
        """
        if not timestamp:
            return datetime.utcnow().isoformat() + 'Z'
        
        try:
            # Handle different timestamp formats
            if isinstance(timestamp, (int, float)):
                # Check if it's microseconds since epoch (Chrome/Chromium format)
                if timestamp > 1e15:  # Likely microseconds
                    dt = datetime.utcfromtimestamp(timestamp / 1_000_000)
                # Check if it's milliseconds since epoch
                elif timestamp > 1e12:  # Likely milliseconds
                    dt = datetime.utcfromtimestamp(timestamp / 1_000)
                # Assume seconds since epoch
                else:
                    dt = datetime.utcfromtimestamp(timestamp)
            
            elif isinstance(timestamp, str):
                # Try parsing ISO format
                if 'T' in timestamp:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    dt = dt.replace(tzinfo=None)  # Convert to naive UTC
                else:
                    # Try parsing as timestamp
                    dt = datetime.utcfromtimestamp(float(timestamp))
            
            else:
                # Fallback to current time
                dt = datetime.utcnow()
            
            return dt.isoformat() + 'Z'
            
        except (ValueError, TypeError, OSError):
            # Fallback to current time if parsing fails
            return datetime.utcnow().isoformat() + 'Z'
    
    def add_event(self, event: UnifiedEvent) -> None:
        """Add an event to the timeline."""
        self.events.append(event)
    
    def add_events(self, events: List[UnifiedEvent]) -> None:
        """Add multiple events to the timeline."""
        self.events.extend(events)
    
    def merge_timelines(self, events: List[UnifiedEvent], enable_consecutive_dedup: bool = True) -> List[UnifiedEvent]:
        """
        Sort and merge events from multiple sources into chronological order.
        Removes duplicate events based on key identifying fields and optionally
        handles consecutive duplicate visits.
        
        Args:
            events: List of events to merge
            enable_consecutive_dedup: Whether to apply consecutive deduplication for visits
            
        Returns:
            Sorted list of deduplicated events in chronological order
        """
        # Combine with existing events
        all_events = self.events + events
        
        # First pass: basic deduplication (exact duplicates)
        deduplicated_events = self._deduplicate_events(all_events)
        
        # Second pass: consecutive deduplication for visits (if enabled)
        if enable_consecutive_dedup:
            from .consecutive_deduplicator import ConsecutiveDeduplicator
            consecutive_dedup = ConsecutiveDeduplicator()
            deduplicated_events = consecutive_dedup.deduplicate_consecutive_visits(
                deduplicated_events, 
                time_window_seconds=10
            )
        
        # Sort by timestamp
        sorted_events = sorted(deduplicated_events, key=lambda e: e.timestamp_utc)
        
        return sorted_events
    
    def _deduplicate_events(self, events: List[UnifiedEvent]) -> List[UnifiedEvent]:
        """
        Remove duplicate events based on key identifying fields.
        
        Args:
            events: List of events to deduplicate
            
        Returns:
            List of unique events
        """
        seen_events = {}
        unique_events = []
        
        for event in events:
            # Create a deduplication key based on event characteristics
            dedup_key = self._create_dedup_key(event)
            
            if dedup_key not in seen_events:
                seen_events[dedup_key] = event
                unique_events.append(event)
            else:
                # If we find a duplicate, merge any additional information
                existing_event = seen_events[dedup_key]
                self._merge_duplicate_events(existing_event, event)
        
        return unique_events
    
    def _create_dedup_key(self, event: UnifiedEvent) -> str:
        """
        Create a deduplication key for an event based on its identifying characteristics.
        
        This method creates keys for exact duplicate detection. Consecutive duplicates
        with different timestamps are handled by the ConsecutiveDeduplicator.
        
        Args:
            event: Event to create key for
            
        Returns:
            String key for deduplication
        """
        # Base key components that should be unique for each logical event
        # Note: We include timestamp for exact duplicates, but consecutive
        # duplicates with different timestamps are handled separately
        key_parts = [
            event.timestamp_utc,
            event.browser,
            event.profile,
            event.artifact,
            event.event_type,
            event.src_path,
            event.rowid or ''
        ]
        
        # Add event-type specific identifying fields
        if event.event_type == 'visit':
            key_parts.extend([event.url or '', event.title or ''])
        elif event.event_type == 'download':
            key_parts.extend([event.url or '', event.download_path or '', event.file_name or ''])
        elif event.event_type == 'cookie':
            key_parts.extend([event.cookie_domain or '', event.cookie_name or ''])
        elif event.event_type == 'login':
            key_parts.extend([event.url or '', event.login_username_hint or ''])
        elif event.event_type == 'bookmark':
            key_parts.extend([event.url or '', event.title or ''])
        elif event.event_type in ['extension', 'preference']:
            key_parts.extend([event.storage_key or '', event.title or ''])
        else:
            # Generic fallback
            key_parts.extend([event.url or '', event.title or '', event.file_name or ''])
        
        # Create hash of key parts for consistent deduplication
        import hashlib
        key_string = '|'.join(str(part) for part in key_parts)
        return hashlib.md5(key_string.encode('utf-8')).hexdigest()
    
    def _merge_duplicate_events(self, existing_event: UnifiedEvent, duplicate_event: UnifiedEvent) -> None:
        """
        Merge information from a duplicate event into the existing event.
        
        Args:
            existing_event: The event to keep
            duplicate_event: The duplicate event to merge information from
        """
        # Merge rule hits from both events
        if duplicate_event.rule_hits:
            existing_rule_hits = set(existing_event.rule_hits)
            for rule_hit in duplicate_event.rule_hits:
                if rule_hit not in existing_rule_hits:
                    existing_event.rule_hits.append(rule_hit)
        
        # If existing event is missing information that duplicate has, fill it in
        if not existing_event.title and duplicate_event.title:
            existing_event.title = duplicate_event.title
        
        if not existing_event.domain and duplicate_event.domain:
            existing_event.domain = duplicate_event.domain
        
        if not existing_event.file_hash_sha256 and duplicate_event.file_hash_sha256:
            existing_event.file_hash_sha256 = duplicate_event.file_hash_sha256
        
        # Merge process notes
        if duplicate_event.process_note:
            if existing_event.process_note:
                if duplicate_event.process_note not in existing_event.process_note:
                    existing_event.process_note += f"; {duplicate_event.process_note}"
            else:
                existing_event.process_note = duplicate_event.process_note
        
        # Keep track of multiple source paths if different
        if duplicate_event.src_path and duplicate_event.src_path != existing_event.src_path:
            if existing_event.process_note:
                existing_event.process_note += f"; Also in: {duplicate_event.src_path}"
            else:
                existing_event.process_note = f"Also in: {duplicate_event.src_path}"
    
    def get_events_by_type(self, event_type: str) -> List[UnifiedEvent]:
        """Get all events of a specific type."""
        return [event for event in self.events if event.event_type == event_type]
    
    def get_events_by_browser(self, browser: str) -> List[UnifiedEvent]:
        """Get all events from a specific browser."""
        return [event for event in self.events if event.browser == browser]
    
    def get_events_by_domain(self, domain: str) -> List[UnifiedEvent]:
        """Get all events for a specific domain."""
        return [event for event in self.events if event.domain == domain]
    
    def get_events_in_timerange(self, start_time: str, end_time: str) -> List[UnifiedEvent]:
        """Get events within a specific time range."""
        return [
            event for event in self.events 
            if start_time <= event.timestamp_utc <= end_time
        ]
    
    def clear(self) -> None:
        """Clear all events from the timeline."""
        self.events.clear()
    
    def deduplicate_consecutive_visits(self, time_window_seconds: int = 10, browser_filter: str = None) -> List[UnifiedEvent]:
        """
        Apply consecutive deduplication to current timeline events.
        
        Args:
            time_window_seconds: Time window in seconds to consider visits as duplicates
            browser_filter: Optional browser filter (e.g., 'safari', 'chrome')
            
        Returns:
            Deduplicated list of events
        """
        from .consecutive_deduplicator import ConsecutiveDeduplicator
        consecutive_dedup = ConsecutiveDeduplicator()
        
        deduplicated_events = consecutive_dedup.deduplicate_consecutive_visits(
            self.events, 
            time_window_seconds=time_window_seconds,
            browser_filter=browser_filter
        )
        
        # Update internal events list
        self.events = deduplicated_events
        
        return deduplicated_events
    
    def get_timeline_stats(self) -> Dict[str, Any]:
        """Get statistics about the current timeline."""
        if not self.events:
            return {
                'total_events': 0,
                'event_types': {},
                'browsers': {},
                'date_range': None
            }
        
        # Count events by type
        event_types = {}
        browsers = {}
        
        for event in self.events:
            event_types[event.event_type] = event_types.get(event.event_type, 0) + 1
            browsers[event.browser] = browsers.get(event.browser, 0) + 1
        
        # Get date range
        timestamps = [event.timestamp_utc for event in self.events]
        date_range = {
            'earliest': min(timestamps),
            'latest': max(timestamps)
        }
        
        return {
            'total_events': len(self.events),
            'event_types': event_types,
            'browsers': browsers,
            'date_range': date_range
        }