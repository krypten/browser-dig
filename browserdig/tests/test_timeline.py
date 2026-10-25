"""
Unit tests for timeline engine and unified event model.
"""

import pytest
from datetime import datetime
from browserdig.core.timeline import UnifiedEvent, TimelineEngine


class TestUnifiedEvent:
    """Test cases for UnifiedEvent dataclass."""
    
    def test_unified_event_creation(self):
        """Test basic UnifiedEvent creation."""
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit",
            url="https://example.com",
            title="Example Site"
        )
        
        assert event.timestamp_utc == "2024-01-01T12:00:00Z"
        assert event.browser == "chrome"
        assert event.profile == "Default"
        assert event.artifact == "history"
        assert event.event_type == "visit"
        assert event.url == "https://example.com"
        assert event.title == "Example Site"
        assert event.domain == "example.com"  # Auto-extracted
        assert event.rule_hits == []
    
    def test_domain_extraction(self):
        """Test automatic domain extraction from URL."""
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit",
            url="https://www.example.com/path?query=1"
        )
        
        assert event.domain == "www.example.com"
    
    def test_domain_extraction_with_port(self):
        """Test domain extraction with port number."""
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit",
            url="https://example.com:8080/path"
        )
        
        assert event.domain == "example.com:8080"
    
    def test_invalid_event_type(self):
        """Test validation of event types."""
        with pytest.raises(ValueError, match="Invalid event_type"):
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="invalid_type"
            )
    
    def test_valid_event_types(self):
        """Test all valid event types."""
        valid_types = ['visit', 'download', 'cookie', 'login', 'bookmark', 'extension', 'preference']
        
        for event_type in valid_types:
            event = UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type=event_type
            )
            assert event.event_type == event_type
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit",
            url="https://example.com",
            title="Example Site",
            rowid=123
        )
        
        event_dict = event.to_dict()
        
        assert event_dict['timestamp_utc'] == "2024-01-01T12:00:00Z"
        assert event_dict['browser'] == "chrome"
        assert event_dict['profile'] == "Default"
        assert event_dict['artifact'] == "history"
        assert event_dict['event_type'] == "visit"
        assert event_dict['url'] == "https://example.com"
        assert event_dict['title'] == "Example Site"
        assert event_dict['domain'] == "example.com"
        assert event_dict['rowid'] == 123
        assert event_dict['rule_hits'] == []


class TestTimelineEngine:
    """Test cases for TimelineEngine."""
    
    def test_timeline_engine_creation(self):
        """Test TimelineEngine initialization."""
        engine = TimelineEngine()
        assert engine.events == []
    
    def test_normalize_timestamp_microseconds(self):
        """Test timestamp normalization from microseconds (Chrome format)."""
        engine = TimelineEngine()
        
        # Chrome timestamp: microseconds since 1601-01-01
        # This is approximately 2024-01-01 12:00:00 UTC
        chrome_timestamp = 13370000000000000  # Microseconds
        
        result = engine._normalize_timestamp(chrome_timestamp)
        assert result.endswith('Z')
        assert 'T' in result
    
    def test_normalize_timestamp_seconds(self):
        """Test timestamp normalization from seconds."""
        engine = TimelineEngine()
        
        # Unix timestamp for 2024-01-01 12:00:00 UTC
        unix_timestamp = 1704110400
        
        result = engine._normalize_timestamp(unix_timestamp)
        assert result == "2024-01-01T12:00:00Z"
    
    def test_normalize_timestamp_iso_string(self):
        """Test timestamp normalization from ISO string."""
        engine = TimelineEngine()
        
        iso_timestamp = "2024-01-01T12:00:00Z"
        result = engine._normalize_timestamp(iso_timestamp)
        assert result == "2024-01-01T12:00:00Z"
    
    def test_normalize_timestamp_invalid(self):
        """Test timestamp normalization with invalid input."""
        engine = TimelineEngine()
        
        result = engine._normalize_timestamp("invalid")
        # Should return current time, just check format
        assert result.endswith('Z')
        assert 'T' in result
    
    def test_normalize_event_basic(self):
        """Test basic event normalization."""
        engine = TimelineEngine()
        
        raw_event = {
            'timestamp': 1704110400,  # 2024-01-01 12:00:00 UTC
            'url': 'https://example.com',
            'title': 'Example Site',
            'rowid': 123
        }
        
        event = engine.normalize_event(
            raw_event=raw_event,
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit",
            src_path="/path/to/History"
        )
        
        assert event.timestamp_utc == "2024-01-01T12:00:00Z"
        assert event.browser == "chrome"
        assert event.profile == "Default"
        assert event.artifact == "history"
        assert event.event_type == "visit"
        assert event.url == "https://example.com"
        assert event.title == "Example Site"
        assert event.domain == "example.com"
        assert event.src_path == "/path/to/History"
        assert event.rowid == 123
    
    def test_normalize_event_download(self):
        """Test download event normalization."""
        engine = TimelineEngine()
        
        raw_event = {
            'timestamp': 1704110400,
            'url': 'https://example.com/file.pdf',
            'target_path': '/Downloads/file.pdf',
            'file_name': 'file.pdf',
            'hash': 'abc123'
        }
        
        event = engine.normalize_event(
            raw_event=raw_event,
            browser="chrome",
            profile="Default",
            artifact="downloads",
            event_type="download"
        )
        
        assert event.event_type == "download"
        assert event.download_path == "/Downloads/file.pdf"
        assert event.file_name == "file.pdf"
        assert event.file_hash_sha256 == "abc123"
    
    def test_normalize_event_cookie(self):
        """Test cookie event normalization."""
        engine = TimelineEngine()
        
        raw_event = {
            'timestamp': 1704110400,
            'name': 'session_id',
            'host_key': '.example.com'
        }
        
        event = engine.normalize_event(
            raw_event=raw_event,
            browser="chrome",
            profile="Default",
            artifact="cookies",
            event_type="cookie"
        )
        
        assert event.event_type == "cookie"
        assert event.cookie_name == "session_id"
        assert event.cookie_domain == ".example.com"
    
    def test_add_event(self):
        """Test adding single event to timeline."""
        engine = TimelineEngine()
        
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit"
        )
        
        engine.add_event(event)
        assert len(engine.events) == 1
        assert engine.events[0] == event
    
    def test_add_events(self):
        """Test adding multiple events to timeline."""
        engine = TimelineEngine()
        
        events = [
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="visit"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T13:00:00Z",
                browser="firefox",
                profile="default",
                artifact="history",
                event_type="visit"
            )
        ]
        
        engine.add_events(events)
        assert len(engine.events) == 2
    
    def test_merge_timelines(self):
        """Test merging and sorting timelines."""
        engine = TimelineEngine()
        
        # Add some events to engine
        engine.add_event(UnifiedEvent(
            timestamp_utc="2024-01-01T14:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit"
        ))
        
        # Events to merge (out of order)
        new_events = [
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="firefox",
                profile="default",
                artifact="history",
                event_type="visit"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T13:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="visit"
            )
        ]
        
        merged = engine.merge_timelines(new_events)
        
        # Should be sorted chronologically
        assert len(merged) == 3
        assert merged[0].timestamp_utc == "2024-01-01T12:00:00Z"
        assert merged[1].timestamp_utc == "2024-01-01T13:00:00Z"
        assert merged[2].timestamp_utc == "2024-01-01T14:00:00Z"
    
    def test_get_events_by_type(self):
        """Test filtering events by type."""
        engine = TimelineEngine()
        
        events = [
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="visit"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T13:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="downloads",
                event_type="download"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T14:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="visit"
            )
        ]
        
        engine.add_events(events)
        
        visits = engine.get_events_by_type("visit")
        downloads = engine.get_events_by_type("download")
        
        assert len(visits) == 2
        assert len(downloads) == 1
        assert all(e.event_type == "visit" for e in visits)
        assert all(e.event_type == "download" for e in downloads)
    
    def test_get_events_by_browser(self):
        """Test filtering events by browser."""
        engine = TimelineEngine()
        
        events = [
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="visit"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T13:00:00Z",
                browser="firefox",
                profile="default",
                artifact="history",
                event_type="visit"
            )
        ]
        
        engine.add_events(events)
        
        chrome_events = engine.get_events_by_browser("chrome")
        firefox_events = engine.get_events_by_browser("firefox")
        
        assert len(chrome_events) == 1
        assert len(firefox_events) == 1
        assert chrome_events[0].browser == "chrome"
        assert firefox_events[0].browser == "firefox"
    
    def test_get_timeline_stats(self):
        """Test timeline statistics generation."""
        engine = TimelineEngine()
        
        events = [
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="history",
                event_type="visit"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T13:00:00Z",
                browser="chrome",
                profile="Default",
                artifact="downloads",
                event_type="download"
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-01T14:00:00Z",
                browser="firefox",
                profile="default",
                artifact="history",
                event_type="visit"
            )
        ]
        
        engine.add_events(events)
        
        stats = engine.get_timeline_stats()
        
        assert stats['total_events'] == 3
        assert stats['event_types']['visit'] == 2
        assert stats['event_types']['download'] == 1
        assert stats['browsers']['chrome'] == 2
        assert stats['browsers']['firefox'] == 1
        assert stats['date_range']['earliest'] == "2024-01-01T12:00:00Z"
        assert stats['date_range']['latest'] == "2024-01-01T14:00:00Z"
    
    def test_get_timeline_stats_empty(self):
        """Test timeline statistics with no events."""
        engine = TimelineEngine()
        
        stats = engine.get_timeline_stats()
        
        assert stats['total_events'] == 0
        assert stats['event_types'] == {}
        assert stats['browsers'] == {}
        assert stats['date_range'] is None
    
    def test_clear(self):
        """Test clearing timeline events."""
        engine = TimelineEngine()
        
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit"
        )
        
        engine.add_event(event)
        assert len(engine.events) == 1
        
        engine.clear()
        assert len(engine.events) == 0