"""
Integration tests for core data models and utilities working together.
"""

import pytest
import sqlite3
import tempfile
from pathlib import Path
from browserdig.core.timeline import UnifiedEvent, TimelineEngine
from browserdig.core.utils import SQLiteHelper, extract_domain, calculate_sha256


class TestCoreIntegration:
    """Integration tests for core components."""
    
    def test_timeline_with_sqlite_data(self):
        """Test timeline engine with data from SQLite helper."""
        # Create test database
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            # Set up test database
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("""
                CREATE TABLE urls (
                    id INTEGER PRIMARY KEY,
                    url TEXT,
                    title TEXT,
                    visit_count INTEGER,
                    last_visit_time INTEGER
                )
            """)
            
            # Insert test data (Chrome-style timestamps)
            test_data = [
                (1, 'https://example.com', 'Example Site', 5, 13370000000000000),
                (2, 'https://google.com/search', 'Google Search', 2, 13370001000000000),
                (3, 'https://github.com', 'GitHub', 1, 13370002000000000)
            ]
            
            conn.executemany(
                "INSERT INTO urls VALUES (?, ?, ?, ?, ?)", 
                test_data
            )
            conn.commit()
            conn.close()
            
            # Use SQLiteHelper to read data
            sqlite_helper = SQLiteHelper()
            conn = sqlite_helper.open_database(tmp_path, immutable=False)
            
            # Use TimelineEngine to process data
            timeline = TimelineEngine()
            
            # Process each row from database
            for row in sqlite_helper.chunked_query(
                conn, "SELECT * FROM urls ORDER BY last_visit_time", chunk_size=2
            ):
                raw_event = {
                    'rowid': row[0],
                    'url': row[1],
                    'title': row[2],
                    'timestamp': row[4]  # last_visit_time
                }
                
                event = timeline.normalize_event(
                    raw_event=raw_event,
                    browser="chrome",
                    profile="Default",
                    artifact="history",
                    event_type="visit",
                    src_path=str(tmp_path)
                )
                
                timeline.add_event(event)
            
            conn.close()
            
            # Verify timeline processing
            assert len(timeline.events) == 3
            
            # Check first event
            first_event = timeline.events[0]
            assert first_event.browser == "chrome"
            assert first_event.url == "https://example.com"
            assert first_event.domain == "example.com"
            assert first_event.title == "Example Site"
            assert first_event.event_type == "visit"
            assert first_event.rowid == 1
            
            # Test timeline stats
            stats = timeline.get_timeline_stats()
            assert stats['total_events'] == 3
            assert stats['event_types']['visit'] == 3
            assert stats['browsers']['chrome'] == 3
            
            # Test filtering
            google_events = timeline.get_events_by_domain("google.com")
            assert len(google_events) == 1
            assert google_events[0].url == "https://google.com/search"
            
            sqlite_helper.cleanup()
            
        finally:
            tmp_path.unlink()
    
    def test_event_with_utility_functions(self):
        """Test UnifiedEvent using utility functions."""
        # Create event with utility-processed data
        test_url = "https://malware.tk/download/virus.exe"
        domain = extract_domain(test_url)
        
        event = UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="chrome",
            profile="Default",
            artifact="downloads",
            event_type="download",
            url=test_url,
            domain=domain,
            file_name="virus.exe",
            download_path="/Downloads/virus.exe"
        )
        
        # Verify domain extraction worked
        assert event.domain == "malware.tk"
        
        # Test event serialization
        event_dict = event.to_dict()
        assert event_dict['url'] == test_url
        assert event_dict['domain'] == "malware.tk"
        assert event_dict['file_name'] == "virus.exe"
        
        # Test with timeline engine
        timeline = TimelineEngine()
        timeline.add_event(event)
        
        # Verify timeline processing
        download_events = timeline.get_events_by_type("download")
        assert len(download_events) == 1
        assert download_events[0].file_name == "virus.exe"
    
    def test_multiple_browsers_timeline(self):
        """Test timeline with events from multiple browsers."""
        timeline = TimelineEngine()
        
        # Chrome event
        chrome_event = timeline.normalize_event(
            raw_event={
                'timestamp': 1704110400,  # 2024-01-01 12:00:00
                'url': 'https://example.com',
                'title': 'Example'
            },
            browser="chrome",
            profile="Default",
            artifact="history",
            event_type="visit"
        )
        
        # Firefox event (later timestamp)
        firefox_event = timeline.normalize_event(
            raw_event={
                'timestamp': 1704114000,  # 2024-01-01 13:00:00
                'url': 'https://mozilla.org',
                'title': 'Mozilla'
            },
            browser="firefox",
            profile="default",
            artifact="history",
            event_type="visit"
        )
        
        # Safari event (earliest timestamp)
        safari_event = timeline.normalize_event(
            raw_event={
                'timestamp': 1704106800,  # 2024-01-01 11:00:00
                'url': 'https://apple.com',
                'title': 'Apple'
            },
            browser="safari",
            profile="default",
            artifact="history",
            event_type="visit"
        )
        
        # Add events out of order
        timeline.add_event(chrome_event)
        timeline.add_event(firefox_event)
        timeline.add_event(safari_event)
        
        # Test merging and sorting
        merged = timeline.merge_timelines([])
        
        # Should be sorted chronologically
        assert len(merged) == 3
        assert merged[0].browser == "safari"  # Earliest
        assert merged[1].browser == "chrome"  # Middle
        assert merged[2].browser == "firefox"  # Latest
        
        # Test browser filtering
        chrome_events = timeline.get_events_by_browser("chrome")
        assert len(chrome_events) == 1
        assert chrome_events[0].url == "https://example.com"
        
        # Test stats
        stats = timeline.get_timeline_stats()
        assert stats['total_events'] == 3
        assert stats['browsers']['chrome'] == 1
        assert stats['browsers']['firefox'] == 1
        assert stats['browsers']['safari'] == 1