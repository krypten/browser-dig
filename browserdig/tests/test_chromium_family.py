"""
Tests for Chromium family browser parsers
"""

import pytest
import sqlite3
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch
from browserdig.browsers.chrome import ChromeParser
from browserdig.browsers.edge import EdgeParser
from browserdig.browsers.brave import BraveParser
from browserdig.browsers.opera import OperaParser
from browserdig.browsers.vivaldi import VivaldiParser
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.exceptions import ParsingError


class TestChromiumFamilyParsers:
    """Test cases for all Chromium family parsers."""
    
    def test_chrome_parser_browser_name(self):
        """Test Chrome parser browser name."""
        parser = ChromeParser()
        assert parser.get_browser_name() == "chrome"
        parser.cleanup()
    
    def test_edge_parser_browser_name(self):
        """Test Edge parser browser name."""
        parser = EdgeParser()
        assert parser.get_browser_name() == "edge"
        parser.cleanup()
    
    def test_brave_parser_browser_name(self):
        """Test Brave parser browser name."""
        parser = BraveParser()
        assert parser.get_browser_name() == "brave"
        parser.cleanup()
    
    def test_opera_parser_browser_name(self):
        """Test Opera parser browser name."""
        parser = OperaParser()
        assert parser.get_browser_name() == "opera"
        parser.cleanup()
    
    def test_vivaldi_parser_browser_name(self):
        """Test Vivaldi parser browser name."""
        parser = VivaldiParser()
        assert parser.get_browser_name() == "vivaldi"
        parser.cleanup()
    
    def test_all_parsers_inherit_artifacts(self):
        """Test that all parsers inherit the same supported artifacts."""
        parsers = [ChromeParser(), EdgeParser(), BraveParser(), OperaParser(), VivaldiParser()]
        
        expected_artifacts = [
            'history', 'cookies', 'logins', 'bookmarks', 
            'preferences', 'web_data', 'top_sites', 'downloads'
        ]
        
        try:
            for parser in parsers:
                artifacts = parser.get_supported_artifacts()
                for artifact in expected_artifacts:
                    assert artifact in artifacts
        finally:
            for parser in parsers:
                parser.cleanup()


class TestChromiumParserIntegration:
    """Integration tests for Chromium parser with mock profile data."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.parser = ChromeParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def create_mock_profile(self, temp_dir: Path) -> Path:
        """Create a mock Chromium profile directory with test files."""
        profile_path = temp_dir / "Default"
        profile_path.mkdir()
        
        # Create mock History database
        history_db = profile_path / "History"
        conn = sqlite3.connect(str(history_db))
        
        # Create urls table
        conn.execute("""
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                visit_count INTEGER,
                typed_count INTEGER,
                last_visit_time INTEGER
            )
        """)
        
        # Create visits table
        conn.execute("""
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER,
                visit_time INTEGER,
                from_visit INTEGER,
                transition INTEGER
            )
        """)
        
        # Create downloads table
        conn.execute("""
            CREATE TABLE downloads (
                id INTEGER PRIMARY KEY,
                guid TEXT,
                current_path TEXT,
                target_path TEXT,
                start_time INTEGER,
                received_bytes INTEGER,
                total_bytes INTEGER,
                state INTEGER,
                danger_type INTEGER,
                interrupt_reason INTEGER,
                hash TEXT,
                end_time INTEGER,
                opened INTEGER,
                last_access_time INTEGER,
                transient INTEGER,
                referrer TEXT,
                site_url TEXT,
                tab_url TEXT,
                tab_referrer_url TEXT,
                http_method TEXT,
                by_ext_id TEXT,
                by_ext_name TEXT,
                etag TEXT,
                last_modified TEXT,
                mime_type TEXT,
                original_mime_type TEXT
            )
        """)
        
        # Insert test data
        conn.execute("""
            INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time)
            VALUES (1, 'https://example.com', 'Example Site', 5, 2, 13285708800000000)
        """)
        
        conn.execute("""
            INSERT INTO visits (id, url, visit_time, from_visit, transition)
            VALUES (1, 1, 13285708800000000, 0, 0)
        """)
        
        conn.execute("""
            INSERT INTO downloads (id, guid, current_path, target_path, start_time, 
                                 received_bytes, total_bytes, state, danger_type, 
                                 interrupt_reason, hash, end_time, opened, 
                                 last_access_time, transient, referrer, site_url, 
                                 tab_url, tab_referrer_url, http_method, by_ext_id, 
                                 by_ext_name, etag, last_modified, mime_type, 
                                 original_mime_type)
            VALUES (1, 'test-guid', '/current/test.pdf', '/target/test.pdf', 
                   13285708800000000, 1024, 1024, 1, 0, 0, 'testhash', 
                   13285708800000001, 0, 13285708800000002, 0, 'https://example.com',
                   'https://example.com', 'https://example.com/page', 
                   'https://referrer.com', 'GET', NULL, NULL, 'etag123', 
                   'Wed, 21 Oct 2015 07:28:00 GMT', 'application/pdf', 'application/pdf')
        """)
        
        conn.commit()
        conn.close()
        
        # Create mock Cookies database
        cookies_db = profile_path / "Cookies"
        conn = sqlite3.connect(str(cookies_db))
        
        conn.execute("""
            CREATE TABLE cookies (
                creation_utc INTEGER,
                host_key TEXT,
                top_frame_site_key TEXT,
                name TEXT,
                value TEXT,
                encrypted_value BLOB,
                path TEXT,
                expires_utc INTEGER,
                is_secure INTEGER,
                is_httponly INTEGER,
                last_access_utc INTEGER,
                has_expires INTEGER,
                is_persistent INTEGER,
                priority INTEGER,
                samesite INTEGER,
                source_scheme INTEGER,
                source_port INTEGER,
                is_same_party INTEGER
            )
        """)
        
        conn.execute("""
            INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, 
                               value, encrypted_value, path, expires_utc, is_secure, 
                               is_httponly, last_access_utc, has_expires, is_persistent, 
                               priority, samesite, source_scheme, source_port, is_same_party)
            VALUES (13285708800000000, '.example.com', 'example.com', 'session_id', 
                   'test_value', X'656e637279707465645f64617461', '/', 
                   13285708800000000, 1, 1, 13285708800000000, 1, 1, 1, 0, 1, 443, 0)
        """)
        
        conn.commit()
        conn.close()
        
        # Create mock Bookmarks JSON
        bookmarks_data = {
            "roots": {
                "bookmark_bar": {
                    "children": [
                        {
                            "type": "url",
                            "name": "Test Bookmark",
                            "url": "https://test.example.com",
                            "date_added": "13285708800000000",
                            "guid": "test-bookmark-guid",
                            "id": "1"
                        },
                        {
                            "type": "folder",
                            "name": "Work",
                            "children": [
                                {
                                    "type": "url",
                                    "name": "Work Site",
                                    "url": "https://work.example.com",
                                    "date_added": "13285708800000000"
                                }
                            ]
                        }
                    ]
                }
            }
        }
        
        bookmarks_file = profile_path / "Bookmarks"
        with open(bookmarks_file, 'w') as f:
            json.dump(bookmarks_data, f)
        
        # Create mock Preferences JSON
        preferences_data = {
            "profile": {
                "name": "Test User",
                "settings": {
                    "homepage": "https://example.com",
                    "search_engine": "google"
                }
            },
            "security": {
                "password_manager_enabled": True,
                "safe_browsing_enabled": True
            }
        }
        
        preferences_file = profile_path / "Preferences"
        with open(preferences_file, 'w') as f:
            json.dump(preferences_data, f)
        
        return profile_path
    
    def test_parse_profile_complete(self):
        """Test parsing a complete profile with all artifacts."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            
            events = list(self.parser.parse_profile(profile_path))
            
            # Should have events from multiple artifacts
            assert len(events) > 0
            
            # Check that we have different event types
            event_types = {event.event_type for event in events}
            expected_types = {'visit', 'download', 'cookie', 'bookmark', 'preference'}
            
            # Should have at least some of the expected types
            assert len(event_types.intersection(expected_types)) > 0
            
            # Check that all events have the correct browser name
            for event in events:
                assert event.browser == "chrome"
                assert event.profile == "Default"
    
    def test_parse_artifact_history(self):
        """Test parsing specific history artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            history_path = profile_path / "History"
            
            # Parse history artifact (visits only)
            history_events = list(self.parser.parse_artifact(history_path, 'history'))
            visit_events = [e for e in history_events if e.event_type == 'visit']
            
            assert len(visit_events) > 0
            
            # Check visit event details
            visit_event = visit_events[0]
            assert visit_event.url == 'https://example.com'
            assert visit_event.title == 'Example Site'
            assert visit_event.artifact == 'history'
            
            # Parse downloads artifact (from same History database)
            download_events = list(self.parser.parse_artifact(history_path, 'downloads'))
            download_events = [e for e in download_events if e.event_type == 'download']
            
            assert len(download_events) > 0
            
            # Check download event details
            download_event = download_events[0]
            assert download_event.file_name == 'test.pdf'
            assert download_event.download_path == '/target/test.pdf'
            assert download_event.artifact == 'downloads'
    
    def test_parse_artifact_cookies(self):
        """Test parsing specific cookies artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            cookies_path = profile_path / "Cookies"
            
            events = list(self.parser.parse_artifact(cookies_path, 'cookies'))
            
            assert len(events) > 0
            
            cookie_event = events[0]
            assert cookie_event.event_type == 'cookie'
            assert cookie_event.artifact == 'cookies'
            assert cookie_event.cookie_name == 'session_id'
            assert cookie_event.cookie_domain == '.example.com'
    
    def test_parse_artifact_bookmarks(self):
        """Test parsing specific bookmarks artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            bookmarks_path = profile_path / "Bookmarks"
            
            events = list(self.parser.parse_artifact(bookmarks_path, 'bookmarks'))
            
            assert len(events) >= 2  # Should have at least 2 bookmarks
            
            # Check that we have bookmark events
            for event in events:
                assert event.event_type == 'bookmark'
                assert event.artifact == 'bookmarks'
                assert event.url is not None
                assert event.title is not None
    
    def test_parse_artifact_preferences(self):
        """Test parsing specific preferences artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            preferences_path = profile_path / "Preferences"
            
            events = list(self.parser.parse_artifact(preferences_path, 'preferences'))
            
            assert len(events) > 0
            
            # Check that we have preference events
            for event in events:
                assert event.event_type == 'preference'
                assert event.artifact == 'preferences'
                assert event.storage_key is not None
    
    def test_parse_profile_missing_directory(self):
        """Test parsing non-existent profile directory."""
        non_existent_path = Path("/non/existent/path")
        
        with pytest.raises(ParsingError):
            list(self.parser.parse_profile(non_existent_path))
    
    def test_parse_artifact_missing_file(self):
        """Test parsing non-existent artifact file."""
        non_existent_file = Path("/non/existent/file")
        
        with pytest.raises(ParsingError):
            list(self.parser.parse_artifact(non_existent_file, 'history'))
    
    def test_parse_artifact_unsupported_type(self):
        """Test parsing unsupported artifact type."""
        with tempfile.NamedTemporaryFile() as temp_file:
            temp_path = Path(temp_file.name)
            
            with pytest.raises(ParsingError):
                list(self.parser.parse_artifact(temp_path, 'unsupported_type'))
    
    def test_parse_profile_with_missing_artifacts(self):
        """Test parsing profile with some missing artifacts."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = temp_path / "TestProfile"
            profile_path.mkdir()
            
            # Create only a History file, no other artifacts
            history_db = profile_path / "History"
            conn = sqlite3.connect(str(history_db))
            conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
            conn.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER)")
            conn.commit()
            conn.close()
            
            # Should not raise an error, just skip missing artifacts
            events = list(self.parser.parse_profile(profile_path))
            
            # Should have no events since tables are empty, but should not crash
            assert isinstance(events, list)