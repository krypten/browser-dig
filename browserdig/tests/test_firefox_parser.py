"""
Tests for Firefox browser parser
"""

import pytest
import sqlite3
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch
from browserdig.browsers.firefox import FirefoxParser
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.exceptions import ParsingError


class TestFirefoxParser:
    """Test cases for Firefox parser."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.parser = FirefoxParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def test_initialization(self):
        """Test Firefox parser initialization."""
        assert hasattr(self.parser, 'sqlite_helper')
        assert hasattr(self.parser, 'timeline_engine')
        assert self.parser.ARTIFACTS is not None
    
    def test_get_browser_name(self):
        """Test browser name."""
        assert self.parser.get_browser_name() == "firefox"
    
    def test_get_supported_artifacts(self):
        """Test getting supported artifacts."""
        artifacts = self.parser.get_supported_artifacts()
        
        expected_artifacts = ['history', 'cookies', 'logins', 'preferences', 'bookmarks']
        
        assert isinstance(artifacts, list)
        for artifact in expected_artifacts:
            assert artifact in artifacts
    
    def test_get_artifact_path_valid(self):
        """Test getting artifact path for valid artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            
            # Create a mock places.sqlite file
            places_file = profile_path / "places.sqlite"
            places_file.touch()
            
            artifact_path = self.parser._get_artifact_path(profile_path, 'history')
            
            assert artifact_path is not None
            assert artifact_path == places_file
            assert artifact_path.exists()
    
    def test_get_artifact_path_missing_file(self):
        """Test getting artifact path when file doesn't exist."""
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            
            artifact_path = self.parser._get_artifact_path(profile_path, 'history')
            
            assert artifact_path is None
    
    def test_get_artifact_path_invalid_type(self):
        """Test getting artifact path for invalid artifact type."""
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            
            artifact_path = self.parser._get_artifact_path(profile_path, 'invalid_type')
            
            assert artifact_path is None


class TestFirefoxParserIntegration:
    """Integration tests for Firefox parser with mock profile data."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.parser = FirefoxParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def create_mock_places_db(self, db_path: Path):
        """Create a mock places.sqlite database with test data."""
        conn = sqlite3.connect(str(db_path))
        
        # Create moz_places table
        conn.execute("""
            CREATE TABLE moz_places (
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                rev_host TEXT,
                visit_count INTEGER,
                hidden INTEGER,
                typed INTEGER,
                frecency INTEGER,
                last_visit_date INTEGER,
                guid TEXT,
                foreign_count INTEGER,
                url_hash INTEGER,
                description TEXT,
                preview_image_url TEXT,
                origin_id INTEGER,
                site_name TEXT
            )
        """)
        
        # Create moz_historyvisits table
        conn.execute("""
            CREATE TABLE moz_historyvisits (
                id INTEGER PRIMARY KEY,
                from_visit INTEGER,
                place_id INTEGER,
                visit_date INTEGER,
                visit_type INTEGER,
                session INTEGER
            )
        """)
        
        # Create moz_bookmarks table
        conn.execute("""
            CREATE TABLE moz_bookmarks (
                id INTEGER PRIMARY KEY,
                type INTEGER,
                fk INTEGER,
                parent INTEGER,
                position INTEGER,
                title TEXT,
                keyword_id INTEGER,
                folder_type TEXT,
                dateAdded INTEGER,
                lastModified INTEGER,
                guid TEXT,
                syncStatus INTEGER,
                syncChangeCounter INTEGER
            )
        """)
        
        # Insert test data
        conn.execute("""
            INSERT INTO moz_places (id, url, title, visit_count, hidden, typed, frecency, last_visit_date, guid)
            VALUES (1, 'https://example.com', 'Example Site', 5, 0, 1, 2000, 1640995200000000, 'test-guid-1')
        """)
        
        conn.execute("""
            INSERT INTO moz_places (id, url, title, visit_count, hidden, typed, frecency, last_visit_date, guid)
            VALUES (2, 'https://bookmark.example.com', 'Bookmark Site', 1, 0, 0, 1000, 1640995200000000, 'test-guid-2')
        """)
        
        conn.execute("""
            INSERT INTO moz_historyvisits (id, from_visit, place_id, visit_date, visit_type, session)
            VALUES (1, 0, 1, 1640995200000000, 1, 1)
        """)
        
        conn.execute("""
            INSERT INTO moz_bookmarks (id, type, fk, parent, position, title, dateAdded, lastModified, guid)
            VALUES (1, 1, 2, 0, 0, 'Test Bookmark', 1640995200000000, 1640995200000000, 'bookmark-guid-1')
        """)
        
        conn.commit()
        conn.close()
    
    def create_mock_cookies_db(self, db_path: Path):
        """Create a mock cookies.sqlite database with test data."""
        conn = sqlite3.connect(str(db_path))
        
        conn.execute("""
            CREATE TABLE moz_cookies (
                id INTEGER PRIMARY KEY,
                baseDomain TEXT,
                originAttributes TEXT,
                name TEXT,
                value TEXT,
                host TEXT,
                path TEXT,
                expiry INTEGER,
                lastAccessed INTEGER,
                creationTime INTEGER,
                isSecure INTEGER,
                isHttpOnly INTEGER,
                inBrowserElement INTEGER,
                sameSite INTEGER,
                rawSameSite INTEGER,
                schemeMap INTEGER
            )
        """)
        
        conn.execute("""
            INSERT INTO moz_cookies (id, baseDomain, originAttributes, name, value, host, path, 
                                   expiry, lastAccessed, creationTime, isSecure, isHttpOnly, 
                                   inBrowserElement, sameSite, rawSameSite, schemeMap)
            VALUES (1, 'example.com', '', 'session_id', 'test_value', '.example.com', '/', 
                   1672531200, 1640995200000000, 1640995200000000, 1, 1, 0, 0, 0, 1)
        """)
        
        conn.commit()
        conn.close()
    
    def create_mock_logins_json(self, json_path: Path):
        """Create a mock logins.json file with test data."""
        logins_data = {
            "nextId": 2,
            "logins": [
                {
                    "id": 1,
                    "hostname": "https://example.com",
                    "httpRealm": None,
                    "formSubmitURL": "https://example.com/login",
                    "usernameField": "username",
                    "passwordField": "password",
                    "encryptedUsername": "encrypted_user",
                    "encryptedPassword": "encrypted_pass",
                    "guid": "login-guid-1",
                    "encType": 1,
                    "timeCreated": 1640995200000,
                    "timeLastUsed": 1640995200000,
                    "timePasswordChanged": 1640995200000,
                    "timesUsed": 5
                }
            ],
            "potentiallyVulnerablePasswords": [],
            "dismissedBreachAlertsByLoginGUID": {},
            "version": 3
        }
        
        with open(json_path, 'w') as f:
            json.dump(logins_data, f)
    
    def create_mock_prefs_js(self, prefs_path: Path):
        """Create a mock prefs.js file with test data."""
        prefs_content = '''// Mozilla User Preferences

user_pref("browser.startup.homepage", "https://example.com");
user_pref("security.tls.version.max", 4);
user_pref("privacy.trackingprotection.enabled", true);
user_pref("extensions.blocklist.enabled", false);
user_pref("browser.search.defaultenginename", "Google");
'''
        
        with open(prefs_path, 'w') as f:
            f.write(prefs_content)
    
    def create_mock_profile(self, temp_dir: Path) -> Path:
        """Create a mock Firefox profile directory with test files."""
        profile_path = temp_dir / "test.default"
        profile_path.mkdir()
        
        # Create mock places.sqlite
        places_db = profile_path / "places.sqlite"
        self.create_mock_places_db(places_db)
        
        # Create mock cookies.sqlite
        cookies_db = profile_path / "cookies.sqlite"
        self.create_mock_cookies_db(cookies_db)
        
        # Create mock logins.json
        logins_json = profile_path / "logins.json"
        self.create_mock_logins_json(logins_json)
        
        # Create mock prefs.js
        prefs_js = profile_path / "prefs.js"
        self.create_mock_prefs_js(prefs_js)
        
        # Create bookmarkbackups directory with a test backup
        backups_dir = profile_path / "bookmarkbackups"
        backups_dir.mkdir()
        
        bookmark_backup_data = {
            "title": "",
            "id": 1,
            "dateAdded": 1640995200000000,
            "lastModified": 1640995200000000,
            "type": "text/x-moz-place-container",
            "root": "placesRoot",
            "children": [
                {
                    "title": "Test Backup Bookmark",
                    "id": 2,
                    "dateAdded": 1640995200000000,
                    "lastModified": 1640995200000000,
                    "type": "text/x-moz-place",
                    "uri": "https://backup.example.com",
                    "guid": "backup-bookmark-guid"
                }
            ]
        }
        
        backup_file = backups_dir / "bookmarks-2022-01-01.json"
        with open(backup_file, 'w') as f:
            json.dump(bookmark_backup_data, f)
        
        return profile_path
    
    def test_parse_places_history(self):
        """Test parsing history from places.sqlite."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            places_path = profile_path / "places.sqlite"
            
            events = list(self.parser._parse_places_history(places_path, 'test_profile'))
            
            assert len(events) > 0
            
            history_event = events[0]
            assert history_event.event_type == 'visit'
            assert history_event.artifact == 'history'
            assert history_event.url == 'https://example.com'
            assert history_event.title == 'Example Site'
            assert history_event.browser == 'firefox'
    
    def test_parse_places_bookmarks(self):
        """Test parsing bookmarks from places.sqlite."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            places_path = profile_path / "places.sqlite"
            
            events = list(self.parser._parse_places_bookmarks(places_path, 'test_profile'))
            
            assert len(events) > 0
            
            bookmark_event = events[0]
            assert bookmark_event.event_type == 'bookmark'
            assert bookmark_event.artifact == 'bookmarks'
            assert bookmark_event.url == 'https://bookmark.example.com'
            assert bookmark_event.title == 'Test Bookmark'
            assert bookmark_event.browser == 'firefox'
    
    def test_parse_cookies_db(self):
        """Test parsing cookies from cookies.sqlite."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            cookies_path = profile_path / "cookies.sqlite"
            
            events = list(self.parser._parse_cookies_db(cookies_path, 'test_profile'))
            
            assert len(events) > 0
            
            cookie_event = events[0]
            assert cookie_event.event_type == 'cookie'
            assert cookie_event.artifact == 'cookies'
            assert cookie_event.cookie_name == 'session_id'
            assert cookie_event.cookie_domain == '.example.com'
            assert cookie_event.browser == 'firefox'
    
    def test_parse_logins_json(self):
        """Test parsing logins from logins.json."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            logins_path = profile_path / "logins.json"
            
            events = list(self.parser._parse_logins_json(logins_path, 'test_profile'))
            
            assert len(events) > 0
            
            login_event = events[0]
            assert login_event.event_type == 'login'
            assert login_event.artifact == 'logins'
            assert login_event.url == 'https://example.com'
            assert login_event.browser == 'firefox'
    
    def test_parse_prefs_js(self):
        """Test parsing preferences from prefs.js."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            prefs_path = profile_path / "prefs.js"
            
            events = list(self.parser._parse_prefs_js(prefs_path, 'test_profile'))
            
            assert len(events) > 0
            
            # Check that we have preference events
            pref_keys = [event.storage_key for event in events]
            assert 'browser.startup.homepage' in pref_keys
            assert 'security.tls.version.max' in pref_keys
            assert 'privacy.trackingprotection.enabled' in pref_keys
            
            for event in events:
                assert event.event_type == 'preference'
                assert event.artifact == 'preferences'
                assert event.browser == 'firefox'
    
    def test_parse_bookmark_backups(self):
        """Test parsing bookmark backups directory."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            backups_dir = profile_path / "bookmarkbackups"
            
            events = list(self.parser._parse_bookmark_backups(backups_dir, 'test_profile'))
            
            assert len(events) > 0
            
            backup_event = events[0]
            assert backup_event.event_type == 'bookmark'
            assert backup_event.artifact == 'bookmarks'
            assert backup_event.url == 'https://backup.example.com'
            assert backup_event.title == 'Test Backup Bookmark'
            assert backup_event.browser == 'firefox'
    
    def test_parse_profile_complete(self):
        """Test parsing a complete Firefox profile."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            
            events = list(self.parser.parse_profile(profile_path))
            
            # Should have events from multiple artifacts
            assert len(events) > 0
            
            # Check that we have different event types
            event_types = {event.event_type for event in events}
            expected_types = {'visit', 'bookmark', 'cookie', 'login', 'preference'}
            
            # Should have at least some of the expected types
            assert len(event_types.intersection(expected_types)) > 0
            
            # Check that all events have the correct browser name
            for event in events:
                assert event.browser == "firefox"
                assert event.profile == "test.default"
    
    def test_parse_artifact_by_type(self):
        """Test parsing specific artifact types."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            
            # Test history parsing
            places_path = profile_path / "places.sqlite"
            history_events = list(self.parser.parse_artifact(places_path, 'history'))
            assert len(history_events) > 0
            assert all(e.event_type == 'visit' for e in history_events)
            
            # Test bookmark parsing
            bookmark_events = list(self.parser.parse_artifact(places_path, 'bookmarks'))
            assert len(bookmark_events) > 0
            assert all(e.event_type == 'bookmark' for e in bookmark_events)
            
            # Test cookies parsing
            cookies_path = profile_path / "cookies.sqlite"
            cookie_events = list(self.parser.parse_artifact(cookies_path, 'cookies'))
            assert len(cookie_events) > 0
            assert all(e.event_type == 'cookie' for e in cookie_events)
            
            # Test logins parsing
            logins_path = profile_path / "logins.json"
            login_events = list(self.parser.parse_artifact(logins_path, 'logins'))
            assert len(login_events) > 0
            assert all(e.event_type == 'login' for e in login_events)
            
            # Test preferences parsing
            prefs_path = profile_path / "prefs.js"
            pref_events = list(self.parser.parse_artifact(prefs_path, 'preferences'))
            assert len(pref_events) > 0
            assert all(e.event_type == 'preference' for e in pref_events)
    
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