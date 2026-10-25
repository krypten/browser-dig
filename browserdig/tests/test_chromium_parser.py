"""
Unit tests for Chromium parser utilities
"""

import pytest
import sqlite3
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock
from browserdig.browsers.common.chromium import ChromiumParser
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.exceptions import ParsingError


class TestChromiumParser:
    """Test cases for ChromiumParser base class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.parser = ChromiumParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def test_initialization(self):
        """Test ChromiumParser initialization."""
        assert hasattr(self.parser, 'sqlite_helper')
        assert hasattr(self.parser, 'timeline_engine')
        assert self.parser.ARTIFACTS is not None
    
    def test_get_supported_artifacts(self):
        """Test getting supported artifacts."""
        artifacts = self.parser.get_supported_artifacts()
        
        expected_artifacts = [
            'history', 'cookies', 'logins', 'bookmarks', 
            'preferences', 'web_data', 'top_sites', 'downloads'
        ]
        
        assert isinstance(artifacts, list)
        for artifact in expected_artifacts:
            assert artifact in artifacts
    
    def test_get_browser_name(self):
        """Test browser name extraction."""
        assert self.parser.get_browser_name() == "chromium"
    
    def test_get_artifact_path_valid(self):
        """Test getting artifact path for valid artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            
            # Create a mock History file
            history_file = profile_path / "History"
            history_file.touch()
            
            artifact_path = self.parser._get_artifact_path(profile_path, 'history')
            
            assert artifact_path is not None
            assert artifact_path == history_file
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
    
    @patch('browserdig.browsers.common.chromium.ChromiumParser._parse_history_db')
    def test_parse_sqlite_artifact_history(self, mock_parse_history):
        """Test parsing SQLite artifact for history."""
        mock_parse_history.return_value = iter([
            UnifiedEvent(
                timestamp_utc="2024-01-01T12:00:00Z",
                browser="chrome",
                profile="test",
                artifact="history",
                event_type="visit",
                url="https://example.com"
            )
        ])
        
        with tempfile.NamedTemporaryFile(suffix='.db') as temp_db:
            # Create a minimal SQLite database
            conn = sqlite3.connect(temp_db.name)
            conn.execute("CREATE TABLE test (id INTEGER)")
            conn.close()
            
            db_path = Path(temp_db.name)
            
            with patch.object(self.parser.sqlite_helper, 'open_database') as mock_open:
                mock_conn = Mock()
                mock_open.return_value = mock_conn
                
                events = list(self.parser._parse_sqlite_artifact(db_path, 'history', 'test_profile'))
                
                assert len(events) == 1
                assert events[0].artifact == "history"
                mock_parse_history.assert_called_once_with(mock_conn, 'test_profile', str(db_path))
    
    def test_parse_json_artifact_bookmarks(self):
        """Test parsing JSON artifact for bookmarks."""
        bookmark_data = {
            "roots": {
                "bookmark_bar": {
                    "children": [
                        {
                            "type": "url",
                            "name": "Example",
                            "url": "https://example.com",
                            "date_added": "13285708800000000",
                            "guid": "test-guid",
                            "id": "1"
                        }
                    ]
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as temp_json:
            json.dump(bookmark_data, temp_json)
            temp_json.flush()
            
            json_path = Path(temp_json.name)
            
            try:
                events = list(self.parser._parse_json_artifact(json_path, 'bookmarks', 'test_profile'))
                
                assert len(events) == 1
                assert events[0].artifact == "bookmarks"
                assert events[0].event_type == "bookmark"
                assert events[0].url == "https://example.com"
                assert events[0].title == "Example"
            finally:
                json_path.unlink()
    
    def test_parse_json_artifact_invalid_json(self):
        """Test parsing invalid JSON file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as temp_json:
            temp_json.write("invalid json content")
            temp_json.flush()
            
            json_path = Path(temp_json.name)
            
            try:
                with pytest.raises(ParsingError):
                    list(self.parser._parse_json_artifact(json_path, 'bookmarks', 'test_profile'))
            finally:
                json_path.unlink()
    
    def test_parse_bookmarks_json_nested_folders(self):
        """Test parsing bookmarks with nested folder structure."""
        bookmark_data = {
            "roots": {
                "bookmark_bar": {
                    "children": [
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
        
        events = list(self.parser._parse_bookmarks_json(bookmark_data, 'test_profile', '/test/path'))
        
        assert len(events) == 1
        assert events[0].url == "https://work.example.com"
        assert events[0].title == "Work Site"
    
    def test_parse_preferences_json_nested_structure(self):
        """Test parsing preferences with nested structure."""
        preferences_data = {
            "profile": {
                "name": "Test User",
                "settings": {
                    "homepage": "https://example.com",
                    "search_engine": "google"
                }
            },
            "extensions": {
                "enabled": ["ext1", "ext2"]
            }
        }
        
        events = list(self.parser._parse_preferences_json(preferences_data, 'test_profile', '/test/path'))
        
        # Should generate events for leaf values
        assert len(events) > 0
        
        # Check that nested keys are properly formatted
        keys = [event.storage_key for event in events]
        assert "profile.name" in keys
        assert "profile.settings.homepage" in keys
        assert "profile.settings.search_engine" in keys
    
    def test_cleanup(self):
        """Test cleanup method."""
        # Should not raise any exceptions
        self.parser.cleanup()
    
    def test_parse_profile_missing_directory(self):
        """Test that parse_profile raises ParsingError for missing directory."""
        with pytest.raises(ParsingError):
            list(self.parser.parse_profile(Path("/test")))
    
    def test_parse_artifact_missing_file(self):
        """Test that parse_artifact raises ParsingError for missing file."""
        with pytest.raises(ParsingError):
            list(self.parser.parse_artifact(Path("/test"), "history"))


class TestChromiumParserSQLiteParsing:
    """Test cases for SQLite parsing methods."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.parser = ChromiumParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def create_mock_connection(self, table_exists_map=None, query_results=None):
        """Create a mock SQLite connection."""
        mock_conn = Mock()
        
        # Mock table_exists
        if table_exists_map:
            self.parser.sqlite_helper.table_exists = Mock(side_effect=lambda conn, table: table_exists_map.get(table, False))
        
        # Mock chunked_query
        if query_results:
            self.parser.sqlite_helper.chunked_query = Mock(return_value=iter(query_results))
        
        return mock_conn
    
    def test_parse_history_db_with_data(self):
        """Test parsing history database with sample data."""
        mock_conn = self.create_mock_connection(
            table_exists_map={'urls': True, 'visits': True},
            query_results=[
                (1, 'https://example.com', 'Example Site', 5, 2, 13285708800000000, 101, 13285708800000000, 0, 0)
            ]
        )
        
        events = list(self.parser._parse_history_db(mock_conn, 'test_profile', '/test/path'))
        
        assert len(events) == 1
        assert events[0].url == 'https://example.com'
        assert events[0].title == 'Example Site'
        assert events[0].event_type == 'visit'
        assert events[0].artifact == 'history'
    
    def test_parse_history_db_missing_tables(self):
        """Test parsing history database with missing tables."""
        mock_conn = self.create_mock_connection(
            table_exists_map={'urls': False, 'visits': False}
        )
        
        events = list(self.parser._parse_history_db(mock_conn, 'test_profile', '/test/path'))
        
        assert len(events) == 0
    
    def test_parse_downloads_db_with_data(self):
        """Test parsing downloads database with sample data."""
        mock_conn = self.create_mock_connection(
            table_exists_map={'downloads': True},
            query_results=[
                (1, 'guid-123', '/current/path/file.pdf', '/target/path/file.pdf', 13285708800000000,
                 1024, 1024, 1, 0, 0, 'sha256hash', 13285708800000001, 0, 13285708800000002,
                 0, 'https://example.com', 'https://example.com', 'https://example.com/page',
                 'https://referrer.com', 'GET', None, None, 'etag123', 'Wed, 21 Oct 2015 07:28:00 GMT',
                 'application/pdf', 'application/pdf')
            ]
        )
        
        events = list(self.parser._parse_downloads_db(mock_conn, 'test_profile', '/test/path'))
        
        assert len(events) == 1
        assert events[0].event_type == 'download'
        assert events[0].artifact == 'downloads'
        assert events[0].file_name == 'file.pdf'
        assert events[0].download_path == '/target/path/file.pdf'
    
    def test_parse_cookies_db_with_data(self):
        """Test parsing cookies database with sample data."""
        mock_conn = self.create_mock_connection(
            table_exists_map={'cookies': True},
            query_results=[
                (13285708800000000, '.example.com', 'example.com', 'session_id', 'encrypted_value',
                 b'encrypted_data', '/', 13285708800000000, 1, 1, 13285708800000000, 1, 1, 1, 0, 1, 443, 0)
            ]
        )
        
        events = list(self.parser._parse_cookies_db(mock_conn, 'test_profile', '/test/path'))
        
        assert len(events) == 1
        assert events[0].event_type == 'cookie'
        assert events[0].artifact == 'cookies'
        assert events[0].cookie_name == 'session_id'
        assert events[0].cookie_domain == '.example.com'
    
    def test_parse_logins_db_with_data(self):
        """Test parsing login data database with sample data."""
        mock_conn = self.create_mock_connection(
            table_exists_map={'logins': True},
            query_results=[
                ('https://example.com', 'https://example.com/login', 'username', 'testuser',
                 'password', b'encrypted_password', 'submit', 'https://example.com',
                 13285708800000000, 0, 0, 0, 5, b'form_data', 13285708800000000,
                 'Test User', 'https://example.com/icon.png', None, 0, 0, b'username_pairs',
                 1, 13285708800000000, None, 13285708800000000)
            ]
        )
        
        events = list(self.parser._parse_logins_db(mock_conn, 'test_profile', '/test/path'))
        
        assert len(events) == 1
        assert events[0].event_type == 'login'
        assert events[0].artifact == 'logins'
        assert events[0].url == 'https://example.com'
        assert events[0].login_username_hint == 'testuser'