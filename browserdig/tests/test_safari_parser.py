"""
Tests for Safari browser parser
"""

import pytest
import sqlite3
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.exceptions import ParsingError


class TestSafariParserPlatformHandling:
    """Test Safari parser platform detection and graceful degradation."""
    
    @patch('browserdig.browsers.safari.sys.platform', 'darwin')
    @patch('browserdig.browsers.safari.PLISTLIB_AVAILABLE', True)
    def test_safari_parser_available_on_macos(self):
        """Test Safari parser is available on macOS with plistlib."""
        from browserdig.browsers.safari import SafariParser
        
        parser = SafariParser()
        assert parser.is_available() == True
        assert parser.get_browser_name() == "safari"
        parser.cleanup()
    
    @patch('browserdig.browsers.safari.sys.platform', 'linux')
    @patch('browserdig.browsers.safari.PLISTLIB_AVAILABLE', True)
    def test_safari_parser_unavailable_on_linux(self):
        """Test Safari parser is unavailable on non-macOS platforms."""
        from browserdig.browsers.safari import SafariParser
        
        parser = SafariParser()
        assert parser.is_available() == False
    
    @patch('browserdig.browsers.safari.sys.platform', 'darwin')
    @patch('browserdig.browsers.safari.PLISTLIB_AVAILABLE', False)
    def test_safari_parser_unavailable_without_plistlib(self):
        """Test Safari parser is unavailable without plistlib."""
        from browserdig.browsers.safari import SafariParser
        
        parser = SafariParser()
        assert parser.is_available() == False
    
    @patch('browserdig.browsers.safari.sys.platform', 'linux')
    def test_safari_parser_graceful_degradation(self):
        """Test Safari parser graceful degradation on non-macOS."""
        from browserdig.browsers.safari import SafariParser
        
        parser = SafariParser()
        
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            
            with pytest.raises(ParsingError, match="Safari parser is not available"):
                list(parser.parse_profile(profile_path))


@patch('browserdig.browsers.safari.sys.platform', 'darwin')
@patch('browserdig.browsers.safari.PLISTLIB_AVAILABLE', True)
class TestSafariParser:
    """Test cases for Safari parser on macOS."""
    
    def setup_method(self):
        """Set up test fixtures."""
        from browserdig.browsers.safari import SafariParser
        self.parser = SafariParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def test_initialization(self):
        """Test Safari parser initialization."""
        assert hasattr(self.parser, 'sqlite_helper')
        assert hasattr(self.parser, 'timeline_engine')
        assert self.parser.ARTIFACTS is not None
        assert self.parser.is_available() == True
    
    def test_get_supported_artifacts(self):
        """Test getting supported artifacts."""
        artifacts = self.parser.get_supported_artifacts()
        
        expected_artifacts = ['history', 'downloads', 'bookmarks']
        
        assert isinstance(artifacts, list)
        for artifact in expected_artifacts:
            assert artifact in artifacts
    
    def test_get_artifact_path_valid(self):
        """Test getting artifact path for valid artifact."""
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            
            # Create a mock History.db file
            history_file = profile_path / "History.db"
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


@patch('browserdig.browsers.safari.sys.platform', 'darwin')
@patch('browserdig.browsers.safari.PLISTLIB_AVAILABLE', True)
class TestSafariParserIntegration:
    """Integration tests for Safari parser with mock profile data."""
    
    def setup_method(self):
        """Set up test fixtures."""
        from browserdig.browsers.safari import SafariParser
        self.parser = SafariParser()
    
    def teardown_method(self):
        """Clean up after tests."""
        self.parser.cleanup()
    
    def create_mock_history_db(self, db_path: Path):
        """Create a mock History.db database with test data."""
        conn = sqlite3.connect(str(db_path))
        
        # Create history_items table
        conn.execute("""
            CREATE TABLE history_items (
                id INTEGER PRIMARY KEY,
                url TEXT,
                domain_expansion TEXT,
                visit_count INTEGER,
                daily_visit_counts BLOB,
                weekly_visit_counts BLOB,
                autocomplete_triggers BLOB
            )
        """)
        
        # Create history_visits table
        conn.execute("""
            CREATE TABLE history_visits (
                id INTEGER PRIMARY KEY,
                history_item INTEGER,
                visit_time REAL,
                title TEXT,
                load_successful INTEGER,
                http_non_get INTEGER,
                synthesized INTEGER,
                redirect_source INTEGER,
                redirect_destination INTEGER,
                origin INTEGER,
                generation INTEGER,
                attributes INTEGER,
                score INTEGER
            )
        """)
        
        # Insert test data
        conn.execute("""
            INSERT INTO history_items (id, url, domain_expansion, visit_count)
            VALUES (1, 'https://example.com', 'example.com', 5)
        """)
        
        # Safari timestamp: seconds since 2001-01-01
        # For testing, use a timestamp that represents 2022-01-01 12:00:00 UTC
        # 2022-01-01 - 2001-01-01 = ~662688000 seconds
        safari_timestamp = 662688000.0
        
        conn.execute("""
            INSERT INTO history_visits (id, history_item, visit_time, title, load_successful, 
                                      http_non_get, synthesized, redirect_source, 
                                      redirect_destination, origin, generation, attributes, score)
            VALUES (1, 1, ?, 'Example Site', 1, 0, 0, 0, 0, 0, 0, 0, 100)
        """, (safari_timestamp,))
        
        conn.commit()
        conn.close()
    
    def create_mock_downloads_plist(self, plist_path: Path):
        """Create a mock Downloads.plist file with test data."""
        # Mock plistlib.load to return test data
        mock_plist_data = {
            'DownloadHistory': [
                {
                    'DownloadEntryIdentifier': 'test-download-1',
                    'DownloadEntryDate': datetime(2022, 1, 1, 12, 0, 0),
                    'DownloadEntryURL': 'https://example.com/test.pdf',
                    'DownloadEntryPath': '/Users/test/Downloads/test.pdf',
                    'DownloadEntryProgressTotalToLoad': 1024,
                    'DownloadEntryProgressBytesSoFar': 1024
                }
            ]
        }
        
        # Create a dummy file (content doesn't matter since we'll mock plistlib.load)
        plist_path.touch()
        
        return mock_plist_data
    
    def create_mock_bookmarks_plist(self, plist_path: Path):
        """Create a mock Bookmarks.plist file with test data."""
        mock_plist_data = {
            'WebBookmarkType': 'WebBookmarkTypeList',
            'Title': 'BookmarksBar',
            'Children': [
                {
                    'WebBookmarkType': 'WebBookmarkTypeLeaf',
                    'URLString': 'https://example.com',
                    'Title': 'Example Site',
                    'WebBookmarkUUID': 'test-bookmark-uuid-1'
                },
                {
                    'WebBookmarkType': 'WebBookmarkTypeList',
                    'Title': 'Work',
                    'Children': [
                        {
                            'WebBookmarkType': 'WebBookmarkTypeLeaf',
                            'URLString': 'https://work.example.com',
                            'Title': 'Work Site',
                            'WebBookmarkUUID': 'test-bookmark-uuid-2'
                        }
                    ]
                }
            ]
        }
        
        # Create a dummy file (content doesn't matter since we'll mock plistlib.load)
        plist_path.touch()
        
        return mock_plist_data
    
    def create_mock_profile(self, temp_dir: Path) -> Path:
        """Create a mock Safari profile directory with test files."""
        profile_path = temp_dir / "Safari"
        profile_path.mkdir()
        
        # Create mock History.db
        history_db = profile_path / "History.db"
        self.create_mock_history_db(history_db)
        
        # Create mock Downloads.plist
        downloads_plist = profile_path / "Downloads.plist"
        self.downloads_plist_data = self.create_mock_downloads_plist(downloads_plist)
        
        # Create mock Bookmarks.plist
        bookmarks_plist = profile_path / "Bookmarks.plist"
        self.bookmarks_plist_data = self.create_mock_bookmarks_plist(bookmarks_plist)
        
        return profile_path
    
    def test_parse_history_db(self):
        """Test parsing history from History.db."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            history_path = profile_path / "History.db"
            
            events = list(self.parser._parse_history_db(history_path, 'test_profile'))
            
            assert len(events) > 0
            
            history_event = events[0]
            assert history_event.event_type == 'visit'
            assert history_event.artifact == 'history'
            assert history_event.url == 'https://example.com'
            assert history_event.title == 'Example Site'
            assert history_event.browser == 'safari'
    
    @patch('browserdig.browsers.safari.plistlib.load')
    def test_parse_downloads_plist(self, mock_plist_load):
        """Test parsing downloads from Downloads.plist."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            downloads_path = profile_path / "Downloads.plist"
            
            # Mock plistlib.load to return our test data
            mock_plist_load.return_value = self.downloads_plist_data
            
            events = list(self.parser._parse_downloads_plist(downloads_path, 'test_profile'))
            
            assert len(events) > 0
            
            download_event = events[0]
            assert download_event.event_type == 'download'
            assert download_event.artifact == 'downloads'
            assert download_event.url == 'https://example.com/test.pdf'
            assert download_event.file_name == 'test.pdf'
            assert download_event.download_path == '/Users/test/Downloads/test.pdf'
            assert download_event.browser == 'safari'
    
    @patch('browserdig.browsers.safari.plistlib.load')
    def test_parse_bookmarks_plist(self, mock_plist_load):
        """Test parsing bookmarks from Bookmarks.plist."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            bookmarks_path = profile_path / "Bookmarks.plist"
            
            # Mock plistlib.load to return our test data
            mock_plist_load.return_value = self.bookmarks_plist_data
            
            events = list(self.parser._parse_bookmarks_plist(bookmarks_path, 'test_profile'))
            
            assert len(events) >= 2  # Should have at least 2 bookmarks
            
            # Check that we have bookmark events
            for event in events:
                assert event.event_type == 'bookmark'
                assert event.artifact == 'bookmarks'
                assert event.url is not None
                assert event.title is not None
                assert event.browser == 'safari'
    
    @patch('browserdig.browsers.safari.plistlib.load')
    def test_parse_profile_complete(self, mock_plist_load):
        """Test parsing a complete Safari profile."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            
            # Mock plistlib.load calls
            def mock_load_side_effect(f):
                if 'Downloads.plist' in str(f.name):
                    return self.downloads_plist_data
                elif 'Bookmarks.plist' in str(f.name):
                    return self.bookmarks_plist_data
                else:
                    return {}
            
            mock_plist_load.side_effect = mock_load_side_effect
            
            events = list(self.parser.parse_profile(profile_path))
            
            # Should have events from multiple artifacts
            assert len(events) > 0
            
            # Check that we have different event types
            event_types = {event.event_type for event in events}
            expected_types = {'visit', 'download', 'bookmark'}
            
            # Should have at least some of the expected types
            assert len(event_types.intersection(expected_types)) > 0
            
            # Check that all events have the correct browser name
            for event in events:
                assert event.browser == "safari"
                assert event.profile == "Safari"
    
    @patch('browserdig.browsers.safari.plistlib.load')
    def test_parse_artifact_by_type(self, mock_plist_load):
        """Test parsing specific artifact types."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            profile_path = self.create_mock_profile(temp_path)
            
            # Mock plistlib.load calls
            def mock_load_side_effect(f):
                if 'Downloads.plist' in str(f.name):
                    return self.downloads_plist_data
                elif 'Bookmarks.plist' in str(f.name):
                    return self.bookmarks_plist_data
                else:
                    return {}
            
            mock_plist_load.side_effect = mock_load_side_effect
            
            # Test history parsing
            history_path = profile_path / "History.db"
            history_events = list(self.parser.parse_artifact(history_path, 'history'))
            assert len(history_events) > 0
            assert all(e.event_type == 'visit' for e in history_events)
            
            # Test downloads parsing
            downloads_path = profile_path / "Downloads.plist"
            download_events = list(self.parser.parse_artifact(downloads_path, 'downloads'))
            assert len(download_events) > 0
            assert all(e.event_type == 'download' for e in download_events)
            
            # Test bookmarks parsing
            bookmarks_path = profile_path / "Bookmarks.plist"
            bookmark_events = list(self.parser.parse_artifact(bookmarks_path, 'bookmarks'))
            assert len(bookmark_events) > 0
            assert all(e.event_type == 'bookmark' for e in bookmark_events)
    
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
    
    def test_bookmark_tree_parsing_nested_folders(self):
        """Test parsing nested bookmark folder structure."""
        nested_bookmark_data = {
            'WebBookmarkType': 'WebBookmarkTypeList',
            'Title': 'Root',
            'Children': [
                {
                    'WebBookmarkType': 'WebBookmarkTypeList',
                    'Title': 'Folder1',
                    'Children': [
                        {
                            'WebBookmarkType': 'WebBookmarkTypeList',
                            'Title': 'Subfolder',
                            'Children': [
                                {
                                    'WebBookmarkType': 'WebBookmarkTypeLeaf',
                                    'URLString': 'https://deep.example.com',
                                    'Title': 'Deep Bookmark',
                                    'WebBookmarkUUID': 'deep-bookmark-uuid'
                                }
                            ]
                        }
                    ]
                }
            ]
        }
        
        events = list(self.parser._parse_bookmark_tree(nested_bookmark_data, 'test_profile', '/test/path'))
        
        assert len(events) == 1
        assert events[0].url == 'https://deep.example.com'
        assert events[0].title == 'Deep Bookmark'