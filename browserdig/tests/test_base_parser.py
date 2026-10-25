"""
Unit tests for base browser parser interface
"""

import pytest
from pathlib import Path
from typing import Iterator, List
from browserdig.browsers.base import BaseBrowserParser
from browserdig.core.timeline import UnifiedEvent


class MockBrowserParser(BaseBrowserParser):
    """Mock implementation of BaseBrowserParser for testing."""
    
    def parse_profile(self, profile_path: Path) -> Iterator[UnifiedEvent]:
        """Mock profile parsing."""
        yield UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="mock",
            profile="test_profile",
            artifact="test_artifact",
            event_type="visit",
            url="https://example.com",
            src_path=str(profile_path)
        )
    
    def get_supported_artifacts(self) -> List[str]:
        """Mock supported artifacts."""
        return ["history", "cookies", "bookmarks"]
    
    def parse_artifact(self, artifact_path: Path, artifact_type: str) -> Iterator[UnifiedEvent]:
        """Mock artifact parsing."""
        yield UnifiedEvent(
            timestamp_utc="2024-01-01T12:00:00Z",
            browser="mock",
            profile="test_profile",
            artifact=artifact_type,
            event_type="visit",
            url="https://example.com",
            src_path=str(artifact_path)
        )


class TestBaseBrowserParser:
    """Test cases for BaseBrowserParser interface."""
    
    def test_abstract_methods_must_be_implemented(self):
        """Test that abstract methods must be implemented."""
        with pytest.raises(TypeError):
            BaseBrowserParser()
    
    def test_mock_parser_implementation(self):
        """Test that mock parser implements all required methods."""
        parser = MockBrowserParser()
        
        # Test get_browser_name
        assert parser.get_browser_name() == "mockbrowser"
        
        # Test get_supported_artifacts
        artifacts = parser.get_supported_artifacts()
        assert isinstance(artifacts, list)
        assert "history" in artifacts
        assert "cookies" in artifacts
        assert "bookmarks" in artifacts
    
    def test_parse_profile_returns_events(self):
        """Test that parse_profile returns UnifiedEvent instances."""
        parser = MockBrowserParser()
        profile_path = Path("/mock/profile")
        
        events = list(parser.parse_profile(profile_path))
        
        assert len(events) == 1
        assert isinstance(events[0], UnifiedEvent)
        assert events[0].browser == "mock"
        assert events[0].profile == "test_profile"
        assert events[0].src_path == str(profile_path)
    
    def test_parse_artifact_returns_events(self):
        """Test that parse_artifact returns UnifiedEvent instances."""
        parser = MockBrowserParser()
        artifact_path = Path("/mock/artifact")
        artifact_type = "history"
        
        events = list(parser.parse_artifact(artifact_path, artifact_type))
        
        assert len(events) == 1
        assert isinstance(events[0], UnifiedEvent)
        assert events[0].artifact == artifact_type
        assert events[0].src_path == str(artifact_path)
    
    def test_get_browser_name_normalization(self):
        """Test browser name normalization."""
        parser = MockBrowserParser()
        
        # Should remove 'parser' suffix and convert to lowercase
        assert parser.get_browser_name() == "mockbrowser"
    
    def test_supported_artifacts_format(self):
        """Test that supported artifacts are returned as list of strings."""
        parser = MockBrowserParser()
        artifacts = parser.get_supported_artifacts()
        
        assert isinstance(artifacts, list)
        for artifact in artifacts:
            assert isinstance(artifact, str)
            assert len(artifact) > 0