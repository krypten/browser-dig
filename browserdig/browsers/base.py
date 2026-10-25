"""
Base browser parser interface for BrowserDig

Defines the abstract interface that all browser parsers must implement.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator, List
from ..core.timeline import UnifiedEvent


class BaseBrowserParser(ABC):
    """
    Abstract base class for all browser parsers.
    
    Each browser parser must implement methods to parse profiles and artifacts
    specific to that browser family.
    """
    
    @abstractmethod
    def parse_profile(self, profile_path: Path) -> Iterator[UnifiedEvent]:
        """
        Parse an entire browser profile directory.
        
        Args:
            profile_path: Path to browser profile directory
            
        Yields:
            UnifiedEvent: Normalized events from all artifacts in profile
        """
        pass
    
    @abstractmethod
    def get_supported_artifacts(self) -> List[str]:
        """
        Return list of artifact types supported by this parser.
        
        Returns:
            List[str]: Artifact type names (e.g., 'history', 'cookies', 'bookmarks')
        """
        pass
    
    @abstractmethod
    def parse_artifact(self, artifact_path: Path, artifact_type: str) -> Iterator[UnifiedEvent]:
        """
        Parse a specific artifact file.
        
        Args:
            artifact_path: Path to artifact file
            artifact_type: Type of artifact ('history', 'cookies', etc.)
            
        Yields:
            UnifiedEvent: Normalized events from the artifact
        """
        pass
    
    def get_browser_name(self) -> str:
        """
        Get the name of the browser this parser handles.
        
        Returns:
            str: Browser name (e.g., 'chrome', 'firefox', 'safari')
        """
        return self.__class__.__name__.lower().replace('parser', '')