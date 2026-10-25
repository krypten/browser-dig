"""
Safari browser parser for BrowserDig (macOS only)
"""

import sys
import sqlite3
from pathlib import Path
from typing import Iterator, List, Optional, Dict, Any
from .base import BaseBrowserParser
from ..core.timeline import UnifiedEvent, TimelineEngine
from ..core.utils import SQLiteHelper
from ..core.exceptions import ParsingError

# Conditional import for plistlib
try:
    import plistlib
    PLISTLIB_AVAILABLE = True
except ImportError:
    PLISTLIB_AVAILABLE = False


class SafariParser(BaseBrowserParser):
    """
    Parser for Safari browser artifacts (macOS only).
    """
    
    # Safari artifact files
    ARTIFACTS = {
        'history': 'History.db',
        'downloads': 'Downloads.plist',
        'bookmarks': 'Bookmarks.plist'
    }
    
    def __init__(self):
        """Initialize Safari parser with platform check"""
        self._platform_available = sys.platform == 'darwin'
        self._plistlib_available = PLISTLIB_AVAILABLE
        
        if self._platform_available:
            self.sqlite_helper = SQLiteHelper()
            self.timeline_engine = TimelineEngine()
    
    def is_available(self) -> bool:
        """Check if Safari parser is available on this platform."""
        return self._platform_available and self._plistlib_available
    
    def parse_profile(self, profile_path: Path) -> Iterator[UnifiedEvent]:
        """
        Parse entire Safari profile directory.
        
        Args:
            profile_path: Path to Safari profile directory
            
        Yields:
            UnifiedEvent: Normalized events from all artifacts in profile
        """
        if not self.is_available():
            raise ParsingError("Safari parser is not available on this platform or plistlib is missing")
        
        if not profile_path.exists() or not profile_path.is_dir():
            raise ParsingError(f"Profile path does not exist or is not a directory: {profile_path}")
        
        profile_name = profile_path.name
        
        # Parse each supported artifact type
        for artifact_type in self.get_supported_artifacts():
            artifact_path = self._get_artifact_path(profile_path, artifact_type)
            
            if artifact_path and artifact_path.exists():
                try:
                    yield from self.parse_artifact(artifact_path, artifact_type, profile_name)
                except ParsingError as e:
                    # Log error but continue with other artifacts
                    print(f"Warning: Failed to parse {artifact_type} from {artifact_path}: {e}")
                    continue
    
    def get_supported_artifacts(self) -> List[str]:
        """Return supported Safari artifacts"""
        return list(self.ARTIFACTS.keys())
    
    def parse_artifact(self, artifact_path: Path, artifact_type: str, 
                      profile_name: Optional[str] = None) -> Iterator[UnifiedEvent]:
        """
        Parse specific Safari artifact.
        
        Args:
            artifact_path: Path to artifact file
            artifact_type: Type of artifact ('history', 'downloads', 'bookmarks')
            profile_name: Name of the profile (optional, derived from path if not provided)
            
        Yields:
            UnifiedEvent: Normalized events from the artifact
        """
        if not self.is_available():
            raise ParsingError("Safari parser is not available on this platform or plistlib is missing")
        
        if not artifact_path.exists():
            raise ParsingError(f"Artifact file does not exist: {artifact_path}")
        
        if artifact_type not in self.ARTIFACTS:
            raise ParsingError(f"Unsupported artifact type: {artifact_type}")
        
        # Derive profile name from path if not provided
        if profile_name is None:
            profile_name = artifact_path.parent.name
        
        # Determine parsing method based on artifact type
        if artifact_type == 'history':
            yield from self._parse_history_db(artifact_path, profile_name)
        elif artifact_type == 'downloads':
            yield from self._parse_downloads_plist(artifact_path, profile_name)
        elif artifact_type == 'bookmarks':
            yield from self._parse_bookmarks_plist(artifact_path, profile_name)
        else:
            raise ParsingError(f"Unknown parsing method for artifact type: {artifact_type}")
    
    def _get_artifact_path(self, profile_path: Path, artifact_type: str) -> Optional[Path]:
        """
        Get the file path for a specific artifact type.
        
        Args:
            profile_path: Path to Safari profile directory
            artifact_type: Type of artifact to find
            
        Returns:
            Path to artifact file or None if not found
        """
        if artifact_type not in self.ARTIFACTS:
            return None
        
        artifact_filename = self.ARTIFACTS[artifact_type]
        artifact_path = profile_path / artifact_filename
        
        return artifact_path if artifact_path.exists() else None
    
    def _parse_history_db(self, db_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse history from History.db."""
        if not self._platform_available:
            return
        
        try:
            conn = self.sqlite_helper.open_database(db_path, immutable=True)
            
            if not self.sqlite_helper.table_exists(conn, 'history_visits') or not self.sqlite_helper.table_exists(conn, 'history_items'):
                return
            
            query = """
            SELECT 
                hi.id,
                hi.url,
                hi.domain_expansion,
                hi.visit_count,
                hi.daily_visit_counts,
                hi.weekly_visit_counts,
                hi.autocomplete_triggers,
                hv.id as visit_id,
                hv.visit_time,
                hv.title,
                hv.load_successful,
                hv.http_non_get,
                hv.synthesized,
                hv.redirect_source,
                hv.redirect_destination,
                hv.origin,
                hv.generation,
                hv.attributes,
                hv.score
            FROM history_items hi
            LEFT JOIN history_visits hv ON hi.id = hv.history_item
            WHERE hv.visit_time IS NOT NULL
            ORDER BY hv.visit_time DESC
            """
            
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'rowid': row[0],
                    'url': row[1],
                    'domain_expansion': row[2],
                    'visit_count': row[3],
                    'daily_visit_counts': row[4],
                    'weekly_visit_counts': row[5],
                    'autocomplete_triggers': row[6],
                    'visit_id': row[7],
                    'timestamp': row[8],  # visit_time (seconds since 2001-01-01)
                    'title': row[9],
                    'load_successful': bool(row[10]),
                    'http_non_get': bool(row[11]),
                    'synthesized': bool(row[12]),
                    'redirect_source': row[13],
                    'redirect_destination': row[14],
                    'origin': row[15],
                    'generation': row[16],
                    'attributes': row[17],
                    'score': row[18]
                }
                
                # Convert Safari timestamp (seconds since 2001-01-01) to Unix timestamp
                if raw_event['timestamp']:
                    # Safari epoch is 2001-01-01, Unix epoch is 1970-01-01
                    # Difference is 978307200 seconds (31 years)
                    raw_event['timestamp'] = raw_event['timestamp'] + 978307200
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='history',
                    event_type='visit',
                    src_path=str(db_path)
                )
                
                yield event
                
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse Safari history: {e}")
        finally:
            try:
                conn.close()
            except:
                pass
    
    def _parse_downloads_plist(self, plist_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse downloads from Downloads.plist."""
        if not self._plistlib_available:
            raise ParsingError("plistlib is not available for parsing plist files")
        
        try:
            with open(plist_path, 'rb') as f:
                plist_data = plistlib.load(f)
            
            downloads_array = plist_data.get('DownloadHistory', [])
            
            for download in downloads_array:
                raw_event = {
                    'download_entry_identifier': download.get('DownloadEntryIdentifier'),
                    'download_entry_date': download.get('DownloadEntryDate'),
                    'download_entry_url': download.get('DownloadEntryURL'),
                    'download_entry_path': download.get('DownloadEntryPath'),
                    'download_entry_progress_total_to_load': download.get('DownloadEntryProgressTotalToLoad'),
                    'download_entry_progress_bytes_so_far': download.get('DownloadEntryProgressBytesSoFar'),
                    'url': download.get('DownloadEntryURL'),
                    'timestamp': None,
                    'target_path': download.get('DownloadEntryPath')
                }
                
                # Convert NSDate to timestamp if available
                download_date = download.get('DownloadEntryDate')
                if download_date:
                    # NSDate is seconds since 2001-01-01
                    raw_event['timestamp'] = download_date.timestamp()
                
                # Extract filename from path
                if raw_event['target_path']:
                    raw_event['file_name'] = Path(raw_event['target_path']).name
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='downloads',
                    event_type='download',
                    src_path=str(plist_path)
                )
                
                yield event
                
        except (OSError, plistlib.InvalidFileException) as e:
            raise ParsingError(f"Failed to parse Safari downloads: {e}")
    
    def _parse_bookmarks_plist(self, plist_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse bookmarks from Bookmarks.plist."""
        if not self._plistlib_available:
            raise ParsingError("plistlib is not available for parsing plist files")
        
        try:
            with open(plist_path, 'rb') as f:
                plist_data = plistlib.load(f)
            
            # Parse bookmark tree recursively
            yield from self._parse_bookmark_tree(plist_data, profile_name, str(plist_path))
            
        except (OSError, plistlib.InvalidFileException) as e:
            raise ParsingError(f"Failed to parse Safari bookmarks: {e}")
    
    def _parse_bookmark_tree(self, node: Dict[str, Any], profile_name: str, 
                            src_path: str, folder_path: str = "") -> Iterator[UnifiedEvent]:
        """Recursively parse Safari bookmark tree structure."""
        if node.get('WebBookmarkType') == 'WebBookmarkTypeLeaf':
            # This is a bookmark
            raw_event = {
                'title': node.get('URIDictionary', {}).get('title') or node.get('Title'),
                'url': node.get('URLString'),
                'uuid': node.get('WebBookmarkUUID'),
                'timestamp': None,  # Safari bookmarks don't have creation timestamps in plist
                'folder_path': folder_path
            }
            
            event = self.timeline_engine.normalize_event(
                raw_event=raw_event,
                browser=self.get_browser_name(),
                profile=profile_name,
                artifact='bookmarks',
                event_type='bookmark',
                src_path=src_path
            )
            
            yield event
        
        elif node.get('WebBookmarkType') == 'WebBookmarkTypeList':
            # This is a folder, recurse into children
            folder_name = node.get('Title', '')
            new_path = f"{folder_path}/{folder_name}" if folder_path else folder_name
            
            for child in node.get('Children', []):
                yield from self._parse_bookmark_tree(child, profile_name, src_path, new_path)
    
    def cleanup(self):
        """Clean up resources."""
        if hasattr(self, 'sqlite_helper'):
            self.sqlite_helper.cleanup()
    
    def get_browser_name(self) -> str:
        return "safari"