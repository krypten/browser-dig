"""
Firefox browser parser for BrowserDig
"""

import json
import sqlite3
import re
from pathlib import Path
from typing import Iterator, List, Optional, Dict, Any
from .base import BaseBrowserParser
from ..core.timeline import UnifiedEvent, TimelineEngine
from ..core.utils import SQLiteHelper, extract_domain
from ..core.exceptions import ParsingError


class FirefoxParser(BaseBrowserParser):
    """
    Parser for Firefox browser artifacts.
    """
    
    # Firefox artifact files
    ARTIFACTS = {
        'history': 'places.sqlite',
        'cookies': 'cookies.sqlite', 
        'logins': 'logins.json',
        'preferences': 'prefs.js',
        'bookmarks': 'places.sqlite'  # Bookmarks are in places.sqlite
    }
    
    def __init__(self):
        """Initialize Firefox parser with SQLite helper."""
        self.sqlite_helper = SQLiteHelper()
        self.timeline_engine = TimelineEngine()
    
    def parse_profile(self, profile_path: Path) -> Iterator[UnifiedEvent]:
        """
        Parse entire Firefox profile directory.
        
        Args:
            profile_path: Path to Firefox profile directory
            
        Yields:
            UnifiedEvent: Normalized events from all artifacts in profile
        """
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
        
        # Also check for bookmarkbackups/ directory
        bookmarkbackups_dir = profile_path / "bookmarkbackups"
        if bookmarkbackups_dir.exists() and bookmarkbackups_dir.is_dir():
            try:
                yield from self._parse_bookmark_backups(bookmarkbackups_dir, profile_name)
            except ParsingError as e:
                print(f"Warning: Failed to parse bookmark backups: {e}")
    
    def get_supported_artifacts(self) -> List[str]:
        """Return supported Firefox artifacts"""
        return list(self.ARTIFACTS.keys())
    
    def parse_artifact(self, artifact_path: Path, artifact_type: str, 
                      profile_name: Optional[str] = None) -> Iterator[UnifiedEvent]:
        """
        Parse specific Firefox artifact.
        
        Args:
            artifact_path: Path to artifact file
            artifact_type: Type of artifact ('history', 'cookies', etc.)
            profile_name: Name of the profile (optional, derived from path if not provided)
            
        Yields:
            UnifiedEvent: Normalized events from the artifact
        """
        if not artifact_path.exists():
            raise ParsingError(f"Artifact file does not exist: {artifact_path}")
        
        if artifact_type not in self.ARTIFACTS:
            raise ParsingError(f"Unsupported artifact type: {artifact_type}")
        
        # Derive profile name from path if not provided
        if profile_name is None:
            profile_name = artifact_path.parent.name
        
        # Determine parsing method based on artifact type
        if artifact_type == 'history':
            yield from self._parse_places_history(artifact_path, profile_name)
        elif artifact_type == 'bookmarks':
            yield from self._parse_places_bookmarks(artifact_path, profile_name)
        elif artifact_type == 'cookies':
            yield from self._parse_cookies_db(artifact_path, profile_name)
        elif artifact_type == 'logins':
            yield from self._parse_logins_json(artifact_path, profile_name)
        elif artifact_type == 'preferences':
            yield from self._parse_prefs_js(artifact_path, profile_name)
        else:
            raise ParsingError(f"Unknown parsing method for artifact type: {artifact_type}")
    
    def _get_artifact_path(self, profile_path: Path, artifact_type: str) -> Optional[Path]:
        """
        Get the file path for a specific artifact type.
        
        Args:
            profile_path: Path to Firefox profile directory
            artifact_type: Type of artifact to find
            
        Returns:
            Path to artifact file or None if not found
        """
        if artifact_type not in self.ARTIFACTS:
            return None
        
        artifact_filename = self.ARTIFACTS[artifact_type]
        artifact_path = profile_path / artifact_filename
        
        return artifact_path if artifact_path.exists() else None
    
    def _parse_places_history(self, db_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse history from places.sqlite."""
        try:
            conn = self.sqlite_helper.open_database(db_path, immutable=True)
            
            if not self.sqlite_helper.table_exists(conn, 'moz_places') or not self.sqlite_helper.table_exists(conn, 'moz_historyvisits'):
                return
            
            query = """
            SELECT 
                p.id,
                p.url,
                p.title,
                p.visit_count,
                p.hidden,
                p.typed,
                p.frecency,
                p.last_visit_date,
                h.id as visit_id,
                h.visit_date,
                h.visit_type,
                h.session
            FROM moz_places p
            LEFT JOIN moz_historyvisits h ON p.id = h.place_id
            WHERE h.visit_date IS NOT NULL
            ORDER BY h.visit_date DESC
            """
            
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'rowid': row[0],
                    'url': row[1],
                    'title': row[2],
                    'visit_count': row[3],
                    'hidden': bool(row[4]),
                    'typed': bool(row[5]),
                    'frecency': row[6],
                    'last_visit_date': row[7],
                    'visit_id': row[8],
                    'timestamp': row[9],  # visit_date (microseconds since epoch)
                    'visit_type': row[10],
                    'session': row[11]
                }
                
                # Convert Firefox timestamp (microseconds) to standard format
                if raw_event['timestamp']:
                    raw_event['timestamp'] = raw_event['timestamp'] / 1_000_000  # Convert to seconds
                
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
            raise ParsingError(f"Failed to parse Firefox history: {e}")
        finally:
            try:
                conn.close()
            except:
                pass
    
    def _parse_places_bookmarks(self, db_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse bookmarks from places.sqlite."""
        try:
            conn = self.sqlite_helper.open_database(db_path, immutable=True)
            
            if not self.sqlite_helper.table_exists(conn, 'moz_places') or not self.sqlite_helper.table_exists(conn, 'moz_bookmarks'):
                return
            
            query = """
            SELECT 
                b.id,
                b.type,
                b.fk,
                b.parent,
                b.position,
                b.title,
                b.keyword_id,
                b.folder_type,
                b.dateAdded,
                b.lastModified,
                b.guid,
                p.url,
                p.title as place_title
            FROM moz_bookmarks b
            LEFT JOIN moz_places p ON b.fk = p.id
            WHERE b.type = 1 AND p.url IS NOT NULL
            ORDER BY b.dateAdded DESC
            """
            
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'rowid': row[0],
                    'bookmark_type': row[1],
                    'fk': row[2],
                    'parent': row[3],
                    'position': row[4],
                    'title': row[5] or row[12],  # Use bookmark title or place title
                    'keyword_id': row[6],
                    'folder_type': row[7],
                    'timestamp': row[8],  # dateAdded (microseconds since epoch)
                    'lastModified': row[9],
                    'guid': row[10],
                    'url': row[11]
                }
                
                # Convert Firefox timestamp (microseconds) to standard format
                if raw_event['timestamp']:
                    raw_event['timestamp'] = raw_event['timestamp'] / 1_000_000  # Convert to seconds
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='bookmarks',
                    event_type='bookmark',
                    src_path=str(db_path)
                )
                
                yield event
                
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse Firefox bookmarks: {e}")
        finally:
            try:
                conn.close()
            except:
                pass
    
    def _parse_cookies_db(self, db_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse cookies from cookies.sqlite."""
        try:
            conn = self.sqlite_helper.open_database(db_path, immutable=True)
            
            if not self.sqlite_helper.table_exists(conn, 'moz_cookies'):
                return
            
            query = """
            SELECT 
                id,
                baseDomain,
                originAttributes,
                name,
                value,
                host,
                path,
                expiry,
                lastAccessed,
                creationTime,
                isSecure,
                isHttpOnly,
                inBrowserElement,
                sameSite,
                rawSameSite,
                schemeMap
            FROM moz_cookies
            ORDER BY creationTime DESC
            """
            
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'rowid': row[0],
                    'baseDomain': row[1],
                    'domain': row[5],  # host field
                    'originAttributes': row[2],
                    'name': row[3],
                    'value': row[4],
                    'host': row[5],
                    'path': row[6],
                    'expiry': row[7],
                    'lastAccessed': row[8],
                    'timestamp': row[9],  # creationTime (microseconds since epoch)
                    'isSecure': bool(row[10]),
                    'isHttpOnly': bool(row[11]),
                    'inBrowserElement': bool(row[12]),
                    'sameSite': row[13],
                    'rawSameSite': row[14],
                    'schemeMap': row[15]
                }
                
                # Convert Firefox timestamp (microseconds) to standard format
                if raw_event['timestamp']:
                    raw_event['timestamp'] = raw_event['timestamp'] / 1_000_000  # Convert to seconds
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='cookies',
                    event_type='cookie',
                    src_path=str(db_path)
                )
                
                yield event
                
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse Firefox cookies: {e}")
        finally:
            try:
                conn.close()
            except:
                pass
    
    def _parse_logins_json(self, json_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse login data from logins.json."""
        try:
            with open(json_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            logins = data.get('logins', [])
            
            for login in logins:
                raw_event = {
                    'id': login.get('id'),
                    'hostname': login.get('hostname'),
                    'url': login.get('hostname'),  # Use hostname as URL
                    'httpRealm': login.get('httpRealm'),
                    'formSubmitURL': login.get('formSubmitURL'),
                    'usernameField': login.get('usernameField'),
                    'passwordField': login.get('passwordField'),
                    'encryptedUsername': login.get('encryptedUsername'),
                    'encryptedPassword': login.get('encryptedPassword'),
                    'guid': login.get('guid'),
                    'encType': login.get('encType'),
                    'timeCreated': login.get('timeCreated'),
                    'timeLastUsed': login.get('timeLastUsed'),
                    'timePasswordChanged': login.get('timePasswordChanged'),
                    'timesUsed': login.get('timesUsed'),
                    'timestamp': login.get('timeCreated')  # Use creation time as timestamp
                }
                
                # Convert Firefox timestamp (milliseconds) to standard format
                if raw_event['timestamp']:
                    raw_event['timestamp'] = raw_event['timestamp'] / 1_000  # Convert to seconds
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='logins',
                    event_type='login',
                    src_path=str(json_path)
                )
                
                yield event
                
        except (json.JSONDecodeError, OSError) as e:
            raise ParsingError(f"Failed to parse Firefox logins: {e}")
    
    def _parse_prefs_js(self, prefs_path: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse preferences from prefs.js."""
        try:
            with open(prefs_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Parse JavaScript preference format: user_pref("key", value);
            pref_pattern = r'user_pref\("([^"]+)",\s*([^)]+)\);'
            
            for match in re.finditer(pref_pattern, content):
                key = match.group(1)
                value_str = match.group(2).strip()
                
                # Try to parse the value
                try:
                    # Handle different value types
                    if value_str.startswith('"') and value_str.endswith('"'):
                        # String value
                        value = value_str[1:-1]  # Remove quotes
                    elif value_str.lower() in ('true', 'false'):
                        # Boolean value
                        value = value_str.lower() == 'true'
                    elif value_str.isdigit() or (value_str.startswith('-') and value_str[1:].isdigit()):
                        # Integer value
                        value = int(value_str)
                    else:
                        # Keep as string
                        value = value_str
                except ValueError:
                    value = value_str
                
                raw_event = {
                    'key': key,
                    'value': str(value),
                    'timestamp': None  # Preferences don't have timestamps
                }
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='preferences',
                    event_type='preference',
                    src_path=str(prefs_path)
                )
                
                yield event
                
        except OSError as e:
            raise ParsingError(f"Failed to parse Firefox preferences: {e}")
    
    def _parse_bookmark_backups(self, backups_dir: Path, profile_name: str) -> Iterator[UnifiedEvent]:
        """Parse bookmark backup files from bookmarkbackups/ directory."""
        try:
            # Look for JSON bookmark backup files
            for backup_file in backups_dir.glob("*.json*"):
                try:
                    # Handle compressed files
                    if backup_file.suffix == '.jsonlz4':
                        # Skip LZ4 compressed files for now (would need lz4 library)
                        continue
                    
                    with open(backup_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    
                    # Parse bookmark structure recursively
                    yield from self._parse_bookmark_tree(data, profile_name, str(backup_file))
                    
                except (json.JSONDecodeError, OSError) as e:
                    print(f"Warning: Failed to parse bookmark backup {backup_file}: {e}")
                    continue
                    
        except OSError as e:
            raise ParsingError(f"Failed to access bookmark backups directory: {e}")
    
    def _parse_bookmark_tree(self, node: Dict[str, Any], profile_name: str, 
                            src_path: str, folder_path: str = "") -> Iterator[UnifiedEvent]:
        """Recursively parse bookmark tree structure."""
        if node.get('type') == 'text/x-moz-place':
            # This is a bookmark
            raw_event = {
                'title': node.get('title'),
                'url': node.get('uri'),
                'timestamp': node.get('dateAdded'),
                'lastModified': node.get('lastModified'),
                'guid': node.get('guid'),
                'folder_path': folder_path
            }
            
            # Convert Firefox timestamp (microseconds) to standard format
            if raw_event['timestamp']:
                raw_event['timestamp'] = raw_event['timestamp'] / 1_000_000  # Convert to seconds
            
            event = self.timeline_engine.normalize_event(
                raw_event=raw_event,
                browser=self.get_browser_name(),
                profile=profile_name,
                artifact='bookmarks',
                event_type='bookmark',
                src_path=src_path
            )
            
            yield event
        
        elif node.get('type') == 'text/x-moz-place-container':
            # This is a folder, recurse into children
            folder_name = node.get('title', '')
            new_path = f"{folder_path}/{folder_name}" if folder_path else folder_name
            
            for child in node.get('children', []):
                yield from self._parse_bookmark_tree(child, profile_name, src_path, new_path)
    
    def cleanup(self):
        """Clean up resources."""
        if hasattr(self, 'sqlite_helper'):
            self.sqlite_helper.cleanup()
    
    def get_browser_name(self) -> str:
        return "firefox"