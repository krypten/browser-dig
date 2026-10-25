"""
Common utilities for Chromium family browsers

Shared functionality for Chrome, Edge, Brave, Opera, and Vivaldi.
"""

import json
import sqlite3
from pathlib import Path
from typing import Iterator, Dict, List, Optional, Any
from ..base import BaseBrowserParser
from ...core.timeline import UnifiedEvent, TimelineEngine
from ...core.utils import SQLiteHelper, extract_domain
from ...core.exceptions import ParsingError


class ChromiumParser(BaseBrowserParser):
    """
    Base parser for Chromium family browsers.
    
    Provides shared SQLite parsing logic for Chrome, Edge, Brave, Opera, Vivaldi.
    """
    
    # Artifact file mappings
    ARTIFACTS = {
        'history': 'History',
        'cookies': 'Cookies', 
        'logins': 'Login Data',
        'bookmarks': 'Bookmarks',
        'preferences': 'Preferences',
        'web_data': 'Web Data',
        'top_sites': 'Top Sites',
        'downloads': 'History'  # Downloads table in History DB
    }
    
    def __init__(self):
        """Initialize Chromium parser with SQLite helper."""
        self.sqlite_helper = SQLiteHelper()
        self.timeline_engine = TimelineEngine()
    
    def parse_profile(self, profile_path: Path) -> Iterator[UnifiedEvent]:
        """
        Parse entire Chromium profile directory.
        
        Args:
            profile_path: Path to browser profile directory
            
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
    
    def get_supported_artifacts(self) -> List[str]:
        """Return supported Chromium artifacts"""
        return list(self.ARTIFACTS.keys())
    
    def parse_artifact(self, artifact_path: Path, artifact_type: str, 
                      profile_name: Optional[str] = None) -> Iterator[UnifiedEvent]:
        """
        Parse specific Chromium artifact.
        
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
        
        # Determine parsing method based on artifact type and file extension
        if artifact_type in ['history', 'downloads', 'cookies', 'logins', 'web_data', 'top_sites']:
            # SQLite-based artifacts
            yield from self._parse_sqlite_artifact(artifact_path, artifact_type, profile_name)
        elif artifact_type in ['bookmarks', 'preferences']:
            # JSON-based artifacts
            yield from self._parse_json_artifact(artifact_path, artifact_type, profile_name)
        else:
            raise ParsingError(f"Unknown parsing method for artifact type: {artifact_type}")
    
    def _get_artifact_path(self, profile_path: Path, artifact_type: str) -> Optional[Path]:
        """
        Get the file path for a specific artifact type.
        
        Args:
            profile_path: Path to browser profile directory
            artifact_type: Type of artifact to find
            
        Returns:
            Path to artifact file or None if not found
        """
        if artifact_type not in self.ARTIFACTS:
            return None
        
        artifact_filename = self.ARTIFACTS[artifact_type]
        artifact_path = profile_path / artifact_filename
        
        return artifact_path if artifact_path.exists() else None
    
    def _parse_sqlite_artifact(self, db_path: Path, artifact_type: str, 
                              profile_name: str) -> Iterator[UnifiedEvent]:
        """
        Parse SQLite-based artifact.
        
        Args:
            db_path: Path to SQLite database
            artifact_type: Type of artifact being parsed
            profile_name: Name of the profile
            
        Yields:
            UnifiedEvent instances
        """
        try:
            conn = self.sqlite_helper.open_database(db_path, immutable=True)
            
            if artifact_type == 'history':
                yield from self._parse_history_db(conn, profile_name, str(db_path))
            elif artifact_type == 'downloads':
                yield from self._parse_downloads_db(conn, profile_name, str(db_path))
            elif artifact_type == 'cookies':
                yield from self._parse_cookies_db(conn, profile_name, str(db_path))
            elif artifact_type == 'logins':
                yield from self._parse_logins_db(conn, profile_name, str(db_path))
            elif artifact_type == 'web_data':
                yield from self._parse_web_data_db(conn, profile_name, str(db_path))
            elif artifact_type == 'top_sites':
                yield from self._parse_top_sites_db(conn, profile_name, str(db_path))
            
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse {artifact_type} from {db_path}: {e}")
        finally:
            try:
                conn.close()
            except:
                pass
    
    def _parse_json_artifact(self, json_path: Path, artifact_type: str, 
                            profile_name: str) -> Iterator[UnifiedEvent]:
        """
        Parse JSON-based artifact.
        
        Args:
            json_path: Path to JSON file
            artifact_type: Type of artifact being parsed
            profile_name: Name of the profile
            
        Yields:
            UnifiedEvent instances
        """
        try:
            with open(json_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            if artifact_type == 'bookmarks':
                yield from self._parse_bookmarks_json(data, profile_name, str(json_path))
            elif artifact_type == 'preferences':
                yield from self._parse_preferences_json(data, profile_name, str(json_path))
                
        except (json.JSONDecodeError, OSError) as e:
            raise ParsingError(f"Failed to parse {artifact_type} from {json_path}: {e}")
    
    def _parse_history_db(self, conn: sqlite3.Connection, profile_name: str, 
                         src_path: str) -> Iterator[UnifiedEvent]:
        """Parse visits from History database."""
        if not self.sqlite_helper.table_exists(conn, 'urls') or not self.sqlite_helper.table_exists(conn, 'visits'):
            return
        
        query = """
        SELECT 
            urls.id,
            urls.url,
            urls.title,
            urls.visit_count,
            urls.typed_count,
            urls.last_visit_time,
            visits.id as visit_id,
            visits.visit_time,
            visits.from_visit,
            visits.transition
        FROM urls 
        LEFT JOIN visits ON urls.id = visits.url
        ORDER BY visits.visit_time DESC
        """
        
        try:
            for row in self.sqlite_helper.chunked_query(conn, query):
                if row[7]:  # visit_time exists
                    raw_event = {
                        'rowid': row[0],
                        'url': row[1],
                        'title': row[2],
                        'visit_count': row[3],
                        'typed_count': row[4],
                        'last_visit_time': row[5],
                        'visit_id': row[6],
                        'timestamp': row[7],  # visit_time
                        'from_visit': row[8],
                        'transition': row[9]
                    }
                    
                    event = self.timeline_engine.normalize_event(
                        raw_event=raw_event,
                        browser=self.get_browser_name(),
                        profile=profile_name,
                        artifact='history',
                        event_type='visit',
                        src_path=src_path
                    )
                    
                    yield event
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse history visits: {e}")
    
    def _parse_downloads_db(self, conn: sqlite3.Connection, profile_name: str, 
                           src_path: str) -> Iterator[UnifiedEvent]:
        """Parse downloads from History database."""
        if not self.sqlite_helper.table_exists(conn, 'downloads'):
            return
        
        query = """
        SELECT 
            id,
            guid,
            current_path,
            target_path,
            start_time,
            received_bytes,
            total_bytes,
            state,
            danger_type,
            interrupt_reason,
            hash,
            end_time,
            opened,
            last_access_time,
            transient,
            referrer,
            site_url,
            tab_url,
            tab_referrer_url,
            http_method,
            by_ext_id,
            by_ext_name,
            etag,
            last_modified,
            mime_type,
            original_mime_type
        FROM downloads
        ORDER BY start_time DESC
        """
        
        try:
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'rowid': row[0],
                    'guid': row[1],
                    'current_path': row[2],
                    'target_path': row[3],
                    'timestamp': row[4],  # start_time
                    'received_bytes': row[5],
                    'total_bytes': row[6],
                    'state': row[7],
                    'danger_type': row[8],
                    'interrupt_reason': row[9],
                    'hash': row[10],
                    'end_time': row[11],
                    'opened': row[12],
                    'last_access_time': row[13],
                    'transient': row[14],
                    'referrer': row[15],
                    'site_url': row[16],
                    'tab_url': row[17],
                    'tab_referrer_url': row[18],
                    'http_method': row[19],
                    'by_ext_id': row[20],
                    'by_ext_name': row[21],
                    'etag': row[22],
                    'last_modified': row[23],
                    'mime_type': row[24],
                    'original_mime_type': row[25]
                }
                
                # Extract filename from path
                target_path = row[3] or row[2]
                if target_path:
                    raw_event['file_name'] = Path(target_path).name
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='downloads',
                    event_type='download',
                    src_path=src_path
                )
                
                yield event
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse downloads: {e}")
    
    def _parse_cookies_db(self, conn: sqlite3.Connection, profile_name: str, 
                         src_path: str) -> Iterator[UnifiedEvent]:
        """Parse cookies from Cookies database."""
        if not self.sqlite_helper.table_exists(conn, 'cookies'):
            return
        
        query = """
        SELECT 
            creation_utc,
            host_key,
            top_frame_site_key,
            name,
            value,
            encrypted_value,
            path,
            expires_utc,
            is_secure,
            is_httponly,
            last_access_utc,
            has_expires,
            is_persistent,
            priority,
            samesite,
            source_scheme,
            source_port,
            is_same_party
        FROM cookies
        ORDER BY creation_utc DESC
        """
        
        try:
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'timestamp': row[0],  # creation_utc
                    'host_key': row[1],
                    'domain': row[1],
                    'top_frame_site_key': row[2],
                    'name': row[3],
                    'value': row[4],
                    'encrypted_value': row[5],
                    'path': row[6],
                    'expires_utc': row[7],
                    'is_secure': bool(row[8]),
                    'is_httponly': bool(row[9]),
                    'last_access_utc': row[10],
                    'has_expires': bool(row[11]),
                    'is_persistent': bool(row[12]),
                    'priority': row[13],
                    'samesite': row[14],
                    'source_scheme': row[15],
                    'source_port': row[16],
                    'is_same_party': bool(row[17]) if row[17] is not None else None
                }
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='cookies',
                    event_type='cookie',
                    src_path=src_path
                )
                
                yield event
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse cookies: {e}")
    
    def _parse_logins_db(self, conn: sqlite3.Connection, profile_name: str, 
                        src_path: str) -> Iterator[UnifiedEvent]:
        """Parse login data from Login Data database."""
        if not self.sqlite_helper.table_exists(conn, 'logins'):
            return
        
        query = """
        SELECT 
            origin_url,
            action_url,
            username_element,
            username_value,
            password_element,
            password_value,
            submit_element,
            signon_realm,
            date_created,
            blacklisted_by_user,
            scheme,
            password_type,
            times_used,
            form_data,
            date_synced,
            display_name,
            icon_url,
            federation_url,
            skip_zero_click,
            generation_upload_status,
            possible_username_pairs,
            id,
            date_last_used,
            moving_blocked_for,
            date_password_modified
        FROM logins
        ORDER BY date_created DESC
        """
        
        try:
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'rowid': row[21],  # id
                    'url': row[0],  # origin_url
                    'action_url': row[1],
                    'username_element': row[2],
                    'username_value': row[3],  # Don't log actual password
                    'password_element': row[4],
                    'submit_element': row[6],
                    'signon_realm': row[7],
                    'timestamp': row[8],  # date_created
                    'blacklisted_by_user': bool(row[9]),
                    'scheme': row[10],
                    'password_type': row[11],
                    'times_used': row[12],
                    'form_data': row[13],
                    'date_synced': row[14],
                    'display_name': row[15],
                    'icon_url': row[16],
                    'federation_url': row[17],
                    'skip_zero_click': bool(row[18]),
                    'generation_upload_status': row[19],
                    'possible_username_pairs': row[20],
                    'date_last_used': row[22],
                    'moving_blocked_for': row[23],
                    'date_password_modified': row[24]
                }
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='logins',
                    event_type='login',
                    src_path=src_path
                )
                
                yield event
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse login data: {e}")
    
    def _parse_web_data_db(self, conn: sqlite3.Connection, profile_name: str, 
                          src_path: str) -> Iterator[UnifiedEvent]:
        """Parse web data from Web Data database."""
        # Parse autofill data
        if self.sqlite_helper.table_exists(conn, 'autofill'):
            query = """
            SELECT 
                name,
                value,
                value_lower,
                date_created,
                date_last_used,
                count
            FROM autofill
            ORDER BY date_created DESC
            """
            
            try:
                for row in self.sqlite_helper.chunked_query(conn, query):
                    raw_event = {
                        'name': row[0],
                        'value': row[1],
                        'value_lower': row[2],
                        'timestamp': row[3],  # date_created
                        'date_last_used': row[4],
                        'count': row[5]
                    }
                    
                    event = self.timeline_engine.normalize_event(
                        raw_event=raw_event,
                        browser=self.get_browser_name(),
                        profile=profile_name,
                        artifact='web_data',
                        event_type='preference',
                        src_path=src_path
                    )
                    
                    yield event
            except sqlite3.Error as e:
                raise ParsingError(f"Failed to parse autofill data: {e}")
    
    def _parse_top_sites_db(self, conn: sqlite3.Connection, profile_name: str, 
                           src_path: str) -> Iterator[UnifiedEvent]:
        """Parse top sites from Top Sites database."""
        if not self.sqlite_helper.table_exists(conn, 'top_sites'):
            return
        
        query = """
        SELECT 
            url,
            url_rank,
            title
        FROM top_sites
        ORDER BY url_rank ASC
        """
        
        try:
            for row in self.sqlite_helper.chunked_query(conn, query):
                raw_event = {
                    'url': row[0],
                    'url_rank': row[1],
                    'title': row[2],
                    'timestamp': None  # Top sites don't have timestamps
                }
                
                event = self.timeline_engine.normalize_event(
                    raw_event=raw_event,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='top_sites',
                    event_type='visit',
                    src_path=src_path
                )
                
                yield event
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to parse top sites: {e}")
    
    def _parse_bookmarks_json(self, data: Dict[str, Any], profile_name: str, 
                             src_path: str) -> Iterator[UnifiedEvent]:
        """Parse bookmarks from Bookmarks JSON file."""
        def extract_bookmarks(node: Dict[str, Any], folder_path: str = "") -> Iterator[Dict[str, Any]]:
            """Recursively extract bookmarks from bookmark tree."""
            if node.get('type') == 'url':
                yield {
                    'url': node.get('url'),
                    'title': node.get('name'),
                    'timestamp': node.get('date_added'),
                    'folder_path': folder_path,
                    'guid': node.get('guid'),
                    'id': node.get('id')
                }
            elif node.get('type') == 'folder':
                folder_name = node.get('name', '')
                new_path = f"{folder_path}/{folder_name}" if folder_path else folder_name
                
                for child in node.get('children', []):
                    yield from extract_bookmarks(child, new_path)
            else:
                # Handle nodes without explicit type but with children (root nodes)
                for child in node.get('children', []):
                    yield from extract_bookmarks(child, folder_path)
        
        try:
            roots = data.get('roots', {})
            for root_name, root_node in roots.items():
                if isinstance(root_node, dict):
                    for bookmark_data in extract_bookmarks(root_node, root_name):
                        event = self.timeline_engine.normalize_event(
                            raw_event=bookmark_data,
                            browser=self.get_browser_name(),
                            profile=profile_name,
                            artifact='bookmarks',
                            event_type='bookmark',
                            src_path=src_path
                        )
                        
                        yield event
        except Exception as e:
            raise ParsingError(f"Failed to parse bookmarks: {e}")
    
    def _parse_preferences_json(self, data: Dict[str, Any], profile_name: str, 
                               src_path: str) -> Iterator[UnifiedEvent]:
        """Parse preferences from Preferences JSON file."""
        def extract_preferences(obj: Any, key_path: str = "") -> Iterator[Dict[str, Any]]:
            """Recursively extract preference settings."""
            if isinstance(obj, dict):
                for key, value in obj.items():
                    new_path = f"{key_path}.{key}" if key_path else key
                    
                    if isinstance(value, (dict, list)):
                        yield from extract_preferences(value, new_path)
                    else:
                        yield {
                            'key': new_path,
                            'value': str(value),
                            'timestamp': None  # Preferences don't have timestamps
                        }
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    new_path = f"{key_path}[{i}]"
                    yield from extract_preferences(item, new_path)
        
        try:
            for pref_data in extract_preferences(data):
                event = self.timeline_engine.normalize_event(
                    raw_event=pref_data,
                    browser=self.get_browser_name(),
                    profile=profile_name,
                    artifact='preferences',
                    event_type='preference',
                    src_path=src_path
                )
                
                yield event
        except Exception as e:
            raise ParsingError(f"Failed to parse preferences: {e}")
    
    def cleanup(self):
        """Clean up resources."""
        if hasattr(self, 'sqlite_helper'):
            self.sqlite_helper.cleanup()