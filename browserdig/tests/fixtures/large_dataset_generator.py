"""
Large dataset fixture generator for performance testing

Generates realistic browser profile fixtures with large datasets
for testing performance optimization features.
"""

import json
import sqlite3
import tempfile
import random
import string
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime, timedelta


class LargeDatasetGenerator:
    """Generator for large browser profile fixtures."""
    
    def __init__(self, base_path: Path):
        """
        Initialize generator.
        
        Args:
            base_path: Base path for generated fixtures
        """
        self.base_path = base_path
        self.base_path.mkdir(parents=True, exist_ok=True)
        
        # Common domains for realistic data
        self.common_domains = [
            'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
            'wikipedia.org', 'twitter.com', 'instagram.com', 'linkedin.com',
            'github.com', 'stackoverflow.com', 'reddit.com', 'netflix.com',
            'microsoft.com', 'apple.com', 'adobe.com', 'dropbox.com'
        ]
        
        # Suspicious domains for testing rules
        self.suspicious_domains = [
            'malware.example.com', 'phishing.test', 'suspicious.tk',
            'badsite.ml', 'evil.ga', 'threat.cf'
        ]
        
        # File extensions for downloads
        self.file_extensions = [
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
            '.zip', '.rar', '.tar.gz', '.jpg', '.png', '.gif', '.mp4',
            '.exe', '.msi', '.dmg', '.pkg', '.deb'  # Some executable types
        ]
    
    def generate_chrome_large_profile(self, profile_name: str = 'large_chrome_profile',
                                    history_entries: int = 1000000,
                                    cookie_entries: int = 50000,
                                    download_entries: int = 10000) -> Path:
        """
        Generate large Chrome profile for performance testing.
        
        Args:
            profile_name: Name of the profile directory
            history_entries: Number of history entries to generate
            cookie_entries: Number of cookie entries to generate
            download_entries: Number of download entries to generate
            
        Returns:
            Path to generated profile directory
        """
        profile_path = self.base_path / profile_name
        profile_path.mkdir(exist_ok=True)
        
        # Generate History database
        self._generate_chrome_history_db(
            profile_path / 'History',
            history_entries,
            download_entries
        )
        
        # Generate Cookies database
        self._generate_chrome_cookies_db(
            profile_path / 'Cookies',
            cookie_entries
        )
        
        # Generate Bookmarks JSON
        self._generate_chrome_bookmarks_json(
            profile_path / 'Bookmarks',
            min(history_entries // 100, 5000)  # 1% of history as bookmarks
        )
        
        # Generate Login Data database
        self._generate_chrome_login_data_db(
            profile_path / 'Login Data',
            min(history_entries // 200, 2000)  # 0.5% of history as logins
        )
        
        return profile_path
    
    def _generate_chrome_history_db(self, db_path: Path, history_entries: int, download_entries: int):
        """Generate Chrome History database with large dataset."""
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        
        # Create tables
        cursor.execute('''
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url LONGVARCHAR,
                title LONGVARCHAR,
                visit_count INTEGER DEFAULT 0 NOT NULL,
                typed_count INTEGER DEFAULT 0 NOT NULL,
                last_visit_time INTEGER NOT NULL,
                hidden INTEGER DEFAULT 0 NOT NULL
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url INTEGER NOT NULL,
                visit_time INTEGER NOT NULL,
                from_visit INTEGER,
                transition INTEGER DEFAULT 0 NOT NULL,
                segment_id INTEGER,
                visit_duration INTEGER DEFAULT 0 NOT NULL,
                incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guid VARCHAR NOT NULL,
                current_path LONGVARCHAR NOT NULL,
                target_path LONGVARCHAR NOT NULL,
                start_time INTEGER NOT NULL,
                received_bytes INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                state INTEGER NOT NULL,
                danger_type INTEGER NOT NULL,
                interrupt_reason INTEGER NOT NULL,
                hash BLOB,
                end_time INTEGER NOT NULL,
                opened BOOLEAN NOT NULL,
                last_access_time INTEGER NOT NULL,
                transient BOOLEAN NOT NULL,
                referrer VARCHAR NOT NULL,
                site_url VARCHAR NOT NULL,
                tab_url VARCHAR NOT NULL,
                tab_referrer_url VARCHAR NOT NULL,
                http_method VARCHAR NOT NULL,
                by_ext_id VARCHAR NOT NULL,
                by_ext_name VARCHAR NOT NULL,
                etag VARCHAR NOT NULL,
                last_modified VARCHAR NOT NULL,
                mime_type VARCHAR(255) NOT NULL,
                original_mime_type VARCHAR(255) NOT NULL
            )
        ''')
        
        # Generate URLs and visits in batches
        batch_size = 10000
        base_time = int((datetime.now() - timedelta(days=365)).timestamp() * 1000000)
        
        print(f"Generating {history_entries} history entries...")
        
        for batch_start in range(0, history_entries, batch_size):
            batch_end = min(batch_start + batch_size, history_entries)
            
            # Generate URLs
            url_data = []
            visit_data = []
            
            for i in range(batch_start, batch_end):
                # Choose domain (mix of common and suspicious)
                if random.random() < 0.01:  # 1% suspicious
                    domain = random.choice(self.suspicious_domains)
                else:
                    domain = random.choice(self.common_domains)
                
                url = f"https://{domain}/page{i}"
                title = f"Page {i} - {domain.split('.')[0].title()}"
                visit_count = random.randint(1, 10)
                typed_count = random.randint(0, visit_count)
                last_visit_time = base_time + i * 1000000 + random.randint(0, 86400000000)
                
                url_data.append((
                    i + 1, url, title, visit_count, typed_count, last_visit_time, 0
                ))
                
                # Generate visits for this URL
                for j in range(visit_count):
                    visit_time = last_visit_time - (visit_count - j - 1) * random.randint(3600000000, 86400000000)
                    visit_data.append((
                        i * 10 + j + 1,  # visit id
                        i + 1,  # url id
                        visit_time,
                        None,  # from_visit
                        random.choice([0, 1, 2, 3]),  # transition
                        None,  # segment_id
                        random.randint(1000, 300000),  # visit_duration (microseconds)
                        False  # incremented_omnibox_typed_score
                    ))
            
            # Insert batch
            cursor.executemany(
                'INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES (?, ?, ?, ?, ?, ?, ?)',
                url_data
            )
            
            cursor.executemany(
                'INSERT INTO visits (id, url, visit_time, from_visit, transition, segment_id, visit_duration, incremented_omnibox_typed_score) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                visit_data
            )
            
            conn.commit()
            
            if batch_start % 100000 == 0:
                print(f"  Generated {batch_start} entries...")
        
        # Generate downloads
        print(f"Generating {download_entries} download entries...")
        
        download_data = []
        for i in range(download_entries):
            ext = random.choice(self.file_extensions)
            filename = f"file_{i}{ext}"
            file_size = random.randint(1024, 100 * 1024 * 1024)  # 1KB to 100MB
            
            download_data.append((
                i + 1,  # id
                f"download-guid-{i}",  # guid
                f"/Users/test/Downloads/{filename}",  # current_path
                f"/Users/test/Downloads/{filename}",  # target_path
                base_time + i * 1000000,  # start_time
                file_size,  # received_bytes
                file_size,  # total_bytes
                1,  # state (complete)
                0,  # danger_type (not dangerous)
                0,  # interrupt_reason (none)
                b'',  # hash
                base_time + i * 1000000 + random.randint(1000000, 60000000),  # end_time
                random.choice([0, 1]),  # opened
                base_time + i * 1000000,  # last_access_time
                0,  # transient
                f"https://{random.choice(self.common_domains)}/",  # referrer
                f"https://{random.choice(self.common_domains)}/",  # site_url
                f"https://{random.choice(self.common_domains)}/download",  # tab_url
                "",  # tab_referrer_url
                "GET",  # http_method
                "",  # by_ext_id
                "",  # by_ext_name
                "",  # etag
                "",  # last_modified
                "application/octet-stream",  # mime_type
                "application/octet-stream"  # original_mime_type
            ))
        
        cursor.executemany('''
            INSERT INTO downloads (
                id, guid, current_path, target_path, start_time, received_bytes,
                total_bytes, state, danger_type, interrupt_reason, hash, end_time,
                opened, last_access_time, transient, referrer, site_url, tab_url,
                tab_referrer_url, http_method, by_ext_id, by_ext_name, etag,
                last_modified, mime_type, original_mime_type
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', download_data)
        
        conn.commit()
        conn.close()
        
        print(f"Generated Chrome History database with {history_entries} history and {download_entries} download entries")
    
    def _generate_chrome_cookies_db(self, db_path: Path, cookie_entries: int):
        """Generate Chrome Cookies database."""
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE cookies (
                creation_utc INTEGER NOT NULL,
                host_key TEXT NOT NULL,
                top_frame_site_key TEXT NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                encrypted_value BLOB DEFAULT '',
                path TEXT NOT NULL,
                expires_utc INTEGER NOT NULL,
                is_secure INTEGER NOT NULL,
                is_httponly INTEGER NOT NULL,
                last_access_utc INTEGER NOT NULL,
                has_expires INTEGER NOT NULL DEFAULT 1,
                is_persistent INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 1,
                samesite INTEGER NOT NULL DEFAULT -1,
                source_scheme INTEGER NOT NULL DEFAULT 0,
                source_port INTEGER NOT NULL DEFAULT -1,
                is_same_party INTEGER NOT NULL DEFAULT 0
            )
        ''')
        
        base_time = int((datetime.now() - timedelta(days=30)).timestamp() * 1000000)
        
        print(f"Generating {cookie_entries} cookie entries...")
        
        cookie_data = []
        for i in range(cookie_entries):
            domain = random.choice(self.common_domains + self.suspicious_domains)
            
            cookie_data.append((
                base_time + i * 1000,  # creation_utc
                f".{domain}",  # host_key
                f"https://{domain}",  # top_frame_site_key
                f"cookie_{i % 100}",  # name
                f"value_{i}",  # value
                b'',  # encrypted_value
                "/",  # path
                base_time + i * 1000 + 86400000000 * 30,  # expires_utc (30 days)
                random.choice([0, 1]),  # is_secure
                random.choice([0, 1]),  # is_httponly
                base_time + i * 1000,  # last_access_utc
                1,  # has_expires
                1,  # is_persistent
                1,  # priority
                -1,  # samesite
                0,  # source_scheme
                -1,  # source_port
                0   # is_same_party
            ))
        
        cursor.executemany('''
            INSERT INTO cookies (
                creation_utc, host_key, top_frame_site_key, name, value,
                encrypted_value, path, expires_utc, is_secure, is_httponly,
                last_access_utc, has_expires, is_persistent, priority, samesite,
                source_scheme, source_port, is_same_party
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', cookie_data)
        
        conn.commit()
        conn.close()
        
        print(f"Generated Chrome Cookies database with {cookie_entries} entries")
    
    def _generate_chrome_bookmarks_json(self, json_path: Path, bookmark_count: int):
        """Generate Chrome Bookmarks JSON file."""
        bookmarks = {
            "checksum": "0123456789abcdef",
            "roots": {
                "bookmark_bar": {
                    "children": [],
                    "date_added": "13000000000000000",
                    "date_modified": "0",
                    "guid": "00000000-0000-4000-A000-000000000002",
                    "id": "1",
                    "name": "Bookmarks bar",
                    "type": "folder"
                },
                "other": {
                    "children": [],
                    "date_added": "13000000000000000",
                    "date_modified": "0",
                    "guid": "00000000-0000-4000-A000-000000000003",
                    "id": "2",
                    "name": "Other bookmarks",
                    "type": "folder"
                },
                "synced": {
                    "children": [],
                    "date_added": "13000000000000000",
                    "date_modified": "0",
                    "guid": "00000000-0000-4000-A000-000000000004",
                    "id": "3",
                    "name": "Mobile bookmarks",
                    "type": "folder"
                }
            },
            "version": 1
        }
        
        base_time = 13000000000000000
        
        # Generate bookmarks
        for i in range(bookmark_count):
            domain = random.choice(self.common_domains)
            bookmark = {
                "date_added": str(base_time + i * 1000000),
                "guid": f"bookmark-guid-{i}",
                "id": str(i + 10),
                "name": f"Bookmark {i} - {domain.split('.')[0].title()}",
                "type": "url",
                "url": f"https://{domain}/bookmark{i}"
            }
            
            # Distribute bookmarks across folders
            if i % 3 == 0:
                bookmarks["roots"]["bookmark_bar"]["children"].append(bookmark)
            elif i % 3 == 1:
                bookmarks["roots"]["other"]["children"].append(bookmark)
            else:
                bookmarks["roots"]["synced"]["children"].append(bookmark)
        
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(bookmarks, f, indent=2)
        
        print(f"Generated Chrome Bookmarks with {bookmark_count} entries")
    
    def _generate_chrome_login_data_db(self, db_path: Path, login_count: int):
        """Generate Chrome Login Data database."""
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE logins (
                origin_url VARCHAR NOT NULL,
                action_url VARCHAR,
                username_element VARCHAR,
                username_value VARCHAR,
                password_element VARCHAR,
                password_value BLOB,
                submit_element VARCHAR,
                signon_realm VARCHAR NOT NULL,
                date_created INTEGER NOT NULL,
                blacklisted_by_user INTEGER NOT NULL,
                scheme INTEGER NOT NULL,
                password_type INTEGER,
                times_used INTEGER,
                form_data BLOB,
                date_synced INTEGER,
                display_name VARCHAR,
                icon_url VARCHAR,
                federation_url VARCHAR,
                skip_zero_click INTEGER,
                generation_upload_status INTEGER,
                possible_username_pairs BLOB,
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date_last_used INTEGER NOT NULL,
                moving_blocked_for BLOB,
                date_password_modified INTEGER NOT NULL
            )
        ''')
        
        base_time = int((datetime.now() - timedelta(days=90)).timestamp() * 1000000)
        
        login_data = []
        for i in range(login_count):
            domain = random.choice(self.common_domains)
            username = f"user{i}@{domain}"
            
            login_data.append((
                f"https://{domain}/",  # origin_url
                f"https://{domain}/login",  # action_url
                "username",  # username_element
                username,  # username_value
                "password",  # password_element
                b'encrypted_password',  # password_value (encrypted)
                "submit",  # submit_element
                f"https://{domain}/",  # signon_realm
                base_time + i * 1000000,  # date_created
                0,  # blacklisted_by_user
                0,  # scheme
                0,  # password_type
                random.randint(1, 50),  # times_used
                b'',  # form_data
                base_time + i * 1000000,  # date_synced
                username,  # display_name
                f"https://{domain}/favicon.ico",  # icon_url
                "",  # federation_url
                0,  # skip_zero_click
                0,  # generation_upload_status
                b'',  # possible_username_pairs
                base_time + i * 1000000,  # date_last_used
                b'',  # moving_blocked_for
                base_time + i * 1000000   # date_password_modified
            ))
        
        cursor.executemany('''
            INSERT INTO logins (
                origin_url, action_url, username_element, username_value,
                password_element, password_value, submit_element, signon_realm,
                date_created, blacklisted_by_user, scheme, password_type,
                times_used, form_data, date_synced, display_name, icon_url,
                federation_url, skip_zero_click, generation_upload_status,
                possible_username_pairs, date_last_used, moving_blocked_for,
                date_password_modified
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', login_data)
        
        conn.commit()
        conn.close()
        
        print(f"Generated Chrome Login Data database with {login_count} entries")


def generate_performance_fixtures():
    """Generate performance test fixtures."""
    fixtures_path = Path(__file__).parent
    generator = LargeDatasetGenerator(fixtures_path / 'performance')
    
    print("Generating large dataset fixtures for performance testing...")
    
    # Generate different sized profiles for testing
    profiles = [
        ('small_profile', 10000, 1000, 500),      # Small: 10k history, 1k cookies, 500 downloads
        ('medium_profile', 100000, 5000, 2000),   # Medium: 100k history, 5k cookies, 2k downloads
        ('large_profile', 1000000, 50000, 10000)  # Large: 1M history, 50k cookies, 10k downloads
    ]
    
    for profile_name, history_count, cookie_count, download_count in profiles:
        print(f"\nGenerating {profile_name}...")
        generator.generate_chrome_large_profile(
            profile_name, history_count, cookie_count, download_count
        )
    
    print("\nPerformance fixtures generated successfully!")


if __name__ == '__main__':
    generate_performance_fixtures()