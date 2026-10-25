"""
Unit tests for utility functions.
"""

import pytest
import sqlite3
import tempfile
import os
from pathlib import Path
from browserdig.core.utils import (
    SQLiteHelper, extract_domain, extract_tld, calculate_sha256, 
    calculate_file_hash, normalize_path, safe_filename, format_bytes,
    is_suspicious_tld, is_executable_extension, chunk_list
)
from browserdig.core.exceptions import ParsingError


class TestSQLiteHelper:
    """Test cases for SQLiteHelper class."""
    
    def test_sqlite_helper_creation(self):
        """Test SQLiteHelper initialization."""
        helper = SQLiteHelper()
        assert helper._temp_files == []
    
    def test_open_database_not_found(self):
        """Test opening non-existent database."""
        helper = SQLiteHelper()
        non_existent = Path("/non/existent/database.db")
        
        with pytest.raises(ParsingError, match="Database file not found"):
            helper.open_database(non_existent)
    
    def test_open_database_regular(self):
        """Test opening regular SQLite database."""
        helper = SQLiteHelper()
        
        # Create temporary database
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            # Create a simple database
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("CREATE TABLE test (id INTEGER, name TEXT)")
            conn.execute("INSERT INTO test VALUES (1, 'test')")
            conn.commit()
            conn.close()
            
            # Test opening with helper
            conn = helper.open_database(tmp_path, immutable=False)
            cursor = conn.execute("SELECT * FROM test")
            result = cursor.fetchone()
            assert result == (1, 'test')
            conn.close()
            
        finally:
            tmp_path.unlink()
            helper.cleanup()
    
    def test_chunked_query(self):
        """Test chunked query execution."""
        helper = SQLiteHelper()
        
        # Create temporary database with test data
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("CREATE TABLE test (id INTEGER, name TEXT)")
            
            # Insert test data
            for i in range(25):
                conn.execute("INSERT INTO test VALUES (?, ?)", (i, f'name_{i}'))
            conn.commit()
            
            # Test chunked query
            results = list(helper.chunked_query(
                conn, "SELECT * FROM test ORDER BY id", chunk_size=10
            ))
            
            assert len(results) == 25
            assert results[0] == (0, 'name_0')
            assert results[24] == (24, 'name_24')
            
            conn.close()
            
        finally:
            tmp_path.unlink()
            helper.cleanup()
    
    def test_chunked_query_with_params(self):
        """Test chunked query with parameters."""
        helper = SQLiteHelper()
        
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("CREATE TABLE test (id INTEGER, name TEXT)")
            
            for i in range(10):
                conn.execute("INSERT INTO test VALUES (?, ?)", (i, f'name_{i}'))
            conn.commit()
            
            # Test with parameters
            results = list(helper.chunked_query(
                conn, "SELECT * FROM test WHERE id > ?", params=(5,)
            ))
            
            assert len(results) == 4  # ids 6, 7, 8, 9
            assert results[0][0] == 6
            
            conn.close()
            
        finally:
            tmp_path.unlink()
            helper.cleanup()
    
    def test_table_exists(self):
        """Test table existence check."""
        helper = SQLiteHelper()
        
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("CREATE TABLE existing_table (id INTEGER)")
            conn.commit()
            
            assert helper.table_exists(conn, "existing_table") is True
            assert helper.table_exists(conn, "non_existing_table") is False
            
            conn.close()
            
        finally:
            tmp_path.unlink()
            helper.cleanup()
    
    def test_get_row_count(self):
        """Test row count retrieval."""
        helper = SQLiteHelper()
        
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("CREATE TABLE test (id INTEGER)")
            
            # Insert test data
            for i in range(5):
                conn.execute("INSERT INTO test VALUES (?)", (i,))
            conn.commit()
            
            count = helper.get_row_count(conn, "test")
            assert count == 5
            
            # Test non-existent table
            count = helper.get_row_count(conn, "non_existent")
            assert count == 0
            
            conn.close()
            
        finally:
            tmp_path.unlink()
            helper.cleanup()
    
    def test_get_table_info(self):
        """Test table information retrieval."""
        helper = SQLiteHelper()
        
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        try:
            conn = sqlite3.connect(str(tmp_path))
            conn.execute("""
                CREATE TABLE test (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    value REAL DEFAULT 0.0
                )
            """)
            conn.commit()
            
            info = helper.get_table_info(conn, "test")
            
            assert len(info) == 3
            assert info[0]['name'] == 'id'
            assert info[0]['type'] == 'INTEGER'
            assert info[0]['pk'] is True
            
            assert info[1]['name'] == 'name'
            assert info[1]['type'] == 'TEXT'
            assert info[1]['notnull'] is True
            
            conn.close()
            
        finally:
            tmp_path.unlink()
            helper.cleanup()
    
    def test_cleanup(self):
        """Test cleanup of temporary files."""
        helper = SQLiteHelper()
        
        # Create a temporary file and add to tracking
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = Path(tmp.name)
        
        helper._temp_files.append(tmp_path)
        assert tmp_path.exists()
        
        helper.cleanup()
        assert not tmp_path.exists()
        assert helper._temp_files == []


class TestDomainUtils:
    """Test cases for domain utility functions."""
    
    def test_extract_domain_basic(self):
        """Test basic domain extraction."""
        assert extract_domain("https://example.com") == "example.com"
        assert extract_domain("http://www.example.com") == "example.com"
        assert extract_domain("https://subdomain.example.com") == "subdomain.example.com"
    
    def test_extract_domain_with_path(self):
        """Test domain extraction with path and query."""
        assert extract_domain("https://example.com/path/to/page") == "example.com"
        assert extract_domain("https://example.com/path?query=value") == "example.com"
        assert extract_domain("https://example.com:8080/path") == "example.com:8080"
    
    def test_extract_domain_no_protocol(self):
        """Test domain extraction without protocol."""
        assert extract_domain("example.com") == "example.com"
        assert extract_domain("www.example.com") == "example.com"
    
    def test_extract_domain_invalid(self):
        """Test domain extraction with invalid input."""
        assert extract_domain("") is None
        assert extract_domain(None) is None
        assert extract_domain("not-a-url") == "not-a-url"
    
    def test_extract_tld(self):
        """Test TLD extraction."""
        assert extract_tld("example.com") == "com"
        assert extract_tld("subdomain.example.co.uk") == "uk"
        assert extract_tld("example.com:8080") == "com"
        assert extract_tld("localhost") is None
        assert extract_tld("") is None


class TestHashingUtils:
    """Test cases for hashing utility functions."""
    
    def test_calculate_sha256(self):
        """Test SHA256 calculation."""
        data = b"test data"
        expected = "916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9"
        assert calculate_sha256(data) == expected
    
    def test_calculate_file_hash(self):
        """Test file hash calculation."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write("test content")
            tmp_path = Path(tmp.name)
        
        try:
            hash_value = calculate_file_hash(tmp_path)
            assert hash_value is not None
            assert len(hash_value) == 64  # SHA256 hex length
            
            # Test non-existent file
            assert calculate_file_hash(Path("/non/existent/file")) is None
            
        finally:
            tmp_path.unlink()


class TestPathUtils:
    """Test cases for path utility functions."""
    
    def test_normalize_path(self):
        """Test path normalization."""
        # Basic normalization
        result = normalize_path("./test/../file.txt")
        assert "file.txt" in result
        
        # Empty path
        assert normalize_path("") == ""
        assert normalize_path(None) == ""
    
    def test_safe_filename(self):
        """Test safe filename generation."""
        assert safe_filename("normal_file.txt") == "normal_file.txt"
        assert safe_filename("file<with>bad:chars") == "file_with_bad_chars"
        assert safe_filename("file/with\\path") == "file_with_path"
        
        # Test length limiting
        long_name = "a" * 300 + ".txt"
        safe_name = safe_filename(long_name, max_length=255)
        assert len(safe_name) <= 255
        assert safe_name.endswith(".txt")
        
        # Test empty filename
        assert safe_filename("") == "unknown"
        assert safe_filename("   ") == "unknown"
    
    def test_format_bytes(self):
        """Test byte formatting."""
        assert format_bytes(0) == "0 B"
        assert format_bytes(512) == "512 B"
        assert format_bytes(1024) == "1.0 KB"
        assert format_bytes(1536) == "1.5 KB"
        assert format_bytes(1048576) == "1.0 MB"
        assert format_bytes(1073741824) == "1.0 GB"
        
        # Test negative values
        assert format_bytes(-100) == "0 B"


class TestSecurityUtils:
    """Test cases for security utility functions."""
    
    def test_is_suspicious_tld(self):
        """Test suspicious TLD detection."""
        assert is_suspicious_tld("malware.tk") is True
        assert is_suspicious_tld("phishing.ml") is True
        assert is_suspicious_tld("legitimate.com") is False
        assert is_suspicious_tld("google.com") is False
        assert is_suspicious_tld("") is False
    
    def test_is_executable_extension(self):
        """Test executable extension detection."""
        assert is_executable_extension("malware.exe") is True
        assert is_executable_extension("script.bat") is True
        assert is_executable_extension("app.dmg") is True
        assert is_executable_extension("document.pdf") is False
        assert is_executable_extension("image.jpg") is False
        assert is_executable_extension("") is False
        
        # Test case insensitive
        assert is_executable_extension("FILE.EXE") is True


class TestListUtils:
    """Test cases for list utility functions."""
    
    def test_chunk_list(self):
        """Test list chunking."""
        items = list(range(10))
        chunks = list(chunk_list(items, 3))
        
        assert len(chunks) == 4
        assert chunks[0] == [0, 1, 2]
        assert chunks[1] == [3, 4, 5]
        assert chunks[2] == [6, 7, 8]
        assert chunks[3] == [9]
        
        # Test empty list
        empty_chunks = list(chunk_list([], 5))
        assert empty_chunks == []
        
        # Test chunk size larger than list
        small_chunks = list(chunk_list([1, 2], 5))
        assert small_chunks == [[1, 2]]