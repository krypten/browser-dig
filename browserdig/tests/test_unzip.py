"""
Tests for SafeUnzipper class

Tests secure ZIP extraction with path traversal protection.
"""

import os
import tempfile
import zipfile
from pathlib import Path
import pytest
from browserdig.inputs.unzip import SafeUnzipper
from browserdig.core.exceptions import InputError


class TestSafeUnzipper:
    """Test cases for SafeUnzipper class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.unzipper = SafeUnzipper()
    
    def teardown_method(self):
        """Clean up test fixtures."""
        self.unzipper.cleanup()
        if self.temp_dir.exists():
            import shutil
            shutil.rmtree(self.temp_dir)
    
    def create_test_zip(self, filename: str, entries: dict) -> Path:
        """
        Create a test ZIP file with specified entries.
        
        Args:
            filename: Name of ZIP file to create
            entries: Dict mapping filenames to content
            
        Returns:
            Path to created ZIP file
        """
        zip_path = self.temp_dir / filename
        with zipfile.ZipFile(zip_path, 'w') as zf:
            for entry_name, content in entries.items():
                if isinstance(content, str):
                    zf.writestr(entry_name, content.encode('utf-8'))
                else:
                    zf.writestr(entry_name, content)
        return zip_path
    
    def test_valid_zip_extraction(self):
        """Test extraction of a valid ZIP file."""
        entries = {
            'file1.txt': 'Hello World',
            'subdir/file2.txt': 'Nested file',
            'empty_dir/': ''
        }
        zip_path = self.create_test_zip('valid.zip', entries)
        
        extract_dir = self.unzipper.extract_to_temp(zip_path)
        
        assert extract_dir.exists()
        assert (extract_dir / 'file1.txt').exists()
        assert (extract_dir / 'subdir' / 'file2.txt').exists()
        
        # Verify content
        with open(extract_dir / 'file1.txt', 'r') as f:
            assert f.read() == 'Hello World'
    
    def test_path_traversal_protection(self):
        """Test protection against path traversal attacks."""
        malicious_entries = [
            '../../../etc/passwd',
            '..\\..\\windows\\system32\\config\\sam',
            '/etc/shadow',
            'C:\\Windows\\System32\\config\\SAM',
            'normal/../../../etc/passwd',
            'subdir/../../etc/passwd'
        ]
        
        for malicious_path in malicious_entries:
            # Create ZIP manually to ensure malicious path is preserved
            zip_path = self.temp_dir / 'malicious.zip'
            with zipfile.ZipFile(zip_path, 'w') as zf:
                info = zipfile.ZipInfo(malicious_path)
                info.file_size = 16
                info.compress_size = 16
                zf.writestr(info, b'malicious content')
            
            with pytest.raises(InputError, match="Malicious ZIP entry detected"):
                self.unzipper.extract_to_temp(zip_path)
    
    def test_absolute_path_protection(self):
        """Test protection against absolute paths."""
        entries = {'/absolute/path/file.txt': 'content'}
        zip_path = self.create_test_zip('absolute.zip', entries)
        
        with pytest.raises(InputError, match="Malicious ZIP entry detected"):
            self.unzipper.extract_to_temp(zip_path)
    
    def test_null_byte_protection(self):
        """Test protection against null byte injection."""
        # Since ZipInfo constructor sanitizes null bytes, we'll test the validation directly
        # This simulates what would happen if a malicious ZIP was crafted at a lower level
        
        # Create a mock ZipInfo that preserves the null byte
        class MockZipInfo:
            def __init__(self, filename):
                self.filename = filename
                self.file_size = 7
                self.compress_size = 7
            
            def is_dir(self):
                return False
        
        # Test that our validation catches null bytes
        malicious_info = MockZipInfo('file\x00.txt')
        assert not self.unzipper.validate_zip_entry(malicious_info)
        
        # Also test a normal ZIP file to ensure it works
        entries = {'normal_file.txt': 'content'}
        zip_path = self.create_test_zip('normal.zip', entries)
        
        # This should work fine
        extract_dir = self.unzipper.extract_to_temp(zip_path)
        assert extract_dir.exists()
        assert (extract_dir / 'normal_file.txt').exists()
    
    def test_long_filename_protection(self):
        """Test protection against excessively long filenames."""
        long_name = 'a' * 300  # Exceeds 255 character limit
        entries = {long_name: 'content'}
        zip_path = self.create_test_zip('longname.zip', entries)
        
        with pytest.raises(InputError, match="Malicious ZIP entry detected"):
            self.unzipper.extract_to_temp(zip_path)
    
    def test_file_size_limit(self):
        """Test protection against large files."""
        # Create a file that's actually larger than the limit
        # Use a smaller limit for testing to avoid memory issues
        original_limit = SafeUnzipper.MAX_FILE_SIZE
        SafeUnzipper.MAX_FILE_SIZE = 1024  # 1KB for testing
        
        try:
            large_content = b'A' * (SafeUnzipper.MAX_FILE_SIZE + 1)
            entries = {'large_file.txt': large_content}
            zip_path = self.create_test_zip('large.zip', entries)
            
            with pytest.raises(InputError, match="File too large"):
                self.unzipper.extract_to_temp(zip_path)
        finally:
            SafeUnzipper.MAX_FILE_SIZE = original_limit
    
    def test_total_size_limit(self):
        """Test protection against ZIP bombs (total size)."""
        # Use smaller limits for testing
        original_limit = SafeUnzipper.MAX_EXTRACT_SIZE
        SafeUnzipper.MAX_EXTRACT_SIZE = 2048  # 2KB for testing
        
        try:
            # Create multiple files that exceed total size limit
            entries = {}
            file_size = SafeUnzipper.MAX_EXTRACT_SIZE // 2 + 1  # ~1KB each
            content = b'A' * file_size
            
            for i in range(2):
                entries[f'file{i}.txt'] = content
            
            zip_path = self.create_test_zip('bomb.zip', entries)
            
            with pytest.raises(InputError, match="Total extraction size too large"):
                self.unzipper.extract_to_temp(zip_path)
        finally:
            SafeUnzipper.MAX_EXTRACT_SIZE = original_limit
    
    def test_file_count_limit(self):
        """Test protection against too many files."""
        entries = {}
        for i in range(SafeUnzipper.MAX_FILES + 1):
            entries[f'file{i}.txt'] = 'content'
        
        zip_path = self.create_test_zip('manyfiles.zip', entries)
        
        with pytest.raises(InputError, match="ZIP contains too many files"):
            self.unzipper.extract_to_temp(zip_path)
    
    def test_nonexistent_file(self):
        """Test handling of nonexistent ZIP file."""
        nonexistent = self.temp_dir / 'nonexistent.zip'
        
        with pytest.raises(InputError, match="ZIP file not found"):
            self.unzipper.extract_to_temp(nonexistent)
    
    def test_invalid_zip_file(self):
        """Test handling of invalid ZIP file."""
        invalid_zip = self.temp_dir / 'invalid.zip'
        invalid_zip.write_text('This is not a ZIP file')
        
        with pytest.raises(InputError, match="Invalid ZIP file"):
            self.unzipper.extract_to_temp(invalid_zip)
    
    def test_directory_as_zip_file(self):
        """Test handling when ZIP path is a directory."""
        directory = self.temp_dir / 'not_a_file'
        directory.mkdir()
        
        with pytest.raises(InputError, match="Path is not a file"):
            self.unzipper.extract_to_temp(directory)
    
    def test_context_manager(self):
        """Test SafeUnzipper as context manager."""
        entries = {'file.txt': 'content'}
        zip_path = self.create_test_zip('context.zip', entries)
        
        with SafeUnzipper() as unzipper:
            extract_dir = unzipper.extract_to_temp(zip_path)
            assert extract_dir.exists()
            temp_dir_path = extract_dir
        
        # Directory should be cleaned up after context exit
        assert not temp_dir_path.exists()
    
    def test_cleanup_method(self):
        """Test manual cleanup method."""
        entries = {'file.txt': 'content'}
        zip_path = self.create_test_zip('cleanup.zip', entries)
        
        extract_dir = self.unzipper.extract_to_temp(zip_path)
        assert extract_dir.exists()
        
        self.unzipper.cleanup()
        assert not extract_dir.exists()
    
    def test_validate_zip_entry_valid_files(self):
        """Test validation of valid ZIP entries."""
        valid_entries = [
            'file.txt',
            'subdir/file.txt',
            'deep/nested/path/file.txt',
            'file-with-dashes.txt',
            'file_with_underscores.txt',
            'file.with.dots.txt'
        ]
        
        for filename in valid_entries:
            info = zipfile.ZipInfo(filename)
            assert self.unzipper.validate_zip_entry(info), f"Should be valid: {filename}"
    
    def test_validate_zip_entry_invalid_files(self):
        """Test validation rejects invalid ZIP entries."""
        invalid_entries = [
            '../parent.txt',
            '../../grandparent.txt',
            '/absolute/path.txt',
            'a' * 300,  # Too long
            'C:\\Windows\\file.txt',  # Windows absolute path
        ]
        
        for filename in invalid_entries:
            info = zipfile.ZipInfo(filename)
            assert not self.unzipper.validate_zip_entry(info), f"Should be invalid: {filename}"
        
        # Test null byte separately since ZipInfo constructor sanitizes it
        info = zipfile.ZipInfo('temp.txt')
        info.filename = 'file\x00null.txt'  # Set manually after creation
        assert not self.unzipper.validate_zip_entry(info), "Should be invalid: null byte filename"
    
    def test_extracted_file_permissions(self):
        """Test that extracted files have safe permissions."""
        entries = {'file.txt': 'content'}
        zip_path = self.create_test_zip('perms.zip', entries)
        
        extract_dir = self.unzipper.extract_to_temp(zip_path)
        extracted_file = extract_dir / 'file.txt'
        
        # Check that file is read-only
        stat = extracted_file.stat()
        # On Unix systems, check that write bits are not set
        if os.name != 'nt':
            assert not (stat.st_mode & 0o200), "File should be read-only"
    
    def test_chunked_extraction(self):
        """Test that large files are extracted in chunks."""
        # Create a file larger than the chunk size
        large_content = b'A' * (128 * 1024)  # 128KB, larger than 64KB chunk size
        entries = {'large_file.bin': large_content}
        zip_path = self.create_test_zip('chunked.zip', entries)
        
        extract_dir = self.unzipper.extract_to_temp(zip_path)
        extracted_file = extract_dir / 'large_file.bin'
        
        assert extracted_file.exists()
        assert extracted_file.read_bytes() == large_content