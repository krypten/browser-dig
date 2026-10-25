"""
Safe ZIP extraction for BrowserDig

Provides secure ZIP extraction with path traversal protection.
"""

import os
import tempfile
import shutil
from pathlib import Path
from zipfile import ZipFile, ZipInfo, BadZipFile
from typing import Optional
from ..core.exceptions import InputError


class SafeUnzipper:
    """
    Secure ZIP extraction with path traversal protection.
    """
    
    # Security limits
    MAX_EXTRACT_SIZE = 1024 * 1024 * 1024  # 1GB total extraction limit
    MAX_FILE_SIZE = 100 * 1024 * 1024      # 100MB per file limit
    MAX_FILES = 10000                       # Maximum number of files
    
    def __init__(self):
        self._temp_dir: Optional[Path] = None
    
    def extract_to_temp(self, zip_path: Path) -> Path:
        """
        Extract ZIP file to temporary directory with security checks.
        
        Args:
            zip_path: Path to ZIP file
            
        Returns:
            Path: Temporary directory containing extracted files
            
        Raises:
            InputError: If ZIP file is invalid or contains malicious entries
        """
        if not zip_path.exists():
            raise InputError(f"ZIP file not found: {zip_path}")
        
        if not zip_path.is_file():
            raise InputError(f"Path is not a file: {zip_path}")
        
        # Create temporary directory
        self._temp_dir = Path(tempfile.mkdtemp(prefix="browserdig_extract_"))
        
        try:
            with ZipFile(zip_path, 'r') as zip_file:
                # Validate ZIP file structure
                self._validate_zip_file(zip_file)
                
                # Extract all files with validation
                total_size = 0
                file_count = 0
                
                for entry in zip_file.infolist():
                    # Skip directories in file count and size calculations
                    if entry.is_dir():
                        continue
                        
                    if not self.validate_zip_entry(entry):
                        raise InputError(f"Malicious ZIP entry detected: {entry.filename}")
                    
                    # Check file count limit
                    file_count += 1
                    if file_count > self.MAX_FILES:
                        raise InputError(f"ZIP contains too many files (>{self.MAX_FILES})")
                    
                    # Check individual file size
                    if entry.file_size > self.MAX_FILE_SIZE:
                        raise InputError(f"File too large: {entry.filename} ({entry.file_size} bytes)")
                    
                    # Check total extraction size
                    total_size += entry.file_size
                    if total_size > self.MAX_EXTRACT_SIZE:
                        raise InputError(f"Total extraction size too large (>{self.MAX_EXTRACT_SIZE} bytes)")
                    
                    # Extract file safely
                    self._extract_file_safely(zip_file, entry, self._temp_dir)
                
                return self._temp_dir
                
        except BadZipFile as e:
            self.cleanup()
            raise InputError(f"Invalid ZIP file: {e}")
        except Exception as e:
            self.cleanup()
            if isinstance(e, InputError):
                raise
            raise InputError(f"Failed to extract ZIP file: {e}")
    
    def validate_zip_entry(self, entry: ZipInfo) -> bool:
        """
        Check ZIP entry for malicious paths.
        
        Args:
            entry: ZIP entry to validate
            
        Returns:
            bool: True if entry is safe
        """
        filename = entry.filename
        
        # Check for null bytes in raw filename
        if b'\x00' in filename.encode('utf-8', errors='ignore'):
            return False
        
        # Check for null bytes in decoded filename
        if '\x00' in filename:
            return False
        
        # Check for path traversal attempts
        if '..' in filename:
            return False
        
        # Check for absolute paths
        if os.path.isabs(filename):
            return False
        
        # Check for drive letters (Windows absolute paths)
        if ':' in filename:
            return False
        
        # Check for excessively long filenames
        if len(filename) > 255:
            return False
        
        # Normalize path and check it doesn't escape
        try:
            normalized = os.path.normpath(filename)
            if normalized.startswith('..') or normalized.startswith('/') or normalized.startswith('\\'):
                return False
            
            # Additional check for Windows-style paths
            if '\\' in normalized and normalized.startswith('..'):
                return False
                
        except (ValueError, TypeError):
            return False
        
        return True
    
    def _validate_zip_file(self, zip_file: ZipFile) -> None:
        """
        Validate ZIP file structure and contents.
        
        Args:
            zip_file: Open ZIP file object
            
        Raises:
            InputError: If ZIP file structure is invalid
        """
        try:
            # Test ZIP file integrity
            bad_entries = zip_file.testzip()
            if bad_entries:
                raise InputError(f"Corrupt ZIP entry: {bad_entries}")
        except Exception as e:
            raise InputError(f"ZIP file validation failed: {e}")
    
    def _extract_file_safely(self, zip_file: ZipFile, entry: ZipInfo, extract_dir: Path) -> None:
        """
        Extract a single file with additional safety checks.
        
        Args:
            zip_file: Open ZIP file object
            entry: ZIP entry to extract
            extract_dir: Directory to extract to
        """
        # Create safe target path
        target_path = extract_dir / entry.filename
        
        # Ensure parent directories exist
        target_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Extract file data
        with zip_file.open(entry) as source:
            with open(target_path, 'wb') as target:
                # Copy in chunks to avoid memory issues
                chunk_size = 64 * 1024  # 64KB chunks
                bytes_written = 0
                
                while True:
                    chunk = source.read(chunk_size)
                    if not chunk:
                        break
                    
                    bytes_written += len(chunk)
                    if bytes_written > self.MAX_FILE_SIZE:
                        raise InputError(f"File size exceeded during extraction: {entry.filename}")
                    
                    target.write(chunk)
        
        # Set safe permissions (read-only)
        target_path.chmod(0o444)
    
    def cleanup(self) -> None:
        """
        Clean up temporary directory and all extracted files.
        """
        if self._temp_dir and self._temp_dir.exists():
            try:
                shutil.rmtree(self._temp_dir)
            except Exception:
                # Best effort cleanup - don't raise exceptions
                pass
            finally:
                self._temp_dir = None
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit with cleanup."""
        self.cleanup()