"""
Utility functions for BrowserDig

SQLite helpers, hashing, domain extraction, and other common utilities.
"""

import sqlite3
import hashlib
import shutil
import tempfile
import os
import psutil
import time
from pathlib import Path
from typing import Iterator, Tuple, Any, Optional, Dict, List
from urllib.parse import urlparse
from .exceptions import ParsingError


class SQLiteHelper:
    """
    Helper class for safe SQLite database operations with performance optimization.
    """
    
    def __init__(self):
        """Initialize SQLite helper."""
        self._temp_files: List[Path] = []
        self._performance_stats = {
            'queries_executed': 0,
            'rows_processed': 0,
            'total_query_time': 0.0,
            'chunked_queries': 0,
            'large_table_queries': 0
        }
    
    def open_database(self, db_path: Path, immutable: bool = True) -> sqlite3.Connection:
        """
        Open SQLite database with fallback to temp copy if needed.
        
        Args:
            db_path: Path to SQLite database
            immutable: Whether to open in immutable mode
            
        Returns:
            sqlite3.Connection: Database connection
            
        Raises:
            ParsingError: If database cannot be opened
        """
        if not db_path.exists():
            raise ParsingError(f"Database file not found: {db_path}")
        
        try:
            # First try immutable connection if requested
            if immutable:
                conn_str = f"file:{db_path}?immutable=1"
                conn = sqlite3.connect(conn_str, uri=True)
                # Test the connection
                conn.execute("SELECT 1").fetchone()
                return conn
        except sqlite3.OperationalError:
            # Fall back to copying to temp directory
            return self._copy_and_open(db_path)
        
        try:
            # Try regular connection
            conn = sqlite3.connect(str(db_path))
            # Test the connection
            conn.execute("SELECT 1").fetchone()
            return conn
        except sqlite3.OperationalError as e:
            # Last resort: copy to temp
            return self._copy_and_open(db_path)
    
    def _copy_and_open(self, db_path: Path) -> sqlite3.Connection:
        """
        Copy database to temporary directory and open.
        
        Args:
            db_path: Original database path
            
        Returns:
            sqlite3.Connection: Connection to temporary copy
        """
        try:
            # Create temporary file
            temp_fd, temp_path = tempfile.mkstemp(suffix='.db')
            os.close(temp_fd)  # Close file descriptor, we just need the path
            
            temp_path_obj = Path(temp_path)
            self._temp_files.append(temp_path_obj)
            
            # Copy database file
            shutil.copy2(db_path, temp_path_obj)
            
            # Open the copy
            conn = sqlite3.connect(str(temp_path_obj))
            return conn
            
        except (OSError, sqlite3.Error) as e:
            raise ParsingError(f"Failed to copy and open database {db_path}: {e}")
    
    def is_wal_mode(self, conn: sqlite3.Connection) -> bool:
        """
        Check if database is in WAL (Write-Ahead Logging) mode.
        
        Args:
            conn: Database connection
            
        Returns:
            bool: True if database is in WAL mode
        """
        try:
            cursor = conn.execute("PRAGMA journal_mode")
            mode = cursor.fetchone()
            return mode and mode[0].lower() == 'wal'
        except sqlite3.Error:
            return False
    
    def chunked_query(self, conn: sqlite3.Connection, query: str, 
                     params: Optional[Tuple] = None, chunk_size: int = 10000) -> Iterator[Tuple[Any, ...]]:
        """
        Execute query with chunked reading for large tables with performance monitoring.
        
        Args:
            conn: Database connection
            query: SQL query to execute
            params: Query parameters
            chunk_size: Number of rows per chunk (auto-adjusted for large tables)
            
        Yields:
            Tuple: Query result rows
        """
        start_time = time.time()
        rows_processed = 0
        
        try:
            cursor = conn.cursor()
            
            # Auto-adjust chunk size based on available memory and table size
            adjusted_chunk_size = self._calculate_optimal_chunk_size(conn, query, chunk_size)
            
            if params:
                cursor.execute(query, params)
            else:
                cursor.execute(query)
            
            self._performance_stats['queries_executed'] += 1
            if adjusted_chunk_size != chunk_size:
                self._performance_stats['chunked_queries'] += 1
            
            while True:
                rows = cursor.fetchmany(adjusted_chunk_size)
                if not rows:
                    break
                
                for row in rows:
                    rows_processed += 1
                    yield row
                    
        except sqlite3.Error as e:
            raise ParsingError(f"Database query failed: {e}")
        finally:
            cursor.close()
            
            # Update performance statistics
            query_time = time.time() - start_time
            self._performance_stats['rows_processed'] += rows_processed
            self._performance_stats['total_query_time'] += query_time
            
            if rows_processed > 100000:  # Large table threshold
                self._performance_stats['large_table_queries'] += 1
    
    def get_table_info(self, conn: sqlite3.Connection, table_name: str) -> List[Dict[str, Any]]:
        """
        Get information about table columns.
        
        Args:
            conn: Database connection
            table_name: Name of table
            
        Returns:
            List of column information dictionaries
        """
        try:
            cursor = conn.execute(f"PRAGMA table_info({table_name})")
            columns = []
            for row in cursor:
                columns.append({
                    'cid': row[0],
                    'name': row[1],
                    'type': row[2],
                    'notnull': bool(row[3]),
                    'default_value': row[4],
                    'pk': bool(row[5])
                })
            return columns
        except sqlite3.Error as e:
            raise ParsingError(f"Failed to get table info for {table_name}: {e}")
    
    def table_exists(self, conn: sqlite3.Connection, table_name: str) -> bool:
        """
        Check if table exists in database.
        
        Args:
            conn: Database connection
            table_name: Name of table to check
            
        Returns:
            bool: True if table exists
        """
        try:
            cursor = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                (table_name,)
            )
            return cursor.fetchone() is not None
        except sqlite3.Error:
            return False
    
    def get_row_count(self, conn: sqlite3.Connection, table_name: str) -> int:
        """
        Get approximate row count for table.
        
        Args:
            conn: Database connection
            table_name: Name of table
            
        Returns:
            int: Number of rows in table
        """
        try:
            cursor = conn.execute(f"SELECT COUNT(*) FROM {table_name}")
            result = cursor.fetchone()
            return result[0] if result else 0
        except sqlite3.Error:
            return 0
    
    def _calculate_optimal_chunk_size(self, conn: sqlite3.Connection, query: str, 
                                     default_chunk_size: int) -> int:
        """
        Calculate optimal chunk size based on available memory and table characteristics.
        
        Args:
            conn: Database connection
            query: SQL query being executed
            default_chunk_size: Default chunk size
            
        Returns:
            Optimized chunk size
        """
        try:
            # Get available memory
            memory = psutil.virtual_memory()
            available_mb = memory.available / (1024 * 1024)
            
            # Estimate row size by analyzing query
            estimated_row_size = self._estimate_row_size(conn, query)
            
            # Calculate optimal chunk size based on memory constraints
            # Use up to 10% of available memory for chunking
            max_chunk_memory_mb = min(available_mb * 0.1, 100)  # Cap at 100MB
            optimal_chunk_size = int((max_chunk_memory_mb * 1024 * 1024) / estimated_row_size)
            
            # Apply reasonable bounds
            optimal_chunk_size = max(1000, min(optimal_chunk_size, 50000))
            
            # For very large tables (>1M rows), use smaller chunks to avoid memory pressure
            if self._is_large_table_query(conn, query):
                optimal_chunk_size = min(optimal_chunk_size, 5000)
            
            return optimal_chunk_size
            
        except Exception:
            # Fall back to default if optimization fails
            return default_chunk_size
    
    def _estimate_row_size(self, conn: sqlite3.Connection, query: str) -> int:
        """
        Estimate average row size for query optimization.
        
        Args:
            conn: Database connection
            query: SQL query
            
        Returns:
            Estimated row size in bytes
        """
        try:
            # Extract table name from query (simple heuristic)
            query_lower = query.lower()
            if 'from ' in query_lower:
                parts = query_lower.split('from ')[1].split()
                table_name = parts[0].strip()
                
                # Get column info to estimate row size
                columns = self.get_table_info(conn, table_name)
                estimated_size = 0
                
                for col in columns:
                    col_type = col['type'].upper()
                    if 'TEXT' in col_type or 'VARCHAR' in col_type:
                        estimated_size += 100  # Average text field size
                    elif 'INTEGER' in col_type or 'INT' in col_type:
                        estimated_size += 8
                    elif 'REAL' in col_type or 'FLOAT' in col_type:
                        estimated_size += 8
                    elif 'BLOB' in col_type:
                        estimated_size += 200  # Average blob size
                    else:
                        estimated_size += 50  # Default
                
                return max(estimated_size, 100)  # Minimum 100 bytes per row
                
        except Exception:
            pass
        
        return 500  # Default estimate: 500 bytes per row
    
    def _is_large_table_query(self, conn: sqlite3.Connection, query: str) -> bool:
        """
        Determine if query targets a large table (>100k rows).
        
        Args:
            conn: Database connection
            query: SQL query
            
        Returns:
            True if query targets large table
        """
        try:
            query_lower = query.lower()
            if 'from ' in query_lower:
                parts = query_lower.split('from ')[1].split()
                table_name = parts[0].strip()
                
                row_count = self.get_row_count(conn, table_name)
                return row_count > 100000
                
        except Exception:
            pass
        
        return False
    
    def get_performance_stats(self) -> Dict[str, Any]:
        """
        Get performance statistics for monitoring.
        
        Returns:
            Dictionary of performance metrics
        """
        stats = self._performance_stats.copy()
        if stats['queries_executed'] > 0:
            stats['avg_query_time'] = stats['total_query_time'] / stats['queries_executed']
            stats['avg_rows_per_query'] = stats['rows_processed'] / stats['queries_executed']
        else:
            stats['avg_query_time'] = 0.0
            stats['avg_rows_per_query'] = 0.0
        
        return stats
    
    def reset_performance_stats(self):
        """Reset performance statistics."""
        self._performance_stats = {
            'queries_executed': 0,
            'rows_processed': 0,
            'total_query_time': 0.0,
            'chunked_queries': 0,
            'large_table_queries': 0
        }
    
    def cleanup(self):
        """Clean up temporary files."""
        for temp_file in self._temp_files:
            try:
                if temp_file.exists():
                    temp_file.unlink()
            except OSError:
                pass  # Ignore cleanup errors
        self._temp_files.clear()
    
    def __del__(self):
        """Cleanup on destruction."""
        self.cleanup()


def extract_domain(url: str) -> Optional[str]:
    """
    Extract domain from URL.
    
    Args:
        url: URL to extract domain from
        
    Returns:
        Domain string or None if extraction fails
    """
    if not url:
        return None
    
    try:
        # Handle URLs without protocol
        if not url.startswith(('http://', 'https://', 'ftp://', 'file://')):
            url = 'http://' + url
        
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        # Remove www. prefix for consistency
        if domain.startswith('www.'):
            domain = domain[4:]
        
        return domain if domain else None
        
    except Exception:
        return None


def extract_tld(domain: str) -> Optional[str]:
    """
    Extract top-level domain from domain name.
    
    Args:
        domain: Domain name
        
    Returns:
        TLD string or None
    """
    if not domain:
        return None
    
    try:
        # Remove port if present
        domain = domain.split(':')[0]
        
        # Split by dots and get last part
        parts = domain.split('.')
        if len(parts) >= 2:
            return parts[-1].lower()
        
        return None
        
    except Exception:
        return None


def calculate_sha256(data: bytes) -> str:
    """
    Calculate SHA256 hash of data.
    
    Args:
        data: Data to hash
        
    Returns:
        Hexadecimal hash string
    """
    return hashlib.sha256(data).hexdigest()


def calculate_file_hash(file_path: Path) -> Optional[str]:
    """
    Calculate SHA256 hash of file.
    
    Args:
        file_path: Path to file
        
    Returns:
        Hexadecimal hash string or None if file cannot be read
    """
    try:
        with open(file_path, 'rb') as f:
            return calculate_sha256(f.read())
    except (OSError, IOError):
        return None


def normalize_path(path: str) -> str:
    """
    Normalize file path for consistent representation.
    
    Args:
        path: File path to normalize
        
    Returns:
        Normalized path string
    """
    if not path:
        return ""
    
    try:
        # Convert to Path object and resolve
        normalized = Path(path).resolve()
        return str(normalized)
    except Exception:
        # Fallback to basic normalization
        return os.path.normpath(path)


def safe_filename(filename: str, max_length: int = 255) -> str:
    """
    Create safe filename by removing/replacing problematic characters.
    
    Args:
        filename: Original filename
        max_length: Maximum filename length
        
    Returns:
        Safe filename string
    """
    if not filename:
        return "unknown"
    
    # Remove or replace problematic characters
    unsafe_chars = '<>:"/\\|?*'
    safe_name = filename
    
    for char in unsafe_chars:
        safe_name = safe_name.replace(char, '_')
    
    # Remove control characters
    safe_name = ''.join(char for char in safe_name if ord(char) >= 32)
    
    # Truncate if too long
    if len(safe_name) > max_length:
        name_part, ext_part = os.path.splitext(safe_name)
        max_name_len = max_length - len(ext_part)
        safe_name = name_part[:max_name_len] + ext_part
    
    # Ensure not empty
    return safe_name if safe_name.strip() else "unknown"


def format_bytes(size: int) -> str:
    """
    Format byte size in human-readable format.
    
    Args:
        size: Size in bytes
        
    Returns:
        Formatted size string
    """
    if size < 0:
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    size_float = float(size)
    
    while size_float >= 1024 and unit_index < len(units) - 1:
        size_float /= 1024
        unit_index += 1
    
    if unit_index == 0:
        return f"{int(size_float)} {units[unit_index]}"
    else:
        return f"{size_float:.1f} {units[unit_index]}"


def is_suspicious_tld(domain: str) -> bool:
    """
    Check if domain has suspicious TLD.
    
    Args:
        domain: Domain to check
        
    Returns:
        bool: True if TLD is considered suspicious
    """
    if not domain:
        return False
    
    # List of TLDs commonly used in malicious campaigns
    suspicious_tlds = {
        'tk', 'ml', 'ga', 'cf', 'top', 'click', 'download', 'stream',
        'science', 'work', 'party', 'trade', 'date', 'racing', 'review',
        'country', 'kim', 'cricket', 'faith', 'accountant', 'loan'
    }
    
    tld = extract_tld(domain)
    return tld in suspicious_tlds if tld else False


def is_executable_extension(filename: str) -> bool:
    """
    Check if filename has executable extension.
    
    Args:
        filename: Filename to check
        
    Returns:
        bool: True if extension indicates executable file
    """
    if not filename:
        return False
    
    executable_extensions = {
        '.exe', '.msi', '.bat', '.cmd', '.com', '.scr', '.pif', '.app',
        '.dmg', '.pkg', '.deb', '.rpm', '.run', '.bin', '.sh', '.ps1',
        '.vbs', '.js', '.jar', '.apk', '.ipa'
    }
    
    ext = Path(filename).suffix.lower()
    return ext in executable_extensions


def chunk_list(items: List[Any], chunk_size: int) -> Iterator[List[Any]]:
    """
    Split list into chunks of specified size.
    
    Args:
        items: List to chunk
        chunk_size: Size of each chunk
        
    Yields:
        List chunks
    """
    for i in range(0, len(items), chunk_size):
        yield items[i:i + chunk_size]


class ResourceMonitor:
    """
    Monitor system resources and provide optimization recommendations.
    """
    
    def __init__(self):
        """Initialize resource monitor."""
        self.start_time = time.time()
        self.initial_memory = self._get_memory_usage()
        self.peak_memory = self.initial_memory
        self.cpu_samples = []
        
    def _get_memory_usage(self) -> Dict[str, float]:
        """Get current memory usage statistics."""
        try:
            process = psutil.Process()
            memory_info = process.memory_info()
            system_memory = psutil.virtual_memory()
            
            return {
                'process_rss_mb': memory_info.rss / (1024 * 1024),
                'process_vms_mb': memory_info.vms / (1024 * 1024),
                'system_available_mb': system_memory.available / (1024 * 1024),
                'system_used_percent': system_memory.percent
            }
        except Exception:
            return {
                'process_rss_mb': 0.0,
                'process_vms_mb': 0.0,
                'system_available_mb': 0.0,
                'system_used_percent': 0.0
            }
    
    def _get_cpu_usage(self) -> float:
        """Get current CPU usage percentage."""
        try:
            return psutil.cpu_percent(interval=0.1)
        except Exception:
            return 0.0
    
    def update_stats(self):
        """Update resource usage statistics."""
        current_memory = self._get_memory_usage()
        current_cpu = self._get_cpu_usage()
        
        # Track peak memory usage
        if current_memory['process_rss_mb'] > self.peak_memory['process_rss_mb']:
            self.peak_memory = current_memory
        
        # Keep last 10 CPU samples for averaging
        self.cpu_samples.append(current_cpu)
        if len(self.cpu_samples) > 10:
            self.cpu_samples.pop(0)
    
    def get_optimal_worker_count(self, base_workers: int) -> int:
        """
        Calculate optimal worker count based on current resource usage.
        
        Args:
            base_workers: Base number of workers
            
        Returns:
            Optimized worker count
        """
        try:
            memory = self._get_memory_usage()
            cpu_count = os.cpu_count() or 1
            
            # Reduce workers if memory usage is high
            memory_factor = 1.0
            if memory['system_used_percent'] > 85:
                memory_factor = 0.5
            elif memory['system_used_percent'] > 70:
                memory_factor = 0.75
            
            # Reduce workers if CPU usage is high
            cpu_factor = 1.0
            if self.cpu_samples:
                avg_cpu = sum(self.cpu_samples) / len(self.cpu_samples)
                if avg_cpu > 90:
                    cpu_factor = 0.5
                elif avg_cpu > 75:
                    cpu_factor = 0.75
            
            # Calculate optimal workers
            optimal_workers = int(base_workers * memory_factor * cpu_factor)
            
            # Apply bounds
            optimal_workers = max(1, min(optimal_workers, cpu_count * 2))
            
            return optimal_workers
            
        except Exception:
            return base_workers
    
    def should_throttle_processing(self) -> bool:
        """
        Determine if processing should be throttled due to resource constraints.
        
        Returns:
            True if processing should be throttled
        """
        try:
            memory = self._get_memory_usage()
            
            # Throttle if system memory usage is very high
            if memory['system_used_percent'] > 90:
                return True
            
            # Throttle if process memory usage is excessive
            if memory['process_rss_mb'] > 1024:  # 1GB threshold
                return True
            
            # Throttle if CPU usage is consistently high
            if self.cpu_samples and len(self.cpu_samples) >= 5:
                recent_avg_cpu = sum(self.cpu_samples[-5:]) / 5
                if recent_avg_cpu > 95:
                    return True
            
            return False
            
        except Exception:
            return False
    
    def get_performance_report(self) -> Dict[str, Any]:
        """
        Generate performance report with resource usage statistics.
        
        Returns:
            Performance report dictionary
        """
        current_memory = self._get_memory_usage()
        runtime = time.time() - self.start_time
        
        report = {
            'runtime_seconds': runtime,
            'initial_memory_mb': self.initial_memory['process_rss_mb'],
            'current_memory_mb': current_memory['process_rss_mb'],
            'peak_memory_mb': self.peak_memory['process_rss_mb'],
            'memory_growth_mb': current_memory['process_rss_mb'] - self.initial_memory['process_rss_mb'],
            'system_memory_available_mb': current_memory['system_available_mb'],
            'system_memory_used_percent': current_memory['system_used_percent']
        }
        
        if self.cpu_samples:
            report['avg_cpu_percent'] = sum(self.cpu_samples) / len(self.cpu_samples)
            report['max_cpu_percent'] = max(self.cpu_samples)
        else:
            report['avg_cpu_percent'] = 0.0
            report['max_cpu_percent'] = 0.0
        
        return report