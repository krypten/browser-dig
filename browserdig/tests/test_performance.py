"""
Performance tests for BrowserDig

Tests performance optimization features including parallel processing,
resource monitoring, and large dataset handling.
"""

import os
import sqlite3
import tempfile
import time
import pytest
from pathlib import Path
from unittest.mock import Mock, patch
from concurrent.futures import ThreadPoolExecutor

from ..core.utils import SQLiteHelper, ResourceMonitor, chunk_list
from ..main import BrowserDig, WorkflowConfig
from ..core.timeline import UnifiedEvent


class TestSQLitePerformance:
    """Test SQLite performance optimizations."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.helper = SQLiteHelper()
    
    def teardown_method(self):
        """Clean up test fixtures."""
        self.helper.cleanup()
        # Clean up temp directory
        import shutil
        if self.temp_dir.exists():
            shutil.rmtree(self.temp_dir)
    
    def create_large_test_db(self, row_count: int = 100000) -> Path:
        """Create a large test database for performance testing."""
        db_path = self.temp_dir / 'large_test.db'
        
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        
        # Create test table
        cursor.execute('''
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                visit_count INTEGER,
                last_visit_time INTEGER
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER,
                visit_time INTEGER,
                transition INTEGER,
                FOREIGN KEY (url) REFERENCES urls (id)
            )
        ''')
        
        # Insert test data in batches for better performance
        batch_size = 1000
        for batch_start in range(0, row_count, batch_size):
            batch_end = min(batch_start + batch_size, row_count)
            
            # Insert URLs
            url_data = [
                (i, f'https://example{i}.com', f'Test Page {i}', i % 100, 13000000000000 + i)
                for i in range(batch_start, batch_end)
            ]
            cursor.executemany(
                'INSERT INTO urls (id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?, ?)',
                url_data
            )
            
            # Insert visits (2-3 visits per URL)
            visit_data = []
            for i in range(batch_start, batch_end):
                for j in range(2 + (i % 2)):  # 2-3 visits per URL
                    visit_data.append((
                        i * 3 + j,  # visit id
                        i,  # url id
                        13000000000000 + i * 1000 + j,  # visit_time
                        0  # transition
                    ))
            
            cursor.executemany(
                'INSERT INTO visits (id, url, visit_time, transition) VALUES (?, ?, ?, ?)',
                visit_data
            )
            
            conn.commit()
        
        conn.close()
        return db_path
    
    def test_chunked_query_performance(self):
        """Test chunked query performance with large dataset."""
        # Create database with 50k rows (smaller for CI)
        db_path = self.create_large_test_db(50000)
        
        conn = self.helper.open_database(db_path)
        
        # Test chunked query performance
        start_time = time.time()
        row_count = 0
        
        query = """
        SELECT urls.id, urls.url, urls.title, visits.visit_time
        FROM urls 
        JOIN visits ON urls.id = visits.url
        ORDER BY visits.visit_time DESC
        """
        
        for row in self.helper.chunked_query(conn, query, chunk_size=5000):
            row_count += 1
        
        query_time = time.time() - start_time
        
        # Verify results
        assert row_count > 100000  # Should have 2-3 visits per URL
        assert query_time < 30  # Should complete within 30 seconds
        
        # Check performance stats
        stats = self.helper.get_performance_stats()
        assert stats['queries_executed'] > 0
        assert stats['rows_processed'] == row_count
        assert stats['large_table_queries'] > 0
        
        conn.close()
    
    def test_optimal_chunk_size_calculation(self):
        """Test optimal chunk size calculation."""
        db_path = self.create_large_test_db(10000)
        conn = self.helper.open_database(db_path)
        
        # Test with different queries
        query = "SELECT * FROM urls ORDER BY id"
        
        # Mock memory availability for testing
        with patch('psutil.virtual_memory') as mock_memory:
            mock_memory.return_value.available = 1024 * 1024 * 1024  # 1GB
            
            chunk_size = self.helper._calculate_optimal_chunk_size(conn, query, 10000)
            
            # Should return a reasonable chunk size
            assert 1000 <= chunk_size <= 50000
        
        conn.close()
    
    def test_large_table_detection(self):
        """Test large table detection."""
        db_path = self.create_large_test_db(150000)
        conn = self.helper.open_database(db_path)
        
        query = "SELECT * FROM urls"
        is_large = self.helper._is_large_table_query(conn, query)
        
        assert is_large is True
        
        conn.close()
    
    def test_performance_stats_tracking(self):
        """Test performance statistics tracking."""
        db_path = self.create_large_test_db(5000)
        conn = self.helper.open_database(db_path)
        
        # Reset stats
        self.helper.reset_performance_stats()
        
        # Execute some queries
        for _ in self.helper.chunked_query(conn, "SELECT * FROM urls LIMIT 1000"):
            pass
        
        for _ in self.helper.chunked_query(conn, "SELECT * FROM visits LIMIT 2000"):
            pass
        
        # Check stats
        stats = self.helper.get_performance_stats()
        assert stats['queries_executed'] == 2
        assert stats['rows_processed'] == 3000
        assert stats['avg_query_time'] > 0
        assert stats['avg_rows_per_query'] == 1500
        
        conn.close()


class TestResourceMonitoring:
    """Test resource monitoring functionality."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.monitor = ResourceMonitor()
    
    def test_resource_monitor_initialization(self):
        """Test resource monitor initialization."""
        assert self.monitor.start_time > 0
        assert 'process_rss_mb' in self.monitor.initial_memory
        assert self.monitor.peak_memory == self.monitor.initial_memory
        assert len(self.monitor.cpu_samples) == 0
    
    def test_memory_usage_tracking(self):
        """Test memory usage tracking."""
        memory_info = self.monitor._get_memory_usage()
        
        assert 'process_rss_mb' in memory_info
        assert 'system_available_mb' in memory_info
        assert 'system_used_percent' in memory_info
        assert memory_info['process_rss_mb'] >= 0
        assert memory_info['system_available_mb'] >= 0
        assert 0 <= memory_info['system_used_percent'] <= 100
    
    def test_cpu_usage_tracking(self):
        """Test CPU usage tracking."""
        cpu_usage = self.monitor._get_cpu_usage()
        assert 0 <= cpu_usage <= 100
    
    def test_stats_update(self):
        """Test statistics update."""
        initial_peak = self.monitor.peak_memory['process_rss_mb']
        initial_samples = len(self.monitor.cpu_samples)
        
        self.monitor.update_stats()
        
        # Should have updated CPU samples
        assert len(self.monitor.cpu_samples) == initial_samples + 1
        
        # Peak memory should be at least the same
        assert self.monitor.peak_memory['process_rss_mb'] >= initial_peak
    
    def test_optimal_worker_count(self):
        """Test optimal worker count calculation."""
        base_workers = 8
        
        # Test with normal conditions
        optimal = self.monitor.get_optimal_worker_count(base_workers)
        assert 1 <= optimal <= base_workers * 2
        
        # Test with mock high memory usage
        with patch.object(self.monitor, '_get_memory_usage') as mock_memory:
            mock_memory.return_value = {
                'process_rss_mb': 100,
                'system_available_mb': 1000,
                'system_used_percent': 90  # High memory usage
            }
            
            optimal = self.monitor.get_optimal_worker_count(base_workers)
            assert optimal < base_workers  # Should reduce workers
    
    def test_throttling_detection(self):
        """Test processing throttling detection."""
        # Normal conditions should not throttle
        should_throttle = self.monitor.should_throttle_processing()
        assert should_throttle is False
        
        # Test with mock high memory usage
        with patch.object(self.monitor, '_get_memory_usage') as mock_memory:
            mock_memory.return_value = {
                'process_rss_mb': 2000,  # 2GB - high usage
                'system_available_mb': 100,
                'system_used_percent': 95  # Very high system usage
            }
            
            should_throttle = self.monitor.should_throttle_processing()
            assert should_throttle is True
    
    def test_performance_report(self):
        """Test performance report generation."""
        # Add some CPU samples
        self.monitor.cpu_samples = [10.0, 20.0, 15.0]
        
        report = self.monitor.get_performance_report()
        
        assert 'runtime_seconds' in report
        assert 'initial_memory_mb' in report
        assert 'current_memory_mb' in report
        assert 'peak_memory_mb' in report
        assert 'memory_growth_mb' in report
        assert 'avg_cpu_percent' in report
        assert 'max_cpu_percent' in report
        
        assert report['runtime_seconds'] > 0
        assert report['avg_cpu_percent'] == 15.0
        assert report['max_cpu_percent'] == 20.0


class TestParallelProcessing:
    """Test parallel processing optimizations."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.config = WorkflowConfig(
            max_workers=4,
            enable_resource_monitoring=True,
            adaptive_scaling=True,
            quiet=True
        )
    
    def test_adaptive_worker_scaling(self):
        """Test adaptive worker count scaling."""
        browserdig = BrowserDig(self.config)
        
        # Test that resource monitor is initialized
        assert browserdig.resource_monitor is not None
        
        # Test optimal worker calculation
        if browserdig.resource_monitor:
            optimal = browserdig.resource_monitor.get_optimal_worker_count(self.config.max_workers)
            assert 1 <= optimal <= self.config.max_workers * 2
    
    def test_profile_chunking(self):
        """Test profile chunking for batch processing."""
        browserdig = BrowserDig(self.config)
        
        # Create test profiles
        profiles = [
            (Path(f'/test/profile{i}'), 'chrome')
            for i in range(10)
        ]
        
        # Test chunking
        chunks = list(browserdig._chunk_profiles(profiles, 3))
        
        assert len(chunks) == 4  # 10 profiles in chunks of 3
        assert len(chunks[0]) == 3
        assert len(chunks[1]) == 3
        assert len(chunks[2]) == 3
        assert len(chunks[3]) == 1
    
    def test_memory_efficient_processing(self):
        """Test memory-efficient event processing."""
        # Test chunk_list utility function
        items = list(range(1000))
        chunks = list(chunk_list(items, 100))
        
        assert len(chunks) == 10
        assert all(len(chunk) == 100 for chunk in chunks[:-1])
        assert len(chunks[-1]) <= 100
        
        # Verify all items are included
        flattened = [item for chunk in chunks for item in chunk]
        assert flattened == items


class TestPerformanceBenchmarks:
    """Performance benchmark tests."""
    
    @pytest.mark.slow
    def test_large_dataset_processing_benchmark(self):
        """Benchmark processing of large datasets."""
        # This test is marked as slow and may be skipped in CI
        temp_dir = Path(tempfile.mkdtemp())
        
        try:
            # Create large test database
            helper = SQLiteHelper()
            db_path = temp_dir / 'benchmark.db'
            
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()
            
            # Create table with 1M rows
            cursor.execute('''
                CREATE TABLE test_table (
                    id INTEGER PRIMARY KEY,
                    url TEXT,
                    title TEXT,
                    timestamp INTEGER
                )
            ''')
            
            # Insert data in batches
            batch_size = 10000
            total_rows = 1000000
            
            start_time = time.time()
            
            for batch_start in range(0, total_rows, batch_size):
                batch_end = min(batch_start + batch_size, total_rows)
                batch_data = [
                    (i, f'https://test{i}.com', f'Title {i}', 13000000000000 + i)
                    for i in range(batch_start, batch_end)
                ]
                
                cursor.executemany(
                    'INSERT INTO test_table (id, url, title, timestamp) VALUES (?, ?, ?, ?)',
                    batch_data
                )
                conn.commit()
            
            creation_time = time.time() - start_time
            print(f"Created 1M row database in {creation_time:.2f}s")
            
            conn.close()
            
            # Test chunked query performance
            conn = helper.open_database(db_path)
            
            start_time = time.time()
            row_count = 0
            
            for row in helper.chunked_query(conn, "SELECT * FROM test_table ORDER BY timestamp"):
                row_count += 1
            
            query_time = time.time() - start_time
            
            print(f"Processed {row_count} rows in {query_time:.2f}s")
            print(f"Processing rate: {row_count / query_time:.0f} rows/second")
            
            # Performance assertions
            assert row_count == total_rows
            assert query_time < 60  # Should complete within 1 minute
            assert row_count / query_time > 10000  # At least 10k rows/second
            
            conn.close()
            helper.cleanup()
            
        finally:
            # Clean up
            import shutil
            if temp_dir.exists():
                shutil.rmtree(temp_dir)
    
    def test_memory_usage_benchmark(self):
        """Benchmark memory usage during processing."""
        monitor = ResourceMonitor()
        initial_memory = monitor.initial_memory['process_rss_mb']
        
        # Simulate processing large dataset
        large_list = []
        for i in range(100000):
            large_list.append({
                'id': i,
                'url': f'https://example{i}.com',
                'title': f'Title {i}',
                'timestamp': 13000000000000 + i
            })
        
        monitor.update_stats()
        peak_memory = monitor.peak_memory['process_rss_mb']
        memory_growth = peak_memory - initial_memory
        
        print(f"Memory growth: {memory_growth:.1f}MB")
        
        # Memory growth should be reasonable (less than 100MB for this test)
        assert memory_growth < 100
        
        # Clean up
        del large_list
    
    def test_concurrent_processing_benchmark(self):
        """Benchmark concurrent processing performance."""
        def dummy_task(n):
            """Dummy CPU-intensive task."""
            total = 0
            for i in range(n * 1000):
                total += i * i
            return total
        
        # Test sequential processing
        start_time = time.time()
        sequential_results = [dummy_task(i) for i in range(100)]
        sequential_time = time.time() - start_time
        
        # Test parallel processing
        start_time = time.time()
        with ThreadPoolExecutor(max_workers=4) as executor:
            parallel_results = list(executor.map(dummy_task, range(100)))
        parallel_time = time.time() - start_time
        
        print(f"Sequential time: {sequential_time:.2f}s")
        print(f"Parallel time: {parallel_time:.2f}s")
        print(f"Speedup: {sequential_time / parallel_time:.2f}x")
        
        # Results should be identical
        assert sequential_results == parallel_results
        
        # Parallel should be faster (allowing for overhead)
        assert parallel_time < sequential_time * 0.8  # At least 20% improvement


if __name__ == '__main__':
    # Run performance tests
    pytest.main([__file__, '-v', '-s'])