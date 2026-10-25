#!/usr/bin/env python3
"""
Performance optimization demonstration for BrowserDig

This script demonstrates the performance optimization features including:
- Resource monitoring and adaptive scaling
- Chunked SQLite queries for large datasets
- Memory-efficient processing
"""

import tempfile
import sqlite3
import time
from pathlib import Path
from ..core.utils import ResourceMonitor, SQLiteHelper
from ..main import BrowserDig, WorkflowConfig


def demonstrate_resource_monitoring():
    """Demonstrate resource monitoring capabilities."""
    print("=== Resource Monitoring Demo ===")
    
    monitor = ResourceMonitor()
    print(f"Initial memory usage: {monitor.initial_memory['process_rss_mb']:.1f}MB")
    print(f"System memory available: {monitor.initial_memory['system_available_mb']:.1f}MB")
    print(f"System memory usage: {monitor.initial_memory['system_used_percent']:.1f}%")
    
    # Simulate memory-intensive work
    print("\nSimulating memory-intensive processing...")
    large_data = []
    for i in range(50000):
        large_data.append({
            'id': i,
            'url': f'https://example{i}.com',
            'title': f'Page {i}',
            'timestamp': 13000000000000 + i
        })
        
        if i % 10000 == 0:
            monitor.update_stats()
            current_memory = monitor._get_memory_usage()
            print(f"  Processed {i} items, memory: {current_memory['process_rss_mb']:.1f}MB")
    
    # Final report
    final_report = monitor.get_performance_report()
    print(f"\nFinal memory usage: {final_report['current_memory_mb']:.1f}MB")
    print(f"Peak memory usage: {final_report['peak_memory_mb']:.1f}MB")
    print(f"Memory growth: {final_report['memory_growth_mb']:.1f}MB")
    print(f"Processing time: {final_report['runtime_seconds']:.2f}s")
    
    # Test adaptive worker scaling
    print(f"\nAdaptive worker scaling recommendations:")
    for base_workers in [2, 4, 8, 16]:
        optimal = monitor.get_optimal_worker_count(base_workers)
        print(f"  Base workers: {base_workers} → Optimal: {optimal}")


def demonstrate_sqlite_performance():
    """Demonstrate SQLite performance optimizations."""
    print("\n=== SQLite Performance Demo ===")
    
    # Create a large test database
    temp_db = Path(tempfile.mktemp(suffix='.db'))
    print(f"Creating test database: {temp_db}")
    
    conn = sqlite3.connect(str(temp_db))
    cursor = conn.cursor()
    
    # Create test table
    cursor.execute('''
        CREATE TABLE large_table (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            timestamp INTEGER
        )
    ''')
    
    # Insert large dataset
    print("Inserting 100,000 test records...")
    start_time = time.time()
    
    batch_size = 1000
    for batch_start in range(0, 100000, batch_size):
        batch_data = [
            (i, f'https://site{i}.com', f'Page {i}', i % 100, 13000000000000 + i)
            for i in range(batch_start, min(batch_start + batch_size, 100000))
        ]
        cursor.executemany(
            'INSERT INTO large_table VALUES (?, ?, ?, ?, ?)',
            batch_data
        )
        conn.commit()
    
    creation_time = time.time() - start_time
    print(f"Database created in {creation_time:.2f}s")
    conn.close()
    
    # Test SQLiteHelper performance
    print("\nTesting chunked query performance...")
    helper = SQLiteHelper()
    conn = helper.open_database(temp_db)
    
    # Test different chunk sizes
    for chunk_size in [1000, 5000, 10000]:
        print(f"\nTesting chunk size: {chunk_size}")
        helper.reset_performance_stats()
        
        start_time = time.time()
        row_count = 0
        
        for row in helper.chunked_query(
            conn, 
            'SELECT * FROM large_table ORDER BY timestamp DESC',
            chunk_size=chunk_size
        ):
            row_count += 1
        
        query_time = time.time() - start_time
        stats = helper.get_performance_stats()
        
        print(f"  Processed {row_count} rows in {query_time:.2f}s")
        print(f"  Processing rate: {row_count / query_time:.0f} rows/sec")
        print(f"  Average query time: {stats['avg_query_time']:.3f}s")
        print(f"  Chunked queries: {stats['chunked_queries']}")
    
    conn.close()
    helper.cleanup()
    temp_db.unlink()


def demonstrate_adaptive_configuration():
    """Demonstrate adaptive configuration based on system resources."""
    print("\n=== Adaptive Configuration Demo ===")
    
    # Test different configuration scenarios
    scenarios = [
        ("Low resource", {"max_workers": 2, "memory_limit_mb": 128}),
        ("Medium resource", {"max_workers": 4, "memory_limit_mb": 256}),
        ("High resource", {"max_workers": 8, "memory_limit_mb": 512}),
        ("Auto-scaling", {"max_workers": 8, "adaptive_scaling": True}),
    ]
    
    for scenario_name, config_params in scenarios:
        print(f"\n{scenario_name} configuration:")
        
        config = WorkflowConfig(
            enable_resource_monitoring=True,
            quiet=True,
            **config_params
        )
        
        browserdig = BrowserDig(config)
        
        print(f"  Max workers: {config.max_workers}")
        print(f"  Memory limit: {config.memory_limit_mb}MB")
        print(f"  Adaptive scaling: {config.adaptive_scaling}")
        print(f"  Resource monitoring: {config.enable_resource_monitoring}")
        
        if browserdig.resource_monitor:
            optimal_workers = browserdig.resource_monitor.get_optimal_worker_count(
                config.max_workers
            )
            print(f"  Recommended workers: {optimal_workers}")
            
            should_throttle = browserdig.resource_monitor.should_throttle_processing()
            print(f"  Should throttle: {should_throttle}")


def main():
    """Run performance demonstrations."""
    print("BrowserDig Performance Optimization Demo")
    print("=" * 50)
    
    try:
        demonstrate_resource_monitoring()
        demonstrate_sqlite_performance()
        demonstrate_adaptive_configuration()
        
        print("\n" + "=" * 50)
        print("Performance demonstration completed successfully!")
        print("\nKey features demonstrated:")
        print("✓ Real-time resource monitoring")
        print("✓ Adaptive worker scaling")
        print("✓ Optimized chunked SQLite queries")
        print("✓ Memory-efficient processing")
        print("✓ Performance statistics tracking")
        
    except Exception as e:
        print(f"\nDemo failed: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == '__main__':
    exit(main())