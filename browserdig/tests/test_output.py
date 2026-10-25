"""
Tests for output generation functionality.
"""

import json
import csv
import tempfile
from pathlib import Path
from datetime import datetime

import pytest

from browserdig.core.output import OutputManager
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.rules import Finding


class TestOutputManager:
    """Test cases for OutputManager class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.output_manager = OutputManager()
        
        # Create sample events
        self.sample_events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T10:00:00Z',
                browser='chrome',
                profile='Default',
                artifact='history',
                event_type='visit',
                url='https://example.com',
                domain='example.com',
                title='Example Site',
                src_path='/path/to/History',
                rowid=1,
                rule_hits=['suspicious_domain']
            ),
            UnifiedEvent(
                timestamp_utc='2024-01-01T11:00:00Z',
                browser='firefox',
                profile='default-release',
                artifact='downloads',
                event_type='download',
                url='https://malware.example.com/file.exe',
                domain='malware.example.com',
                download_path='/Downloads/file.exe',
                file_name='file.exe',
                file_hash_sha256='abc123',
                src_path='/path/to/places.sqlite',
                rowid=2,
                rule_hits=['malicious_download', 'executable_file']
            ),
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='Default',
                artifact='cookies',
                event_type='cookie',
                cookie_name='session_id',
                cookie_domain='.example.com',
                src_path='/path/to/Cookies',
                rowid=3
            )
        ]
        
        # Create sample findings
        self.sample_findings = [
            Finding(
                rule_id='suspicious_domain',
                rule_name='Suspicious Domain Access',
                level='HIGH',
                event=self.sample_events[0],
                rationale='Domain matches known malicious pattern'
            ),
            Finding(
                rule_id='malicious_download',
                rule_name='Malicious File Download',
                level='CRITICAL',
                event=self.sample_events[1],
                rationale='Downloaded file from known malware domain'
            )
        ]
    
    def test_write_jsonl(self):
        """Test JSONL output generation."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Write JSONL
            self.output_manager.write_jsonl(self.sample_events, output_path)
            
            # Verify file exists and has correct content
            assert output_path.exists()
            
            # Read and verify content
            with open(output_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            assert len(lines) == 3
            
            # Parse each line as JSON
            for i, line in enumerate(lines):
                event_data = json.loads(line.strip())
                original_event = self.sample_events[i]
                
                assert event_data['timestamp_utc'] == original_event.timestamp_utc
                assert event_data['browser'] == original_event.browser
                assert event_data['event_type'] == original_event.event_type
                assert event_data['rule_hits'] == original_event.rule_hits
                
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_write_csv(self):
        """Test CSV output generation."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Write CSV
            self.output_manager.write_csv(self.sample_events, output_path)
            
            # Verify file exists
            assert output_path.exists()
            
            # Read and verify content
            with open(output_path, 'r', encoding='utf-8', newline='') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            
            assert len(rows) == 3
            
            # Check headers
            expected_fields = OutputManager.CSV_FIELDS
            assert reader.fieldnames == expected_fields
            
            # Check first row content
            first_row = rows[0]
            assert first_row['timestamp_utc'] == '2024-01-01T10:00:00Z'
            assert first_row['browser'] == 'chrome'
            assert first_row['event_type'] == 'visit'
            assert first_row['url'] == 'https://example.com'
            assert first_row['domain'] == 'example.com'
            assert first_row['rule_hits'] == 'suspicious_domain'
            
            # Check second row (download event)
            second_row = rows[1]
            assert second_row['file_name'] == 'file.exe'
            assert second_row['rule_hits'] == 'malicious_download,executable_file'
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_write_csv_custom_fields(self):
        """Test CSV output with custom field selection."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            custom_fields = ['timestamp_utc', 'browser', 'event_type', 'url']
            
            # Write CSV with custom fields
            self.output_manager.write_csv(self.sample_events, output_path, fields=custom_fields)
            
            # Read and verify content
            with open(output_path, 'r', encoding='utf-8', newline='') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            
            # Check headers match custom fields
            assert reader.fieldnames == custom_fields
            
            # Check that only specified fields are present
            first_row = rows[0]
            assert len(first_row) == len(custom_fields)
            assert 'timestamp_utc' in first_row
            assert 'browser' in first_row
            assert 'title' not in first_row  # Should not be present
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_write_timeline_csv(self):
        """Test consolidated timeline CSV output."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Write timeline CSV
            self.output_manager.write_timeline_csv(self.sample_events, output_path)
            
            # Read and verify content
            with open(output_path, 'r', encoding='utf-8', newline='') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            
            # Check headers match timeline fields
            expected_fields = OutputManager.TIMELINE_CSV_FIELDS
            assert reader.fieldnames == expected_fields
            
            # Verify essential timeline fields are present
            first_row = rows[0]
            assert 'timestamp_utc' in first_row
            assert 'browser' in first_row
            assert 'event_type' in first_row
            assert 'url' in first_row
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_write_findings_json(self):
        """Test findings JSON output generation."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Write findings JSON
            self.output_manager.write_findings_json(self.sample_findings, output_path)
            
            # Verify file exists
            assert output_path.exists()
            
            # Read and verify content
            with open(output_path, 'r', encoding='utf-8') as f:
                report = json.load(f)
            
            # Check report structure
            assert 'metadata' in report
            assert 'findings' in report
            
            # Check metadata
            metadata = report['metadata']
            assert metadata['total_findings'] == 2
            assert 'risk_levels' in metadata
            assert 'generated_at' in metadata
            
            # Check risk level counts
            risk_levels = metadata['risk_levels']
            assert risk_levels['HIGH'] == 1
            assert risk_levels['CRITICAL'] == 1
            
            # Check findings content
            findings = report['findings']
            assert len(findings) == 2
            
            first_finding = findings[0]
            assert first_finding['rule_id'] == 'suspicious_domain'
            assert first_finding['rule_name'] == 'Suspicious Domain Access'
            assert first_finding['level'] == 'HIGH'
            assert first_finding['rationale'] == 'Domain matches known malicious pattern'
            assert 'event' in first_finding
            
            # Check embedded event data
            event_data = first_finding['event']
            assert event_data['timestamp_utc'] == '2024-01-01T10:00:00Z'
            assert event_data['browser'] == 'chrome'
            assert event_data['url'] == 'https://example.com'
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_write_events_json(self):
        """Test events JSON output generation."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Write events JSON
            self.output_manager.write_events_json(self.sample_events, output_path)
            
            # Read and verify content
            with open(output_path, 'r', encoding='utf-8') as f:
                report = json.load(f)
            
            # Check report structure
            assert 'metadata' in report
            assert 'events' in report
            
            # Check metadata
            metadata = report['metadata']
            assert metadata['total_events'] == 3
            assert 'event_types' in metadata
            assert 'browsers' in metadata
            assert 'generated_at' in metadata
            
            # Check event type counts
            event_types = metadata['event_types']
            assert event_types['visit'] == 1
            assert event_types['download'] == 1
            assert event_types['cookie'] == 1
            
            # Check browser counts
            browsers = metadata['browsers']
            assert browsers['chrome'] == 2
            assert browsers['firefox'] == 1
            
            # Check events content
            events = report['events']
            assert len(events) == 3
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_utf8_encoding(self):
        """Test that all outputs use UTF-8 encoding correctly."""
        # Create event with Unicode characters
        unicode_event = UnifiedEvent(
            timestamp_utc='2024-01-01T10:00:00Z',
            browser='chrome',
            profile='Default',
            artifact='history',
            event_type='visit',
            url='https://测试.example.com',
            domain='测试.example.com',
            title='测试页面 - Test Page',
            src_path='/path/to/History'
        )
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as f:
            jsonl_path = Path(f.name)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            csv_path = Path(f.name)
        
        try:
            # Test JSONL with Unicode
            self.output_manager.write_jsonl([unicode_event], jsonl_path)
            
            with open(jsonl_path, 'r', encoding='utf-8') as f:
                content = f.read()
                assert '测试' in content
                assert 'Test Page' in content
            
            # Test CSV with Unicode
            self.output_manager.write_csv([unicode_event], csv_path)
            
            with open(csv_path, 'r', encoding='utf-8') as f:
                content = f.read()
                assert '测试' in content
                assert 'Test Page' in content
                
        finally:
            jsonl_path.unlink(missing_ok=True)
            csv_path.unlink(missing_ok=True)
    
    def test_empty_events_list(self):
        """Test handling of empty events list."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Write empty list
            self.output_manager.write_jsonl([], output_path)
            
            # Verify file exists but is empty
            assert output_path.exists()
            assert output_path.stat().st_size == 0
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_file_write_error_handling(self):
        """Test error handling for file write operations."""
        # Try to write to invalid path
        invalid_path = Path('/invalid/path/that/does/not/exist/output.jsonl')
        
        with pytest.raises(IOError, match="Failed to write JSONL output"):
            self.output_manager.write_jsonl(self.sample_events, invalid_path)
        
        with pytest.raises(IOError, match="Failed to write CSV output"):
            self.output_manager.write_csv(self.sample_events, invalid_path)
        
        with pytest.raises(IOError, match="Failed to write findings JSON"):
            self.output_manager.write_findings_json(self.sample_findings, invalid_path)
    
    def test_helper_methods(self):
        """Test internal helper methods."""
        # Test risk level counts
        risk_counts = self.output_manager._get_risk_level_counts(self.sample_findings)
        assert risk_counts['HIGH'] == 1
        assert risk_counts['CRITICAL'] == 1
        
        # Test event type counts
        event_counts = self.output_manager._get_event_type_counts(self.sample_events)
        assert event_counts['visit'] == 1
        assert event_counts['download'] == 1
        assert event_counts['cookie'] == 1
        
        # Test browser counts
        browser_counts = self.output_manager._get_browser_counts(self.sample_events)
        assert browser_counts['chrome'] == 2
        assert browser_counts['firefox'] == 1
        
        # Test timestamp generation
        timestamp = self.output_manager._get_current_timestamp()
        assert timestamp.endswith('Z')
        assert 'T' in timestamp
        
        # Verify it's a valid ISO format
        datetime.fromisoformat(timestamp.replace('Z', '+00:00'))