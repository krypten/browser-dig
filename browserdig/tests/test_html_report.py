"""
Tests for HTML report generation functionality.
"""

import tempfile
from pathlib import Path
from datetime import datetime

import pytest

from browserdig.report.html import HTMLReporter
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.rules import Finding


class TestHTMLReporter:
    """Test cases for HTMLReporter class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.reporter = HTMLReporter()
        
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
            ),
            Finding(
                rule_id='info_finding',
                rule_name='Information Finding',
                level='INFO',
                event=self.sample_events[2],
                rationale='Cookie created for tracking analysis'
            )
        ]
    
    def test_generate_report_structure(self):
        """Test that generated report has correct HTML structure."""
        report_html = self.reporter.generate_report(self.sample_events, self.sample_findings)
        
        # Check basic HTML structure
        assert '<!DOCTYPE html>' in report_html
        assert '<html lang="en">' in report_html
        assert '<head>' in report_html
        assert '<body>' in report_html
        assert '</html>' in report_html
        
        # Check required meta tags
        assert '<meta charset="UTF-8">' in report_html
        assert '<meta name="viewport"' in report_html
        
        # Check title
        assert '<title>BrowserDig Forensics Report</title>' in report_html
        
        # Check main sections are present
        assert 'Executive Summary' in report_html
        assert 'Security Findings' in report_html
        assert 'Recent Timeline' in report_html
        
        # Check CSS is embedded
        assert '<style>' in report_html
        assert 'body {' in report_html
        assert '</style>' in report_html
    
    def test_generate_report_with_empty_data(self):
        """Test report generation with empty events and findings."""
        report_html = self.reporter.generate_report([], [])
        
        # Should still generate valid HTML
        assert '<!DOCTYPE html>' in report_html
        assert 'Executive Summary' in report_html
        
        # Should handle empty data gracefully
        assert 'No events found' in report_html
        assert 'No security findings detected' in report_html
    
    def test_create_summary_section(self):
        """Test executive summary section generation."""
        summary_html = self.reporter.create_summary_section(self.sample_events, self.sample_findings)
        
        # Check section structure
        assert '<div class="section">' in summary_html
        assert '<h2>Executive Summary</h2>' in summary_html
        
        # Check summary cards
        assert 'Total Events' in summary_html
        assert 'Total Findings' in summary_html
        assert 'Critical Findings' in summary_html
        assert 'High Risk Findings' in summary_html
        
        # Check statistics are correct
        assert '3' in summary_html  # Total events
        assert '3' in summary_html  # Total findings
        assert '1' in summary_html  # Critical findings
        assert '1' in summary_html  # High risk findings
        
        # Check browser breakdown
        assert 'Browser Breakdown' in summary_html
        assert 'Chrome' in summary_html
        assert 'Firefox' in summary_html
        
        # Check event type breakdown
        assert 'Event Types' in summary_html
        assert 'Visit' in summary_html
        assert 'Download' in summary_html
        assert 'Cookie' in summary_html
    
    def test_create_summary_section_empty(self):
        """Test summary section with empty data."""
        summary_html = self.reporter.create_summary_section([], [])
        
        # Should handle empty data gracefully
        assert 'Total Events' in summary_html
        assert 'Total Findings' in summary_html
        assert '0' in summary_html
        assert 'No events found' in summary_html
    
    def test_create_timeline_section(self):
        """Test timeline section generation."""
        timeline_html = self.reporter.create_timeline_section(self.sample_events)
        
        # Check section structure
        assert '<div class="section">' in timeline_html
        assert '<h2>Recent Timeline</h2>' in timeline_html
        
        # Check timeline entries
        assert 'timeline-entry' in timeline_html
        assert 'timeline-time' in timeline_html
        assert 'timeline-content' in timeline_html
        
        # Check event data is present
        assert 'Example Site' in timeline_html
        assert 'example.com' in timeline_html
        assert 'file.exe' in timeline_html
        assert 'Chrome' in timeline_html
        assert 'Firefox' in timeline_html
        
        # Check rule hits are displayed
        assert 'suspicious_domain' in timeline_html
        assert 'malicious_download' in timeline_html
        
        # Check timestamps are formatted
        assert '2024-01-01' in timeline_html
    
    def test_create_timeline_section_empty(self):
        """Test timeline section with empty events."""
        timeline_html = self.reporter.create_timeline_section([])
        
        # Should handle empty data gracefully
        assert '<h2>Recent Timeline</h2>' in timeline_html
        assert 'No events to display' in timeline_html
    
    def test_create_findings_section(self):
        """Test findings section generation."""
        findings_html = self.reporter.create_findings_section(self.sample_findings)
        
        # Check section structure
        assert '<div class="section">' in findings_html
        assert '<h2>Security Findings</h2>' in findings_html
        
        # Check findings are present
        assert 'finding-item' in findings_html
        assert 'finding-header' in findings_html
        assert 'finding-title' in findings_html
        assert 'finding-description' in findings_html
        
        # Check finding content
        assert 'Suspicious Domain Access' in findings_html
        assert 'Malicious File Download' in findings_html
        assert 'Information Finding' in findings_html
        
        # Check risk badges
        assert 'risk-badge critical' in findings_html
        assert 'risk-badge high' in findings_html
        assert 'risk-badge info' in findings_html
        
        # Check rationale is included
        assert 'Domain matches known malicious pattern' in findings_html
        assert 'Downloaded file from known malware domain' in findings_html
        
        # Check event details are included
        assert 'example.com' in findings_html
        assert 'file.exe' in findings_html
    
    def test_create_findings_section_empty(self):
        """Test findings section with empty findings."""
        findings_html = self.reporter.create_findings_section([])
        
        # Should handle empty data gracefully
        assert '<h2>Security Findings</h2>' in findings_html
        assert 'No security findings detected' in findings_html
    
    def test_findings_sorting_by_risk_level(self):
        """Test that findings are sorted by risk level."""
        # Create findings with different risk levels
        mixed_findings = [
            Finding('low_rule', 'Low Risk', 'LOW', self.sample_events[0], 'Low risk issue'),
            Finding('critical_rule', 'Critical Risk', 'CRITICAL', self.sample_events[1], 'Critical issue'),
            Finding('medium_rule', 'Medium Risk', 'MEDIUM', self.sample_events[2], 'Medium risk issue'),
            Finding('high_rule', 'High Risk', 'HIGH', self.sample_events[0], 'High risk issue'),
            Finding('info_rule', 'Info', 'INFO', self.sample_events[1], 'Information')
        ]
        
        findings_html = self.reporter.create_findings_section(mixed_findings)
        
        # Check that CRITICAL appears before HIGH, which appears before MEDIUM, etc.
        critical_pos = findings_html.find('Critical Risk')
        high_pos = findings_html.find('High Risk')
        medium_pos = findings_html.find('Medium Risk')
        low_pos = findings_html.find('Low Risk')
        info_pos = findings_html.find('Info')
        
        assert critical_pos < high_pos < medium_pos < low_pos < info_pos
    
    def test_html_escaping(self):
        """Test that HTML special characters are properly escaped."""
        # Create event with HTML special characters
        malicious_event = UnifiedEvent(
            timestamp_utc='2024-01-01T10:00:00Z',
            browser='chrome',
            profile='Default',
            artifact='history',
            event_type='visit',
            url='https://example.com/<script>alert("xss")</script>',
            domain='example.com',
            title='<script>alert("xss")</script>',
            src_path='/path/to/History'
        )
        
        malicious_finding = Finding(
            rule_id='xss_test',
            rule_name='<script>XSS Test</script>',
            level='HIGH',
            event=malicious_event,
            rationale='Testing <script> escaping & "quotes"'
        )
        
        report_html = self.reporter.generate_report([malicious_event], [malicious_finding])
        
        # Check that HTML is escaped
        assert '<script>alert("xss")</script>' not in report_html
        assert '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;' in report_html
        assert '&amp;' in report_html  # & should be escaped
        assert '&quot;' in report_html  # " should be escaped
    
    def test_unicode_support(self):
        """Test that Unicode characters are handled correctly."""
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
        
        unicode_finding = Finding(
            rule_id='unicode_test',
            rule_name='Unicode Test 测试',
            level='INFO',
            event=unicode_event,
            rationale='Testing Unicode support 测试'
        )
        
        report_html = self.reporter.generate_report([unicode_event], [unicode_finding])
        
        # Check that Unicode characters are preserved
        assert '测试' in report_html
        assert 'Test Page' in report_html
        assert 'Unicode Test 测试' in report_html
    
    def test_css_embedded(self):
        """Test that CSS is properly embedded in the report."""
        report_html = self.reporter.generate_report(self.sample_events, self.sample_findings)
        
        # Check that CSS is embedded
        assert '<style>' in report_html
        assert '</style>' in report_html
        
        # Check for key CSS rules
        assert 'body {' in report_html
        assert '.container {' in report_html
        assert '.summary-card {' in report_html
        assert '.timeline-entry {' in report_html
        assert '.finding-item {' in report_html
        
        # Check for responsive design
        assert '@media (max-width: 768px)' in report_html
        assert '@media print' in report_html
    
    def test_no_external_dependencies(self):
        """Test that report has no external dependencies."""
        report_html = self.reporter.generate_report(self.sample_events, self.sample_findings)
        
        # Should not contain external links or resources
        assert 'http://' not in report_html or 'https://example.com' in report_html  # Allow test URLs
        assert 'https://' not in report_html or 'https://example.com' in report_html or 'https://malware.example.com' in report_html
        assert '<link' not in report_html  # No external stylesheets
        assert '<script src=' not in report_html  # No external scripts
    
    def test_format_timestamp(self):
        """Test timestamp formatting."""
        # Test valid RFC3339 timestamp
        formatted = self.reporter._format_timestamp('2024-01-01T10:30:45Z')
        assert formatted == '2024-01-01 10:30:45 UTC'
        
        # Test timestamp with timezone
        formatted = self.reporter._format_timestamp('2024-01-01T10:30:45+00:00')
        assert formatted == '2024-01-01 10:30:45 UTC'
        
        # Test invalid timestamp (should return original)
        invalid_timestamp = 'invalid-timestamp'
        formatted = self.reporter._format_timestamp(invalid_timestamp)
        assert formatted == invalid_timestamp
    
    def test_report_file_output(self):
        """Test writing report to file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
            output_path = Path(f.name)
        
        try:
            # Generate report
            report_html = self.reporter.generate_report(self.sample_events, self.sample_findings)
            
            # Write to file
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(report_html)
            
            # Verify file exists and has content
            assert output_path.exists()
            assert output_path.stat().st_size > 0
            
            # Read back and verify content
            with open(output_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            assert content == report_html
            assert '<!DOCTYPE html>' in content
            
        finally:
            output_path.unlink(missing_ok=True)
    
    def test_large_dataset_handling(self):
        """Test report generation with large number of events."""
        # Create many events
        large_events = []
        for i in range(100):
            event = UnifiedEvent(
                timestamp_utc=f'2024-01-01T{i%24:02d}:00:00Z',
                browser='chrome',
                profile='Default',
                artifact='history',
                event_type='visit',
                url=f'https://example{i}.com',
                domain=f'example{i}.com',
                title=f'Test Page {i}',
                src_path='/path/to/History'
            )
            large_events.append(event)
        
        # Should handle large dataset without errors
        report_html = self.reporter.generate_report(large_events, [])
        
        # Check that report is generated
        assert '<!DOCTYPE html>' in report_html
        assert 'Executive Summary' in report_html
        
        # Timeline should be limited (check for reasonable size)
        assert len(report_html) < 1000000  # Should not be excessively large