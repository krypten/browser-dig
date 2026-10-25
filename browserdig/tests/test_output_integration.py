"""
Integration tests for output generation system.
"""

import tempfile
from pathlib import Path

from browserdig.core.output import OutputManager, TerminalOutput
from browserdig.report.html import HTMLReporter
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.rules import Finding


def test_complete_output_workflow():
    """Test complete output generation workflow with all formats."""
    # Create sample data
    events = [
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
            file_name='file.exe',
            src_path='/path/to/places.sqlite',
            rule_hits=['malicious_download']
        )
    ]
    
    findings = [
        Finding(
            rule_id='suspicious_domain',
            rule_name='Suspicious Domain Access',
            level='HIGH',
            event=events[0],
            rationale='Domain matches known malicious pattern'
        ),
        Finding(
            rule_id='malicious_download',
            rule_name='Malicious File Download',
            level='CRITICAL',
            event=events[1],
            rationale='Downloaded file from known malware domain'
        )
    ]
    
    # Initialize output components
    output_manager = OutputManager()
    html_reporter = HTMLReporter()
    terminal_output = TerminalOutput()
    
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        
        # Test all output formats
        jsonl_path = temp_path / 'events.jsonl'
        csv_path = temp_path / 'events.csv'
        timeline_csv_path = temp_path / 'timeline.csv'
        findings_json_path = temp_path / 'findings.json'
        events_json_path = temp_path / 'events.json'
        html_path = temp_path / 'report.html'
        
        # Generate all outputs
        output_manager.write_jsonl(events, jsonl_path)
        output_manager.write_csv(events, csv_path)
        output_manager.write_timeline_csv(events, timeline_csv_path)
        output_manager.write_findings_json(findings, findings_json_path)
        output_manager.write_events_json(events, events_json_path)
        
        # Generate HTML report
        html_content = html_reporter.generate_report(events, findings)
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        # Verify all files were created
        assert jsonl_path.exists()
        assert csv_path.exists()
        assert timeline_csv_path.exists()
        assert findings_json_path.exists()
        assert events_json_path.exists()
        assert html_path.exists()
        
        # Verify files have content
        assert jsonl_path.stat().st_size > 0
        assert csv_path.stat().st_size > 0
        assert timeline_csv_path.stat().st_size > 0
        assert findings_json_path.stat().st_size > 0
        assert events_json_path.stat().st_size > 0
        assert html_path.stat().st_size > 0
        
        # Test terminal output (doesn't write to file)
        # This should not raise any exceptions
        terminal_output.print_summary(events, findings)
        terminal_output.print_progress('Test progress', 1, 2)
        terminal_output.print_success('All outputs generated successfully')


def test_output_consistency():
    """Test that all output formats contain consistent data."""
    # Create test event
    event = UnifiedEvent(
        timestamp_utc='2024-01-01T10:00:00Z',
        browser='chrome',
        profile='Default',
        artifact='history',
        event_type='visit',
        url='https://example.com',
        domain='example.com',
        title='Test Page',
        src_path='/path/to/History'
    )
    
    finding = Finding(
        rule_id='test_rule',
        rule_name='Test Rule',
        level='HIGH',
        event=event,
        rationale='Test rationale'
    )
    
    output_manager = OutputManager()
    html_reporter = HTMLReporter()
    
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        
        # Generate outputs
        jsonl_path = temp_path / 'events.jsonl'
        html_path = temp_path / 'report.html'
        
        output_manager.write_jsonl([event], jsonl_path)
        html_content = html_reporter.generate_report([event], [finding])
        
        # Read JSONL content
        with open(jsonl_path, 'r', encoding='utf-8') as f:
            jsonl_content = f.read()
        
        # Verify consistent data across formats
        assert 'example.com' in jsonl_content
        assert 'example.com' in html_content
        assert 'Test Page' in jsonl_content
        assert 'Test Page' in html_content
        assert 'chrome' in jsonl_content
        assert 'chrome' in html_content.lower()


if __name__ == '__main__':
    test_complete_output_workflow()
    test_output_consistency()
    print("All integration tests passed!")