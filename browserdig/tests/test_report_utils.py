"""
Tests for report utilities and URL deduplication strategies.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.report_utils import ReportDeduplicator, URLAnalysis
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.rules import Finding


class TestReportDeduplicator:
    """Test cases for ReportDeduplicator class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.deduplicator = ReportDeduplicator()
        
        # Base timestamp
        base_time = datetime.utcnow()
        
        # Create test events with duplicate URLs
        self.events = [
            # Same URL, different times (chrome)
            UnifiedEvent(
                timestamp_utc=base_time.isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://example.com/page1',
                domain='example.com',
                title='Example Page 1'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=5)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://example.com/page1',
                domain='example.com',
                title='Example Page 1'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=10)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://example.com/page1',
                domain='example.com',
                title='Example Page 1'
            ),
            
            # Same URL, different browser
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=2)).isoformat() + 'Z',
                browser='firefox',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://example.com/page1',
                domain='example.com',
                title='Example Page 1'
            ),
            
            # Different URL
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=3)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://example.com/page2',
                domain='example.com',
                title='Example Page 2'
            ),
            
            # Download event (same domain)
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=7)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='downloads',
                event_type='download',
                url='https://example.com/file.zip',
                domain='example.com',
                file_name='file.zip'
            )
        ]
        
        # Create sample findings
        self.findings = [
            Finding(
                rule_id='suspicious_domain',
                rule_name='Suspicious Domain',
                level='MEDIUM',
                event=self.events[0],  # First visit to page1
                rationale='Domain flagged as suspicious'
            ),
            Finding(
                rule_id='multiple_visits',
                rule_name='Multiple Visits',
                level='LOW',
                event=self.events[1],  # Second visit to page1
                rationale='Multiple visits detected'
            )
        ]
    
    def test_analyze_url_patterns(self):
        """Test URL pattern analysis."""
        analyses = self.deduplicator.analyze_url_patterns(self.events, self.findings)
        
        # Should have 3 unique URLs
        assert len(analyses) == 3
        
        # Find analysis for page1 (most visited)
        page1_analysis = next(a for a in analyses if 'page1' in a.url)
        
        assert page1_analysis.visit_count == 4  # 3 chrome + 1 firefox
        assert len(page1_analysis.browsers) == 2  # chrome and firefox
        assert page1_analysis.findings_count == 2  # 2 findings
        assert 'MEDIUM' in page1_analysis.risk_levels
        assert 'LOW' in page1_analysis.risk_levels
    
    def test_deduplicate_for_summary_report(self):
        """Test deduplication for summary reports."""
        deduplicated = self.deduplicator.deduplicate_for_summary_report(self.events)
        
        # Should have fewer events (one per URL per browser)
        assert len(deduplicated) < len(self.events)
        
        # Should have 2 events for page1 (one per browser)
        page1_events = [e for e in deduplicated if 'page1' in (e.url or '')]
        assert len(page1_events) == 2
        
        # Should have visit count info in process notes
        chrome_page1 = next(e for e in page1_events if e.browser == 'chrome')
        assert 'Total visits:' in (chrome_page1.process_note or '')
    
    def test_deduplicate_for_detailed_report(self):
        """Test deduplication for detailed reports."""
        # Test with max 2 visits per URL
        deduplicated = self.deduplicator.deduplicate_for_detailed_report(self.events, max_per_url=2)
        
        # Should have at most 2 visits per URL
        url_counts = {}
        for event in deduplicated:
            if event.url:
                url_counts[event.url] = url_counts.get(event.url, 0) + 1
        
        for count in url_counts.values():
            assert count <= 2
        
        # Should have summary info for truncated URLs
        page1_events = [e for e in deduplicated if 'page1' in (e.url or '')]
        if len(page1_events) == 2:
            # Should have note about additional visits
            last_event = max(page1_events, key=lambda e: e.timestamp_utc)
            assert 'more visits' in (last_event.process_note or '')
    
    def test_group_events_by_domain(self):
        """Test grouping events by domain."""
        domain_groups = self.deduplicator.group_events_by_domain(self.events)
        
        # Should have example.com domain
        assert 'example.com' in domain_groups
        
        # All events should be in example.com group
        assert len(domain_groups['example.com']) == len(self.events)
        
        # Events should be sorted by timestamp
        example_events = domain_groups['example.com']
        timestamps = [e.timestamp_utc for e in example_events]
        assert timestamps == sorted(timestamps)
    
    def test_identify_suspicious_url_patterns(self):
        """Test identification of suspicious URL patterns."""
        # Create events with high frequency pattern
        high_freq_events = []
        base_time = datetime.utcnow()
        
        # Create 15 visits to same URL
        for i in range(15):
            event = UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=i)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://suspicious.com/page',
                domain='suspicious.com',
                title='Suspicious Page'
            )
            high_freq_events.append(event)
        
        patterns = self.deduplicator.identify_suspicious_url_patterns(high_freq_events)
        
        # Should identify high frequency URL
        assert len(patterns['high_frequency_urls']) > 0
        high_freq = patterns['high_frequency_urls'][0]
        assert high_freq['visit_count'] == 15
        assert 'suspicious.com' in high_freq['url']
    
    def test_generate_url_summary_report(self):
        """Test comprehensive URL summary report generation."""
        report = self.deduplicator.generate_url_summary_report(self.events, self.findings)
        
        # Should have basic statistics
        assert report['total_events'] == len(self.events)
        assert report['unique_urls'] == 3
        
        # Should have URL analyses
        assert len(report['url_analyses']) > 0
        
        # Should have domain summary
        assert 'example.com' in report['domain_summary']
        domain_info = report['domain_summary']['example.com']
        assert domain_info['event_count'] == len(self.events)
        assert domain_info['unique_urls'] == 3
        
        # Should have suspicious patterns analysis
        assert 'suspicious_patterns' in report
    
    def test_empty_events_handling(self):
        """Test handling of empty events list."""
        # Test all methods with empty events
        analyses = self.deduplicator.analyze_url_patterns([])
        assert analyses == []
        
        deduplicated_summary = self.deduplicator.deduplicate_for_summary_report([])
        assert deduplicated_summary == []
        
        deduplicated_detailed = self.deduplicator.deduplicate_for_detailed_report([])
        assert deduplicated_detailed == []
        
        domain_groups = self.deduplicator.group_events_by_domain([])
        assert domain_groups == {}
        
        patterns = self.deduplicator.identify_suspicious_url_patterns([])
        assert patterns == {}
        
        report = self.deduplicator.generate_url_summary_report([])
        assert report['total_events'] == 0
        assert report['unique_urls'] == 0
    
    def test_events_without_urls(self):
        """Test handling of events without URLs."""
        events_no_url = [
            UnifiedEvent(
                timestamp_utc=datetime.utcnow().isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='cookies',
                event_type='cookie',
                cookie_name='session_id',
                cookie_domain='example.com'
            )
        ]
        
        # Should handle events without URLs gracefully
        analyses = self.deduplicator.analyze_url_patterns(events_no_url)
        assert len(analyses) == 0  # No URLs to analyze
        
        deduplicated = self.deduplicator.deduplicate_for_detailed_report(events_no_url)
        assert len(deduplicated) == 1  # Should keep the event
    
    def test_cross_browser_duplicate_detection(self):
        """Test detection of cross-browser duplicates."""
        # Create events with same URL across multiple browsers
        cross_browser_events = []
        base_time = datetime.utcnow()
        
        browsers = ['chrome', 'firefox', 'safari']
        for i, browser in enumerate(browsers):
            for j in range(3):  # 3 visits per browser
                event = UnifiedEvent(
                    timestamp_utc=(base_time + timedelta(minutes=i*10 + j)).isoformat() + 'Z',
                    browser=browser,
                    profile='default',
                    artifact='history',
                    event_type='visit',
                    url='https://example.com/shared',
                    domain='example.com',
                    title='Shared Page'
                )
                cross_browser_events.append(event)
        
        patterns = self.deduplicator.identify_suspicious_url_patterns(cross_browser_events)
        
        # Should detect cross-browser duplicates
        cross_browser = patterns['cross_browser_duplicates']
        if cross_browser:
            assert len(cross_browser[0]['browsers']) == 3
            assert cross_browser[0]['visit_count'] == 9


class TestURLAnalysis:
    """Test cases for URLAnalysis dataclass."""
    
    def test_url_analysis_creation(self):
        """Test URLAnalysis dataclass creation."""
        analysis = URLAnalysis(
            url='https://example.com/test',
            visit_count=5,
            browsers=['chrome', 'firefox'],
            first_visit='2024-01-01T10:00:00Z',
            last_visit='2024-01-01T11:00:00Z',
            event_types=['visit', 'bookmark'],
            artifacts=['history', 'bookmarks'],
            findings_count=2,
            risk_levels=['HIGH', 'MEDIUM']
        )
        
        assert analysis.url == 'https://example.com/test'
        assert analysis.visit_count == 5
        assert len(analysis.browsers) == 2
        assert analysis.findings_count == 2
        assert 'HIGH' in analysis.risk_levels


if __name__ == '__main__':
    pytest.main([__file__])