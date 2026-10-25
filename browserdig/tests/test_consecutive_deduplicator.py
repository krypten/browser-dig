"""
Tests for consecutive deduplication functionality across all browsers.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.consecutive_deduplicator import ConsecutiveDeduplicator
from browserdig.core.timeline import UnifiedEvent


class TestConsecutiveDeduplicator:
    """Test cases for ConsecutiveDeduplicator class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.deduplicator = ConsecutiveDeduplicator()
        
        # Create test events that mimic browser duplicate behavior
        base_time = datetime.utcnow()
        
        # Same URL visited multiple times within seconds (common duplicate pattern)
        self.duplicate_events = [
            UnifiedEvent(
                timestamp_utc=base_time.isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://github.com/Cacti/cacti/security/advisories/GHSA-7cmj-g5qc-pj88',
                domain='github.com',
                title='RCE vulnerability when importing packages · Advisory · Cacti/cacti · GitHub',
                src_path='/Users/test/Library/Safari/History.db',
                rowid=100
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=1)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://github.com/Cacti/cacti/security/advisories/GHSA-7cmj-g5qc-pj88',
                domain='github.com',
                title='RCE vulnerability when importing packages · Advisory · Cacti/cacti · GitHub',
                src_path='/Users/test/Library/Safari/History.db',
                rowid=100
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=2)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://github.com/Cacti/cacti/security/advisories/GHSA-7cmj-g5qc-pj88',
                domain='github.com',
                title='RCE vulnerability when importing packages · Advisory · Cacti/cacti · GitHub',
                src_path='/Users/test/Library/Safari/History.db',
                rowid=100
            )
        ]
        
        # Different URL (should not be deduplicated)
        self.different_url_event = UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=5)).isoformat() + 'Z',
            browser='safari',
            profile='Safari',
            artifact='history',
            event_type='visit',
            url='https://example.com/different-page',
            domain='example.com',
            title='Different Page',
            src_path='/Users/test/Library/Safari/History.db',
            rowid=101
        )
        
        # Non-Safari event (should not be affected)
        self.chrome_event = UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=3)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://github.com/Cacti/cacti/security/advisories/GHSA-7cmj-g5qc-pj88',
            domain='github.com',
            title='RCE vulnerability when importing packages · Advisory · Cacti/cacti · GitHub'
        )
    
    def test_deduplicate_consecutive_visits_basic(self):
        """Test basic consecutive visit deduplication."""
        events = self.duplicate_events + [self.different_url_event, self.chrome_event]
        
        deduplicated = self.deduplicator.deduplicate_consecutive_visits(events)
        
        # Should have fewer events (duplicates merged)
        assert len(deduplicated) < len(events)
        
        # Should have one Safari event and one Chrome event for the duplicated URL
        github_events = [e for e in deduplicated if 'github.com' in (e.domain or '')]
        safari_github_events = [e for e in github_events if e.browser == 'safari']
        chrome_github_events = [e for e in github_events if e.browser == 'chrome']
        assert len(safari_github_events) == 1
        assert len(chrome_github_events) == 1
        
        # Different URL should be preserved
        example_events = [e for e in deduplicated if 'example.com' in (e.domain or '')]
        assert len(example_events) == 1
    
    def test_deduplicate_consecutive_visits_metadata_merge(self):
        """Test that metadata is properly merged during deduplication."""
        # Create events with different metadata
        events = self.duplicate_events.copy()
        
        # Add rule hits to different events
        events[0].rule_hits = ['rule1']
        events[1].rule_hits = ['rule2']
        events[2].process_note = 'Additional info'
        
        deduplicated = self.deduplicator.deduplicate_consecutive_visits(events)
        
        # Should have one Safari event
        safari_events = [e for e in deduplicated if e.browser == 'safari']
        assert len(safari_events) == 1
        
        merged_event = safari_events[0]
        
        # Should have merged rule hits
        assert 'rule1' in merged_event.rule_hits
        assert 'rule2' in merged_event.rule_hits
        
        # Should have process note about duplicates
        assert 'Merged' in (merged_event.process_note or '')
        assert 'consecutive' in (merged_event.process_note or '')
    
    def test_deduplicate_safari_visits_time_window(self):
        """Test time window behavior for deduplication."""
        base_time = datetime.utcnow()
        
        # Create events with different time gaps
        events = [
            UnifiedEvent(
                timestamp_utc=base_time.isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Test Page'
            ),
            # 2 seconds later (within default 5s window)
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=2)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Test Page'
            ),
            # 10 seconds later (outside 5s window)
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=10)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Test Page'
            )
        ]
        
        # Test with default 5s window
        deduplicated = self.deduplicator.deduplicate_safari_visits(events, time_window_seconds=5)
        
        # Should have 2 events (first two merged, third separate)
        assert len(deduplicated) == 2
        
        # Test with 15s window
        deduplicated_long = self.deduplicator.deduplicate_safari_visits(events, time_window_seconds=15)
        
        # Should have 1 event (all merged)
        assert len(deduplicated_long) == 1
    
    def test_analyze_safari_duplicates(self):
        """Test Safari duplicate analysis."""
        events = self.duplicate_events + [self.different_url_event, self.chrome_event]
        
        analysis = self.deduplicator.analyze_safari_duplicates(events)
        
        # Should identify duplicates
        assert analysis['total_safari_visits'] == 4  # 3 duplicates + 1 different
        assert analysis['duplicate_statistics']['urls_with_duplicates'] == 1
        assert analysis['duplicate_statistics']['total_duplicates'] == 2  # 3 visits - 1 = 2 duplicates
        
        # Should have duplicate URL info
        assert len(analysis['duplicate_urls']) == 1
        duplicate_info = analysis['duplicate_urls'][0]
        assert duplicate_info['visit_count'] == 3
        assert 'github.com' in duplicate_info['url']
        
        # Should have recommendations
        assert len(analysis['recommendations']) > 0
    
    def test_generate_safari_dedup_report(self):
        """Test Safari deduplication report generation."""
        events = self.duplicate_events + [self.different_url_event]
        
        report = self.deduplicator.generate_safari_dedup_report(events)
        
        # Should be a string report
        assert isinstance(report, str)
        assert len(report) > 0
        
        # Should contain key information
        assert 'Safari Duplicate Analysis Report' in report
        assert 'Total Safari visits:' in report
        assert 'Unique URLs:' in report
        assert 'Recommendations:' in report
    
    def test_empty_events_handling(self):
        """Test handling of empty events list."""
        deduplicated = self.deduplicator.deduplicate_safari_visits([])
        assert deduplicated == []
        
        analysis = self.deduplicator.analyze_safari_duplicates([])
        assert analysis['total_safari_visits'] == 0
        
        report = self.deduplicator.generate_safari_dedup_report([])
        assert 'Total Safari visits: 0' in report
    
    def test_non_safari_events_preserved(self):
        """Test that non-Safari events are preserved unchanged."""
        events = [self.chrome_event, self.different_url_event]
        
        deduplicated = self.deduplicator.deduplicate_safari_visits(events)
        
        # Should have same number of events
        assert len(deduplicated) == len(events)
        
        # Events should be identical
        for original, dedup in zip(sorted(events, key=lambda e: e.timestamp_utc), 
                                  sorted(deduplicated, key=lambda e: e.timestamp_utc)):
            assert original.url == dedup.url
            assert original.browser == dedup.browser
            assert original.timestamp_utc == dedup.timestamp_utc
    
    def test_select_representative_event(self):
        """Test selection of representative event from duplicates."""
        # Create events with different completeness
        base_time = datetime.utcnow()
        
        events = [
            # Event with minimal info
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=2)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                rowid=102
            ),
            # Event with complete info (should be selected)
            UnifiedEvent(
                timestamp_utc=base_time.isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Complete Test Page',
                rowid=101
            ),
            # Event with partial info
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=1)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Partial',
                rowid=103
            )
        ]
        
        representative = self.deduplicator._select_representative_event(events)
        
        # Should select the event with complete title and earlier timestamp
        assert representative.title == 'Complete Test Page'
        assert representative.rowid == 101
    
    def test_time_diff_calculation(self):
        """Test time difference calculation."""
        time1 = '2024-01-01T10:00:00Z'
        time2 = '2024-01-01T10:00:05Z'
        
        diff = self.deduplicator._calculate_time_diff_seconds(time1, time2)
        assert diff == 5.0
        
        # Test with microseconds
        time3 = '2024-01-01T10:00:00.500Z'
        time4 = '2024-01-01T10:00:01.000Z'
        
        diff2 = self.deduplicator._calculate_time_diff_seconds(time3, time4)
        assert diff2 == 0.5


if __name__ == '__main__':
    pytest.main([__file__])