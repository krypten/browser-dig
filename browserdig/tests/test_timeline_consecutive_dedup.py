"""
Tests for consecutive deduplication integration in TimelineEngine.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.timeline import TimelineEngine, UnifiedEvent


class TestTimelineConsecutiveDedup:
    """Test consecutive deduplication integration in TimelineEngine."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.timeline = TimelineEngine()
        
        # Create consecutive duplicate events
        base_time = datetime.utcnow()
        
        self.consecutive_events = [
            UnifiedEvent(
                timestamp_utc=base_time.isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://github.com/example/repo',
                domain='github.com',
                title='Example Repository',
                src_path='/Users/test/Library/Safari/History.db',
                rowid=100
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=2)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://github.com/example/repo',
                domain='github.com',
                title='Example Repository',
                src_path='/Users/test/Library/Safari/History.db',
                rowid=101
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=4)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://github.com/example/repo',
                domain='github.com',
                title='Example Repository',
                src_path='/Users/test/Library/Safari/History.db',
                rowid=102
            )
        ]
        
        # Non-duplicate event
        self.different_event = UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=5)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/different',
            domain='example.com',
            title='Different Page'
        )
    
    def test_merge_timelines_with_consecutive_dedup_enabled(self):
        """Test that merge_timelines applies consecutive deduplication by default."""
        events = self.consecutive_events + [self.different_event]
        
        # Merge with consecutive deduplication enabled (default)
        merged_events = self.timeline.merge_timelines(events, enable_consecutive_dedup=True)
        
        # Should have fewer events due to consecutive deduplication
        assert len(merged_events) < len(events)
        
        # Should have one Safari event and one Chrome event
        safari_events = [e for e in merged_events if e.browser == 'safari']
        chrome_events = [e for e in merged_events if e.browser == 'chrome']
        
        assert len(safari_events) == 1
        assert len(chrome_events) == 1
        
        # Safari event should have merge metadata
        safari_event = safari_events[0]
        assert safari_event.process_note is not None
        assert 'Merged' in safari_event.process_note
        assert 'consecutive' in safari_event.process_note
    
    def test_merge_timelines_with_consecutive_dedup_disabled(self):
        """Test that merge_timelines can skip consecutive deduplication."""
        events = self.consecutive_events + [self.different_event]
        
        # Merge with consecutive deduplication disabled
        merged_events = self.timeline.merge_timelines(events, enable_consecutive_dedup=False)
        
        # Should have same number of events (only exact duplicates removed)
        # Since these events have different timestamps and rowids, they won't be exact duplicates
        assert len(merged_events) == len(events)
    
    def test_deduplicate_consecutive_visits_method(self):
        """Test the dedicated consecutive deduplication method."""
        # Add events to timeline
        self.timeline.add_events(self.consecutive_events + [self.different_event])
        
        # Apply consecutive deduplication
        deduplicated = self.timeline.deduplicate_consecutive_visits(time_window_seconds=10)
        
        # Should have fewer events
        assert len(deduplicated) < len(self.consecutive_events) + 1
        
        # Timeline's internal events should be updated
        assert len(self.timeline.events) == len(deduplicated)
        
        # Should have one Safari event and one Chrome event
        safari_events = [e for e in deduplicated if e.browser == 'safari']
        chrome_events = [e for e in deduplicated if e.browser == 'chrome']
        
        assert len(safari_events) == 1
        assert len(chrome_events) == 1
    
    def test_deduplicate_consecutive_visits_with_browser_filter(self):
        """Test consecutive deduplication with browser filter."""
        # Add events to timeline
        self.timeline.add_events(self.consecutive_events + [self.different_event])
        
        # Apply consecutive deduplication only to Safari
        deduplicated = self.timeline.deduplicate_consecutive_visits(
            time_window_seconds=10, 
            browser_filter='safari'
        )
        
        # Should still have all Chrome events but fewer Safari events
        safari_events = [e for e in deduplicated if e.browser == 'safari']
        chrome_events = [e for e in deduplicated if e.browser == 'chrome']
        
        assert len(safari_events) == 1  # Deduplicated
        assert len(chrome_events) == 1  # Unchanged
    
    def test_consecutive_dedup_preserves_metadata(self):
        """Test that consecutive deduplication preserves and merges metadata."""
        # Add rule hits to different events
        events = self.consecutive_events.copy()
        events[0].rule_hits = ['rule1']
        events[1].rule_hits = ['rule2']
        events[2].process_note = 'Original note'
        
        # Apply consecutive deduplication
        self.timeline.add_events(events)
        deduplicated = self.timeline.deduplicate_consecutive_visits()
        
        # Should have one Safari event with merged metadata
        safari_events = [e for e in deduplicated if e.browser == 'safari']
        assert len(safari_events) == 1
        
        merged_event = safari_events[0]
        
        # Should have merged rule hits
        assert 'rule1' in merged_event.rule_hits
        assert 'rule2' in merged_event.rule_hits
        
        # Should have process note about merging and original note
        assert merged_event.process_note is not None
        assert 'Original note' in merged_event.process_note
        assert 'Merged' in merged_event.process_note
    
    def test_consecutive_dedup_time_window(self):
        """Test that time window parameter works correctly."""
        # Create events with different time gaps
        base_time = datetime.utcnow()
        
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
            # 3 seconds later (within 5s window)
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=3)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Test Page'
            ),
            # 8 seconds later (outside 5s window)
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=8)).isoformat() + 'Z',
                browser='safari',
                profile='Safari',
                artifact='history',
                event_type='visit',
                url='https://test.com/page',
                domain='test.com',
                title='Test Page'
            )
        ]
        
        self.timeline.add_events(events)
        
        # Test with 5s window - should have 2 events (first two merged, third separate)
        deduplicated_5s = self.timeline.deduplicate_consecutive_visits(time_window_seconds=5)
        assert len(deduplicated_5s) == 2
        
        # Reset timeline
        self.timeline.clear()
        self.timeline.add_events(events)
        
        # Test with 10s window - should have 1 event (all merged)
        deduplicated_10s = self.timeline.deduplicate_consecutive_visits(time_window_seconds=10)
        assert len(deduplicated_10s) == 1
    
    def test_non_visit_events_unaffected(self):
        """Test that non-visit events are not affected by consecutive deduplication."""
        base_time = datetime.utcnow()
        
        # Create non-visit events
        download_events = [
            UnifiedEvent(
                timestamp_utc=base_time.isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='downloads',
                event_type='download',
                url='https://example.com/file.zip',
                file_name='file.zip'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(seconds=1)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='downloads',
                event_type='download',
                url='https://example.com/file.zip',
                file_name='file.zip'
            )
        ]
        
        # Add visit events and download events
        all_events = self.consecutive_events + download_events
        self.timeline.add_events(all_events)
        
        # Apply consecutive deduplication
        deduplicated = self.timeline.deduplicate_consecutive_visits()
        
        # Visit events should be deduplicated, download events should remain
        visit_events = [e for e in deduplicated if e.event_type == 'visit']
        download_events_result = [e for e in deduplicated if e.event_type == 'download']
        
        assert len(visit_events) == 1  # Safari visits merged
        assert len(download_events_result) == 2  # Downloads unchanged


if __name__ == '__main__':
    pytest.main([__file__])