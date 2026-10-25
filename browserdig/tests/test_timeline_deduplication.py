"""
Tests for timeline deduplication edge cases and duplicate URL handling.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.timeline import TimelineEngine, UnifiedEvent


class TestTimelineDeduplication:
    """Test cases for timeline deduplication scenarios."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.timeline = TimelineEngine()
        
        # Base timestamp
        self.base_time = datetime.utcnow()
        
        # Create test events
        self.event1 = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/page1',
            domain='example.com',
            title='Example Page 1'
        )
        
        # Exact duplicate of event1
        self.event1_duplicate = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/page1',
            domain='example.com',
            title='Example Page 1'
        )
        
        # Same URL, different timestamp (should NOT be deduplicated)
        self.event1_different_time = UnifiedEvent(
            timestamp_utc=(self.base_time + timedelta(minutes=5)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/page1',
            domain='example.com',
            title='Example Page 1'
        )
        
        # Same URL, different browser (should NOT be deduplicated)
        self.event1_different_browser = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='firefox',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/page1',
            domain='example.com',
            title='Example Page 1'
        )
        
        # Same URL, different artifact (should NOT be deduplicated)
        self.event1_different_artifact = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='bookmarks',
            event_type='bookmark',
            url='https://example.com/page1',
            domain='example.com',
            title='Example Page 1'
        )
        
        # Same timestamp and browser, but different URL (should NOT be deduplicated)
        self.event2 = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/page2',
            domain='example.com',
            title='Example Page 2'
        )
    
    def test_exact_duplicate_removal(self):
        """Test that exact duplicates are properly removed."""
        events = [self.event1, self.event1_duplicate]
        
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have only one event
        assert len(deduplicated) == 1
        assert deduplicated[0].url == 'https://example.com/page1'
    
    def test_same_url_different_time_preserved(self):
        """Test that same URL at different times is preserved."""
        events = [self.event1, self.event1_different_time]
        
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have both events (different timestamps)
        assert len(deduplicated) == 2
        
        # Both should have same URL but different timestamps
        urls = [event.url for event in deduplicated]
        timestamps = [event.timestamp_utc for event in deduplicated]
        
        assert urls.count('https://example.com/page1') == 2
        assert len(set(timestamps)) == 2  # Different timestamps
    
    def test_same_url_different_browser_preserved(self):
        """Test that same URL from different browsers is preserved."""
        events = [self.event1, self.event1_different_browser]
        
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have both events (different browsers)
        assert len(deduplicated) == 2
        
        # Both should have same URL but different browsers
        urls = [event.url for event in deduplicated]
        browsers = [event.browser for event in deduplicated]
        
        assert urls.count('https://example.com/page1') == 2
        assert 'chrome' in browsers
        assert 'firefox' in browsers
    
    def test_same_url_different_artifact_preserved(self):
        """Test that same URL from different artifacts is preserved."""
        events = [self.event1, self.event1_different_artifact]
        
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have both events (different artifacts/event types)
        assert len(deduplicated) == 2
        
        # Should have visit and bookmark events
        event_types = [event.event_type for event in deduplicated]
        assert 'visit' in event_types
        assert 'bookmark' in event_types
    
    def test_different_urls_same_time_preserved(self):
        """Test that different URLs at same time are preserved."""
        events = [self.event1, self.event2]
        
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have both events (different URLs)
        assert len(deduplicated) == 2
        
        urls = [event.url for event in deduplicated]
        assert 'https://example.com/page1' in urls
        assert 'https://example.com/page2' in urls
    
    def test_complex_deduplication_scenario(self):
        """Test complex scenario with multiple types of duplicates."""
        events = [
            self.event1,                    # Original
            self.event1_duplicate,          # Exact duplicate - should be removed
            self.event1_different_time,     # Same URL, different time - should be kept
            self.event1_different_browser,  # Same URL, different browser - should be kept
            self.event2,                    # Different URL - should be kept
        ]
        
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have 4 events (1 duplicate removed)
        assert len(deduplicated) == 4
        
        # Check that we have the right mix
        urls = [event.url for event in deduplicated]
        browsers = [event.browser for event in deduplicated]
        timestamps = [event.timestamp_utc for event in deduplicated]
        
        # Should have 3 instances of page1 and 1 of page2
        assert urls.count('https://example.com/page1') == 3
        assert urls.count('https://example.com/page2') == 1
        
        # Should have both chrome and firefox
        assert 'chrome' in browsers
        assert 'firefox' in browsers
    
    def test_merge_duplicate_events_metadata(self):
        """Test that duplicate events merge metadata correctly."""
        # Create events with different metadata
        event_a = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/test',
            domain='example.com',
            title='Test Page',
            rule_hits=['rule1']
        )
        
        event_b = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/test',
            domain='example.com',
            title='Test Page',
            rule_hits=['rule2'],
            process_note='Additional info'
        )
        
        events = [event_a, event_b]
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have one event with merged metadata
        assert len(deduplicated) == 1
        
        merged_event = deduplicated[0]
        assert 'rule1' in merged_event.rule_hits
        assert 'rule2' in merged_event.rule_hits
        assert merged_event.process_note == 'Additional info'
    
    def test_dedup_key_consistency(self):
        """Test that deduplication keys are consistent."""
        key1 = self.timeline._create_dedup_key(self.event1)
        key2 = self.timeline._create_dedup_key(self.event1_duplicate)
        key3 = self.timeline._create_dedup_key(self.event1_different_time)
        
        # Same events should have same key
        assert key1 == key2
        
        # Different events should have different keys
        assert key1 != key3
    
    def test_timeline_merge_with_duplicates(self):
        """Test full timeline merge with duplicates."""
        # Add events to timeline
        events_batch1 = [self.event1, self.event2]
        events_batch2 = [self.event1_duplicate, self.event1_different_time]
        
        self.timeline.add_events(events_batch1)
        merged_timeline = self.timeline.merge_timelines(events_batch2)
        
        # Should have 3 unique events (1 duplicate removed)
        assert len(merged_timeline) == 3
        
        # Should be sorted by timestamp
        timestamps = [event.timestamp_utc for event in merged_timeline]
        assert timestamps == sorted(timestamps)
    
    def test_download_event_deduplication(self):
        """Test deduplication for download events specifically."""
        download1 = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='downloads',
            event_type='download',
            url='https://example.com/file.zip',
            domain='example.com',
            file_name='file.zip',
            download_path='/downloads/file.zip'
        )
        
        # Exact duplicate
        download1_dup = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='downloads',
            event_type='download',
            url='https://example.com/file.zip',
            domain='example.com',
            file_name='file.zip',
            download_path='/downloads/file.zip'
        )
        
        # Same file, different path (should NOT be deduplicated)
        download2 = UnifiedEvent(
            timestamp_utc=self.base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='downloads',
            event_type='download',
            url='https://example.com/file.zip',
            domain='example.com',
            file_name='file.zip',
            download_path='/downloads/backup/file.zip'
        )
        
        events = [download1, download1_dup, download2]
        deduplicated = self.timeline._deduplicate_events(events)
        
        # Should have 2 events (exact duplicate removed, different path kept)
        assert len(deduplicated) == 2
        
        download_paths = [event.download_path for event in deduplicated]
        assert '/downloads/file.zip' in download_paths
        assert '/downloads/backup/file.zip' in download_paths


if __name__ == '__main__':
    pytest.main([__file__])