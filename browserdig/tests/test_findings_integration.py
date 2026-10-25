"""
Integration tests for findings aggregation with rule engine.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.findings import FindingsAggregator
from browserdig.core.rules import RuleEngine, Rule
from browserdig.core.timeline import UnifiedEvent


class TestFindingsIntegration:
    """Integration tests for findings aggregation with rule engine."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.rule_engine = RuleEngine()
        self.aggregator = FindingsAggregator()
        
        # Create sample rules
        self.rules = [
            Rule(
                id='malicious_domain',
                name='Malicious Domain Access',
                description='Detects access to known malicious domains',
                level='HIGH',
                conditions=[
                    {'field': 'domain', 'operator': 'in', 'values': ['malicious.example.com', 'evil.test.org']}
                ]
            ),
            Rule(
                id='suspicious_download',
                name='Suspicious File Download',
                description='Detects downloads of potentially suspicious executable files',
                level='MEDIUM',
                conditions=[
                    {'field': 'event_type', 'operator': 'equals', 'value': 'download'},
                    {'field': 'file_name', 'operator': 'ends_with', 'value': '.exe'}
                ]
            ),
            Rule(
                id='bulk_downloads',
                name='Bulk Downloads',
                description='Detects multiple downloads in a short time period',
                level='HIGH',
                conditions=[
                    {'field': 'event_type', 'operator': 'equals', 'value': 'download'},
                    {'field': 'timestamp_utc', 'operator': 'time_window', 'value': '1h', 'count': '>5'}
                ]
            )
        ]
        
        # Create sample events
        base_time = datetime.utcnow()
        
        self.events = [
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=30)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://malicious.example.com/page1',
                domain='malicious.example.com',
                title='Malicious Page'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=25)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='downloads',
                event_type='download',
                url='https://malicious.example.com/malware.exe',
                domain='malicious.example.com',
                file_name='malware.exe',
                download_path='/downloads/malware.exe'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=20)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='downloads',
                event_type='download',
                url='https://example.com/tool.exe',
                domain='example.com',
                file_name='tool.exe',
                download_path='/downloads/tool.exe'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=15)).isoformat() + 'Z',
                browser='firefox',
                profile='user1',
                artifact='history',
                event_type='visit',
                url='https://evil.test.org/phishing',
                domain='evil.test.org',
                title='Phishing Page'
            )
        ]
    
    def test_complete_findings_workflow(self):
        """Test complete workflow from events to aggregated findings."""
        # Step 1: Evaluate events against rules
        all_findings = []
        for event in self.events:
            findings = self.rule_engine.evaluate_event(event, self.rules)
            all_findings.extend(findings)
        
        # Should have findings for malicious domains and suspicious downloads
        assert len(all_findings) > 0
        
        # Step 2: Aggregate findings
        aggregated = self.aggregator.aggregate_findings(all_findings)
        
        # Should have HIGH and MEDIUM risk findings
        assert 'HIGH' in aggregated['by_risk_level']
        assert 'MEDIUM' in aggregated['by_risk_level']
        
        # Should have findings grouped by domain
        assert len(aggregated['by_domain']) > 0
        
        # Step 3: Generate summary statistics
        summary = self.aggregator.generate_summary_statistics(all_findings)
        
        assert summary.total_findings > 0
        assert len(summary.risk_distribution) > 0
        assert summary.timeline_span is not None
        
        # Step 4: Calculate risk score
        risk_score = self.aggregator.calculate_risk_score(all_findings)
        
        assert risk_score['overall_score'] > 0
        assert risk_score['risk_level'] in ['HIGH', 'MEDIUM', 'LOW', 'INFO']
        assert len(risk_score['contributing_factors']) > 0
    
    def test_correlation_across_browsers(self):
        """Test correlation of findings across different browsers."""
        # Evaluate events to get findings
        all_findings = []
        for event in self.events:
            findings = self.rule_engine.evaluate_event(event, self.rules)
            all_findings.extend(findings)
        
        # Correlate findings
        correlated = self.aggregator.correlate_findings(all_findings)
        
        # Should have some correlated findings
        assert len(correlated) > 0
        
        # Check for correlation metadata
        correlated_with_ids = [cf for cf in correlated if cf.correlation_id]
        if correlated_with_ids:
            # Should have correlation rationale
            assert any(cf.correlation_rationale for cf in correlated_with_ids)
    
    def test_deduplication_effectiveness(self):
        """Test that deduplication works correctly."""
        # Create duplicate events
        duplicate_event = UnifiedEvent(
            timestamp_utc=self.events[0].timestamp_utc,
            browser=self.events[0].browser,
            profile=self.events[0].profile,
            artifact=self.events[0].artifact,
            event_type=self.events[0].event_type,
            url=self.events[0].url,
            domain=self.events[0].domain,
            title=self.events[0].title
        )
        
        events_with_duplicates = self.events + [duplicate_event]
        
        # Evaluate all events (including duplicate)
        all_findings = []
        for event in events_with_duplicates:
            findings = self.rule_engine.evaluate_event(event, self.rules)
            all_findings.extend(findings)
        
        # Deduplicate
        unique_findings = self.aggregator.deduplicate_findings(all_findings)
        
        # Should have fewer findings after deduplication
        assert len(unique_findings) <= len(all_findings)
        
        # Should not have exact duplicates
        finding_keys = []
        for finding in unique_findings:
            key = self.aggregator._create_finding_dedup_key(finding)
            assert key not in finding_keys, "Found duplicate finding after deduplication"
            finding_keys.append(key)
    
    def test_risk_scoring_accuracy(self):
        """Test that risk scoring reflects finding severity appropriately."""
        # Evaluate events to get findings
        all_findings = []
        for event in self.events:
            findings = self.rule_engine.evaluate_event(event, self.rules)
            all_findings.extend(findings)
        
        # Calculate risk score
        risk_score = self.aggregator.calculate_risk_score(all_findings)
        
        # Check that high-risk findings increase the score
        high_risk_findings = [f for f in all_findings if f.level == 'HIGH']
        medium_risk_findings = [f for f in all_findings if f.level == 'MEDIUM']
        
        if high_risk_findings:
            # Should have elevated risk level
            assert risk_score['risk_level'] in ['HIGH', 'MEDIUM']
            
            # Should mention high-risk findings in contributing factors
            factors_text = ' '.join(risk_score['contributing_factors']).lower()
            assert 'high-risk' in factors_text or 'high' in factors_text
        
        # Score breakdown should be reasonable
        breakdown = risk_score['score_breakdown']
        assert breakdown['base_score'] > 0
        assert breakdown['correlation_multiplier'] >= 1.0
        assert breakdown['concentration_multiplier'] >= 1.0
    
    def test_summary_statistics_completeness(self):
        """Test that summary statistics capture all relevant information."""
        # Evaluate events to get findings
        all_findings = []
        for event in self.events:
            findings = self.rule_engine.evaluate_event(event, self.rules)
            all_findings.extend(findings)
        
        # Generate summary
        summary = self.aggregator.generate_summary_statistics(all_findings)
        
        # Should have complete statistics
        assert summary.total_findings == len(self.aggregator.deduplicate_findings(all_findings))
        
        # Risk distribution should match findings
        risk_counts = {}
        for finding in all_findings:
            risk_counts[finding.level] = risk_counts.get(finding.level, 0) + 1
        
        # Should have entries for each risk level present
        for level in risk_counts:
            assert level in summary.risk_distribution
        
        # Should have browser distribution
        browsers = set(f.event.browser for f in all_findings)
        for browser in browsers:
            assert browser in summary.browser_distribution
        
        # Should have artifact distribution
        artifacts = set(f.event.artifact for f in all_findings)
        for artifact in artifacts:
            assert artifact in summary.artifact_distribution
        
        # Timeline span should cover the event range
        if summary.timeline_span:
            start_time, end_time = summary.timeline_span
            assert start_time <= end_time


if __name__ == '__main__':
    pytest.main([__file__])