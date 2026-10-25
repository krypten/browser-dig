"""
Tests for findings aggregation and classification functionality.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.findings import FindingsAggregator, FindingSummary, CorrelatedFinding
from browserdig.core.rules import Finding
from browserdig.core.timeline import UnifiedEvent


class TestFindingsAggregator:
    """Test cases for FindingsAggregator class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.aggregator = FindingsAggregator()
        
        # Create sample events
        base_time = datetime.utcnow()
        
        self.event1 = UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=30)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://malicious.example.com/page1',
            domain='malicious.example.com',
            title='Malicious Page 1'
        )
        
        self.event2 = UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=25)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='downloads',
            event_type='download',
            url='https://malicious.example.com/malware.exe',
            domain='malicious.example.com',
            file_name='malware.exe',
            download_path='/downloads/malware.exe'
        )
        
        self.event3 = UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=20)).isoformat() + 'Z',
            browser='firefox',
            profile='user1',
            artifact='cookies',
            event_type='cookie',
            cookie_domain='suspicious.test.com',
            cookie_name='tracking_id'
        )
        
        self.event4 = UnifiedEvent(
            timestamp_utc=(base_time - timedelta(hours=2)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://phishing.example.org/login',
            domain='phishing.example.org',
            title='Fake Login Page'
        )
        
        # Create sample findings
        self.finding1 = Finding(
            rule_id='malicious_domain_access',
            rule_name='Malicious Domain Access',
            level='HIGH',
            event=self.event1,
            rationale='Domain matches known malicious indicators'
        )
        
        self.finding2 = Finding(
            rule_id='malicious_download',
            rule_name='Malicious File Download',
            level='HIGH',
            event=self.event2,
            rationale='Downloaded executable from malicious domain'
        )
        
        self.finding3 = Finding(
            rule_id='suspicious_cookie',
            rule_name='Suspicious Cookie',
            level='MEDIUM',
            event=self.event3,
            rationale='Cookie from suspicious domain'
        )
        
        self.finding4 = Finding(
            rule_id='phishing_domain_access',
            rule_name='Phishing Domain Access',
            level='HIGH',
            event=self.event4,
            rationale='Domain matches phishing indicators'
        )
        
        # Duplicate finding for deduplication testing
        self.finding1_duplicate = Finding(
            rule_id='malicious_domain_access',
            rule_name='Malicious Domain Access',
            level='HIGH',
            event=self.event1,
            rationale='Domain matches known malicious indicators'
        )
    
    def test_aggregate_findings_empty(self):
        """Test aggregation with empty findings list."""
        result = self.aggregator.aggregate_findings([])
        
        assert result['by_risk_level'] == {}
        assert result['by_rule_type'] == {}
        assert result['by_artifact'] == {}
        assert result['by_browser'] == {}
        assert result['by_domain'] == {}
    
    def test_aggregate_findings_by_risk_level(self):
        """Test aggregation by risk level."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        result = self.aggregator.aggregate_findings(findings)
        
        assert len(result['by_risk_level']['HIGH']) == 3
        assert len(result['by_risk_level']['MEDIUM']) == 1
        assert 'LOW' not in result['by_risk_level']
    
    def test_aggregate_findings_by_rule_type(self):
        """Test aggregation by rule type."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        result = self.aggregator.aggregate_findings(findings)
        
        # Rule categories extracted from rule IDs
        assert 'malicious' in result['by_rule_type']
        assert 'suspicious' in result['by_rule_type']
        assert 'phishing' in result['by_rule_type']
    
    def test_aggregate_findings_by_artifact(self):
        """Test aggregation by artifact type."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        result = self.aggregator.aggregate_findings(findings)
        
        assert 'history' in result['by_artifact']
        assert 'downloads' in result['by_artifact']
        assert 'cookies' in result['by_artifact']
        assert len(result['by_artifact']['history']) == 2
    
    def test_aggregate_findings_by_browser(self):
        """Test aggregation by browser."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        result = self.aggregator.aggregate_findings(findings)
        
        assert 'chrome' in result['by_browser']
        assert 'firefox' in result['by_browser']
        assert len(result['by_browser']['chrome']) == 3
        assert len(result['by_browser']['firefox']) == 1
    
    def test_aggregate_findings_by_domain(self):
        """Test aggregation by domain."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        result = self.aggregator.aggregate_findings(findings)
        
        assert 'malicious.example.com' in result['by_domain']
        assert 'phishing.example.org' in result['by_domain']
        assert len(result['by_domain']['malicious.example.com']) == 2
    
    def test_deduplicate_findings_no_duplicates(self):
        """Test deduplication with no duplicates."""
        findings = [self.finding1, self.finding2, self.finding3]
        result = self.aggregator.deduplicate_findings(findings)
        
        assert len(result) == 3
        assert all(f in result for f in findings)
    
    def test_deduplicate_findings_with_duplicates(self):
        """Test deduplication with duplicate findings."""
        findings = [self.finding1, self.finding2, self.finding1_duplicate, self.finding3]
        result = self.aggregator.deduplicate_findings(findings)
        
        assert len(result) == 3
        # Should keep one instance of the duplicate
        rule_ids = [f.rule_id for f in result]
        assert rule_ids.count('malicious_domain_access') == 1
    
    def test_deduplicate_findings_empty(self):
        """Test deduplication with empty list."""
        result = self.aggregator.deduplicate_findings([])
        assert result == []
    
    def test_correlate_findings_empty(self):
        """Test correlation with empty findings list."""
        result = self.aggregator.correlate_findings([])
        assert result == []
    
    def test_correlate_findings_single(self):
        """Test correlation with single finding."""
        result = self.aggregator.correlate_findings([self.finding1])
        
        assert len(result) == 1
        assert result[0].correlation_id == ""
        assert result[0].related_findings == []
        assert result[0].correlation_score == 0.0
    
    def test_correlate_findings_domain_correlation(self):
        """Test correlation by domain."""
        # Both findings are from same domain and close in time
        findings = [self.finding1, self.finding2]
        result = self.aggregator.correlate_findings(findings)
        
        # Should return all findings
        assert len(result) == 2
        
        # Should find some correlation (at least one correlated finding)
        correlated = [cf for cf in result if cf.correlation_id]
        assert len(correlated) >= 1
    
    def test_correlate_findings_profile_correlation(self):
        """Test correlation by browser profile."""
        # Findings 1, 2, and 4 are from same browser/profile
        findings = [self.finding1, self.finding2, self.finding4]
        result = self.aggregator.correlate_findings(findings)
        
        # Should find some correlation
        correlated = [cf for cf in result if cf.correlation_id]
        assert len(correlated) > 0
    
    def test_generate_summary_statistics_empty(self):
        """Test summary generation with empty findings."""
        result = self.aggregator.generate_summary_statistics([])
        
        assert result.total_findings == 0
        assert result.risk_distribution == {}
        assert result.timeline_span is None
        assert result.top_domains == []
    
    def test_generate_summary_statistics_complete(self):
        """Test complete summary generation."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        result = self.aggregator.generate_summary_statistics(findings)
        
        assert result.total_findings == 4
        assert result.risk_distribution['HIGH'] == 3
        assert result.risk_distribution['MEDIUM'] == 1
        assert result.timeline_span is not None
        assert len(result.timeline_span) == 2
        
        # Check top domains
        domain_names = [domain for domain, count in result.top_domains]
        assert 'malicious.example.com' in domain_names
        assert 'phishing.example.org' in domain_names
    
    def test_calculate_risk_score_empty(self):
        """Test risk score calculation with empty findings."""
        result = self.aggregator.calculate_risk_score([])
        
        assert result['overall_score'] == 0
        assert result['risk_level'] == 'INFO'
        assert result['contributing_factors'] == []
    
    def test_calculate_risk_score_high_risk(self):
        """Test risk score calculation with high-risk findings."""
        findings = [self.finding1, self.finding2, self.finding4]  # All HIGH
        result = self.aggregator.calculate_risk_score(findings)
        
        assert result['overall_score'] > 0
        assert result['risk_level'] in ['HIGH', 'MEDIUM']
        assert len(result['contributing_factors']) > 0
        
        # Should mention high-risk findings
        factors_text = ' '.join(result['contributing_factors'])
        assert 'high-risk' in factors_text.lower()
    
    def test_calculate_risk_score_mixed_risk(self):
        """Test risk score calculation with mixed risk levels."""
        findings = [self.finding1, self.finding3]  # HIGH and MEDIUM
        result = self.aggregator.calculate_risk_score(findings)
        
        assert result['overall_score'] > 0
        assert result['risk_level'] in ['HIGH', 'MEDIUM', 'LOW']
        
        # Check score breakdown
        assert 'base_score' in result['score_breakdown']
        assert 'correlation_multiplier' in result['score_breakdown']
        assert 'concentration_multiplier' in result['score_breakdown']
    
    def test_calculate_risk_score_with_correlation(self):
        """Test risk score calculation with correlated findings."""
        # Use findings that should correlate (same domain, close time)
        findings = [self.finding1, self.finding2]
        result = self.aggregator.calculate_risk_score(findings)
        
        # Should have correlation multiplier > 1.0
        assert result['score_breakdown']['correlation_multiplier'] >= 1.0
    
    def test_extract_rule_category(self):
        """Test rule category extraction."""
        assert self.aggregator._extract_rule_category('malicious_domain_access') == 'malicious'
        assert self.aggregator._extract_rule_category('suspicious_cookie') == 'suspicious'
        assert self.aggregator._extract_rule_category('singleword') == 'singleword'
    
    def test_create_finding_dedup_key(self):
        """Test deduplication key creation."""
        key1 = self.aggregator._create_finding_dedup_key(self.finding1)
        key2 = self.aggregator._create_finding_dedup_key(self.finding1_duplicate)
        key3 = self.aggregator._create_finding_dedup_key(self.finding2)
        
        # Same findings should have same key
        assert key1 == key2
        # Different findings should have different keys
        assert key1 != key3
    
    def test_merge_duplicate_findings(self):
        """Test merging of duplicate findings."""
        # Create findings with different rationales
        finding_a = Finding(
            rule_id='test_rule',
            rule_name='Test Rule',
            level='HIGH',
            event=self.event1,
            rationale='First rationale'
        )
        
        finding_b = Finding(
            rule_id='test_rule',
            rule_name='Test Rule',
            level='HIGH',
            event=self.event1,
            rationale='Second rationale'
        )
        
        # Merge B into A
        self.aggregator._merge_duplicate_findings(finding_a, finding_b)
        
        # Should have combined rationale
        assert 'First rationale' in finding_a.rationale
        assert 'Second rationale' in finding_a.rationale
    
    def test_get_time_window(self):
        """Test time window calculation."""
        timestamp = '2024-01-01T12:34:56Z'
        
        # 1 hour window should round down to hour boundary
        window_1h = self.aggregator._get_time_window(timestamp, 1.0)
        assert '12:00:00' in window_1h
        
        # 30 minute window should round to 30-minute boundary
        window_30m = self.aggregator._get_time_window(timestamp, 0.5)
        assert '12:30:00' in window_30m
    
    def test_calculate_time_span_hours(self):
        """Test time span calculation."""
        base_time = datetime.utcnow()
        timestamps = [
            base_time.isoformat() + 'Z',
            (base_time + timedelta(hours=2)).isoformat() + 'Z',
            (base_time + timedelta(hours=1)).isoformat() + 'Z'
        ]
        
        span = self.aggregator._calculate_time_span_hours(timestamps)
        assert abs(span - 2.0) < 0.1  # Should be approximately 2 hours
    
    def test_determine_overall_risk_level(self):
        """Test overall risk level determination."""
        from collections import Counter
        
        # High score with HIGH findings
        risk_counts = Counter({'HIGH': 2, 'MEDIUM': 1})
        level = self.aggregator._determine_overall_risk_level(25, risk_counts)
        assert level == 'HIGH'
        
        # Medium score with MEDIUM findings
        risk_counts = Counter({'MEDIUM': 3, 'LOW': 1})
        level = self.aggregator._determine_overall_risk_level(15, risk_counts)
        assert level == 'MEDIUM'
        
        # Low score with only INFO findings
        risk_counts = Counter({'INFO': 2})
        level = self.aggregator._determine_overall_risk_level(3, risk_counts)
        assert level == 'INFO'
    
    def test_identify_contributing_factors(self):
        """Test contributing factors identification."""
        findings = [self.finding1, self.finding2, self.finding3, self.finding4]
        factors = self.aggregator._identify_contributing_factors(findings)
        
        assert len(factors) > 0
        factors_text = ' '.join(factors).lower()
        
        # Should mention high-risk findings
        assert 'high-risk' in factors_text
        
        # Should mention multiple browsers (chrome and firefox)
        assert 'browsers' in factors_text or 'browser' in factors_text


class TestFindingSummary:
    """Test cases for FindingSummary dataclass."""
    
    def test_finding_summary_creation(self):
        """Test FindingSummary creation."""
        summary = FindingSummary(
            total_findings=10,
            risk_distribution={'HIGH': 3, 'MEDIUM': 4, 'LOW': 3},
            rule_distribution={'rule1': 5, 'rule2': 5},
            artifact_distribution={'history': 6, 'cookies': 4},
            browser_distribution={'chrome': 7, 'firefox': 3},
            timeline_span=('2024-01-01T00:00:00Z', '2024-01-01T23:59:59Z'),
            top_domains=[('example.com', 5), ('test.org', 3)],
            correlation_groups=[]
        )
        
        assert summary.total_findings == 10
        assert summary.risk_distribution['HIGH'] == 3
        assert len(summary.top_domains) == 2


class TestCorrelatedFinding:
    """Test cases for CorrelatedFinding dataclass."""
    
    def test_correlated_finding_creation(self):
        """Test CorrelatedFinding creation."""
        event = UnifiedEvent(
            timestamp_utc='2024-01-01T12:00:00Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com'
        )
        
        finding = Finding(
            rule_id='test_rule',
            rule_name='Test Rule',
            level='HIGH',
            event=event,
            rationale='Test rationale'
        )
        
        correlated = CorrelatedFinding(
            finding=finding,
            correlation_id='corr_0001',
            related_findings=['rule2', 'rule3'],
            correlation_score=0.8,
            correlation_rationale='Related by domain and time'
        )
        
        assert correlated.correlation_id == 'corr_0001'
        assert len(correlated.related_findings) == 2
        assert correlated.correlation_score == 0.8
        assert 'domain' in correlated.correlation_rationale


if __name__ == '__main__':
    pytest.main([__file__])