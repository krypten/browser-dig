"""
Tests for domain analysis functionality.
"""

import pytest
from datetime import datetime, timedelta
from browserdig.core.findings import FindingsAggregator
from browserdig.core.rules import Finding
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.output import OutputManager
from pathlib import Path
import tempfile
import json
import csv


class TestDomainAnalysis:
    """Test cases for domain analysis functionality."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.aggregator = FindingsAggregator()
        self.output_manager = OutputManager()
        
        # Create sample events with various domains
        base_time = datetime.utcnow()
        
        self.events = [
            # Google visits
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(hours=1)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://www.google.com/search?q=test',
                domain='www.google.com',
                title='Google Search'
            ),
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=50)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://www.google.com/maps',
                domain='www.google.com',
                title='Google Maps'
            ),
            # Malicious domain
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=30)).isoformat() + 'Z',
                browser='firefox',
                profile='user1',
                artifact='history',
                event_type='visit',
                url='https://malicious.example.com/phishing',
                domain='malicious.example.com',
                title='Fake Login Page'
            ),
            # Suspicious TLD
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=20)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://suspicious.tk/spam',
                domain='suspicious.tk',
                title='Suspicious Site'
            ),
            # GitHub (legitimate)
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=10)).isoformat() + 'Z',
                browser='firefox',
                profile='user1',
                artifact='history',
                event_type='visit',
                url='https://github.com/user/repo',
                domain='github.com',
                title='GitHub Repository'
            ),
            # IP address as domain
            UnifiedEvent(
                timestamp_utc=(base_time - timedelta(minutes=5)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='http://192.168.1.100/admin',
                domain='192.168.1.100',
                title='Admin Panel'
            )
        ]
        
        # Create sample findings
        self.findings = [
            Finding(
                rule_id='malicious_domain',
                rule_name='Malicious Domain Access',
                level='HIGH',
                event=self.events[2],  # malicious.example.com
                rationale='Domain matches known malicious indicators'
            ),
            Finding(
                rule_id='suspicious_tld',
                rule_name='Suspicious TLD',
                level='MEDIUM',
                event=self.events[3],  # suspicious.tk
                rationale='Domain uses suspicious top-level domain'
            )
        ]
    
    def test_generate_domain_analysis_empty(self):
        """Test domain analysis with empty events."""
        result = self.aggregator.generate_domain_analysis([], [])
        
        assert result['total_domains'] == 0
        assert result['domains'] == []
        assert result['suspicious_domains'] == []
        assert result['top_level_domains'] == {}
    
    def test_generate_domain_analysis_basic(self):
        """Test basic domain analysis functionality."""
        result = self.aggregator.generate_domain_analysis(self.events, self.findings)
        
        # Should have 5 unique domains
        assert result['total_domains'] == 5
        assert len(result['domains']) == 5
        
        # Check domain summary
        summary = result['domain_summary']
        assert summary['total_unique_domains'] == 5
        assert summary['domains_with_findings'] == 2  # malicious.example.com and suspicious.tk
        assert summary['most_visited_domain'] == 'www.google.com'  # 2 visits
    
    def test_domain_visit_counts(self):
        """Test that domain visit counts are calculated correctly."""
        result = self.aggregator.generate_domain_analysis(self.events, self.findings)
        
        # Find Google domain
        google_domain = next(d for d in result['domains'] if d['domain'] == 'www.google.com')
        assert google_domain['visit_count'] == 2
        assert google_domain['unique_urls'] == 2
        
        # Find malicious domain
        malicious_domain = next(d for d in result['domains'] if d['domain'] == 'malicious.example.com')
        assert malicious_domain['visit_count'] == 1
        assert malicious_domain['findings_count'] == 1
        assert 'HIGH' in malicious_domain['risk_levels']
    
    def test_suspicious_domain_detection(self):
        """Test detection of suspicious domains."""
        result = self.aggregator.generate_domain_analysis(self.events, self.findings)
        
        suspicious_domains = result['suspicious_domains']
        suspicious_domain_names = [d['domain'] for d in suspicious_domains]
        
        # Should detect domains with findings
        assert 'malicious.example.com' in suspicious_domain_names
        assert 'suspicious.tk' in suspicious_domain_names
        
        # Should detect IP address as domain
        assert '192.168.1.100' in suspicious_domain_names
        
        # Check suspicion reasons
        malicious_entry = next(d for d in suspicious_domains if d['domain'] == 'malicious.example.com')
        assert any('Security findings' in reason for reason in malicious_entry['suspicion_reasons'])
        
        tk_entry = next(d for d in suspicious_domains if d['domain'] == 'suspicious.tk')
        assert any('Suspicious top-level domain' in reason for reason in tk_entry['suspicion_reasons'])
    
    def test_tld_analysis(self):
        """Test top-level domain analysis."""
        result = self.aggregator.generate_domain_analysis(self.events, self.findings)
        
        tld_dist = result['top_level_domains']
        
        # Should have com, tk, and IP (treated as special case)
        assert 'com' in tld_dist
        assert 'tk' in tld_dist
        assert tld_dist['com'] >= 2  # google.com, github.com, malicious.example.com
    
    def test_cross_browser_detection(self):
        """Test detection of domains accessed across multiple browsers."""
        result = self.aggregator.generate_domain_analysis(self.events, self.findings)
        
        # Find domains accessed by multiple browsers
        cross_browser_domains = [d for d in result['domains'] if len(d['browsers']) > 1]
        
        # Should be at least one (if any domain is accessed by both chrome and firefox)
        # In our test data, no domain is accessed by multiple browsers, so this should be 0
        assert len(cross_browser_domains) == 0
        
        # But the summary should track this correctly
        summary = result['domain_summary']
        assert summary['cross_browser_domains'] == 0
    
    def test_extract_tld(self):
        """Test TLD extraction functionality."""
        assert self.aggregator._extract_tld('www.google.com') == 'com'
        assert self.aggregator._extract_tld('suspicious.tk') == 'tk'
        assert self.aggregator._extract_tld('github.com') == 'com'
        assert self.aggregator._extract_tld('192.168.1.100') == '100'  # IP treated as domain
        assert self.aggregator._extract_tld('') is None
        assert self.aggregator._extract_tld('localhost') is None
    
    def test_is_suspicious_domain(self):
        """Test suspicious domain detection logic."""
        # Suspicious TLD
        assert self.aggregator._is_suspicious_domain('test.tk')
        assert self.aggregator._is_suspicious_domain('spam.ml')
        
        # Long domain
        long_domain = 'a' * 60 + '.com'
        assert self.aggregator._is_suspicious_domain(long_domain)
        
        # Multiple subdomains
        assert self.aggregator._is_suspicious_domain('a.b.c.d.example.com')
        
        # IP address
        assert self.aggregator._is_suspicious_domain('192.168.1.1')
        
        # Suspicious patterns
        assert self.aggregator._is_suspicious_domain('phishing-site.com')
        assert self.aggregator._is_suspicious_domain('malware.example.org')
        
        # Normal domains should not be suspicious
        assert not self.aggregator._is_suspicious_domain('google.com')
        assert not self.aggregator._is_suspicious_domain('github.com')
        assert not self.aggregator._is_suspicious_domain('stackoverflow.com')
    
    def test_write_domain_report(self):
        """Test writing domain report to JSON file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            temp_path = Path(f.name)
        
        try:
            # Write domain report
            self.output_manager.write_domain_report(self.events, self.findings, temp_path)
            
            # Read and verify
            with open(temp_path, 'r', encoding='utf-8') as f:
                report = json.load(f)
            
            assert report['metadata']['report_type'] == 'domain_analysis'
            assert report['metadata']['total_events'] == len(self.events)
            assert report['metadata']['total_findings'] == len(self.findings)
            
            assert 'summary' in report
            assert 'all_domains' in report
            assert 'suspicious_domains' in report
            assert 'top_level_domains' in report
            assert 'statistics' in report
            
            # Check statistics
            stats = report['statistics']
            assert stats['total_unique_domains'] == 5
            assert stats['domains_with_findings'] == 2
            assert stats['suspicious_domain_count'] >= 2
            
        finally:
            temp_path.unlink(missing_ok=True)
    
    def test_write_domain_csv(self):
        """Test writing domain analysis to CSV file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            temp_path = Path(f.name)
        
        try:
            # Write domain CSV
            self.output_manager.write_domain_csv(self.events, self.findings, temp_path)
            
            # Read and verify
            with open(temp_path, 'r', encoding='utf-8', newline='') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            
            assert len(rows) == 5  # 5 unique domains
            
            # Check that required fields are present
            expected_fields = [
                'domain', 'visit_count', 'unique_urls', 'browsers',
                'event_types', 'artifacts', 'profiles', 'first_visit',
                'last_visit', 'findings_count', 'risk_levels', 'tld'
            ]
            
            for field in expected_fields:
                assert field in rows[0].keys()
            
            # Check specific domain data
            google_row = next(row for row in rows if row['domain'] == 'www.google.com')
            assert int(google_row['visit_count']) == 2
            assert int(google_row['unique_urls']) == 2
            assert 'chrome' in google_row['browsers']
            
        finally:
            temp_path.unlink(missing_ok=True)
    
    def test_get_domain_summary(self):
        """Test getting domain summary for terminal output."""
        summary = self.output_manager.get_domain_summary(self.events, self.findings)
        
        assert 'error' not in summary
        assert summary['total_domains'] == 5
        assert len(summary['top_domains']) <= 10
        assert summary['suspicious_count'] >= 2
        assert 'com' in summary['tld_distribution']
        
        # Check top domains are sorted by visit count
        top_domains = summary['top_domains']
        if len(top_domains) > 1:
            assert top_domains[0]['visit_count'] >= top_domains[1]['visit_count']
    
    def test_domain_analysis_with_no_findings(self):
        """Test domain analysis when no findings are provided."""
        result = self.aggregator.generate_domain_analysis(self.events, [])
        
        assert result['total_domains'] == 5
        
        # Should still detect suspicious domains based on domain characteristics
        suspicious_domains = result['suspicious_domains']
        suspicious_domain_names = [d['domain'] for d in suspicious_domains]
        
        # Should still detect suspicious TLD and IP address
        assert 'suspicious.tk' in suspicious_domain_names
        assert '192.168.1.100' in suspicious_domain_names
        
        # But no domains should have findings
        for domain in result['domains']:
            assert domain['findings_count'] == 0
            assert domain['risk_levels'] == []
    
    def test_domain_timeline_analysis(self):
        """Test that domain timeline information is captured correctly."""
        result = self.aggregator.generate_domain_analysis(self.events, self.findings)
        
        # Find Google domain and check timeline
        google_domain = next(d for d in result['domains'] if d['domain'] == 'www.google.com')
        
        # Should have first and last visit times
        assert google_domain['first_visit'] is not None
        assert google_domain['last_visit'] is not None
        
        # Last visit should be >= first visit
        assert google_domain['last_visit'] >= google_domain['first_visit']
        
        # Should have multiple event types and artifacts
        assert len(google_domain['event_types']) >= 1
        assert len(google_domain['artifacts']) >= 1


if __name__ == '__main__':
    pytest.main([__file__])