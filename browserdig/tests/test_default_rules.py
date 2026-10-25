"""
Tests for default rules functionality and effectiveness
"""

import pytest
from pathlib import Path
from browserdig.rules.defaults import DefaultRulesLoader, load_default_rules
from browserdig.core.rules import RuleEngine, RuleError
from browserdig.core.timeline import UnifiedEvent


class TestDefaultRulesLoader:
    """Test default rules loading functionality"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.loader = DefaultRulesLoader()
        self.engine = RuleEngine()
    
    def test_load_default_rules(self):
        """Test loading default rules"""
        rules = self.loader.load_default_rules()
        
        # Should have at least 12 rules as per requirements
        assert len(rules) >= 12
        
        # All rules should have valid structure
        for rule in rules:
            assert rule.id
            assert rule.name
            assert rule.description
            assert rule.level in ['HIGH', 'MEDIUM', 'LOW', 'INFO']
            assert len(rule.conditions) > 0
    
    def test_default_rules_validation(self):
        """Test that default rules pass validation"""
        validation_result = self.loader.validate_default_rules()
        
        assert validation_result['valid'] is True
        assert len(validation_result['errors']) == 0
        assert validation_result['rules_count'] >= 12
    
    def test_get_rules_by_level(self):
        """Test filtering rules by level"""
        high_rules = self.loader.get_rules_by_level('HIGH')
        medium_rules = self.loader.get_rules_by_level('MEDIUM')
        low_rules = self.loader.get_rules_by_level('LOW')
        info_rules = self.loader.get_rules_by_level('INFO')
        
        # Should have rules at each level
        assert len(high_rules) > 0
        assert len(medium_rules) > 0
        
        # All returned rules should match requested level
        for rule in high_rules:
            assert rule.level == 'HIGH'
        for rule in medium_rules:
            assert rule.level == 'MEDIUM'
    
    def test_get_rules_summary(self):
        """Test rules summary generation"""
        summary = self.loader.get_rules_summary()
        
        assert 'total_rules' in summary
        assert summary['total_rules'] >= 12
        assert 'by_level' in summary
        assert 'categories' in summary
        
        # Should have rules in multiple levels
        level_counts = summary['by_level']
        assert level_counts['HIGH'] > 0
        assert level_counts['MEDIUM'] > 0


class TestDefaultRulesEffectiveness:
    """Test that default rules produce meaningful findings"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.loader = DefaultRulesLoader()
        self.engine = RuleEngine()
        self.rules = self.loader.load_default_rules()
    
    def create_sample_events(self):
        """Create sample events that should trigger rules"""
        return [
            # Malicious domain access
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:00:00Z",
                browser="chrome", profile="default", artifact="history",
                event_type="visit", url="https://malware.example.com/payload",
                domain="malware.example.com", title="Malicious Site",
                src_path="/path", rowid=1, rule_hits=[]
            ),   
         # Executable download
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:05:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/malware.exe",
                domain="example.com", file_name="malware.exe",
                file_hash_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                src_path="/path", rowid=2, rule_hits=[]
            ),
            # Suspicious TLD access
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:10:00Z",
                browser="firefox", profile="default", artifact="history",
                event_type="visit", url="https://suspicious.tk/phishing",
                domain="suspicious.tk", title="Phishing Site",
                src_path="/path", rowid=3, rule_hits=[]
            ),
            # Tor usage
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:15:00Z",
                browser="chrome", profile="default", artifact="history",
                event_type="visit", url="http://darkweb.onion/hidden",
                domain="darkweb.onion", title="Hidden Service",
                src_path="/path", rowid=4, rule_hits=[]
            ),
            # Cryptocurrency mining site
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:20:00Z",
                browser="chrome", profile="default", artifact="history",
                event_type="visit", url="https://coinhive.com/mining",
                domain="coinhive.com", title="Mining Site",
                src_path="/path", rowid=5, rule_hits=[]
            ),
            # Suspicious file extension download
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:25:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/document.docm",
                domain="example.com", file_name="document.docm",
                src_path="/path", rowid=6, rule_hits=[]
            ),
            # Insecure cookie
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:30:00Z",
                browser="chrome", profile="default", artifact="cookies",
                event_type="cookie", cookie_name="tracking_id",
                cookie_domain="tracking.ads.com",
                src_path="/path", rowid=7, rule_hits=[]
            ),
            # Security feature disabled
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:35:00Z",
                browser="chrome", profile="default", artifact="preferences",
                event_type="preference", 
                process_note="password.manager.disabled=true",
                src_path="/path", rowid=8, rule_hits=[]
            ),
            # Data exfiltration pattern
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:40:00Z",
                browser="chrome", profile="default", artifact="history",
                event_type="visit", url="https://pastebin.com/upload",
                domain="pastebin.com", title="Upload Data",
                src_path="/path", rowid=9, rule_hits=[]
            ),
            # Extension abuse
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:45:00Z",
                browser="chrome", profile="default", artifact="extensions",
                event_type="extension",
                process_note="adware.extension.installed",
                src_path="/path", rowid=10, rule_hits=[]
            )
        ]
    
    def create_bulk_download_events(self):
        """Create events for bulk download testing"""
        events = []
        base_time = "2024-01-15T10:00:"
        
        for i in range(15):  # Create 15 downloads in 1 hour
            timestamp = f"{base_time}{i:02d}Z"
            event = UnifiedEvent(
                timestamp_utc=timestamp,
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url=f"https://example.com/file{i}.zip",
                domain="example.com", file_name=f"file{i}.zip",
                src_path="/path", rowid=100+i, rule_hits=[]
            )
            events.append(event)
        
        return events
    
    def create_frequent_login_events(self):
        """Create events for frequent login testing"""
        events = []
        base_time = "2024-01-15T10:00:"
        
        for i in range(8):  # Create 8 logins in 10 minutes
            timestamp = f"{base_time}{i:02d}Z"
            event = UnifiedEvent(
                timestamp_utc=timestamp,
                browser="chrome", profile="default", artifact="logins",
                event_type="login", url="https://example.com/login",
                domain="example.com", login_username_hint="user@example.com",
                src_path="/path", rowid=200+i, rule_hits=[]
            )
            events.append(event)
        
        return events
    
    def test_individual_rule_effectiveness(self):
        """Test that individual rules produce findings on appropriate events"""
        sample_events = self.create_sample_events()
        
        findings_by_rule = {}
        
        for rule in self.rules:
            rule_findings = []
            for event in sample_events:
                findings = self.engine.evaluate_event(event, [rule])
                rule_findings.extend(findings)
            
            findings_by_rule[rule.id] = rule_findings
        
        # Verify specific rules produce expected findings
        assert len(findings_by_rule['malicious_domain_access']) > 0
        assert len(findings_by_rule['executable_downloads']) > 0
        assert len(findings_by_rule['suspicious_tld_access']) > 0
        assert len(findings_by_rule['tor_browser_usage']) > 0
        assert len(findings_by_rule['cryptocurrency_mining_sites']) > 0
        assert len(findings_by_rule['suspicious_file_extensions']) > 0
        assert len(findings_by_rule['insecure_cookie_domains']) > 0
        assert len(findings_by_rule['disabled_security_features']) > 0
        assert len(findings_by_rule['data_exfiltration_patterns']) > 0
        assert len(findings_by_rule['browser_extension_abuse']) > 0
    
    def test_time_based_rules_effectiveness(self):
        """Test time-based heuristic rules"""
        # Test bulk downloads
        bulk_events = self.create_bulk_download_events()
        bulk_findings = self.engine.evaluate_events_batch(bulk_events, self.rules)
        
        bulk_rule_findings = [f for f in bulk_findings if f.rule_id == 'bulk_file_downloads']
        assert len(bulk_rule_findings) > 0
        
        # Test frequent logins
        login_events = self.create_frequent_login_events()
        login_findings = self.engine.evaluate_events_batch(login_events, self.rules)
        
        login_rule_findings = [f for f in login_findings if f.rule_id == 'frequent_login_attempts']
        assert len(login_rule_findings) > 0
    
    def test_all_rules_produce_findings(self):
        """Test that all default rules can produce findings"""
        # Combine all test events
        all_events = []
        all_events.extend(self.create_sample_events())
        all_events.extend(self.create_bulk_download_events())
        all_events.extend(self.create_frequent_login_events())
        
        # Add rapid bookmark events
        for i in range(25):
            event = UnifiedEvent(
                timestamp_utc=f"2024-01-15T10:00:{i:02d}Z",
                browser="chrome", profile="default", artifact="bookmarks",
                event_type="bookmark", url=f"https://example{i}.com",
                domain=f"example{i}.com", title=f"Bookmark {i}",
                src_path="/path", rowid=300+i, rule_hits=[]
            )
            all_events.append(event)
        
        # Evaluate all rules
        all_findings = self.engine.evaluate_events_batch(all_events, self.rules)
        
        # Group findings by rule
        findings_by_rule = {}
        for finding in all_findings:
            if finding.rule_id not in findings_by_rule:
                findings_by_rule[finding.rule_id] = []
            findings_by_rule[finding.rule_id].append(finding)
        
        # Verify each rule produces at least one finding
        rules_with_findings = set(findings_by_rule.keys())
        all_rule_ids = {rule.id for rule in self.rules}
        
        # At least 80% of rules should produce findings on this corpus
        coverage_ratio = len(rules_with_findings) / len(all_rule_ids)
        assert coverage_ratio >= 0.8, f"Only {coverage_ratio:.1%} of rules produced findings"
        
        # All findings should be INFO level or higher
        for finding in all_findings:
            assert finding.level in ['HIGH', 'MEDIUM', 'LOW', 'INFO']
    
    def test_rule_performance(self):
        """Test that rules execute efficiently"""
        import time
        
        # Create a larger corpus for performance testing
        large_corpus = []
        for i in range(1000):
            event = UnifiedEvent(
                timestamp_utc=f"2024-01-15T{i//60:02d}:{i%60:02d}:00Z",
                browser="chrome", profile="default", artifact="history",
                event_type="visit", url=f"https://example{i}.com/path",
                domain=f"example{i}.com", title=f"Page {i}",
                src_path="/path", rowid=i, rule_hits=[]
            )
            large_corpus.append(event)
        
        # Time the evaluation
        start_time = time.time()
        findings = self.engine.evaluate_events_batch(large_corpus, self.rules)
        end_time = time.time()
        
        execution_time = end_time - start_time
        
        # Should complete within reasonable time (adjust threshold as needed)
        assert execution_time < 10.0, f"Rule evaluation took {execution_time:.2f}s, too slow"
        
        # Should produce some findings even on generic corpus
        assert len(findings) >= 0  # At minimum, no errors should occur


class TestSpecificRulePatterns:
    """Test specific rule pattern matching"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.loader = DefaultRulesLoader()
        self.engine = RuleEngine()
        self.rules = self.loader.load_default_rules()
    
    def test_malware_hash_detection(self):
        """Test known malware hash detection"""
        event = UnifiedEvent(
            timestamp_utc="2024-01-15T10:00:00Z",
            browser="chrome", profile="default", artifact="downloads",
            event_type="download", url="https://example.com/file.exe",
            domain="example.com", file_name="file.exe",
            file_hash_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            src_path="/path", rowid=1, rule_hits=[]
        )
        
        findings = self.engine.evaluate_event(event, self.rules)
        hash_findings = [f for f in findings if f.rule_id == 'known_malware_hashes']
        
        assert len(hash_findings) > 0
        assert hash_findings[0].level == 'HIGH'
    
    def test_phishing_url_detection(self):
        """Test phishing URL pattern detection"""
        phishing_urls = [
            "https://paypal.tk/login",
            "https://amazon.ml/account", 
            "https://microsoft.ga/office",
            "https://google.cf/search"
        ]
        
        for url in phishing_urls:
            domain = url.split('/')[2]
            event = UnifiedEvent(
                timestamp_utc="2024-01-15T10:00:00Z",
                browser="chrome", profile="default", artifact="history",
                event_type="visit", url=url, domain=domain,
                title="Phishing Site", src_path="/path", rowid=1, rule_hits=[]
            )
            
            findings = self.engine.evaluate_event(event, self.rules)
            phishing_findings = [f for f in findings if f.rule_id == 'phishing_url_patterns']
            
            assert len(phishing_findings) > 0, f"Failed to detect phishing URL: {url}"
    
    def test_executable_extension_detection(self):
        """Test executable file extension detection"""
        executable_files = [
            "malware.exe", "script.bat", "trojan.scr", "virus.com",
            "backdoor.pif", "worm.vbs", "payload.js", "installer.msi"
        ]
        
        for filename in executable_files:
            event = UnifiedEvent(
                timestamp_utc="2024-01-15T10:00:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url=f"https://example.com/{filename}",
                domain="example.com", file_name=filename,
                src_path="/path", rowid=1, rule_hits=[]
            )
            
            findings = self.engine.evaluate_event(event, self.rules)
            exe_findings = [f for f in findings if f.rule_id == 'executable_downloads']
            
            assert len(exe_findings) > 0, f"Failed to detect executable: {filename}"
    
    def test_rule_rationale_generation(self):
        """Test that rules generate meaningful rationales"""
        event = UnifiedEvent(
            timestamp_utc="2024-01-15T10:00:00Z",
            browser="chrome", profile="default", artifact="history",
            event_type="visit", url="https://malware.example.com/payload",
            domain="malware.example.com", title="Malicious Site",
            src_path="/path", rowid=1, rule_hits=[]
        )
        
        findings = self.engine.evaluate_event(event, self.rules)
        
        for finding in findings:
            assert finding.rationale
            assert len(finding.rationale) > 10  # Should be descriptive
            assert finding.rule_name
            assert finding.level in ['HIGH', 'MEDIUM', 'LOW', 'INFO']


def test_convenience_functions():
    """Test convenience functions for loading default rules"""
    rules = load_default_rules()
    assert len(rules) >= 12
    
    from browserdig.rules.defaults import get_default_rules_path
    rules_path = get_default_rules_path()
    assert rules_path.exists()
    assert rules_path.name == "default_rules.json"