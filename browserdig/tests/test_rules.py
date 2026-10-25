"""
Tests for rule engine functionality
"""

import json
import pytest
import tempfile
from pathlib import Path
from browserdig.core.rules import RuleEngine, Rule, RuleError
from browserdig.core.timeline import UnifiedEvent


class TestRuleLoading:
    """Test rule loading and parsing functionality"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.engine = RuleEngine()
        self.temp_dir = Path(tempfile.mkdtemp())
    
    def teardown_method(self):
        """Clean up test fixtures"""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_load_valid_json_rules(self):
        """Test loading valid JSON rules"""
        rules_data = {
            "rules": [
                {
                    "id": "test_rule_1",
                    "name": "Test Rule 1",
                    "description": "A test rule for validation",
                    "level": "HIGH",
                    "conditions": [
                        {
                            "field": "domain",
                            "operator": "equals",
                            "value": "malicious.example.com"
                        }
                    ]
                },
                {
                    "id": "test_rule_2", 
                    "name": "Test Rule 2",
                    "description": "Another test rule",
                    "level": "MEDIUM",
                    "conditions": [
                        {
                            "field": "event_type",
                            "operator": "in",
                            "values": ["download", "visit"]
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "test_rules.json"
        with open(rules_file, 'w') as f:
            json.dump(rules_data, f)
        
        rules = self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert len(rules) == 2
        assert rules[0].id == "test_rule_1"
        assert rules[0].level == "HIGH"
        assert rules[1].id == "test_rule_2"
        assert rules[1].level == "MEDIUM"
    
    def test_load_yaml_rules_when_available(self):
        """Test loading YAML rules when PyYAML is available"""
        yaml_content = """
rules:
  - id: yaml_test_rule
    name: YAML Test Rule
    description: Test rule in YAML format
    level: INFO
    conditions:
      - field: url
        operator: contains
        value: suspicious
"""
        
        rules_file = self.temp_dir / "test_rules.yaml"
        with open(rules_file, 'w') as f:
            f.write(yaml_content)
        
        try:
            rules = self.engine.load_rules(rules_file, enable_yaml=True)
            assert len(rules) == 1
            assert rules[0].id == "yaml_test_rule"
            assert rules[0].level == "INFO"
        except RuleError as e:
            # If YAML is not available, should get appropriate error
            assert "YAML" in str(e) or "parsing error" in str(e)
    
    def test_load_rules_from_directory(self):
        """Test loading rules from directory with multiple files"""
        # Create multiple rule files
        rules1 = {
            "rules": [
                {
                    "id": "dir_rule_1",
                    "name": "Directory Rule 1", 
                    "description": "First rule in directory",
                    "level": "HIGH",
                    "conditions": [{"field": "domain", "operator": "equals", "value": "bad.com"}]
                }
            ]
        }
        
        rules2 = {
            "rules": [
                {
                    "id": "dir_rule_2",
                    "name": "Directory Rule 2",
                    "description": "Second rule in directory", 
                    "level": "LOW",
                    "conditions": [{"field": "event_type", "operator": "equals", "value": "cookie"}]
                }
            ]
        }
        
        (self.temp_dir / "rules1.json").write_text(json.dumps(rules1))
        (self.temp_dir / "rules2.json").write_text(json.dumps(rules2))
        
        rules = self.engine.load_rules(self.temp_dir, enable_yaml=False)
        
        assert len(rules) == 2
        rule_ids = {rule.id for rule in rules}
        assert "dir_rule_1" in rule_ids
        assert "dir_rule_2" in rule_ids
    
    def test_invalid_json_syntax(self):
        """Test handling of invalid JSON syntax"""
        invalid_json = '{"rules": [{"id": "test", "name": "Test"'  # Missing closing braces
        
        rules_file = self.temp_dir / "invalid.json"
        rules_file.write_text(invalid_json)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "JSON parsing error" in str(exc_info.value)
        assert "line" in str(exc_info.value)
    
    def test_missing_required_fields(self):
        """Test validation of required rule fields"""
        incomplete_rule = {
            "rules": [
                {
                    "id": "incomplete",
                    "name": "Incomplete Rule"
                    # Missing description, level, conditions
                }
            ]
        }
        
        rules_file = self.temp_dir / "incomplete.json"
        with open(rules_file, 'w') as f:
            json.dump(incomplete_rule, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Missing required field" in str(exc_info.value)
    
    def test_invalid_rule_level(self):
        """Test validation of rule levels"""
        invalid_level_rule = {
            "rules": [
                {
                    "id": "invalid_level",
                    "name": "Invalid Level Rule",
                    "description": "Rule with invalid level",
                    "level": "CRITICAL",  # Invalid level
                    "conditions": [{"field": "domain", "operator": "equals", "value": "test.com"}]
                }
            ]
        }
        
        rules_file = self.temp_dir / "invalid_level.json"
        with open(rules_file, 'w') as f:
            json.dump(invalid_level_rule, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Invalid level" in str(exc_info.value)
        error_msg = str(exc_info.value)
        assert "HIGH" in error_msg and "MEDIUM" in error_msg and "LOW" in error_msg and "INFO" in error_msg
    
    def test_invalid_condition_field(self):
        """Test validation of condition fields"""
        invalid_field_rule = {
            "rules": [
                {
                    "id": "invalid_field",
                    "name": "Invalid Field Rule",
                    "description": "Rule with invalid field",
                    "level": "HIGH",
                    "conditions": [
                        {
                            "field": "nonexistent_field",  # Invalid field
                            "operator": "equals",
                            "value": "test"
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "invalid_field.json"
        with open(rules_file, 'w') as f:
            json.dump(invalid_field_rule, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Invalid field" in str(exc_info.value)
    
    def test_invalid_condition_operator(self):
        """Test validation of condition operators"""
        invalid_operator_rule = {
            "rules": [
                {
                    "id": "invalid_operator",
                    "name": "Invalid Operator Rule", 
                    "description": "Rule with invalid operator",
                    "level": "HIGH",
                    "conditions": [
                        {
                            "field": "domain",
                            "operator": "invalid_op",  # Invalid operator
                            "value": "test"
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "invalid_operator.json"
        with open(rules_file, 'w') as f:
            json.dump(invalid_operator_rule, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Invalid operator" in str(exc_info.value)
    
    def test_regex_pattern_validation(self):
        """Test validation of regex patterns"""
        invalid_regex_rule = {
            "rules": [
                {
                    "id": "invalid_regex",
                    "name": "Invalid Regex Rule",
                    "description": "Rule with invalid regex",
                    "level": "HIGH", 
                    "conditions": [
                        {
                            "field": "url",
                            "operator": "regex",
                            "pattern": "[invalid regex("  # Invalid regex
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "invalid_regex.json"
        with open(rules_file, 'w') as f:
            json.dump(invalid_regex_rule, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Invalid regex pattern" in str(exc_info.value)
    
    def test_time_window_validation(self):
        """Test validation of time window conditions"""
        # Valid time window
        valid_time_rule = {
            "rules": [
                {
                    "id": "valid_time",
                    "name": "Valid Time Rule",
                    "description": "Rule with valid time window",
                    "level": "MEDIUM",
                    "conditions": [
                        {
                            "field": "event_type",
                            "operator": "time_window",
                            "value": "1h",
                            "count": ">10"
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "valid_time.json"
        with open(rules_file, 'w') as f:
            json.dump(valid_time_rule, f)
        
        rules = self.engine.load_rules(rules_file, enable_yaml=False)
        assert len(rules) == 1
        
        # Invalid time window format
        invalid_time_rule = {
            "rules": [
                {
                    "id": "invalid_time",
                    "name": "Invalid Time Rule",
                    "description": "Rule with invalid time window",
                    "level": "MEDIUM",
                    "conditions": [
                        {
                            "field": "event_type", 
                            "operator": "time_window",
                            "value": "invalid_time",  # Invalid format
                            "count": ">10"
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "invalid_time.json"
        with open(rules_file, 'w') as f:
            json.dump(invalid_time_rule, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Time window value must be in format" in str(exc_info.value)
    
    def test_duplicate_rule_ids(self):
        """Test detection of duplicate rule IDs"""
        duplicate_rules = {
            "rules": [
                {
                    "id": "duplicate_id",
                    "name": "First Rule",
                    "description": "First rule with duplicate ID",
                    "level": "HIGH",
                    "conditions": [{"field": "domain", "operator": "equals", "value": "test1.com"}]
                },
                {
                    "id": "duplicate_id",  # Duplicate ID
                    "name": "Second Rule", 
                    "description": "Second rule with duplicate ID",
                    "level": "MEDIUM",
                    "conditions": [{"field": "domain", "operator": "equals", "value": "test2.com"}]
                }
            ]
        }
        
        rules_file = self.temp_dir / "duplicates.json"
        with open(rules_file, 'w') as f:
            json.dump(duplicate_rules, f)
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(rules_file, enable_yaml=False)
        
        assert "Duplicate rule IDs" in str(exc_info.value)
        assert "duplicate_id" in str(exc_info.value)
    
    def test_nonexistent_rules_path(self):
        """Test handling of nonexistent rules path"""
        nonexistent_path = self.temp_dir / "nonexistent.json"
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(nonexistent_path, enable_yaml=False)
        
        assert "Rules path does not exist" in str(exc_info.value)
    
    def test_empty_rules_directory(self):
        """Test handling of directory with no rule files"""
        empty_dir = self.temp_dir / "empty"
        empty_dir.mkdir()
        
        with pytest.raises(RuleError) as exc_info:
            self.engine.load_rules(empty_dir, enable_yaml=False)
        
        assert "No valid rules found" in str(exc_info.value)
    
    def test_validate_rules_syntax(self):
        """Test rule syntax validation function"""
        # Valid rules
        valid_rules = {
            "rules": [
                {
                    "id": "syntax_test",
                    "name": "Syntax Test Rule",
                    "description": "Rule for syntax validation testing",
                    "level": "INFO",
                    "conditions": [{"field": "domain", "operator": "equals", "value": "test.com"}]
                }
            ]
        }
        
        rules_file = self.temp_dir / "syntax_test.json"
        with open(rules_file, 'w') as f:
            json.dump(valid_rules, f)
        
        result = self.engine.validate_rules_syntax(rules_file, enable_yaml=False)
        
        assert result['valid'] is True
        assert result['rules_count'] == 1
        assert len(result['errors']) == 0
    
    def test_validate_rules_syntax_with_warnings(self):
        """Test rule syntax validation with warnings"""
        rules_with_warnings = {
            "rules": [
                {
                    "id": "warning_test",
                    "name": "Warning Test Rule",
                    "description": "Rule that should generate warnings",
                    "level": "INFO",
                    "conditions": [
                        {
                            "field": "url",
                            "operator": "regex", 
                            "pattern": ".*"  # Very broad pattern
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "warning_test.json"
        with open(rules_file, 'w') as f:
            json.dump(rules_with_warnings, f)
        
        result = self.engine.validate_rules_syntax(rules_file, enable_yaml=False)
        
        assert result['valid'] is True
        assert len(result['warnings']) > 0
        assert "broad regex pattern" in result['warnings'][0]


class TestRuleConditionValidation:
    """Test specific condition validation scenarios"""
    
    def setup_method(self):
        self.engine = RuleEngine()
    
    def test_validate_equals_condition(self):
        """Test validation of equals condition"""
        condition = {
            "field": "domain",
            "operator": "equals",
            "value": "example.com"
        }
        
        validated = self.engine._validate_condition(condition)
        assert validated == condition
    
    def test_validate_in_condition(self):
        """Test validation of 'in' condition"""
        condition = {
            "field": "event_type",
            "operator": "in", 
            "values": ["visit", "download"]
        }
        
        validated = self.engine._validate_condition(condition)
        assert validated == condition
    
    def test_validate_regex_condition(self):
        """Test validation of regex condition"""
        condition = {
            "field": "url",
            "operator": "regex",
            "pattern": r"https?://.*\.exe$"
        }
        
        validated = self.engine._validate_condition(condition)
        assert validated == condition
    
    def test_validate_numeric_condition(self):
        """Test validation of numeric conditions"""
        condition = {
            "field": "rowid",
            "operator": "greater_than",
            "value": "100"
        }
        
        validated = self.engine._validate_condition(condition)
        assert validated == condition
    
    def test_missing_required_condition_fields(self):
        """Test validation with missing required fields"""
        # Missing operator
        with pytest.raises(RuleError) as exc_info:
            self.engine._validate_condition({"field": "domain"})
        assert "missing required 'operator'" in str(exc_info.value)
        
        # Missing field
        with pytest.raises(RuleError) as exc_info:
            self.engine._validate_condition({"operator": "equals"})
        assert "missing required 'field'" in str(exc_info.value)
    
    def test_operator_specific_validation(self):
        """Test operator-specific validation requirements"""
        # 'in' operator without 'values'
        with pytest.raises(RuleError) as exc_info:
            self.engine._validate_condition({
                "field": "domain",
                "operator": "in"
            })
        assert "requires 'values' field" in str(exc_info.value)
        
        # 'regex' operator without 'pattern'
        with pytest.raises(RuleError) as exc_info:
            self.engine._validate_condition({
                "field": "url",
                "operator": "regex"
            })
        assert "requires 'pattern' field" in str(exc_info.value)
        
        # 'time_window' operator without required fields
        with pytest.raises(RuleError) as exc_info:
            self.engine._validate_condition({
                "field": "event_type",
                "operator": "time_window"
            })
        assert "requires 'value' field" in str(exc_info.value)


class TestRuleEvaluation:
    """Test rule evaluation and matching functionality"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.engine = RuleEngine()
        
        # Create sample events for testing
        self.sample_event = UnifiedEvent(
            timestamp_utc="2024-01-15T10:30:00Z",
            browser="chrome",
            profile="default",
            artifact="history",
            event_type="visit",
            url="https://malicious.example.com/path",
            domain="malicious.example.com",
            title="Malicious Site",
            download_path=None,
            file_name=None,
            file_hash_sha256=None,
            cookie_name=None,
            cookie_domain=None,
            login_username_hint=None,
            storage_key=None,
            process_note="Suspicious activity detected",
            src_path="/path/to/history",
            rowid=123,
            rule_hits=[]
        )
        
        self.download_event = UnifiedEvent(
            timestamp_utc="2024-01-15T10:35:00Z",
            browser="chrome",
            profile="default",
            artifact="downloads",
            event_type="download",
            url="https://example.com/malware.exe",
            domain="example.com",
            title=None,
            download_path="/downloads/malware.exe",
            file_name="malware.exe",
            file_hash_sha256="abc123def456",
            cookie_name=None,
            cookie_domain=None,
            login_username_hint=None,
            storage_key=None,
            process_note=None,
            src_path="/path/to/downloads",
            rowid=456,
            rule_hits=[]
        )
    
    def test_evaluate_equals_condition(self):
        """Test evaluation of equals condition"""
        rule = Rule(
            id="test_equals",
            name="Test Equals",
            description="Test equals condition",
            level="HIGH",
            conditions=[
                {
                    "field": "domain",
                    "operator": "equals",
                    "value": "malicious.example.com"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 1
        assert findings[0].rule_id == "test_equals"
        assert findings[0].level == "HIGH"
        assert "domain equals" in findings[0].rationale
    
    def test_evaluate_contains_condition(self):
        """Test evaluation of contains condition"""
        rule = Rule(
            id="test_contains",
            name="Test Contains",
            description="Test contains condition",
            level="MEDIUM",
            conditions=[
                {
                    "field": "url",
                    "operator": "contains",
                    "value": "malicious"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 1
        assert findings[0].rule_id == "test_contains"
        assert "url contains" in findings[0].rationale
    
    def test_evaluate_in_condition(self):
        """Test evaluation of 'in' condition"""
        rule = Rule(
            id="test_in",
            name="Test In",
            description="Test in condition",
            level="LOW",
            conditions=[
                {
                    "field": "event_type",
                    "operator": "in",
                    "values": ["visit", "download"]
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 1
        assert findings[0].rule_id == "test_in"
        assert "event_type is in" in findings[0].rationale
    
    def test_evaluate_regex_condition(self):
        """Test evaluation of regex condition"""
        rule = Rule(
            id="test_regex",
            name="Test Regex",
            description="Test regex condition",
            level="HIGH",
            conditions=[
                {
                    "field": "file_name",
                    "operator": "regex",
                    "pattern": r".*\.exe$"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.download_event, [rule])
        
        assert len(findings) == 1
        assert findings[0].rule_id == "test_regex"
        assert "matches pattern" in findings[0].rationale
    
    def test_evaluate_starts_with_condition(self):
        """Test evaluation of starts_with condition"""
        rule = Rule(
            id="test_starts_with",
            name="Test Starts With",
            description="Test starts_with condition",
            level="INFO",
            conditions=[
                {
                    "field": "url",
                    "operator": "starts_with",
                    "value": "https://"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 1
        assert "starts with" in findings[0].rationale
    
    def test_evaluate_ends_with_condition(self):
        """Test evaluation of ends_with condition"""
        rule = Rule(
            id="test_ends_with",
            name="Test Ends With",
            description="Test ends_with condition",
            level="MEDIUM",
            conditions=[
                {
                    "field": "file_name",
                    "operator": "ends_with",
                    "value": ".exe"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.download_event, [rule])
        
        assert len(findings) == 1
        assert "ends with" in findings[0].rationale
    
    def test_evaluate_numeric_conditions(self):
        """Test evaluation of numeric conditions"""
        rule_gt = Rule(
            id="test_greater_than",
            name="Test Greater Than",
            description="Test greater_than condition",
            level="LOW",
            conditions=[
                {
                    "field": "rowid",
                    "operator": "greater_than",
                    "value": "100"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule_gt])
        
        assert len(findings) == 1
        assert ">" in findings[0].rationale
    
    def test_evaluate_multiple_conditions_and_logic(self):
        """Test evaluation with multiple conditions (AND logic)"""
        rule = Rule(
            id="test_multiple",
            name="Test Multiple Conditions",
            description="Test multiple conditions with AND logic",
            level="HIGH",
            conditions=[
                {
                    "field": "event_type",
                    "operator": "equals",
                    "value": "visit"
                },
                {
                    "field": "domain",
                    "operator": "contains",
                    "value": "malicious"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 1
        assert "event_type equals" in findings[0].rationale
        assert "domain contains" in findings[0].rationale
    
    def test_evaluate_no_match(self):
        """Test evaluation when conditions don't match"""
        rule = Rule(
            id="test_no_match",
            name="Test No Match",
            description="Test rule that shouldn't match",
            level="HIGH",
            conditions=[
                {
                    "field": "domain",
                    "operator": "equals",
                    "value": "nonexistent.com"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 0
    
    def test_evaluate_null_field_handling(self):
        """Test handling of null/None field values"""
        rule = Rule(
            id="test_null_handling",
            name="Test Null Handling",
            description="Test handling of null fields",
            level="INFO",
            conditions=[
                {
                    "field": "cookie_name",
                    "operator": "not_equals",
                    "value": "test"
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        # Should match because cookie_name is None and None != "test"
        assert len(findings) == 1
    
    def test_evaluate_case_insensitive_matching(self):
        """Test case-insensitive matching"""
        rule = Rule(
            id="test_case_insensitive",
            name="Test Case Insensitive",
            description="Test case insensitive matching",
            level="MEDIUM",
            conditions=[
                {
                    "field": "domain",
                    "operator": "contains",
                    "value": "MALICIOUS"  # Uppercase
                }
            ]
        )
        
        findings = self.engine.evaluate_event(self.sample_event, [rule])
        
        assert len(findings) == 1  # Should match despite case difference


class TestTimeWindowEvaluation:
    """Test time-based heuristic rule evaluation"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.engine = RuleEngine()
        
        # Create multiple events with different timestamps
        self.events = [
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:00:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/file1.exe",
                domain="example.com", file_name="file1.exe",
                src_path="/path", rowid=1, rule_hits=[]
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:05:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/file2.exe",
                domain="example.com", file_name="file2.exe",
                src_path="/path", rowid=2, rule_hits=[]
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:10:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/file3.exe",
                domain="example.com", file_name="file3.exe",
                src_path="/path", rowid=3, rule_hits=[]
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-15T11:00:00Z",  # 1 hour later
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/file4.exe",
                domain="example.com", file_name="file4.exe",
                src_path="/path", rowid=4, rule_hits=[]
            )
        ]
    
    def test_time_window_rule_evaluation(self):
        """Test time window rule evaluation"""
        rule = Rule(
            id="bulk_downloads",
            name="Bulk Downloads",
            description="Multiple downloads in short time",
            level="MEDIUM",
            conditions=[
                {
                    "field": "event_type",
                    "operator": "equals",
                    "value": "download"
                },
                {
                    "field": "event_type",
                    "operator": "time_window",
                    "value": "30m",
                    "count": ">2"
                }
            ]
        )
        
        findings = self.engine.evaluate_events_batch(self.events, [rule])
        
        # Should find one time window with 3 downloads in 30 minutes
        assert len(findings) == 1
        assert findings[0].rule_id == "bulk_downloads"
        assert "3 matching events within 30m" in findings[0].rationale
    
    def test_time_window_no_match(self):
        """Test time window rule when threshold not met"""
        rule = Rule(
            id="many_downloads",
            name="Many Downloads",
            description="Too many downloads",
            level="HIGH",
            conditions=[
                {
                    "field": "event_type",
                    "operator": "equals",
                    "value": "download"
                },
                {
                    "field": "event_type",
                    "operator": "time_window",
                    "value": "5m",
                    "count": ">5"  # Threshold too high
                }
            ]
        )
        
        findings = self.engine.evaluate_events_batch(self.events, [rule])
        
        assert len(findings) == 0
    
    def test_parse_time_window_formats(self):
        """Test parsing of different time window formats"""
        assert self.engine._parse_time_window("30s") == 30
        assert self.engine._parse_time_window("5m") == 300
        assert self.engine._parse_time_window("2h") == 7200
        assert self.engine._parse_time_window("1d") == 86400
    
    def test_parse_count_conditions(self):
        """Test parsing of count conditions"""
        assert self.engine._parse_count_condition(">5") == ('>', 5)
        assert self.engine._parse_count_condition("<=10") == ('<=', 10)
        assert self.engine._parse_count_condition("=3") == ('=', 3)
        assert self.engine._parse_count_condition(">=2") == ('>=', 2)
        assert self.engine._parse_count_condition("<100") == ('<', 100)
    
    def test_check_count_conditions(self):
        """Test count condition checking"""
        assert self.engine._check_count_condition(10, '>', 5) is True
        assert self.engine._check_count_condition(3, '>', 5) is False
        assert self.engine._check_count_condition(5, '=', 5) is True
        assert self.engine._check_count_condition(10, '<=', 15) is True
        assert self.engine._check_count_condition(20, '<=', 15) is False


class TestIOCMatching:
    """Test IOC pattern matching functionality"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.engine = RuleEngine()
    
    def test_match_domain_patterns(self):
        """Test domain pattern matching"""
        text = "Visit malicious.example.com and suspicious.test.org for more info"
        
        iocs = self.engine.match_ioc_patterns(text)
        
        assert "malicious.example.com" in iocs['domains']
        assert "suspicious.test.org" in iocs['domains']
        assert len(iocs['domains']) == 2
    
    def test_match_ip_patterns(self):
        """Test IP address pattern matching"""
        text = "Connect to 192.168.1.1 and 10.0.0.1 but not 999.999.999.999"
        
        iocs = self.engine.match_ioc_patterns(text)
        
        assert "192.168.1.1" in iocs['ips']
        assert "10.0.0.1" in iocs['ips']
        assert "999.999.999.999" not in iocs['ips']  # Invalid IP
    
    def test_match_hash_patterns(self):
        """Test hash pattern matching"""
        text = """
        MD5: d41d8cd98f00b204e9800998ecf8427e
        SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
        SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        """
        
        iocs = self.engine.match_ioc_patterns(text)
        
        assert "d41d8cd98f00b204e9800998ecf8427e" in iocs['hashes']
        assert "da39a3ee5e6b4b0d3255bfef95601890afd80709" in iocs['hashes']
        assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in iocs['hashes']
    
    def test_match_url_patterns(self):
        """Test URL pattern matching"""
        text = "Visit https://example.com/path and http://test.org/file.exe"
        
        iocs = self.engine.match_ioc_patterns(text)
        
        assert "https://example.com/path" in iocs['urls']
        assert "http://test.org/file.exe" in iocs['urls']
    
    def test_match_email_patterns(self):
        """Test email pattern matching"""
        text = "Contact admin@example.com or support@test.org for help"
        
        iocs = self.engine.match_ioc_patterns(text)
        
        assert "admin@example.com" in iocs['emails']
        assert "support@test.org" in iocs['emails']
    
    def test_match_empty_text(self):
        """Test IOC matching with empty text"""
        iocs = self.engine.match_ioc_patterns("")
        
        assert iocs == {}
    
    def test_match_no_iocs(self):
        """Test text with no IOCs"""
        text = "This is just normal text with no indicators"
        
        iocs = self.engine.match_ioc_patterns(text)
        
        for ioc_type in iocs:
            assert len(iocs[ioc_type]) == 0


class TestRuleEngineIntegration:
    """Integration tests for complete rule engine functionality"""
    
    def setup_method(self):
        """Set up test fixtures"""
        self.engine = RuleEngine()
        self.temp_dir = Path(tempfile.mkdtemp())
    
    def teardown_method(self):
        """Clean up test fixtures"""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_complete_rule_evaluation_workflow(self):
        """Test complete workflow from rule loading to evaluation"""
        # Create rule file
        rules_data = {
            "rules": [
                {
                    "id": "suspicious_executable",
                    "name": "Suspicious Executable Download",
                    "description": "Download of executable file",
                    "level": "HIGH",
                    "conditions": [
                        {
                            "field": "event_type",
                            "operator": "equals",
                            "value": "download"
                        },
                        {
                            "field": "file_name",
                            "operator": "regex",
                            "pattern": r".*\.(exe|scr|bat|cmd)$"
                        }
                    ]
                },
                {
                    "id": "bulk_activity",
                    "name": "Bulk Activity",
                    "description": "Multiple events in short time",
                    "level": "MEDIUM",
                    "conditions": [
                        {
                            "field": "event_type",
                            "operator": "equals",
                            "value": "download"
                        },
                        {
                            "field": "event_type",
                            "operator": "time_window",
                            "value": "10m",
                            "count": ">1"
                        }
                    ]
                }
            ]
        }
        
        rules_file = self.temp_dir / "test_rules.json"
        with open(rules_file, 'w') as f:
            json.dump(rules_data, f)
        
        # Load rules
        rules = self.engine.load_rules(rules_file, enable_yaml=False)
        
        # Create test events
        events = [
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:00:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/malware.exe",
                domain="example.com", file_name="malware.exe",
                src_path="/path", rowid=1, rule_hits=[]
            ),
            UnifiedEvent(
                timestamp_utc="2024-01-15T10:05:00Z",
                browser="chrome", profile="default", artifact="downloads",
                event_type="download", url="https://example.com/script.bat",
                domain="example.com", file_name="script.bat",
                src_path="/path", rowid=2, rule_hits=[]
            )
        ]
        
        # Evaluate rules
        findings = self.engine.evaluate_events_batch(events, rules)
        
        # Should find both individual executable downloads and bulk activity
        assert len(findings) >= 3  # 2 executable + 1 bulk activity
        
        rule_ids = {f.rule_id for f in findings}
        assert "suspicious_executable" in rule_ids
        assert "bulk_activity" in rule_ids
    
    def test_error_handling_in_evaluation(self):
        """Test error handling during rule evaluation"""
        # Rule with invalid regex (should be caught during loading, but test runtime handling)
        rule = Rule(
            id="test_error_handling",
            name="Test Error Handling",
            description="Test error handling in evaluation",
            level="LOW",
            conditions=[
                {
                    "field": "url",
                    "operator": "regex",
                    "pattern": "[invalid"  # This should be caught during validation
                }
            ]
        )
        
        event = UnifiedEvent(
            timestamp_utc="2024-01-15T10:00:00Z",
            browser="chrome", profile="default", artifact="history",
            event_type="visit", url="https://example.com",
            domain="example.com", src_path="/path", rowid=1, rule_hits=[]
        )
        
        # Should handle gracefully and not crash
        findings = self.engine.evaluate_event(event, [rule])
        
        # Should not match due to invalid regex
        assert len(findings) == 0