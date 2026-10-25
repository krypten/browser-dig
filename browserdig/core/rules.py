"""
Rule engine for BrowserDig

Handles rule loading, parsing, and evaluation for IOC detection.
"""

import json
import re
import ipaddress
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any, Optional, Union
from dataclasses import dataclass
from .timeline import UnifiedEvent
from .exceptions import RuleError

# Optional YAML support
try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


@dataclass
class Rule:
    """Represents a detection rule"""
    id: str
    name: str
    description: str
    level: str
    conditions: List[Dict[str, Any]]


@dataclass 
class Finding:
    """Represents a rule match finding"""
    rule_id: str
    rule_name: str
    level: str
    event: UnifiedEvent
    rationale: str


class RuleEngine:
    """
    Rule engine for evaluating events against detection rules.
    """
    
    VALID_LEVELS = {'HIGH', 'MEDIUM', 'LOW', 'INFO'}
    VALID_OPERATORS = {
        'equals', 'not_equals', 'contains', 'not_contains', 
        'starts_with', 'ends_with', 'regex', 'in', 'not_in',
        'greater_than', 'less_than', 'time_window'
    }
    VALID_FIELDS = {
        'timestamp_utc', 'browser', 'profile', 'artifact', 'event_type',
        'url', 'domain', 'title', 'download_path', 'file_name', 
        'file_hash_sha256', 'cookie_name', 'cookie_domain', 
        'login_username_hint', 'storage_key', 'process_note', 'src_path', 'rowid'
    }
    
    def load_rules(self, rules_path: Path, enable_yaml: bool = False) -> List[Rule]:
        """
        Load rules from YAML or JSON files with comprehensive validation.
        
        Args:
            rules_path: Path to rules file or directory
            enable_yaml: Whether to attempt YAML parsing
            
        Returns:
            List of validated Rule objects
            
        Raises:
            RuleError: If rules cannot be loaded or are invalid
        """
        if not rules_path.exists():
            raise RuleError(f"Rules path does not exist: {rules_path}")
        
        rules = []
        
        if rules_path.is_file():
            rules.extend(self._load_rules_file(rules_path, enable_yaml))
        elif rules_path.is_dir():
            # Load all rule files from directory
            for file_path in rules_path.rglob('*.yaml'):
                if enable_yaml and YAML_AVAILABLE:
                    rules.extend(self._load_rules_file(file_path, True))
            for file_path in rules_path.rglob('*.yml'):
                if enable_yaml and YAML_AVAILABLE:
                    rules.extend(self._load_rules_file(file_path, True))
            for file_path in rules_path.rglob('*.json'):
                rules.extend(self._load_rules_file(file_path, False))
        
        if not rules:
            raise RuleError(f"No valid rules found in: {rules_path}")
        
        # Validate for duplicate rule IDs
        rule_ids = [rule.id for rule in rules]
        duplicates = set([x for x in rule_ids if rule_ids.count(x) > 1])
        if duplicates:
            raise RuleError(f"Duplicate rule IDs found: {', '.join(duplicates)}")
        
        return rules
    
    def _load_rules_file(self, file_path: Path, use_yaml: bool) -> List[Rule]:
        """Load rules from a single file."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            if use_yaml and YAML_AVAILABLE:
                try:
                    data = yaml.safe_load(content)
                except yaml.YAMLError as e:
                    raise RuleError(f"YAML parsing error in {file_path}: {e}")
            else:
                try:
                    data = json.loads(content)
                except json.JSONDecodeError as e:
                    raise RuleError(f"JSON parsing error in {file_path} at line {e.lineno}: {e.msg}")
            
            if not isinstance(data, dict) or 'rules' not in data:
                raise RuleError(f"Invalid rule file format in {file_path}: missing 'rules' key")
            
            rules = []
            for i, rule_data in enumerate(data['rules']):
                try:
                    rule = self._parse_rule(rule_data, file_path, i)
                    rules.append(rule)
                except RuleError as e:
                    raise RuleError(f"Error in rule {i} of {file_path}: {e}")
            
            return rules
            
        except (OSError, IOError) as e:
            raise RuleError(f"Cannot read rules file {file_path}: {e}")
    
    def _parse_rule(self, rule_data: Dict[str, Any], file_path: Path, rule_index: int) -> Rule:
        """Parse and validate a single rule."""
        if not isinstance(rule_data, dict):
            raise RuleError("Rule must be a dictionary")
        
        # Validate required fields
        required_fields = ['id', 'name', 'description', 'level', 'conditions']
        for field in required_fields:
            if field not in rule_data:
                raise RuleError(f"Missing required field: {field}")
        
        rule_id = rule_data['id']
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise RuleError("Rule ID must be a non-empty string")
        
        name = rule_data['name']
        if not isinstance(name, str) or not name.strip():
            raise RuleError("Rule name must be a non-empty string")
        
        description = rule_data['description']
        if not isinstance(description, str) or not description.strip():
            raise RuleError("Rule description must be a non-empty string")
        
        level = rule_data['level'].upper()
        if level not in self.VALID_LEVELS:
            raise RuleError(f"Invalid level '{level}'. Must be one of: {', '.join(sorted(self.VALID_LEVELS))}")
        
        conditions = rule_data['conditions']
        if not isinstance(conditions, list) or not conditions:
            raise RuleError("Conditions must be a non-empty list")
        
        # Validate each condition
        validated_conditions = []
        for i, condition in enumerate(conditions):
            try:
                validated_condition = self._validate_condition(condition)
                validated_conditions.append(validated_condition)
            except RuleError as e:
                raise RuleError(f"Invalid condition {i}: {e}")
        
        return Rule(
            id=rule_id,
            name=name,
            description=description,
            level=level,
            conditions=validated_conditions
        )
    
    def _validate_condition(self, condition: Dict[str, Any]) -> Dict[str, Any]:
        """Validate a single rule condition."""
        if not isinstance(condition, dict):
            raise RuleError("Condition must be a dictionary")
        
        # Required fields
        if 'field' not in condition:
            raise RuleError("Condition missing required 'field'")
        if 'operator' not in condition:
            raise RuleError("Condition missing required 'operator'")
        
        field = condition['field']
        if field not in self.VALID_FIELDS:
            raise RuleError(f"Invalid field '{field}'. Must be one of: {', '.join(sorted(self.VALID_FIELDS))}")
        
        operator = condition['operator']
        if operator not in self.VALID_OPERATORS:
            raise RuleError(f"Invalid operator '{operator}'. Must be one of: {', '.join(sorted(self.VALID_OPERATORS))}")
        
        # Validate operator-specific requirements
        if operator in ['equals', 'not_equals', 'contains', 'not_contains', 'starts_with', 'ends_with']:
            if 'value' not in condition:
                raise RuleError(f"Operator '{operator}' requires 'value' field")
        elif operator in ['in', 'not_in']:
            if 'values' not in condition:
                raise RuleError(f"Operator '{operator}' requires 'values' field")
            if not isinstance(condition['values'], list):
                raise RuleError(f"Operator '{operator}' requires 'values' to be a list")
        elif operator == 'regex':
            if 'pattern' not in condition:
                raise RuleError("Operator 'regex' requires 'pattern' field")
            # Validate regex pattern
            try:
                re.compile(condition['pattern'])
            except re.error as e:
                raise RuleError(f"Invalid regex pattern: {e}")
        elif operator in ['greater_than', 'less_than']:
            if 'value' not in condition:
                raise RuleError(f"Operator '{operator}' requires 'value' field")
            try:
                float(condition['value'])
            except (ValueError, TypeError):
                raise RuleError(f"Operator '{operator}' requires numeric 'value'")
        elif operator == 'time_window':
            if 'value' not in condition:
                raise RuleError("Operator 'time_window' requires 'value' field (e.g., '1h', '30m')")
            if 'count' not in condition:
                raise RuleError("Operator 'time_window' requires 'count' field (e.g., '>10')")
            
            # Validate time window format
            time_value = condition['value']
            if not isinstance(time_value, str) or not re.match(r'^\d+[smhd]$', time_value):
                raise RuleError("Time window value must be in format like '1h', '30m', '5s', '2d'")
            
            # Validate count format
            count_value = condition['count']
            if not isinstance(count_value, str) or not re.match(r'^[><=]\d+$', count_value):
                raise RuleError("Count value must be in format like '>10', '<=5', '=3'")
        
        return condition
    
    def validate_rules_syntax(self, rules_path: Path, enable_yaml: bool = False) -> Dict[str, Any]:
        """
        Validate rule syntax and return detailed validation results.
        
        Returns:
            Dictionary with validation results including errors and warnings
        """
        result = {
            'valid': True,
            'errors': [],
            'warnings': [],
            'rules_count': 0,
            'files_processed': []
        }
        
        try:
            rules = self.load_rules(rules_path, enable_yaml)
            result['rules_count'] = len(rules)
            
            # Additional validation warnings
            for rule in rules:
                # Check for potentially problematic patterns
                for condition in rule.conditions:
                    if condition.get('operator') == 'regex':
                        pattern = condition.get('pattern', '')
                        if '.*' in pattern and len(pattern) < 10:
                            result['warnings'].append(
                                f"Rule '{rule.id}': Very broad regex pattern may cause performance issues"
                            )
                    
                    if condition.get('operator') == 'time_window':
                        time_val = condition.get('value', '')
                        if time_val.endswith('s') and int(time_val[:-1]) < 10:
                            result['warnings'].append(
                                f"Rule '{rule.id}': Very short time window may produce false positives"
                            )
            
        except RuleError as e:
            result['valid'] = False
            result['errors'].append(str(e))
        
        return result
    
    def evaluate_event(self, event: UnifiedEvent, rules: List[Rule]) -> List[Finding]:
        """
        Apply rules to event and generate findings.
        
        Args:
            event: UnifiedEvent to evaluate
            rules: List of rules to apply
            
        Returns:
            List of Finding objects for matching rules
        """
        findings = []
        
        for rule in rules:
            if self._evaluate_rule_conditions(event, rule.conditions):
                rationale = self._generate_rationale(event, rule)
                finding = Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    level=rule.level,
                    event=event,
                    rationale=rationale
                )
                findings.append(finding)
        
        return findings
    
    def evaluate_events_batch(self, events: List[UnifiedEvent], rules: List[Rule]) -> List[Finding]:
        """
        Evaluate multiple events against rules, including time-based heuristics.
        
        Args:
            events: List of events to evaluate
            rules: List of rules to apply
            
        Returns:
            List of all findings from batch evaluation
        """
        findings = []
        
        # Separate time-based and individual event rules
        time_based_rules = [rule for rule in rules if self._has_time_window_condition(rule)]
        individual_rules = [rule for rule in rules if not self._has_time_window_condition(rule)]
        
        # First pass: evaluate individual event rules (no time window conditions)
        for event in events:
            event_findings = self.evaluate_event(event, individual_rules)
            findings.extend(event_findings)
        
        # Second pass: evaluate time-based heuristic rules
        for rule in time_based_rules:
            heuristic_findings = self._evaluate_time_window_rule(events, rule)
            findings.extend(heuristic_findings)
        
        return findings
    
    def _evaluate_rule_conditions(self, event: UnifiedEvent, conditions: List[Dict[str, Any]]) -> bool:
        """Evaluate all conditions for a rule against an event (AND logic)."""
        for condition in conditions:
            if not self._evaluate_single_condition(event, condition):
                return False
        return True
    
    def _evaluate_single_condition(self, event: UnifiedEvent, condition: Dict[str, Any]) -> bool:
        """Evaluate a single condition against an event."""
        field = condition['field']
        operator = condition['operator']
        
        # Get field value from event
        field_value = getattr(event, field, None)
        
        # Handle None values
        if field_value is None:
            return operator in ['not_equals', 'not_contains', 'not_in']
        
        # Convert to string for most operations
        field_str = str(field_value) if field_value is not None else ""
        
        # Apply operator
        if operator == 'equals':
            return field_str == str(condition['value'])
        elif operator == 'not_equals':
            return field_str != str(condition['value'])
        elif operator == 'contains':
            return str(condition['value']).lower() in field_str.lower()
        elif operator == 'not_contains':
            return str(condition['value']).lower() not in field_str.lower()
        elif operator == 'starts_with':
            return field_str.lower().startswith(str(condition['value']).lower())
        elif operator == 'ends_with':
            return field_str.lower().endswith(str(condition['value']).lower())
        elif operator == 'in':
            return field_str in [str(v) for v in condition['values']]
        elif operator == 'not_in':
            return field_str not in [str(v) for v in condition['values']]
        elif operator == 'regex':
            try:
                pattern = re.compile(condition['pattern'], re.IGNORECASE)
                return bool(pattern.search(field_str))
            except re.error:
                return False
        elif operator == 'greater_than':
            try:
                return float(field_str) > float(condition['value'])
            except (ValueError, TypeError):
                return False
        elif operator == 'less_than':
            try:
                return float(field_str) < float(condition['value'])
            except (ValueError, TypeError):
                return False
        elif operator == 'time_window':
            # Time window conditions are handled separately in batch evaluation
            return True
        
        return False
    
    def _has_time_window_condition(self, rule: Rule) -> bool:
        """Check if rule has time window conditions."""
        return any(condition.get('operator') == 'time_window' for condition in rule.conditions)
    
    def _evaluate_time_window_rule(self, events: List[UnifiedEvent], rule: Rule) -> List[Finding]:
        """Evaluate time-based heuristic rules across multiple events."""
        findings = []
        
        # Find time window conditions
        time_conditions = [c for c in rule.conditions if c.get('operator') == 'time_window']
        non_time_conditions = [c for c in rule.conditions if c.get('operator') != 'time_window']
        
        for time_condition in time_conditions:
            # Parse time window
            time_value = time_condition['value']
            count_condition = time_condition['count']
            
            window_seconds = self._parse_time_window(time_value)
            count_operator, count_threshold = self._parse_count_condition(count_condition)
            
            # Group events by time windows
            matching_events = []
            for event in events:
                # Check non-time conditions first
                if all(self._evaluate_single_condition(event, cond) for cond in non_time_conditions):
                    matching_events.append(event)
            
            # Sort by timestamp
            matching_events.sort(key=lambda e: e.timestamp_utc)
            
            # Check time windows
            for i, event in enumerate(matching_events):
                window_start = self._parse_timestamp(event.timestamp_utc)
                window_end = window_start + timedelta(seconds=window_seconds)
                
                # Count events in window
                window_count = 0
                window_events = []
                for other_event in matching_events[i:]:
                    other_time = self._parse_timestamp(other_event.timestamp_utc)
                    if other_time <= window_end:
                        window_count += 1
                        window_events.append(other_event)
                    else:
                        break
                
                # Check if count condition is met
                if self._check_count_condition(window_count, count_operator, count_threshold):
                    # Create finding for the first event in the window
                    rationale = f"Found {window_count} matching events within {time_value} window"
                    finding = Finding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        level=rule.level,
                        event=event,
                        rationale=rationale
                    )
                    findings.append(finding)
                    
                    # Skip overlapping windows
                    break
        
        return findings
    
    def _parse_time_window(self, time_value: str) -> int:
        """Parse time window string to seconds."""
        if time_value.endswith('s'):
            return int(time_value[:-1])
        elif time_value.endswith('m'):
            return int(time_value[:-1]) * 60
        elif time_value.endswith('h'):
            return int(time_value[:-1]) * 3600
        elif time_value.endswith('d'):
            return int(time_value[:-1]) * 86400
        else:
            raise ValueError(f"Invalid time window format: {time_value}")
    
    def _parse_count_condition(self, count_condition: str) -> tuple[str, int]:
        """Parse count condition string."""
        if count_condition.startswith('>='):
            return '>=', int(count_condition[2:])
        elif count_condition.startswith('<='):
            return '<=', int(count_condition[2:])
        elif count_condition.startswith('>'):
            return '>', int(count_condition[1:])
        elif count_condition.startswith('<'):
            return '<', int(count_condition[1:])
        elif count_condition.startswith('='):
            return '=', int(count_condition[1:])
        else:
            raise ValueError(f"Invalid count condition format: {count_condition}")
    
    def _check_count_condition(self, actual_count: int, operator: str, threshold: int) -> bool:
        """Check if count meets the condition."""
        if operator == '>':
            return actual_count > threshold
        elif operator == '>=':
            return actual_count >= threshold
        elif operator == '<':
            return actual_count < threshold
        elif operator == '<=':
            return actual_count <= threshold
        elif operator == '=':
            return actual_count == threshold
        return False
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse RFC3339 timestamp string to datetime object."""
        try:
            # Handle various timestamp formats
            if timestamp_str.endswith('Z'):
                return datetime.fromisoformat(timestamp_str[:-1] + '+00:00')
            else:
                return datetime.fromisoformat(timestamp_str)
        except ValueError:
            # Fallback for other formats
            try:
                return datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S')
            except ValueError:
                return datetime.now()  # Fallback to current time
    
    def _generate_rationale(self, event: UnifiedEvent, rule: Rule) -> str:
        """Generate human-readable rationale for why rule matched."""
        rationales = []
        
        for condition in rule.conditions:
            field = condition['field']
            operator = condition['operator']
            field_value = getattr(event, field, None)
            
            if operator == 'equals':
                rationales.append(f"{field} equals '{condition['value']}'")
            elif operator == 'contains':
                rationales.append(f"{field} contains '{condition['value']}'")
            elif operator == 'in':
                rationales.append(f"{field} is in {condition['values']}")
            elif operator == 'regex':
                rationales.append(f"{field} matches pattern '{condition['pattern']}'")
            elif operator == 'starts_with':
                rationales.append(f"{field} starts with '{condition['value']}'")
            elif operator == 'ends_with':
                rationales.append(f"{field} ends with '{condition['value']}'")
            elif operator == 'greater_than':
                rationales.append(f"{field} ({field_value}) > {condition['value']}")
            elif operator == 'less_than':
                rationales.append(f"{field} ({field_value}) < {condition['value']}")
            elif operator == 'time_window':
                rationales.append(f"Time-based pattern: {condition['count']} events in {condition['value']}")
        
        return "; ".join(rationales)
    
    def match_ioc_patterns(self, text: str) -> Dict[str, List[str]]:
        """
        Extract IOC patterns from text using regex matching.
        
        Args:
            text: Text to search for IOCs
            
        Returns:
            Dictionary with IOC types as keys and lists of matches as values
        """
        if not text:
            return {}
        
        iocs = {
            'domains': [],
            'ips': [],
            'hashes': [],
            'urls': [],
            'emails': []
        }
        
        # Domain pattern (basic)
        domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, text, re.IGNORECASE)
        iocs['domains'] = list(set(domains))
        
        # IP address pattern
        ip_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        ips = re.findall(ip_pattern, text)
        # Validate IPs
        valid_ips = []
        for ip in ips:
            try:
                ipaddress.ip_address(ip)
                valid_ips.append(ip)
            except ValueError:
                pass
        iocs['ips'] = list(set(valid_ips))
        
        # Hash patterns (MD5, SHA1, SHA256)
        md5_pattern = r'\b[a-fA-F0-9]{32}\b'
        sha1_pattern = r'\b[a-fA-F0-9]{40}\b'
        sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
        
        hashes = []
        hashes.extend(re.findall(md5_pattern, text))
        hashes.extend(re.findall(sha1_pattern, text))
        hashes.extend(re.findall(sha256_pattern, text))
        iocs['hashes'] = list(set(hashes))
        
        # URL pattern
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+[^\s<>"{}|\\^`\[\].,;:]'
        urls = re.findall(url_pattern, text, re.IGNORECASE)
        iocs['urls'] = list(set(urls))
        
        # Email pattern
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails = re.findall(email_pattern, text)
        iocs['emails'] = list(set(emails))
        
        return iocs