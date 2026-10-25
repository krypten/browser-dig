"""
Default rules loader for BrowserDig

Provides access to built-in detection rules.
"""

import json
from pathlib import Path
from typing import List
from ..core.rules import Rule, RuleEngine, RuleError


class DefaultRulesLoader:
    """Loader for default BrowserDig rules"""
    
    def __init__(self):
        self.rules_engine = RuleEngine()
        self._rules_path = Path(__file__).parent / "default_rules.json"
    
    def load_default_rules(self) -> List[Rule]:
        """
        Load the default rule set.
        
        Returns:
            List of default Rule objects
            
        Raises:
            RuleError: If default rules cannot be loaded
        """
        if not self._rules_path.exists():
            raise RuleError(f"Default rules file not found: {self._rules_path}")
        
        try:
            return self.rules_engine.load_rules(self._rules_path, enable_yaml=False)
        except RuleError as e:
            raise RuleError(f"Failed to load default rules: {e}")
    
    def get_rules_by_level(self, level: str) -> List[Rule]:
        """
        Get default rules filtered by severity level.
        
        Args:
            level: Rule level to filter by (HIGH, MEDIUM, LOW, INFO)
            
        Returns:
            List of rules matching the specified level
        """
        all_rules = self.load_default_rules()
        return [rule for rule in all_rules if rule.level == level.upper()]
    
    def get_rules_by_category(self, category: str) -> List[Rule]:
        """
        Get default rules filtered by category based on rule ID patterns.
        
        Args:
            category: Category to filter by (malware, phishing, exfiltration, etc.)
            
        Returns:
            List of rules matching the category
        """
        all_rules = self.load_default_rules()
        category_lower = category.lower()
        
        return [
            rule for rule in all_rules 
            if category_lower in rule.id.lower() or category_lower in rule.name.lower()
        ]
    
    def validate_default_rules(self) -> dict:
        """
        Validate the default rules and return validation results.
        
        Returns:
            Dictionary with validation results
        """
        return self.rules_engine.validate_rules_syntax(self._rules_path, enable_yaml=False)
    
    def get_rule_count(self) -> int:
        """
        Get the total number of default rules.
        
        Returns:
            Number of default rules
        """
        try:
            rules = self.load_default_rules()
            return len(rules)
        except RuleError:
            return 0
    
    def get_rules_summary(self) -> dict:
        """
        Get a summary of default rules by level and category.
        
        Returns:
            Dictionary with rule counts by level and categories
        """
        try:
            rules = self.load_default_rules()
        except RuleError:
            return {"error": "Could not load default rules"}
        
        summary = {
            "total_rules": len(rules),
            "by_level": {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "categories": {}
        }
        
        for rule in rules:
            # Count by level
            summary["by_level"][rule.level] += 1
            
            # Categorize by rule ID patterns
            rule_id = rule.id.lower()
            if "malicious" in rule_id or "malware" in rule_id or "hash" in rule_id:
                category = "malware"
            elif "phishing" in rule_id or "suspicious" in rule_id:
                category = "phishing"
            elif "download" in rule_id or "executable" in rule_id:
                category = "downloads"
            elif "login" in rule_id or "credential" in rule_id:
                category = "authentication"
            elif "cookie" in rule_id:
                category = "cookies"
            elif "security" in rule_id or "disabled" in rule_id:
                category = "security"
            elif "exfiltration" in rule_id or "data" in rule_id:
                category = "exfiltration"
            elif "extension" in rule_id:
                category = "extensions"
            else:
                category = "other"
            
            summary["categories"][category] = summary["categories"].get(category, 0) + 1
        
        return summary


# Global instance for easy access
default_rules_loader = DefaultRulesLoader()


def load_default_rules() -> List[Rule]:
    """Convenience function to load default rules"""
    return default_rules_loader.load_default_rules()


def get_default_rules_path() -> Path:
    """Get the path to the default rules file"""
    return Path(__file__).parent / "default_rules.json"