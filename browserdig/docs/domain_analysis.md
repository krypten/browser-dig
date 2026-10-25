# Domain Analysis in BrowserDig

BrowserDig now includes comprehensive domain analysis capabilities that provide detailed insights into all domains visited during browser activity. This feature helps with incident response, threat hunting, compliance reporting, and forensic investigations.

## Overview

The domain analysis feature automatically:
- **Catalogs all visited domains** from browser history, downloads, and other artifacts
- **Identifies suspicious domains** using multiple detection heuristics
- **Correlates findings** across different browsers and timeframes
- **Generates comprehensive reports** in JSON and CSV formats
- **Provides terminal summaries** with key statistics and insights

## Key Features

### 1. Comprehensive Domain Cataloging

- **Visit tracking**: Counts visits per domain across all browsers
- **URL analysis**: Tracks unique URLs per domain
- **Timeline analysis**: Records first and last visit timestamps
- **Cross-browser correlation**: Identifies domains accessed by multiple browsers
- **Artifact correlation**: Links domains to specific browser artifacts (history, downloads, etc.)

### 2. Suspicious Domain Detection

The system automatically identifies potentially suspicious domains using multiple indicators:

#### Suspicious Top-Level Domains (TLDs)
- `.tk`, `.ml`, `.ga`, `.cf` - Often used for malicious purposes
- `.top`, `.click` - Frequently associated with spam and phishing

#### Domain Characteristics
- **Long domain names** (>50 characters) - Often used to obscure malicious intent
- **Multiple subdomains** (>3 levels) - May indicate domain generation algorithms
- **IP addresses as domains** - Direct IP access can indicate suspicious activity
- **Suspicious keywords** - Domains containing "phish", "malware", "virus", "hack", "spam"

#### Behavioral Patterns
- **High visit frequency** (>50 visits) - May indicate automated or suspicious activity
- **Cross-browser access** - Same domain accessed by multiple browsers
- **Security findings** - Domains with associated security rule violations

### 3. Security Integration

Domain analysis integrates with BrowserDig's rule engine to:
- **Link security findings** to specific domains
- **Calculate risk scores** based on domain characteristics and findings
- **Prioritize domains** by security impact
- **Generate correlation reports** showing related security events

## Usage

### Command Line Integration

Domain analysis is automatically included in standard BrowserDig reports:

```bash
# Standard scan includes domain analysis
browserdig scan /path/to/browser/profiles --format all

# Generate domain-specific reports
browserdig report --input events.jsonl --format html --include-domains
```

### Programmatic Usage

```python
from browserdig.core.findings import FindingsAggregator
from browserdig.core.output import OutputManager

# Initialize components
aggregator = FindingsAggregator()
output_manager = OutputManager()

# Generate domain analysis
domain_analysis = aggregator.generate_domain_analysis(events, findings)

# Create reports
output_manager.write_domain_report(events, findings, "domains.json")
output_manager.write_domain_csv(events, findings, "domains.csv")

# Get terminal summary
domain_summary = output_manager.get_domain_summary(events, findings)
```

## Report Formats

### JSON Report Structure

```json
{
  "metadata": {
    "report_type": "domain_analysis",
    "total_events": 150,
    "total_findings": 5,
    "generated_at": "2024-01-15T10:30:00Z"
  },
  "summary": {
    "total_unique_domains": 45,
    "domains_with_findings": 3,
    "most_visited_domain": "www.google.com",
    "highest_risk_domain": "malicious.example.com",
    "cross_browser_domains": 8,
    "average_visits_per_domain": 3.3
  },
  "all_domains": [
    {
      "domain": "www.google.com",
      "visit_count": 25,
      "unique_urls": 15,
      "browsers": ["chrome", "firefox"],
      "event_types": ["visit"],
      "artifacts": ["history"],
      "profiles": ["chrome:default", "firefox:user1"],
      "first_visit": "2024-01-15T08:00:00Z",
      "last_visit": "2024-01-15T10:25:00Z",
      "findings_count": 0,
      "risk_levels": [],
      "tld": "com"
    }
  ],
  "suspicious_domains": [
    {
      "domain": "malicious.example.com",
      "visit_count": 1,
      "findings_count": 2,
      "risk_levels": ["HIGH", "MEDIUM"],
      "suspicion_reasons": [
        "Security findings detected (2 findings)",
        "Suspicious domain name pattern"
      ]
    }
  ],
  "top_level_domains": {
    "com": 30,
    "org": 8,
    "net": 4,
    "tk": 2,
    "ml": 1
  }
}
```

### CSV Report Fields

| Field | Description |
|-------|-------------|
| `domain` | Domain name |
| `visit_count` | Total number of visits |
| `unique_urls` | Number of unique URLs visited |
| `browsers` | Browsers that accessed this domain |
| `event_types` | Types of events (visit, download, etc.) |
| `artifacts` | Browser artifacts containing this domain |
| `profiles` | Browser profiles that accessed this domain |
| `first_visit` | Timestamp of first visit |
| `last_visit` | Timestamp of last visit |
| `findings_count` | Number of security findings |
| `risk_levels` | Security risk levels associated |
| `tld` | Top-level domain |

### Terminal Output

The terminal summary includes:
- **Total unique domains** visited
- **Suspicious domain count** with risk indicators
- **Top visited domains** with visit counts and findings
- **TLD distribution** showing most common domain types
- **Risk indicators** highlighting domains with security findings

## Use Cases

### 1. Incident Response
- **Rapid domain assessment**: Quickly identify all domains accessed during a suspected compromise
- **IOC correlation**: Match visited domains against threat intelligence feeds
- **Timeline reconstruction**: Understand the sequence of domain access during an incident
- **Cross-browser analysis**: Identify domains accessed across multiple browsers

### 2. Threat Hunting
- **Suspicious pattern detection**: Find domains with characteristics of malicious infrastructure
- **Behavioral analysis**: Identify unusual domain access patterns
- **TLD analysis**: Detect use of suspicious top-level domains
- **Correlation hunting**: Find relationships between different domains and activities

### 3. Compliance and Auditing
- **Access reporting**: Generate comprehensive reports of all domain access
- **Policy enforcement**: Identify access to prohibited or restricted domains
- **Data loss prevention**: Track access to file sharing and cloud storage domains
- **Regulatory compliance**: Document domain access for compliance requirements

### 4. Forensic Investigation
- **Evidence collection**: Catalog all domains for forensic analysis
- **Attribution analysis**: Identify domains that may indicate specific threat actors
- **Impact assessment**: Understand the scope of domain access during an investigation
- **Report generation**: Create detailed domain reports for legal proceedings

## Integration with Existing Features

### Rule Engine Integration
- Domain analysis automatically incorporates findings from the rule engine
- Security rules can target specific domains or domain patterns
- Risk scoring considers both domain characteristics and rule violations

### Timeline Integration
- Domain analysis respects the unified timeline structure
- Timestamps are normalized to RFC3339 UTC format
- Cross-artifact correlation maintains timeline accuracy

### Output Integration
- Domain reports use the same output infrastructure as other BrowserDig reports
- Consistent formatting and metadata across all report types
- Terminal output integrates with existing colored output system

## Configuration

### Suspicious Domain Detection Tuning

You can customize suspicious domain detection by modifying the detection parameters:

```python
# Adjust visit count threshold for high-frequency detection
HIGH_VISIT_THRESHOLD = 50

# Customize suspicious TLD list
SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.top', '.click']

# Modify domain length threshold
LONG_DOMAIN_THRESHOLD = 50

# Adjust subdomain level threshold
MAX_SUBDOMAIN_LEVELS = 3
```

### Report Customization

Domain reports can be customized to include additional fields or modify the output format:

```python
# Custom CSV fields
CUSTOM_CSV_FIELDS = [
    'domain', 'visit_count', 'findings_count', 
    'risk_levels', 'first_visit', 'last_visit'
]

# Generate custom CSV
output_manager.write_csv(events, path, fields=CUSTOM_CSV_FIELDS)
```

## Performance Considerations

- **Memory usage**: Domain analysis processes all events in memory for correlation
- **Processing time**: Analysis time scales linearly with the number of unique domains
- **Report size**: JSON reports can be large for datasets with many domains
- **Optimization**: Use CSV format for large datasets to reduce memory usage

## Security Considerations

- **False positives**: Legitimate domains may trigger suspicious indicators
- **Context awareness**: Consider the user's normal browsing patterns
- **Threat intelligence**: Integrate with external threat feeds for enhanced detection
- **Privacy**: Domain reports may contain sensitive browsing information

## Examples

See `browserdig/examples/domain_analysis_example.py` for a complete working example demonstrating all domain analysis features.

## API Reference

### FindingsAggregator.generate_domain_analysis()

```python
def generate_domain_analysis(self, events: List[UnifiedEvent], findings: List[Finding] = None) -> Dict[str, Any]:
    """
    Generate comprehensive domain analysis from events and findings.
    
    Args:
        events: List of UnifiedEvent objects to analyze
        findings: Optional list of findings to include in analysis
        
    Returns:
        Dictionary with comprehensive domain analysis including:
        - total_domains: Number of unique domains
        - domains: List of domain information dictionaries
        - domain_summary: Summary statistics
        - suspicious_domains: List of suspicious domains with reasons
        - top_level_domains: TLD distribution
    """
```

### OutputManager.write_domain_report()

```python
def write_domain_report(self, events: List[UnifiedEvent], findings: List[Finding], path: Path) -> None:
    """
    Write comprehensive domain analysis report in JSON format.
    
    Args:
        events: List of UnifiedEvent objects
        findings: List of Finding objects
        path: Output file path
    """
```

### OutputManager.write_domain_csv()

```python
def write_domain_csv(self, events: List[UnifiedEvent], findings: List[Finding], path: Path) -> None:
    """
    Write domain analysis in CSV format for spreadsheet analysis.
    
    Args:
        events: List of UnifiedEvent objects
        findings: List of Finding objects
        path: Output file path
    """
```