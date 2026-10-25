#!/usr/bin/env python3
"""
Example demonstrating domain analysis functionality in BrowserDig.

This example shows how to:
1. Generate comprehensive domain analysis from browser events
2. Create domain reports in JSON and CSV formats
3. Display domain summary in terminal
4. Identify suspicious domains and patterns
"""

from datetime import datetime, timedelta
from pathlib import Path
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.rules import Finding
from browserdig.core.findings import FindingsAggregator
from browserdig.core.output import OutputManager, TerminalOutput


def create_sample_data():
    """Create sample browser events and findings for demonstration."""
    base_time = datetime.utcnow()
    
    # Sample browser events from different domains
    events = [
        # Legitimate sites - multiple visits
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(hours=2)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://www.google.com/search?q=python+tutorial',
            domain='www.google.com',
            title='Python Tutorial - Google Search'
        ),
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(hours=1, minutes=30)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://www.google.com/maps',
            domain='www.google.com',
            title='Google Maps'
        ),
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(hours=1)).isoformat() + 'Z',
            browser='firefox',
            profile='user1',
            artifact='history',
            event_type='visit',
            url='https://github.com/python/cpython',
            domain='github.com',
            title='Python CPython Repository'
        ),
        
        # Suspicious domains
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=45)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://malicious-phishing-site.example.com/login',
            domain='malicious-phishing-site.example.com',
            title='Fake Bank Login'
        ),
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=30)).isoformat() + 'Z',
            browser='firefox',
            profile='user1',
            artifact='history',
            event_type='visit',
            url='https://suspicious-spam.tk/offers',
            domain='suspicious-spam.tk',
            title='Amazing Offers!'
        ),
        
        # IP address access (suspicious)
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=15)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='http://192.168.1.100/admin',
            domain='192.168.1.100',
            title='Admin Panel'
        ),
        
        # Download from suspicious domain
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=10)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='downloads',
            event_type='download',
            url='https://malware-distribution.ml/virus.exe',
            domain='malware-distribution.ml',
            file_name='virus.exe',
            download_path='/downloads/virus.exe'
        ),
        
        # Cross-browser access to same domain
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=5)).isoformat() + 'Z',
            browser='firefox',
            profile='user1',
            artifact='history',
            event_type='visit',
            url='https://stackoverflow.com/questions/python',
            domain='stackoverflow.com',
            title='Python Questions - Stack Overflow'
        ),
        UnifiedEvent(
            timestamp_utc=(base_time - timedelta(minutes=2)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://stackoverflow.com/users/profile',
            domain='stackoverflow.com',
            title='User Profile - Stack Overflow'
        )
    ]
    
    # Sample security findings
    findings = [
        Finding(
            rule_id='malicious_domain_access',
            rule_name='Malicious Domain Access',
            level='HIGH',
            event=events[3],  # malicious-phishing-site.example.com
            rationale='Domain matches known phishing indicators'
        ),
        Finding(
            rule_id='suspicious_tld',
            rule_name='Suspicious TLD Usage',
            level='MEDIUM',
            event=events[4],  # suspicious-spam.tk
            rationale='Domain uses suspicious top-level domain (.tk)'
        ),
        Finding(
            rule_id='malware_download',
            rule_name='Malware Download',
            level='CRITICAL',
            event=events[6],  # virus.exe download
            rationale='Downloaded executable from known malware distribution site'
        ),
        Finding(
            rule_id='ip_access',
            rule_name='Direct IP Access',
            level='LOW',
            event=events[5],  # 192.168.1.100
            rationale='Direct access to IP address may indicate suspicious activity'
        )
    ]
    
    return events, findings


def demonstrate_domain_analysis():
    """Demonstrate comprehensive domain analysis functionality."""
    print("🔍 BrowserDig Domain Analysis Example")
    print("=" * 50)
    
    # Create sample data
    events, findings = create_sample_data()
    
    print(f"📊 Analyzing {len(events)} browser events with {len(findings)} security findings...")
    print()
    
    # Initialize components
    aggregator = FindingsAggregator()
    output_manager = OutputManager()
    terminal = TerminalOutput()
    
    # 1. Generate comprehensive domain analysis
    print("1️⃣ Generating Domain Analysis...")
    domain_analysis = aggregator.generate_domain_analysis(events, findings)
    
    print(f"   ✅ Found {domain_analysis['total_domains']} unique domains")
    print(f"   ⚠️  Identified {len(domain_analysis['suspicious_domains'])} suspicious domains")
    print()
    
    # 2. Display terminal summary
    print("2️⃣ Terminal Summary:")
    print("-" * 20)
    terminal.print_summary(events, findings)
    print()
    
    # 3. Generate detailed domain report
    print("3️⃣ Detailed Domain Analysis:")
    print("-" * 30)
    
    print("📋 All Domains (sorted by visit count):")
    for i, domain_info in enumerate(domain_analysis['domains'][:10], 1):
        risk_indicator = ""
        if domain_info['findings_count'] > 0:
            risk_levels = ', '.join(domain_info['risk_levels'])
            risk_indicator = f" 🚨 [{risk_levels}] ({domain_info['findings_count']} findings)"
        
        browsers = ', '.join(domain_info['browsers'])
        print(f"   {i:2d}. {domain_info['domain']}")
        print(f"       Visits: {domain_info['visit_count']}, URLs: {domain_info['unique_urls']}")
        print(f"       Browsers: {browsers}{risk_indicator}")
        print()
    
    print("🚨 Suspicious Domains:")
    for domain_info in domain_analysis['suspicious_domains']:
        print(f"   • {domain_info['domain']}")
        for reason in domain_info['suspicion_reasons']:
            print(f"     - {reason}")
        print()
    
    print("🌐 Top-Level Domain Distribution:")
    for tld, count in list(domain_analysis['top_level_domains'].items())[:5]:
        print(f"   .{tld}: {count} domains")
    print()
    
    # 4. Generate reports
    print("4️⃣ Generating Reports...")
    
    # JSON report
    json_path = Path("domain_analysis_report.json")
    output_manager.write_domain_report(events, findings, json_path)
    print(f"   📄 JSON report: {json_path}")
    
    # CSV report
    csv_path = Path("domain_analysis_report.csv")
    output_manager.write_domain_csv(events, findings, csv_path)
    print(f"   📊 CSV report: {csv_path}")
    
    print()
    print("✅ Domain analysis complete!")
    print()
    print("📁 Generated Files:")
    print(f"   • {json_path} - Comprehensive JSON report with all domain data")
    print(f"   • {csv_path} - Tabular CSV format for spreadsheet analysis")
    print()
    print("💡 Use Cases:")
    print("   • Incident response: Identify all domains accessed during compromise")
    print("   • Threat hunting: Find suspicious domain patterns and IOCs")
    print("   • Compliance: Generate domain access reports for auditing")
    print("   • Investigation: Correlate domain access across browsers and timeframes")


def demonstrate_suspicious_domain_detection():
    """Demonstrate suspicious domain detection capabilities."""
    print("\n🔍 Suspicious Domain Detection Examples")
    print("=" * 45)
    
    aggregator = FindingsAggregator()
    
    test_domains = [
        # Legitimate domains
        ("google.com", False),
        ("github.com", False),
        ("stackoverflow.com", False),
        
        # Suspicious TLDs
        ("malware.tk", True),
        ("phishing.ml", True),
        ("spam.ga", True),
        
        # Long domains
        ("a" * 60 + ".com", True),
        
        # Multiple subdomains
        ("a.b.c.d.e.f.example.com", True),
        
        # IP addresses
        ("192.168.1.1", True),
        ("10.0.0.1", True),
        
        # Suspicious patterns
        ("phishing-bank-login.com", True),
        ("malware-download-site.org", True),
        ("virus-scanner-fake.net", True),
    ]
    
    print("Testing suspicious domain detection:")
    print()
    
    for domain, expected_suspicious in test_domains:
        is_suspicious = aggregator._is_suspicious_domain(domain)
        status = "🚨 SUSPICIOUS" if is_suspicious else "✅ CLEAN"
        
        if is_suspicious:
            reasons = aggregator._get_suspicion_reasons(domain, {
                'findings': [],
                'visit_count': 1,
                'browsers': ['chrome']
            })
            reason_text = f" ({', '.join(reasons[:2])})" if reasons else ""
        else:
            reason_text = ""
        
        print(f"   {status} {domain}{reason_text}")
    
    print()
    print("🎯 Detection covers:")
    print("   • Suspicious TLDs (.tk, .ml, .ga, .cf, etc.)")
    print("   • Unusually long domain names")
    print("   • Excessive subdomain levels")
    print("   • IP addresses used as domains")
    print("   • Domains with suspicious keywords")
    print("   • High visit frequency patterns")
    print("   • Cross-browser access patterns")


if __name__ == "__main__":
    try:
        demonstrate_domain_analysis()
        demonstrate_suspicious_domain_detection()
        
    except KeyboardInterrupt:
        print("\n\n⏹️  Analysis interrupted by user")
    except Exception as e:
        print(f"\n❌ Error during analysis: {e}")
        raise