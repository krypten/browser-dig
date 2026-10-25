#!/usr/bin/env python3
"""
Example: Handling Duplicate URLs in Timeline Reports

This example demonstrates how to use the ReportDeduplicator to handle
duplicate URLs in timeline reports and provide different views of the data.
"""

import json
from datetime import datetime, timedelta
from browserdig.core import (
    UnifiedEvent, TimelineEngine, RuleEngine, FindingsAggregator, 
    ReportDeduplicator, Rule, Finding
)


def create_sample_data():
    """Create sample timeline data with duplicate URLs."""
    base_time = datetime.utcnow()
    
    # Create events with duplicate URLs
    events = [
        # Multiple visits to same URL in Chrome
        UnifiedEvent(
            timestamp_utc=base_time.isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/login',
            domain='example.com',
            title='Login Page'
        ),
        UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=5)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/login',
            domain='example.com',
            title='Login Page'
        ),
        UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=10)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/login',
            domain='example.com',
            title='Login Page'
        ),
        
        # Same URL in Firefox
        UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=7)).isoformat() + 'Z',
            browser='firefox',
            profile='user1',
            artifact='history',
            event_type='visit',
            url='https://example.com/login',
            domain='example.com',
            title='Login Page'
        ),
        
        # Different URL
        UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=3)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='history',
            event_type='visit',
            url='https://example.com/dashboard',
            domain='example.com',
            title='Dashboard'
        ),
        
        # Download from same domain
        UnifiedEvent(
            timestamp_utc=(base_time + timedelta(minutes=12)).isoformat() + 'Z',
            browser='chrome',
            profile='default',
            artifact='downloads',
            event_type='download',
            url='https://example.com/report.pdf',
            domain='example.com',
            file_name='report.pdf',
            download_path='/downloads/report.pdf'
        ),
        
        # High-frequency visits to suspicious site
        *[
            UnifiedEvent(
                timestamp_utc=(base_time + timedelta(minutes=15 + i)).isoformat() + 'Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://suspicious.test/tracker',
                domain='suspicious.test',
                title='Tracker Page'
            )
            for i in range(8)  # 8 rapid visits
        ]
    ]
    
    # Create sample rules
    rules = [
        Rule(
            id='multiple_login_attempts',
            name='Multiple Login Attempts',
            description='Detects multiple visits to login pages',
            level='MEDIUM',
            conditions=[
                {'field': 'url', 'operator': 'contains', 'value': 'login'},
                {'field': 'timestamp_utc', 'operator': 'time_window', 'value': '15m', 'count': '>2'}
            ]
        ),
        Rule(
            id='suspicious_domain',
            name='Suspicious Domain Access',
            description='Detects access to suspicious domains',
            level='HIGH',
            conditions=[
                {'field': 'domain', 'operator': 'equals', 'value': 'suspicious.test'}
            ]
        )
    ]
    
    return events, rules


def demonstrate_timeline_deduplication():
    """Demonstrate timeline deduplication behavior."""
    print("=== Timeline Deduplication Demo ===\n")
    
    events, rules = create_sample_data()
    timeline = TimelineEngine()
    
    print(f"Original events: {len(events)}")
    
    # Add events to timeline (this will deduplicate exact duplicates)
    timeline.add_events(events)
    
    print(f"After timeline deduplication: {len(timeline.events)}")
    print("Note: Timeline keeps same URLs at different times (this is correct behavior)\n")
    
    # Show URL frequency
    url_counts = {}
    for event in timeline.events:
        if event.url:
            url_counts[event.url] = url_counts.get(event.url, 0) + 1
    
    print("URL frequencies in timeline:")
    for url, count in sorted(url_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"  {count}x: {url}")
    print()


def demonstrate_report_deduplication():
    """Demonstrate different report deduplication strategies."""
    print("=== Report Deduplication Strategies ===\n")
    
    events, rules = create_sample_data()
    deduplicator = ReportDeduplicator()
    
    print(f"Original events: {len(events)}\n")
    
    # Strategy 1: Summary report (one visit per URL per browser)
    summary_events = deduplicator.deduplicate_for_summary_report(events)
    print(f"Summary report events: {len(summary_events)}")
    print("Strategy: Keep only first visit per URL per browser")
    
    for event in summary_events:
        note = f" ({event.process_note})" if event.process_note else ""
        print(f"  {event.browser}: {event.url}{note}")
    print()
    
    # Strategy 2: Detailed report (max 3 visits per URL)
    detailed_events = deduplicator.deduplicate_for_detailed_report(events, max_per_url=3)
    print(f"Detailed report events: {len(detailed_events)}")
    print("Strategy: Keep up to 3 visits per URL")
    
    url_counts = {}
    for event in detailed_events:
        if event.url:
            url_counts[event.url] = url_counts.get(event.url, 0) + 1
    
    for url, count in url_counts.items():
        print(f"  {count}x: {url}")
    print()


def demonstrate_url_analysis():
    """Demonstrate URL pattern analysis."""
    print("=== URL Pattern Analysis ===\n")
    
    events, rules = create_sample_data()
    rule_engine = RuleEngine()
    deduplicator = ReportDeduplicator()
    
    # Generate findings
    all_findings = []
    for event in events:
        findings = rule_engine.evaluate_event(event, rules)
        all_findings.extend(findings)
    
    print(f"Generated {len(all_findings)} findings from {len(events)} events\n")
    
    # Analyze URL patterns
    url_analyses = deduplicator.analyze_url_patterns(events, all_findings)
    
    print("URL Analysis Results:")
    for analysis in url_analyses:
        print(f"\nURL: {analysis.url}")
        print(f"  Visits: {analysis.visit_count}")
        print(f"  Browsers: {', '.join(analysis.browsers)}")
        print(f"  Event types: {', '.join(analysis.event_types)}")
        print(f"  Findings: {analysis.findings_count}")
        if analysis.risk_levels:
            print(f"  Risk levels: {', '.join(analysis.risk_levels)}")
        print(f"  Time span: {analysis.first_visit} to {analysis.last_visit}")


def demonstrate_suspicious_pattern_detection():
    """Demonstrate suspicious pattern detection."""
    print("\n=== Suspicious Pattern Detection ===\n")
    
    events, rules = create_sample_data()
    deduplicator = ReportDeduplicator()
    
    # Detect suspicious patterns
    patterns = deduplicator.identify_suspicious_url_patterns(events)
    
    print("Suspicious Patterns Found:")
    
    if patterns['high_frequency_urls']:
        print("\nHigh Frequency URLs:")
        for pattern in patterns['high_frequency_urls']:
            print(f"  {pattern['url']}: {pattern['visit_count']} visits")
    
    if patterns['cross_browser_duplicates']:
        print("\nCross-Browser Duplicates:")
        for pattern in patterns['cross_browser_duplicates']:
            print(f"  {pattern['url']}: {pattern['visit_count']} visits across {len(pattern['browsers'])} browsers")
    
    if patterns['rapid_succession_visits']:
        print("\nRapid Succession Visits:")
        for pattern in patterns['rapid_succession_visits']:
            print(f"  {pattern['url']}: {pattern['rapid_visit_pairs']} rapid visit pairs")
    
    if not any(patterns.values()):
        print("No suspicious patterns detected.")


def demonstrate_comprehensive_report():
    """Demonstrate comprehensive URL summary report."""
    print("\n=== Comprehensive URL Summary Report ===\n")
    
    events, rules = create_sample_data()
    rule_engine = RuleEngine()
    deduplicator = ReportDeduplicator()
    
    # Generate findings
    all_findings = []
    for event in events:
        findings = rule_engine.evaluate_event(event, rules)
        all_findings.extend(findings)
    
    # Generate comprehensive report
    report = deduplicator.generate_url_summary_report(events, all_findings)
    
    print(f"Total Events: {report['total_events']}")
    print(f"Unique URLs: {report['unique_urls']}")
    
    print("\nTop URLs by Visit Count:")
    for url_info in report['url_analyses'][:5]:  # Top 5
        print(f"  {url_info['visit_count']}x: {url_info['url']}")
        if url_info['findings_count'] > 0:
            print(f"    └─ {url_info['findings_count']} findings ({', '.join(url_info['risk_levels'])})")
    
    print("\nDomain Summary:")
    for domain, info in report['domain_summary'].items():
        print(f"  {domain}: {info['event_count']} events, {info['unique_urls']} URLs")
    
    # Show suspicious patterns
    suspicious = report['suspicious_patterns']
    if any(suspicious.values()):
        print("\nSuspicious Patterns:")
        for pattern_type, patterns in suspicious.items():
            if patterns:
                print(f"  {pattern_type.replace('_', ' ').title()}: {len(patterns)} detected")


def main():
    """Main demonstration function."""
    print("BrowserDig: Handling Duplicate URLs in Timeline Reports")
    print("=" * 60)
    
    try:
        demonstrate_timeline_deduplication()
        demonstrate_report_deduplication()
        demonstrate_url_analysis()
        demonstrate_suspicious_pattern_detection()
        demonstrate_comprehensive_report()
        
        print("\n" + "=" * 60)
        print("Summary:")
        print("- Timeline deduplication removes exact duplicates but preserves legitimate multiple visits")
        print("- Report deduplication offers different strategies for different report types")
        print("- URL analysis provides insights into visit patterns and potential issues")
        print("- Suspicious pattern detection helps identify data quality issues or security concerns")
        
    except Exception as e:
        print(f"Error during demonstration: {e}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()