"""
HTML report generation for BrowserDig

Creates self-contained HTML reports with inline CSS.
"""

import html
from typing import List, Dict, Any
from datetime import datetime, timezone
from collections import Counter
from ..core.timeline import UnifiedEvent
from ..core.rules import Finding


class HTMLReporter:
    """
    Generates HTML reports with embedded CSS and no external dependencies.
    """
    
    INLINE_CSS = """
    /* Embedded CSS for standalone HTML reports */
    * {
        box-sizing: border-box;
        margin: 0;
        padding: 0;
    }
    
    body {
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        line-height: 1.6;
        color: #333;
        background-color: #f5f5f5;
        padding: 20px;
    }
    
    .container {
        max-width: 1200px;
        margin: 0 auto;
        background: white;
        border-radius: 8px;
        box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        overflow: hidden;
    }
    
    .header {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 30px;
        text-align: center;
    }
    
    .header h1 {
        font-size: 2.5em;
        margin-bottom: 10px;
        font-weight: 300;
    }
    
    .header .subtitle {
        font-size: 1.1em;
        opacity: 0.9;
    }
    
    .content {
        padding: 30px;
    }
    
    .section {
        margin-bottom: 40px;
    }
    
    .section h2 {
        color: #2c3e50;
        border-bottom: 3px solid #3498db;
        padding-bottom: 10px;
        margin-bottom: 20px;
        font-size: 1.8em;
    }
    
    .section h3 {
        color: #34495e;
        margin-bottom: 15px;
        font-size: 1.3em;
    }
    
    /* Summary Cards */
    .summary-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
        gap: 20px;
        margin-bottom: 30px;
    }
    
    .summary-card {
        background: white;
        border-radius: 8px;
        padding: 20px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        border-left: 4px solid #3498db;
    }
    
    .summary-card.critical {
        border-left-color: #e74c3c;
    }
    
    .summary-card.high {
        border-left-color: #f39c12;
    }
    
    .summary-card.medium {
        border-left-color: #f1c40f;
    }
    
    .summary-card.low {
        border-left-color: #27ae60;
    }
    
    .summary-card.info {
        border-left-color: #3498db;
    }
    
    .card-title {
        font-size: 0.9em;
        color: #7f8c8d;
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-bottom: 5px;
    }
    
    .card-value {
        font-size: 2.5em;
        font-weight: bold;
        color: #2c3e50;
    }
    
    /* Risk Level Badges */
    .risk-badge {
        display: inline-block;
        padding: 4px 12px;
        border-radius: 20px;
        font-size: 0.8em;
        font-weight: bold;
        text-transform: uppercase;
        color: white;
    }
    
    .risk-badge.critical { background-color: #e74c3c; }
    .risk-badge.high { background-color: #f39c12; }
    .risk-badge.medium { background-color: #f1c40f; color: #333; }
    .risk-badge.low { background-color: #27ae60; }
    .risk-badge.info { background-color: #3498db; }
    
    /* Tables */
    .data-table {
        width: 100%;
        border-collapse: collapse;
        margin-top: 15px;
        background: white;
        border-radius: 8px;
        overflow: hidden;
        box-shadow: 0 2px 8px rgba(0,0,0,0.1);
    }
    
    .data-table th {
        background: #34495e;
        color: white;
        padding: 15px 12px;
        text-align: left;
        font-weight: 600;
        font-size: 0.9em;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    .data-table td {
        padding: 12px;
        border-bottom: 1px solid #ecf0f1;
        vertical-align: top;
    }
    
    .data-table tr:hover {
        background-color: #f8f9fa;
    }
    
    .data-table tr:last-child td {
        border-bottom: none;
    }
    
    /* Timeline specific styles */
    .timeline-entry {
        border-left: 3px solid #3498db;
        padding-left: 15px;
        margin-bottom: 20px;
        position: relative;
    }
    
    .timeline-entry::before {
        content: '';
        position: absolute;
        left: -6px;
        top: 5px;
        width: 9px;
        height: 9px;
        border-radius: 50%;
        background: #3498db;
    }
    
    .timeline-entry.visit::before { background: #3498db; }
    .timeline-entry.download::before { background: #e74c3c; }
    .timeline-entry.cookie::before { background: #f39c12; }
    .timeline-entry.login::before { background: #9b59b6; }
    .timeline-entry.bookmark::before { background: #27ae60; }
    
    .timeline-time {
        font-size: 0.9em;
        color: #7f8c8d;
        margin-bottom: 5px;
    }
    
    .timeline-content {
        background: white;
        padding: 15px;
        border-radius: 6px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    }
    
    .timeline-title {
        font-weight: 600;
        color: #2c3e50;
        margin-bottom: 8px;
    }
    
    .timeline-details {
        font-size: 0.9em;
        color: #7f8c8d;
    }
    
    .timeline-url {
        color: #3498db;
        text-decoration: none;
        word-break: break-all;
    }
    
    .timeline-url:hover {
        text-decoration: underline;
    }
    
    /* Findings specific styles */
    .finding-item {
        background: white;
        border-radius: 8px;
        padding: 20px;
        margin-bottom: 15px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        border-left: 4px solid #3498db;
    }
    
    .finding-item.critical { border-left-color: #e74c3c; }
    .finding-item.high { border-left-color: #f39c12; }
    .finding-item.medium { border-left-color: #f1c40f; }
    .finding-item.low { border-left-color: #27ae60; }
    .finding-item.info { border-left-color: #3498db; }
    
    .finding-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 10px;
    }
    
    .finding-title {
        font-weight: 600;
        color: #2c3e50;
        font-size: 1.1em;
    }
    
    .finding-description {
        color: #7f8c8d;
        margin-bottom: 15px;
        line-height: 1.5;
    }
    
    .finding-details {
        background: #f8f9fa;
        padding: 15px;
        border-radius: 6px;
        font-size: 0.9em;
    }
    
    .finding-details strong {
        color: #2c3e50;
    }
    
    /* Responsive design */
    @media (max-width: 768px) {
        body {
            padding: 10px;
        }
        
        .header {
            padding: 20px;
        }
        
        .header h1 {
            font-size: 2em;
        }
        
        .content {
            padding: 20px;
        }
        
        .summary-grid {
            grid-template-columns: 1fr;
        }
        
        .data-table {
            font-size: 0.9em;
        }
        
        .data-table th,
        .data-table td {
            padding: 8px;
        }
        
        .finding-header {
            flex-direction: column;
            align-items: flex-start;
            gap: 10px;
        }
    }
    
    /* Utility classes */
    .text-center { text-align: center; }
    .text-muted { color: #7f8c8d; }
    .mb-0 { margin-bottom: 0; }
    .mb-10 { margin-bottom: 10px; }
    .mb-20 { margin-bottom: 20px; }
    .mt-20 { margin-top: 20px; }
    
    /* Print styles */
    @media print {
        body {
            background: white;
            padding: 0;
        }
        
        .container {
            box-shadow: none;
            border-radius: 0;
        }
        
        .header {
            background: #667eea !important;
            -webkit-print-color-adjust: exact;
        }
        
        .timeline-entry,
        .finding-item,
        .summary-card {
            break-inside: avoid;
        }
    }
    """
    
    def generate_report(self, events: List[UnifiedEvent], findings: List[Finding]) -> str:
        """
        Generate self-contained HTML report with executive summary, timeline, and findings.
        
        Args:
            events: List of UnifiedEvent objects
            findings: List of Finding objects
            
        Returns:
            Complete HTML report as string
        """
        # Generate report timestamp
        report_time = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
        
        # Create report sections
        summary_section = self.create_summary_section(events, findings)
        timeline_section = self.create_timeline_section(events[:50])  # Limit to first 50 for performance
        findings_section = self.create_findings_section(findings)
        
        # Build complete HTML document
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BrowserDig Forensics Report</title>
    <style>
{self.INLINE_CSS}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>BrowserDig Forensics Report</h1>
            <div class="subtitle">Generated on {self._format_timestamp(report_time)}</div>
        </div>
        
        <div class="content">
            {summary_section}
            {findings_section}
            {timeline_section}
        </div>
    </div>
</body>
</html>"""
        
        return html_content
    
    def create_summary_section(self, events: List[UnifiedEvent], findings: List[Finding]) -> str:
        """
        Create executive summary with risk breakdown and key statistics.
        
        Args:
            events: List of UnifiedEvent objects
            findings: List of Finding objects
            
        Returns:
            HTML string for summary section
        """
        # Calculate statistics
        total_events = len(events)
        total_findings = len(findings)
        
        # Count findings by risk level
        risk_counts = Counter(finding.level for finding in findings)
        
        # Count events by type and browser
        event_type_counts = Counter(event.event_type for event in events)
        browser_counts = Counter(event.browser for event in events)
        
        # Get date range
        if events:
            timestamps = [event.timestamp_utc for event in events]
            earliest = min(timestamps)
            latest = max(timestamps)
            date_range = f"{self._format_timestamp(earliest)} to {self._format_timestamp(latest)}"
        else:
            date_range = "No events found"
        
        # Build summary cards
        summary_cards = f"""
        <div class="summary-grid">
            <div class="summary-card">
                <div class="card-title">Total Events</div>
                <div class="card-value">{total_events:,}</div>
            </div>
            <div class="summary-card">
                <div class="card-title">Total Findings</div>
                <div class="card-value">{total_findings:,}</div>
            </div>
            <div class="summary-card critical">
                <div class="card-title">Critical Findings</div>
                <div class="card-value">{risk_counts.get('CRITICAL', 0)}</div>
            </div>
            <div class="summary-card high">
                <div class="card-title">High Risk Findings</div>
                <div class="card-value">{risk_counts.get('HIGH', 0)}</div>
            </div>
        </div>
        """
        
        # Build browser breakdown
        browser_breakdown = ""
        if browser_counts:
            browser_breakdown = "<h3>Browser Breakdown</h3><ul>"
            for browser, count in browser_counts.most_common():
                browser_breakdown += f"<li><strong>{html.escape(browser.title())}</strong>: {count:,} events</li>"
            browser_breakdown += "</ul>"
        
        # Build event type breakdown
        event_type_breakdown = ""
        if event_type_counts:
            event_type_breakdown = "<h3>Event Types</h3><ul>"
            for event_type, count in event_type_counts.most_common():
                event_type_breakdown += f"<li><strong>{html.escape(event_type.title())}</strong>: {count:,} events</li>"
            event_type_breakdown += "</ul>"
        
        return f"""
        <div class="section">
            <h2>Executive Summary</h2>
            {summary_cards}
            
            <div class="mb-20">
                <h3>Analysis Period</h3>
                <p>{html.escape(date_range)}</p>
            </div>
            
            {browser_breakdown}
            {event_type_breakdown}
        </div>
        """
    
    def create_timeline_section(self, events: List[UnifiedEvent]) -> str:
        """
        Create timeline view of recent events.
        
        Args:
            events: List of UnifiedEvent objects (should be sorted chronologically)
            
        Returns:
            HTML string for timeline section
        """
        if not events:
            return """
            <div class="section">
                <h2>Recent Timeline</h2>
                <p class="text-muted">No events to display</p>
            </div>
            """
        
        timeline_entries = ""
        for event in events:
            # Determine entry class based on event type
            entry_class = f"timeline-entry {event.event_type}"
            
            # Build event title
            if event.title:
                title = html.escape(event.title)
            elif event.url:
                title = html.escape(event.url)
            elif event.file_name:
                title = html.escape(event.file_name)
            else:
                title = f"{event.event_type.title()} Event"
            
            # Build event details
            details = []
            if event.url and event.url != title:
                details.append(f'<a href="{html.escape(event.url)}" class="timeline-url" target="_blank">{html.escape(event.url)}</a>')
            if event.domain:
                details.append(f"Domain: <strong>{html.escape(event.domain)}</strong>")
            if event.browser:
                details.append(f"Browser: <strong>{html.escape(event.browser.title())}</strong>")
            if event.file_name:
                details.append(f"File: <strong>{html.escape(event.file_name)}</strong>")
            if event.rule_hits:
                rule_badges = " ".join([f'<span class="risk-badge info">{html.escape(rule)}</span>' for rule in event.rule_hits])
                details.append(f"Rule Hits: {rule_badges}")
            
            details_html = "<br>".join(details) if details else ""
            
            timeline_entries += f"""
            <div class="{entry_class}">
                <div class="timeline-time">{self._format_timestamp(event.timestamp_utc)}</div>
                <div class="timeline-content">
                    <div class="timeline-title">{title}</div>
                    {f'<div class="timeline-details">{details_html}</div>' if details_html else ''}
                </div>
            </div>
            """
        
        return f"""
        <div class="section">
            <h2>Recent Timeline</h2>
            <p class="text-muted mb-20">Showing {len(events)} most recent events</p>
            {timeline_entries}
        </div>
        """
    
    def create_findings_section(self, findings: List[Finding]) -> str:
        """
        Create findings section with detailed rule matches.
        
        Args:
            findings: List of Finding objects
            
        Returns:
            HTML string for findings section
        """
        if not findings:
            return """
            <div class="section">
                <h2>Security Findings</h2>
                <p class="text-muted">No security findings detected</p>
            </div>
            """
        
        # Sort findings by risk level (CRITICAL, HIGH, MEDIUM, LOW, INFO)
        risk_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        sorted_findings = sorted(findings, key=lambda f: risk_order.get(f.level, 5))
        
        findings_html = ""
        for finding in sorted_findings:
            risk_class = finding.level.lower()
            
            # Build event details for the finding
            event = finding.event
            event_details = []
            
            if event.timestamp_utc:
                event_details.append(f"<strong>Time:</strong> {self._format_timestamp(event.timestamp_utc)}")
            if event.browser:
                event_details.append(f"<strong>Browser:</strong> {html.escape(event.browser.title())}")
            if event.url:
                event_details.append(f"<strong>URL:</strong> <a href='{html.escape(event.url)}' target='_blank'>{html.escape(event.url)}</a>")
            if event.domain:
                event_details.append(f"<strong>Domain:</strong> {html.escape(event.domain)}")
            if event.file_name:
                event_details.append(f"<strong>File:</strong> {html.escape(event.file_name)}")
            if event.artifact:
                event_details.append(f"<strong>Artifact:</strong> {html.escape(event.artifact)}")
            
            event_details_html = "<br>".join(event_details)
            
            findings_html += f"""
            <div class="finding-item {risk_class}">
                <div class="finding-header">
                    <div class="finding-title">{html.escape(finding.rule_name)}</div>
                    <span class="risk-badge {risk_class}">{html.escape(finding.level)}</span>
                </div>
                <div class="finding-description">{html.escape(finding.rationale)}</div>
                <div class="finding-details">
                    {event_details_html}
                </div>
            </div>
            """
        
        return f"""
        <div class="section">
            <h2>Security Findings</h2>
            <p class="text-muted mb-20">Found {len(findings)} security findings requiring attention</p>
            {findings_html}
        </div>
        """
    
    def _format_timestamp(self, timestamp: str) -> str:
        """
        Format timestamp for display in reports.
        
        Args:
            timestamp: RFC3339 timestamp string
            
        Returns:
            Formatted timestamp string
        """
        try:
            # Parse the timestamp
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            # Format for display
            return dt.strftime('%Y-%m-%d %H:%M:%S UTC')
        except (ValueError, AttributeError):
            return timestamp