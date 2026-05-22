"""
Report Generator Module

Generates comprehensive security reports from log analysis results.
"""

from datetime import datetime
import json
import csv


class ReportGenerator:
    """Generates security reports from log analysis."""

    def __init__(self):
        """Initialize the report generator."""
        self.reports = []

    def generate_summary_report(self, parser_stats, threat_results, anomaly_results):
        """
        Generate a summary report.

        Args:
            parser_stats (dict): Log parser statistics
            threat_results (dict): Threat detection results
            anomaly_results (dict): Anomaly detection results

        Returns:
            dict: Summary report
        """
        report = {
            "report_time": datetime.now().isoformat(),
            "log_statistics": parser_stats,
            "threat_analysis": {
                "total_threats": threat_results.get("total_threats", 0),
                "critical": threat_results.get("critical_threats", 0),
                "high": threat_results.get("high_threats", 0),
                "medium": threat_results.get("medium_threats", 0),
            },
            "anomaly_analysis": {
                "total_anomalies": anomaly_results.get("total_anomalies", 0),
                "critical": anomaly_results.get("critical_anomalies", 0),
                "high": anomaly_results.get("high_anomalies", 0),
                "medium": anomaly_results.get("medium_anomalies", 0),
            },
            "overall_risk_score": self._calculate_risk_score(
                threat_results, anomaly_results
            ),
        }

        self.reports.append(report)
        return report

    def _calculate_risk_score(self, threat_results, anomaly_results):
        """
        Calculate overall risk score (0-100).

        Args:
            threat_results (dict): Threat detection results
            anomaly_results (dict): Anomaly detection results

        Returns:
            float: Risk score
        """
        critical_threats = threat_results.get("critical_threats", 0)
        high_threats = threat_results.get("high_threats", 0)
        medium_threats = threat_results.get("medium_threats", 0)
        high_anomalies = anomaly_results.get("high_anomalies", 0)

        score = (critical_threats * 40) + (high_threats * 20) + (medium_threats * 5) + (high_anomalies * 10)
        return min(score, 100.0)

    def print_report(self, parser_stats, threat_results, anomaly_results, top_sources=None):
        """
        Print formatted report to console.

        Args:
            parser_stats (dict): Log parser statistics
            threat_results (dict): Threat detection results
            anomaly_results (dict): Anomaly detection results
            top_sources (list): Top threat sources
        """
        print("\n" + "=" * 80)
        print("LOG ANALYSIS SECURITY REPORT")
        print("=" * 80)

        print(f"\nReport Time: {datetime.now().isoformat()}")

        # Log Statistics
        print(f"\nLOG STATISTICS")
        print(f"  Total Entries: {parser_stats.get('total_entries', 0)}")
        print(f"  Parsed Entries: {parser_stats.get('parsed_entries', 0)}")

        format_breakdown = parser_stats.get("format_breakdown", {})
        if format_breakdown:
            print(f"  Format Breakdown:")
            for fmt, count in format_breakdown.items():
                print(f"    - {fmt}: {count}")

        # Threat Analysis
        print(f"\nTHREAT ANALYSIS")
        print(f"  Total Threats: {threat_results.get('total_threats', 0)}")
        print(f"  - Critical: {threat_results.get('critical_threats', 0)}")
        print(f"  - High: {threat_results.get('high_threats', 0)}")
        print(f"  - Medium: {threat_results.get('medium_threats', 0)}")

        # Anomaly Analysis
        print(f"\nANOMALY ANALYSIS")
        print(f"  Total Anomalies: {anomaly_results.get('total_anomalies', 0)}")
        print(f"  - Critical: {anomaly_results.get('critical_anomalies', 0)}")
        print(f"  - High: {anomaly_results.get('high_anomalies', 0)}")
        print(f"  - Medium: {anomaly_results.get('medium_anomalies', 0)}")

        # Risk Score
        risk_score = self._calculate_risk_score(threat_results, anomaly_results)
        risk_level = self._get_risk_level(risk_score)
        print(f"\nOVERALL RISK LEVEL: {risk_level} (Score: {risk_score:.1f}/100)")

        # Top Threat Sources
        if top_sources:
            print(f"\nTOP THREAT SOURCES")
            for i, source in enumerate(top_sources[:5], 1):
                print(f"  {i}. {source.get('source_ip')}: {source.get('count')} events")

        # Detailed Threats
        all_threats = threat_results.get("all_threats", [])
        if all_threats:
            print(f"\nDETAILED THREATS ({len(all_threats)} total)")
            print("-" * 80)
            for threat in all_threats[:10]:
                print(f"\n[{threat.get('severity')}] {threat.get('type').upper()}")
                print(f"  {threat.get('description')}")
                if threat.get("source_ip"):
                    print(f"  Source: {threat.get('source_ip')}")

            if len(all_threats) > 10:
                print(f"\n... and {len(all_threats) - 10} more threats")

        print("\n" + "=" * 80)

    def _get_risk_level(self, risk_score):
        """Get risk level from score."""
        if risk_score >= 80:
            return "CRITICAL"
        elif risk_score >= 60:
            return "HIGH"
        elif risk_score >= 40:
            return "MEDIUM"
        elif risk_score >= 20:
            return "LOW"
        else:
            return "MINIMAL"

    def export_json(self, filename, parser_stats, threat_results, anomaly_results):
        """
        Export report to JSON.

        Args:
            filename (str): Output filename
            parser_stats (dict): Log parser statistics
            threat_results (dict): Threat detection results
            anomaly_results (dict): Anomaly detection results
        """
        report = {
            "export_time": datetime.now().isoformat(),
            "log_statistics": parser_stats,
            "threat_analysis": threat_results,
            "anomaly_analysis": anomaly_results,
            "risk_score": self._calculate_risk_score(threat_results, anomaly_results),
        }

        with open(filename, "w") as f:
            json.dump(report, f, indent=2)

        print(f"[+] Report exported to {filename}")

    def export_csv(self, filename, threats, anomalies):
        """
        Export threats and anomalies to CSV.

        Args:
            filename (str): Output filename
            threats (list): Threat list
            anomalies (list): Anomaly list
        """
        all_items = threats + anomalies

        if not all_items:
            print("[!] No items to export")
            return

        fieldnames = ["timestamp", "type", "severity", "source_ip", "description"]

        with open(filename, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for item in all_items:
                row = {field: item.get(field, "") for field in fieldnames}
                writer.writerow(row)

        print(f"[+] Threats and anomalies exported to {filename}")
