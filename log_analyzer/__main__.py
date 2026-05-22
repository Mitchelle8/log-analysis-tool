"""
Log Analysis Tool - CLI Entry Point

Command-line interface for analyzing security logs.
"""

import argparse
import sys
from .log_parser import LogParser
from .threat_detector import ThreatDetector
from .anomaly_analyzer import AnomalyAnalyzer
from .report_generator import ReportGenerator


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Security Log Analysis Tool - Detect threats and anomalies in logs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze Apache access log
  python -m log_analyzer -f /var/log/apache2/access.log --format apache

  # Analyze syslog
  python -m log_analyzer -f /var/log/syslog --format syslog

  # Analyze auth log
  python -m log_analyzer -f /var/log/auth.log --format auth

  # Generate JSON report
  python -m log_analyzer -f access.log --format apache --output report.json

  # Export threats to CSV
  python -m log_analyzer -f access.log --format apache --threats threats.csv

  # Verbose output
  python -m log_analyzer -f access.log --format apache --verbose
        """,
    )

    parser.add_argument(
        "-f",
        "--file",
        required=True,
        help="Path to log file to analyze",
    )
    parser.add_argument(
        "--format",
        choices=["syslog", "apache", "nginx", "auth", "auto"],
        default="auto",
        help="Log format (default: auto-detect)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output JSON report filename",
        default=None,
    )
    parser.add_argument(
        "-t",
        "--threats",
        help="Export threats to CSV filename",
        default=None,
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output",
    )

    args = parser.parse_args()

    print("[*] Security Log Analysis Tool")
    print("[*] Version 1.0.0")
    print("[*] Starting log analysis...\n")

    # Initialize components
    parser_obj = LogParser()
    threat_detector = ThreatDetector()
    anomaly_analyzer = AnomalyAnalyzer()
    report_gen = ReportGenerator()

    try:
        # Parse logs
        log_format = None if args.format == "auto" else args.format
        print(f"[*] Parsing log file: {args.file}")
        if log_format:
            print(f"[*] Format: {log_format}")

        logs = parser_obj.parse_log_file(args.file, log_format=log_format)

        if not logs:
            print("[!] No logs parsed. Check file path and format.")
            sys.exit(1)

        # Get statistics
        stats = parser_obj.get_statistics()
        print(f"[+] Parsed {stats['parsed_entries']} log entries\n")

        if args.verbose:
            print(f"[*] Format breakdown: {stats['format_breakdown']}\n")

        # Detect threats
        print("[*] Analyzing threats...")
        threat_results = threat_detector.analyze_logs(logs)
        print(f"[+] Detected {threat_results['total_threats']} threats")
        print(f"    - Critical: {threat_results['critical_threats']}")
        print(f"    - High: {threat_results['high_threats']}")
        print(f"    - Medium: {threat_results['medium_threats']}\n")

        # Detect anomalies
        print("[*] Analyzing anomalies...")
        anomaly_results = anomaly_analyzer.analyze_logs(logs)
        print(f"[+] Detected {anomaly_results['total_anomalies']} anomalies")
        print(f"    - Critical: {anomaly_results['critical_anomalies']}")
        print(f"    - High: {anomaly_results['high_anomalies']}")
        print(f"    - Medium: {anomaly_results['medium_anomalies']}\n")

        # Get top sources
        top_sources = parser_obj.get_top_sources(5)

        # Print report
        report_gen.print_report(stats, threat_results, anomaly_results, top_sources)

        # Export reports if requested
        if args.output:
            report_gen.export_json(
                args.output, stats, threat_results, anomaly_results
            )

        if args.threats:
            report_gen.export_csv(
                args.threats,
                threat_results.get("all_threats", []),
                anomaly_results.get("all_anomalies", []),
            )

        print(f"\n[+] Analysis complete!")

    except FileNotFoundError:
        print(f"[!] Error: Log file not found: {args.file}")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {str(e)}")
        if args.verbose:
            import traceback

            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
