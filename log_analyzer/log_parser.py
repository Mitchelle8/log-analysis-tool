"""
Log Parser Module

Parses various log formats including syslog, Apache, Nginx, and Windows Event logs.
Extracts structured data from unstructured log entries.
"""

import re
from datetime import datetime
from collections import defaultdict


class LogParser:
    """Parser for multiple log formats."""

    def __init__(self):
        """Initialize the log parser."""
        self.logs = []
        self.log_format = None
        self.parsed_count = 0

    def parse_syslog(self, log_line):
        """
        Parse syslog format logs.

        Args:
            log_line (str): Syslog entry

        Returns:
            dict: Parsed log entry
        """
        # Syslog format: Jan 15 10:30:45 hostname process[pid]: message
        pattern = r"(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+)\[(\d+)\]:\s+(.*)"
        match = re.match(pattern, log_line)

        if match:
            return {
                "timestamp": match.group(1),
                "hostname": match.group(2),
                "process": match.group(3),
                "pid": match.group(4),
                "message": match.group(5),
                "format": "syslog",
            }
        return None

    def parse_apache_access_log(self, log_line):
        """
        Parse Apache access log format.

        Args:
            log_line (str): Apache access log entry

        Returns:
            dict: Parsed log entry
        """
        # Apache format: IP - USER [DATE] "METHOD PATH HTTP/VERSION" STATUS SIZE "REFERER" "USER_AGENT"
        pattern = r'(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d+)\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"'
        match = re.match(pattern, log_line)

        if match:
            return {
                "source_ip": match.group(1),
                "user": match.group(2),
                "timestamp": match.group(3),
                "method": match.group(4),
                "path": match.group(5),
                "protocol": match.group(6),
                "status_code": int(match.group(7)),
                "response_size": match.group(8),
                "referer": match.group(9),
                "user_agent": match.group(10),
                "format": "apache_access",
            }
        return None

    def parse_nginx_access_log(self, log_line):
        """
        Parse Nginx access log format.

        Args:
            log_line (str): Nginx access log entry

        Returns:
            dict: Parsed log entry
        """
        # Nginx format: IP - USER [DATE] "METHOD PATH HTTP/VERSION" STATUS SIZE "REFERER" "USER_AGENT"
        pattern = r'(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"'
        match = re.match(pattern, log_line)

        if match:
            return {
                "source_ip": match.group(1),
                "user": match.group(2),
                "timestamp": match.group(3),
                "method": match.group(4),
                "path": match.group(5),
                "protocol": match.group(6),
                "status_code": int(match.group(7)),
                "response_time": int(match.group(8)),
                "referer": match.group(9),
                "user_agent": match.group(10),
                "format": "nginx_access",
            }
        return None

    def parse_auth_log(self, log_line):
        """
        Parse authentication log format.

        Args:
            log_line (str): Auth log entry

        Returns:
            dict: Parsed log entry
        """
        # Auth log patterns
        failed_login = re.search(
            r"(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (\S+) from (\S+)",
            log_line,
        )
        if failed_login:
            return {
                "timestamp": failed_login.group(1),
                "event": "failed_login",
                "user": failed_login.group(2),
                "source_ip": failed_login.group(3),
                "format": "auth_log",
            }

        invalid_user = re.search(
            r"(\w+\s+\d+\s+\d+:\d+:\d+).*Invalid user (\S+) from (\S+)",
            log_line,
        )
        if invalid_user:
            return {
                "timestamp": invalid_user.group(1),
                "event": "invalid_user",
                "user": invalid_user.group(2),
                "source_ip": invalid_user.group(3),
                "format": "auth_log",
            }

        ssh_accepted = re.search(
            r"(\w+\s+\d+\s+\d+:\d+:\d+).*Accepted (\S+) for (\S+) from (\S+)",
            log_line,
        )
        if ssh_accepted:
            return {
                "timestamp": ssh_accepted.group(1),
                "event": "login_accepted",
                "auth_type": ssh_accepted.group(2),
                "user": ssh_accepted.group(3),
                "source_ip": ssh_accepted.group(4),
                "format": "auth_log",
            }

        return None

    def parse_generic_log(self, log_line):
        """
        Parse generic log format.

        Args:
            log_line (str): Generic log entry

        Returns:
            dict: Parsed log entry
        """
        return {
            "raw": log_line,
            "format": "generic",
        }

    def parse_log_file(self, filename, log_format=None):
        """
        Parse a log file.

        Args:
            filename (str): Path to log file
            log_format (str): Log format (auto-detect if None)

        Returns:
            list: Parsed log entries
        """
        self.logs = []
        self.parsed_count = 0

        try:
            with open(filename, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    parsed_entry = None

                    # Try to parse with specified format or auto-detect
                    if log_format == "syslog" or not log_format:
                        parsed_entry = self.parse_syslog(line)
                    if not parsed_entry and (log_format == "apache" or not log_format):
                        parsed_entry = self.parse_apache_access_log(line)
                    if not parsed_entry and (log_format == "nginx" or not log_format):
                        parsed_entry = self.parse_nginx_access_log(line)
                    if not parsed_entry and (log_format == "auth" or not log_format):
                        parsed_entry = self.parse_auth_log(line)
                    if not parsed_entry:
                        parsed_entry = self.parse_generic_log(line)

                    if parsed_entry:
                        self.logs.append(parsed_entry)
                        self.parsed_count += 1

        except FileNotFoundError:
            print(f"[!] Log file not found: {filename}")
            return []
        except Exception as e:
            print(f"[!] Error parsing log file: {str(e)}")
            return []

        return self.logs

    def get_statistics(self):
        """
        Get parsing statistics.

        Returns:
            dict: Statistics
        """
        format_counts = defaultdict(int)
        for log in self.logs:
            format_counts[log.get("format", "unknown")] += 1

        return {
            "total_entries": len(self.logs),
            "parsed_entries": self.parsed_count,
            "format_breakdown": dict(format_counts),
        }

    def filter_by_source_ip(self, source_ip):
        """
        Filter logs by source IP.

        Args:
            source_ip (str): Source IP address

        Returns:
            list: Filtered logs
        """
        return [
            log
            for log in self.logs
            if log.get("source_ip") == source_ip
        ]

    def filter_by_status_code(self, status_code):
        """
        Filter logs by HTTP status code.

        Args:
            status_code (int): HTTP status code

        Returns:
            list: Filtered logs
        """
        return [
            log
            for log in self.logs
            if log.get("status_code") == status_code
        ]

    def filter_by_event(self, event):
        """
        Filter logs by event type.

        Args:
            event (str): Event type

        Returns:
            list: Filtered logs
        """
        return [log for log in self.logs if log.get("event") == event]

    def get_top_sources(self, limit=10):
        """
        Get top source IPs.

        Args:
            limit (int): Number of top sources

        Returns:
            list: Top sources
        """
        source_counts = defaultdict(int)
        for log in self.logs:
            source_ip = log.get("source_ip")
            if source_ip:
                source_counts[source_ip] += 1

        sorted_sources = sorted(
            source_counts.items(), key=lambda x: x[1], reverse=True
        )
        return [
            {"source_ip": ip, "count": count}
            for ip, count in sorted_sources[:limit]
        ]
