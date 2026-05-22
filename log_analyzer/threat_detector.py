"""
Threat Detector Module

Detects security threats and suspicious patterns in parsed logs.
Implements signature-based threat detection for common attacks.
"""

from datetime import datetime
from collections import defaultdict


class ThreatDetector:
    """Detects security threats in logs."""

    def __init__(self):
        """Initialize the threat detector."""
        self.alerts = []
        self.threat_signatures = {
            "brute_force": {
                "description": "Brute force attack detected",
                "severity": "HIGH",
                "threshold": 10,  # Failed attempts
            },
            "sql_injection": {
                "description": "SQL injection attempt detected",
                "severity": "CRITICAL",
                "threshold": 1,
            },
            "xss_attack": {
                "description": "XSS attack attempt detected",
                "severity": "HIGH",
                "threshold": 1,
            },
            "path_traversal": {
                "description": "Path traversal attempt detected",
                "severity": "HIGH",
                "threshold": 1,
            },
            "command_injection": {
                "description": "Command injection attempt detected",
                "severity": "CRITICAL",
                "threshold": 1,
            },
            "suspicious_user_agent": {
                "description": "Suspicious user agent detected",
                "severity": "MEDIUM",
                "threshold": 5,
            },
            "http_error_spike": {
                "description": "HTTP error spike detected",
                "severity": "MEDIUM",
                "threshold": 50,  # 4xx or 5xx errors
            },
        }

    def detect_brute_force(self, logs):
        """
        Detect brute force attacks.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected brute force alerts
        """
        alerts = []
        failed_attempts = defaultdict(int)

        for log in logs:
            if log.get("event") == "failed_login":
                source_ip = log.get("source_ip")
                if source_ip:
                    failed_attempts[source_ip] += 1

        for source_ip, count in failed_attempts.items():
            if count >= self.threat_signatures["brute_force"]["threshold"]:
                alert = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "brute_force",
                    "severity": "HIGH",
                    "source_ip": source_ip,
                    "description": f"Brute force attack from {source_ip}: {count} failed login attempts",
                    "failed_attempts": count,
                }
                alerts.append(alert)
                self.alerts.append(alert)

        return alerts

    def detect_sql_injection(self, logs):
        """
        Detect SQL injection attempts.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected SQL injection alerts
        """
        alerts = []
        sql_keywords = [
            "union",
            "select",
            "insert",
            "delete",
            "drop",
            "exec",
            "execute",
            "script",
        ]

        for log in logs:
            path = log.get("path", "").lower()
            referer = log.get("referer", "").lower()

            for keyword in sql_keywords:
                if keyword in path or keyword in referer:
                    alert = {
                        "timestamp": datetime.now().isoformat(),
                        "type": "sql_injection",
                        "severity": "CRITICAL",
                        "source_ip": log.get("source_ip"),
                        "description": f"SQL injection attempt from {log.get('source_ip')}: {keyword} detected in request",
                        "path": log.get("path"),
                        "keyword": keyword,
                    }
                    alerts.append(alert)
                    self.alerts.append(alert)
                    break

        return alerts

    def detect_xss_attack(self, logs):
        """
        Detect XSS attack attempts.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected XSS alerts
        """
        alerts = []
        xss_patterns = ["<script", "javascript:", "onerror=", "onload=", "onclick="]

        for log in logs:
            path = log.get("path", "").lower()
            referer = log.get("referer", "").lower()

            for pattern in xss_patterns:
                if pattern in path or pattern in referer:
                    alert = {
                        "timestamp": datetime.now().isoformat(),
                        "type": "xss_attack",
                        "severity": "HIGH",
                        "source_ip": log.get("source_ip"),
                        "description": f"XSS attack attempt from {log.get('source_ip')}: {pattern} detected",
                        "path": log.get("path"),
                        "pattern": pattern,
                    }
                    alerts.append(alert)
                    self.alerts.append(alert)
                    break

        return alerts

    def detect_path_traversal(self, logs):
        """
        Detect path traversal attempts.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected path traversal alerts
        """
        alerts = []
        traversal_patterns = ["../", "..\\", "%2e%2e", "...."]

        for log in logs:
            path = log.get("path", "")

            for pattern in traversal_patterns:
                if pattern in path:
                    alert = {
                        "timestamp": datetime.now().isoformat(),
                        "type": "path_traversal",
                        "severity": "HIGH",
                        "source_ip": log.get("source_ip"),
                        "description": f"Path traversal attempt from {log.get('source_ip')}: {pattern} detected",
                        "path": log.get("path"),
                        "pattern": pattern,
                    }
                    alerts.append(alert)
                    self.alerts.append(alert)
                    break

        return alerts

    def detect_command_injection(self, logs):
        """
        Detect command injection attempts.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected command injection alerts
        """
        alerts = []
        command_patterns = [
            ";ls",
            ";cat",
            "|ls",
            "|cat",
            "`ls`",
            "$(ls)",
            "&ls",
            "&&ls",
        ]

        for log in logs:
            path = log.get("path", "").lower()

            for pattern in command_patterns:
                if pattern in path:
                    alert = {
                        "timestamp": datetime.now().isoformat(),
                        "type": "command_injection",
                        "severity": "CRITICAL",
                        "source_ip": log.get("source_ip"),
                        "description": f"Command injection attempt from {log.get('source_ip')}: {pattern} detected",
                        "path": log.get("path"),
                        "pattern": pattern,
                    }
                    alerts.append(alert)
                    self.alerts.append(alert)
                    break

        return alerts

    def detect_suspicious_user_agent(self, logs):
        """
        Detect suspicious user agents.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected suspicious user agent alerts
        """
        alerts = []
        suspicious_agents = [
            "sqlmap",
            "nikto",
            "nmap",
            "masscan",
            "nessus",
            "qualys",
            "curl",
            "wget",
            "python",
            "java",
        ]
        agent_counts = defaultdict(int)

        for log in logs:
            user_agent = log.get("user_agent", "").lower()
            source_ip = log.get("source_ip")

            for agent in suspicious_agents:
                if agent in user_agent:
                    agent_counts[f"{source_ip}:{agent}"] += 1

        for key, count in agent_counts.items():
            if count >= 5:
                source_ip, agent = key.split(":")
                alert = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "suspicious_user_agent",
                    "severity": "MEDIUM",
                    "source_ip": source_ip,
                    "description": f"Suspicious user agent from {source_ip}: {agent} ({count} requests)",
                    "user_agent": agent,
                    "request_count": count,
                }
                alerts.append(alert)
                self.alerts.append(alert)

        return alerts

    def detect_http_error_spike(self, logs):
        """
        Detect HTTP error spikes.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected HTTP error spike alerts
        """
        alerts = []
        error_counts = defaultdict(int)

        for log in logs:
            status_code = log.get("status_code")
            source_ip = log.get("source_ip")

            if status_code and source_ip and (status_code >= 400):
                error_counts[source_ip] += 1

        for source_ip, count in error_counts.items():
            if count >= self.threat_signatures["http_error_spike"]["threshold"]:
                alert = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "http_error_spike",
                    "severity": "MEDIUM",
                    "source_ip": source_ip,
                    "description": f"HTTP error spike from {source_ip}: {count} error responses",
                    "error_count": count,
                }
                alerts.append(alert)
                self.alerts.append(alert)

        return alerts

    def analyze_logs(self, logs):
        """
        Perform comprehensive threat analysis on logs.

        Args:
            logs (list): Parsed log entries

        Returns:
            dict: Analysis results
        """
        all_alerts = []

        all_alerts.extend(self.detect_brute_force(logs))
        all_alerts.extend(self.detect_sql_injection(logs))
        all_alerts.extend(self.detect_xss_attack(logs))
        all_alerts.extend(self.detect_path_traversal(logs))
        all_alerts.extend(self.detect_command_injection(logs))
        all_alerts.extend(self.detect_suspicious_user_agent(logs))
        all_alerts.extend(self.detect_http_error_spike(logs))

        return {
            "total_threats": len(all_alerts),
            "critical_threats": len([a for a in all_alerts if a["severity"] == "CRITICAL"]),
            "high_threats": len([a for a in all_alerts if a["severity"] == "HIGH"]),
            "medium_threats": len([a for a in all_alerts if a["severity"] == "MEDIUM"]),
            "all_threats": all_alerts,
        }

    def get_alerts(self):
        """Get all detected threats."""
        return self.alerts

    def clear_alerts(self):
        """Clear alert history."""
        self.alerts = []
