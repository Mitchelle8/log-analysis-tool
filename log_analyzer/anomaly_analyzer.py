"""
Anomaly Analyzer Module

Detects anomalous patterns and behaviors in logs using statistical analysis.
"""

from datetime import datetime
from collections import defaultdict
import statistics


class AnomalyAnalyzer:
    """Detects anomalies in log data."""

    def __init__(self):
        """Initialize the anomaly analyzer."""
        self.anomalies = []

    def detect_unusual_response_times(self, logs, threshold_multiplier=2.0):
        """
        Detect unusually slow response times.

        Args:
            logs (list): Parsed log entries
            threshold_multiplier (float): Multiplier for baseline

        Returns:
            list: Detected anomalies
        """
        anomalies = []
        response_times = [
            log.get("response_time")
            for log in logs
            if log.get("response_time") and isinstance(log.get("response_time"), int)
        ]

        if not response_times or len(response_times) < 10:
            return anomalies

        avg_time = statistics.mean(response_times)
        threshold = avg_time * threshold_multiplier

        for log in logs:
            response_time = log.get("response_time")
            if response_time and response_time > threshold:
                anomaly = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "slow_response",
                    "severity": "MEDIUM",
                    "source_ip": log.get("source_ip"),
                    "description": f"Unusually slow response time: {response_time}ms (baseline: {avg_time:.0f}ms)",
                    "response_time": response_time,
                    "baseline": avg_time,
                }
                anomalies.append(anomaly)
                self.anomalies.append(anomaly)

        return anomalies

    def detect_unusual_request_size(self, logs, threshold_multiplier=2.0):
        """
        Detect unusually large request sizes.

        Args:
            logs (list): Parsed log entries
            threshold_multiplier (float): Multiplier for baseline

        Returns:
            list: Detected anomalies
        """
        anomalies = []
        response_sizes = [
            int(log.get("response_size", 0))
            for log in logs
            if log.get("response_size") and log.get("response_size") != "-"
        ]

        if not response_sizes or len(response_sizes) < 10:
            return anomalies

        avg_size = statistics.mean(response_sizes)
        threshold = avg_size * threshold_multiplier

        for log in logs:
            try:
                response_size = int(log.get("response_size", 0))
                if response_size > threshold:
                    anomaly = {
                        "timestamp": datetime.now().isoformat(),
                        "type": "large_response",
                        "severity": "LOW",
                        "source_ip": log.get("source_ip"),
                        "description": f"Unusually large response: {response_size} bytes (baseline: {avg_size:.0f} bytes)",
                        "response_size": response_size,
                        "baseline": avg_size,
                    }
                    anomalies.append(anomaly)
                    self.anomalies.append(anomaly)
            except (ValueError, TypeError):
                continue

        return anomalies

    def detect_unusual_request_patterns(self, logs):
        """
        Detect unusual request patterns from sources.

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected anomalies
        """
        anomalies = []
        source_paths = defaultdict(list)

        for log in logs:
            source_ip = log.get("source_ip")
            path = log.get("path")
            if source_ip and path:
                source_paths[source_ip].append(path)

        for source_ip, paths in source_paths.items():
            # Detect if source is accessing many different paths
            unique_paths = len(set(paths))
            if unique_paths > 100:
                anomaly = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "unusual_request_pattern",
                    "severity": "MEDIUM",
                    "source_ip": source_ip,
                    "description": f"Unusual request pattern from {source_ip}: {unique_paths} different paths accessed",
                    "unique_paths": unique_paths,
                    "total_requests": len(paths),
                }
                anomalies.append(anomaly)
                self.anomalies.append(anomaly)

        return anomalies

    def detect_time_based_anomalies(self, logs):
        """
        Detect time-based anomalies (unusual access times).

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected anomalies
        """
        anomalies = []
        off_hours_requests = defaultdict(int)

        for log in logs:
            timestamp = log.get("timestamp", "")
            source_ip = log.get("source_ip")

            # Extract hour from timestamp (basic parsing)
            if source_ip and timestamp:
                try:
                    # Try to extract hour (assumes HH:MM:SS format)
                    time_parts = timestamp.split(":")
                    if len(time_parts) >= 1:
                        hour = int(time_parts[0][-2:])
                        # Off-hours: 22:00 - 06:00
                        if hour >= 22 or hour < 6:
                            off_hours_requests[source_ip] += 1
                except (ValueError, IndexError):
                    continue

        for source_ip, count in off_hours_requests.items():
            if count > 50:
                anomaly = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "off_hours_activity",
                    "severity": "LOW",
                    "source_ip": source_ip,
                    "description": f"Unusual off-hours activity from {source_ip}: {count} requests between 22:00-06:00",
                    "off_hours_requests": count,
                }
                anomalies.append(anomaly)
                self.anomalies.append(anomaly)

        return anomalies

    def detect_geographic_anomalies(self, logs):
        """
        Detect unusual geographic patterns (rapid location changes).

        Args:
            logs (list): Parsed log entries

        Returns:
            list: Detected anomalies
        """
        anomalies = []
        # This is a placeholder - in production, would use GeoIP database
        # For now, detect rapid changes in user agent (proxy/VPN indicator)

        source_user_agents = defaultdict(set)
        for log in logs:
            source_ip = log.get("source_ip")
            user_agent = log.get("user_agent", "")
            if source_ip and user_agent:
                source_user_agents[source_ip].add(user_agent)

        for source_ip, agents in source_user_agents.items():
            if len(agents) > 10:
                anomaly = {
                    "timestamp": datetime.now().isoformat(),
                    "type": "geographic_anomaly",
                    "severity": "LOW",
                    "source_ip": source_ip,
                    "description": f"Possible geographic anomaly from {source_ip}: {len(agents)} different user agents",
                    "unique_user_agents": len(agents),
                }
                anomalies.append(anomaly)
                self.anomalies.append(anomaly)

        return anomalies

    def analyze_logs(self, logs):
        """
        Perform comprehensive anomaly analysis on logs.

        Args:
            logs (list): Parsed log entries

        Returns:
            dict: Analysis results
        """
        all_anomalies = []

        all_anomalies.extend(self.detect_unusual_response_times(logs))
        all_anomalies.extend(self.detect_unusual_request_size(logs))
        all_anomalies.extend(self.detect_unusual_request_patterns(logs))
        all_anomalies.extend(self.detect_time_based_anomalies(logs))
        all_anomalies.extend(self.detect_geographic_anomalies(logs))

        return {
            "total_anomalies": len(all_anomalies),
            "critical_anomalies": len(
                [a for a in all_anomalies if a["severity"] == "CRITICAL"]
            ),
            "high_anomalies": len(
                [a for a in all_anomalies if a["severity"] == "HIGH"]
            ),
            "medium_anomalies": len(
                [a for a in all_anomalies if a["severity"] == "MEDIUM"]
            ),
            "all_anomalies": all_anomalies,
        }

    def get_anomalies(self):
        """Get all detected anomalies."""
        return self.anomalies

    def clear_anomalies(self):
        """Clear anomaly history."""
        self.anomalies = []
