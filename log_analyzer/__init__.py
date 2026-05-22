"""
Log Analysis Tool

A comprehensive Python-based security log analyzer for detecting threats and anomalies in system logs.
Supports multiple log formats and provides advanced threat detection capabilities.
"""

from .log_parser import LogParser
from .threat_detector import ThreatDetector
from .anomaly_analyzer import AnomalyAnalyzer
from .report_generator import ReportGenerator

__version__ = "1.0.0"
__author__ = "Mitchelle Omondi"

__all__ = [
    "LogParser",
    "ThreatDetector",
    "AnomalyAnalyzer",
    "ReportGenerator",
]
