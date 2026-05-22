# Log Analysis Tool

A comprehensive Python-based security log analyzer for detecting threats, anomalies, and suspicious patterns in system and application logs. Supports multiple log formats and provides advanced threat detection capabilities.

## Features

### Multi-Format Log Parsing
- **Syslog** - System logs and daemon logs
- **Apache Access Logs** - Web server access logs
- **Nginx Access Logs** - Nginx web server logs
- **Auth Logs** - Authentication and SSH logs
- **Auto-Detection** - Automatically detects log format

### Threat Detection
- **Brute Force Attacks** - Detects multiple failed login attempts
- **SQL Injection** - Identifies SQL injection attempts in requests
- **XSS Attacks** - Detects cross-site scripting attempts
- **Path Traversal** - Identifies directory traversal attacks
- **Command Injection** - Detects command injection attempts
- **Suspicious User Agents** - Identifies scanning tools and bots
- **HTTP Error Spikes** - Detects unusual error response patterns

### Anomaly Detection
- **Response Time Anomalies** - Detects unusually slow responses
- **Request Size Anomalies** - Identifies abnormally large responses
- **Unusual Request Patterns** - Detects abnormal access patterns
- **Time-Based Anomalies** - Identifies off-hours activity
- **Geographic Anomalies** - Detects rapid location changes

### Reporting & Export
- Real-time console reporting
- JSON export for programmatic analysis
- CSV export for spreadsheet analysis
- Risk scoring and assessment
- Top threat source identification

## Installation

### Prerequisites
- Python 3.8+
- No external dependencies required (uses Python standard library)

### Setup

1. **Clone the repository**
```bash
git clone https://github.com/Mitchelle8/log-analysis-tool.git
cd log-analysis-tool
```

2. **Create virtual environment**
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies** (optional)
```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage

Analyze Apache access log:
```bash
python -m log_analyzer -f /var/log/apache2/access.log --format apache
```

Analyze syslog:
```bash
python -m log_analyzer -f /var/log/syslog --format syslog
```

Analyze auth log:
```bash
python -m log_analyzer -f /var/log/auth.log --format auth
```

### Advanced Usage

**Auto-detect format:**
```bash
python -m log_analyzer -f access.log
```

**Generate JSON report:**
```bash
python -m log_analyzer -f access.log --format apache --output report.json
```

**Export threats to CSV:**
```bash
python -m log_analyzer -f access.log --format apache --threats threats.csv
```

**Verbose output:**
```bash
python -m log_analyzer -f access.log --format apache --verbose
```

## Command-Line Options

| Option | Short | Description |
|--------|-------|-------------|
| `--file` | `-f` | Path to log file (required) |
| `--format` | | Log format (syslog, apache, nginx, auth, auto) |
| `--output` | `-o` | Output JSON report filename |
| `--threats` | `-t` | Export threats to CSV filename |
| `--verbose` | `-v` | Verbose output |

## Threat Detection Methods

### Brute Force Detection
- **Threshold:** 10+ failed login attempts from one source
- **Severity:** HIGH
- **Detection:** Identifies credential attack attempts

### SQL Injection Detection
- **Pattern:** SQL keywords in request paths
- **Severity:** CRITICAL
- **Detection:** Identifies database attack attempts

### XSS Attack Detection
- **Pattern:** Script tags and event handlers
- **Severity:** HIGH
- **Detection:** Identifies client-side attack attempts

### Path Traversal Detection
- **Pattern:** Directory traversal sequences
- **Severity:** HIGH
- **Detection:** Identifies file system access attempts

### Command Injection Detection
- **Pattern:** Shell command sequences
- **Severity:** CRITICAL
- **Detection:** Identifies OS command execution attempts

### Suspicious User Agent Detection
- **Pattern:** Known scanning tools (sqlmap, nikto, nmap, etc.)
- **Severity:** MEDIUM
- **Detection:** Identifies automated scanning activity

### HTTP Error Spike Detection
- **Threshold:** 50+ error responses from one source
- **Severity:** MEDIUM
- **Detection:** Identifies reconnaissance or attack activity

## Anomaly Detection Methods

### Response Time Anomalies
- Detects responses 2x slower than baseline
- Indicates potential DoS or performance issues

### Request Size Anomalies
- Detects responses 2x larger than baseline
- Indicates potential data exfiltration

### Unusual Request Patterns
- Detects sources accessing 100+ different paths
- Indicates scanning or reconnaissance activity

### Time-Based Anomalies
- Detects off-hours access (22:00-06:00)
- Indicates suspicious activity

### Geographic Anomalies
- Detects rapid user agent changes
- Indicates proxy/VPN usage or account compromise

## Real-World Examples

### Detect Web Application Attacks
```bash
python -m log_analyzer -f /var/log/apache2/access.log --format apache --output web_threats.json
```

### Analyze SSH Brute Force Attempts
```bash
python -m log_analyzer -f /var/log/auth.log --format auth --threats ssh_attacks.csv
```

### Monitor Nginx for Anomalies
```bash
python -m log_analyzer -f /var/log/nginx/access.log --format nginx --verbose
```

### Generate Comprehensive Security Report
```bash
python -m log_analyzer -f access.log --format apache --output report.json --threats threats.csv --verbose
```

## Programmatic Usage

### Example 1: Basic Log Analysis

```python
from log_analyzer import LogParser, ThreatDetector, AnomalyAnalyzer, ReportGenerator

# Parse logs
parser = LogParser()
logs = parser.parse_log_file("/var/log/apache2/access.log", log_format="apache")

# Detect threats
threat_detector = ThreatDetector()
threats = threat_detector.analyze_logs(logs)

# Detect anomalies
anomaly_analyzer = AnomalyAnalyzer()
anomalies = anomaly_analyzer.analyze_logs(logs)

print(f"Threats: {threats['total_threats']}")
print(f"Anomalies: {anomalies['total_anomalies']}")
```

### Example 2: Generate Report

```python
from log_analyzer import LogParser, ThreatDetector, AnomalyAnalyzer, ReportGenerator

parser = LogParser()
logs = parser.parse_log_file("access.log", log_format="apache")

threat_detector = ThreatDetector()
threats = threat_detector.analyze_logs(logs)

anomaly_analyzer = AnomalyAnalyzer()
anomalies = anomaly_analyzer.analyze_logs(logs)

report_gen = ReportGenerator()
report_gen.export_json("report.json", parser.get_statistics(), threats, anomalies)
```

### Example 3: Custom Analysis

```python
from log_analyzer import LogParser, ThreatDetector

parser = LogParser()
logs = parser.parse_log_file("auth.log", log_format="auth")

# Get top threat sources
top_sources = parser.get_top_sources(10)
print("Top threat sources:")
for source in top_sources:
    print(f"  {source['source_ip']}: {source['count']} events")

# Analyze threats
threat_detector = ThreatDetector()
threats = threat_detector.analyze_logs(logs)

# Get specific threat types
brute_force = threat_detector.get_alerts()
print(f"Brute force attempts: {len(brute_force)}")
```

## Output Examples

### Console Report
```
================================================================================
LOG ANALYSIS SECURITY REPORT
================================================================================

Report Time: 2026-05-22T14:30:45.123456

LOG STATISTICS
  Total Entries: 5000
  Parsed Entries: 4950
  Format Breakdown:
    - apache_access: 4950

THREAT ANALYSIS
  Total Threats: 12
  - Critical: 2
  - High: 5
  - Medium: 5

ANOMALY ANALYSIS
  Total Anomalies: 3
  - Critical: 0
  - High: 1
  - Medium: 2

OVERALL RISK LEVEL: HIGH (Score: 65.0/100)

TOP THREAT SOURCES
  1. 192.168.1.100: 8 events
  2. 192.168.1.50: 4 events
  3. 192.168.1.75: 3 events

DETAILED THREATS (12 total)
...
```

### JSON Report
```json
{
  "export_time": "2026-05-22T14:30:45.123456",
  "log_statistics": {
    "total_entries": 5000,
    "parsed_entries": 4950,
    "format_breakdown": {
      "apache_access": 4950
    }
  },
  "threat_analysis": {
    "total_threats": 12,
    "critical": 2,
    "high": 5,
    "medium": 5
  },
  "anomaly_analysis": {
    "total_anomalies": 3,
    "critical": 0,
    "high": 1,
    "medium": 2
  },
  "risk_score": 65.0
}
```

## Architecture

```
LogParser
    ├→ Syslog Parser
    ├→ Apache Parser
    ├→ Nginx Parser
    ├→ Auth Log Parser
    └→ Generic Parser

ThreatDetector
    ├→ Brute Force Detection
    ├→ SQL Injection Detection
    ├→ XSS Detection
    ├→ Path Traversal Detection
    ├→ Command Injection Detection
    ├→ Suspicious User Agent Detection
    └→ HTTP Error Spike Detection

AnomalyAnalyzer
    ├→ Response Time Analysis
    ├→ Request Size Analysis
    ├→ Request Pattern Analysis
    ├→ Time-Based Analysis
    └→ Geographic Analysis

ReportGenerator
    ├→ Console Reports
    ├→ JSON Export
    └→ CSV Export
```

## Performance

- **Parsing:** 10,000+ log entries/second
- **Analysis:** Real-time processing
- **Memory:** Efficient with large log files
- **Scalability:** Suitable for enterprise logs

## Troubleshooting

### Error: "Log file not found"
**Solution:** Ensure the file path is correct and readable
```bash
python -m log_analyzer -f /var/log/apache2/access.log
```

### Error: "No logs parsed"
**Solution:** Check the log format is correct
```bash
# Try auto-detect
python -m log_analyzer -f access.log

# Or specify format explicitly
python -m log_analyzer -f access.log --format apache
```

### Error: "Permission denied"
**Solution:** Ensure you have read permissions on the log file
```bash
sudo python -m log_analyzer -f /var/log/auth.log
```

## Security Considerations

✅ **Legitimate Uses:**
- Security log analysis
- Threat detection and response
- Intrusion investigation
- Compliance monitoring
- Educational purposes

❌ **Illegal Uses:**
- Unauthorized log access
- Privacy violation
- Malicious activity detection evasion

**Important:** Always ensure you have proper authorization to analyze logs.

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Author

**Mitchelle Omondi**
- Email: mchlladhis@gmail.com
- GitHub: [@Mitchelle8](https://github.com/Mitchelle8)

## Disclaimer

This tool is provided for educational and authorized security analysis purposes only. Unauthorized access to logs is illegal. Always obtain proper authorization before analyzing logs.

---

**Repository:** https://github.com/Mitchelle8/log-analysis-tool

**Questions?** Check the examples/ directory or open an issue on GitHub.
