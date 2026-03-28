# System Scanner

A comprehensive Makefile-based system monitoring and security scanning toolkit for detecting unusual processes, network behavior, and potential security threats.

## Features

-   **Process Monitoring**: Detect unusual processes, high CPU/memory usage, and suspicious process names
-   **Network Analysis**: Monitor network interfaces, connections, and listening services
-   **Security Scanning**: Look for indicators of compromise, suspicious files, and unusual activity
-   **System Information**: Gather comprehensive system status and configuration data
-   **Real-time Monitoring**: Live monitoring of system activity
-   **Automated Reporting**: All scans save timestamped reports to the `reports/` directory

## Quick Start

1. **View available commands**:

    ```bash
    make help
    ```

2. **Run a quick security scan**:

    ```bash
    make quick-scan
    ```

3. **Run comprehensive scan**:

    ```bash
    make scan-all
    ```

4. **Start real-time monitoring**:
    ```bash
    make monitor
    ```

## Available Commands

### Core Scanning Commands

-   `make scan-all` - Run comprehensive system scan (all checks)
-   `make quick-scan` - Quick scan of most critical indicators
-   `make scan-processes` - Scan for unusual processes and CPU usage
-   `make scan-network` - Scan network interfaces and traffic
-   `make scan-connections` - Scan active network connections
-   `make scan-listeners` - Scan for listening ports and services
-   `make scan-users` - Scan user accounts and login activity
-   `make scan-files` - Scan for suspicious files and permissions
-   `make scan-memory` - Scan memory usage and swap activity
-   `make scan-startup` - Scan startup services and boot processes
-   `make scan-logs` - Scan system logs for anomalies
-   `make scan-suspicious` - Look for common indicators of compromise

### Advanced Commands

-   `make scan-advanced` - Advanced security scanning (may require elevated privileges)
-   `make monitor` - Real-time monitoring (press Ctrl+C to stop)
-   `make summary` - Generate a summary of system status

### Utility Commands

-   `make show-latest` - Show the most recent scan reports
-   `make clean-reports` - Clean up old report files (older than 7 days)
-   `make help` - Display help message with all available commands

## What Each Scan Detects

### Process Scanning (`scan-processes`)

-   Top CPU and memory consuming processes
-   Processes with unusual names or running from suspicious paths
-   Complete process list with full command lines

### Network Scanning (`scan-network`, `scan-connections`, `scan-listeners`)

-   Network interface configurations
-   Active network connections (inbound/outbound)
-   Listening services and open ports
-   Unusual high-numbered ports
-   ARP table and routing information

### Security Scanning (`scan-suspicious`)

-   Hidden files in temporary directories
-   Processes running from unusual locations (`/tmp`, `/dev/shm`, etc.)
-   Network connections to commonly used malicious ports
-   Files with suspicious names

### User Activity (`scan-users`)

-   Currently logged-in users
-   User account information
-   Recent login attempts
-   Users with shell access

### File System (`scan-files`)

-   SUID/SGID files (potential privilege escalation)
-   World-writable files
-   Recently modified system files
-   Large files in temporary directories

### System Services (`scan-startup`)

-   Systemd services (Linux)
-   LaunchDaemons/LaunchAgents (macOS)
-   SysV init scripts
-   Cron jobs

## Report Files

All scan results are saved to timestamped files in the `reports/` directory:

-   `processes_YYYYMMDD_HHMMSS.txt` - Process scan results
-   `network_YYYYMMDD_HHMMSS.txt` - Network configuration
-   `connections_YYYYMMDD_HHMMSS.txt` - Network connections
-   `suspicious_YYYYMMDD_HHMMSS.txt` - Suspicious activity indicators
-   And more...

## Usage Examples

### Daily Security Check

```bash
# Quick morning security check
make quick-scan

# Review the report
cat reports/quick_scan_*.txt | tail -1
```

### Investigating Suspicious Activity

```bash
# Run comprehensive scan
make scan-all

# Focus on specific areas
make scan-suspicious
make scan-processes
make scan-connections

# Check recent reports
make show-latest
```

### Real-time Monitoring

```bash
# Monitor system in real-time
make monitor

# In another terminal, run periodic scans
while true; do make quick-scan; sleep 300; done
```

### Cleaning Up

```bash
# Remove reports older than 7 days
make clean-reports
```

## Compatibility

This Makefile is designed to work across different Unix-like systems:

-   **Linux**: Full compatibility with all features
-   **macOS**: Compatible with macOS-specific commands (launchctl, dscl, etc.)
-   **BSD**: Most features supported with fallback commands

The Makefile automatically detects available tools and falls back to alternatives when needed.

## Security Considerations

-   Some commands may require elevated privileges for complete information
-   The `scan-advanced` target specifically may need `sudo` access
-   Log file access depends on system permissions
-   Network scanning shows only what the current user can access

## Customization

You can easily extend the Makefile by:

1. Adding new scan targets following the existing pattern
2. Modifying the `REPORTS_DIR` variable to change output location
3. Adjusting the report retention period in the `clean-reports` target
4. Adding custom filters or analysis commands

## Troubleshooting

If you encounter issues:

1. Check if required commands are available on your system
2. Some features may require additional packages (netstat, lsof, etc.)
3. Run with verbose output: `make -d <target>`
4. Check file permissions for the reports directory

## Contributing

Feel free to add new scanning capabilities or improve existing ones by modifying the Makefile and updating this documentation.
