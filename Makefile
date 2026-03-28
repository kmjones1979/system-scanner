# System Scanner Makefile
# Comprehensive system monitoring and security scanning tools
# Usage: make <target> or make help for available commands
# Cross-platform support: macOS (darwin) and Linux

.PHONY: help scan-all scan-processes scan-network scan-connections scan-listeners \
        scan-users scan-files scan-logs scan-memory scan-startup scan-suspicious \
        clean-reports quick-scan monitor scan-advanced show-latest summary \
        scan-dns scan-env version

# Default target
.DEFAULT_GOAL := help

# Detect OS
UNAME_S := $(shell uname -s)

# Report directory
REPORTS_DIR := reports
TIMESTAMP := $(shell date +%Y%m%d_%H%M%S)

# Create reports directory
$(REPORTS_DIR):
	@mkdir -p $(REPORTS_DIR)

# Version
VERSION := 1.1.0

help: ## Display this help message
	@printf "\033[34m╔══════════════════════════════════════════════════════════╗\033[0m\n"
	@printf "\033[34m║        System Scanner v$(VERSION) - Security Toolkit          ║\033[0m\n"
	@printf "\033[34m╚══════════════════════════════════════════════════════════╝\033[0m\n"
	@printf "\n\033[33mDetected OS: $(UNAME_S)\033[0m\n\n"
	@printf "\033[32mAvailable Commands:\033[0m\n\n"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'
	@printf "\n\033[33mReports are saved to: $(REPORTS_DIR)/\033[0m\n"
	@printf "\n\033[32mExamples:\033[0m\n"
	@printf "  make quick-scan    # Fast overview of system status\n"
	@printf "  make scan-all      # Comprehensive security scan\n"
	@printf "  make monitor       # Real-time monitoring\n\n"

version: ## Show version and system information
	@printf "\033[34mSystem Scanner v$(VERSION)\033[0m\n"
	@printf "OS: $(UNAME_S)\n"
	@uname -a

scan-all: $(REPORTS_DIR) ## Run comprehensive system scan (all checks)
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@printf "\033[34m  Starting Comprehensive System Scan - $(TIMESTAMP)\033[0m\n"
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@$(MAKE) --no-print-directory scan-processes
	@$(MAKE) --no-print-directory scan-network
	@$(MAKE) --no-print-directory scan-connections
	@$(MAKE) --no-print-directory scan-listeners
	@$(MAKE) --no-print-directory scan-users
	@$(MAKE) --no-print-directory scan-files
	@$(MAKE) --no-print-directory scan-memory
	@$(MAKE) --no-print-directory scan-startup
	@$(MAKE) --no-print-directory scan-dns
	@$(MAKE) --no-print-directory scan-env
	@$(MAKE) --no-print-directory scan-suspicious
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@printf "\033[32m✓ Comprehensive scan completed!\033[0m\n"
	@printf "\033[33m  Reports saved to: $(REPORTS_DIR)/\033[0m\n"
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"

scan-processes: $(REPORTS_DIR) ## Scan for unusual processes and CPU usage
	@printf "\033[33m[●] Scanning processes...\033[0m\n"
	@echo "=== Process Scan Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "--- Top CPU Consumers ---" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@ps aux -r | head -20 >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
else
	@ps aux --sort=-%cpu | head -20 >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "--- Top Memory Consumers ---" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@ps aux -m | head -20 >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
else
	@ps aux --sort=-%mem | head -20 >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "--- Processes with Unusual Names or Paths ---" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@ps aux | grep -E '(tmp|var/tmp|dev/shm|[0-9]{8,}|\.\.|\s\.)' | grep -v grep >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt 2>/dev/null || echo "None found" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "--- Process Count by User ---" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@ps aux | awk '{print $$1}' | sort | uniq -c | sort -rn >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@echo "--- All Running Processes ---" >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@ps auxww >> $(REPORTS_DIR)/processes_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: processes_$(TIMESTAMP).txt\033[0m\n"

scan-network: $(REPORTS_DIR) ## Scan network interfaces and traffic
	@printf "\033[33m[●] Scanning network configuration...\033[0m\n"
	@echo "=== Network Scan Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@echo "--- Network Interfaces ---" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@ifconfig >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt 2>/dev/null
else
	@ip addr show >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt 2>/dev/null || ifconfig >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@echo "--- Routing Table ---" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@netstat -rn >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt 2>/dev/null
else
	@ip route show >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt 2>/dev/null || netstat -rn >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@echo "--- ARP Table ---" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@arp -a >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt 2>/dev/null || echo "ARP table not available" >> $(REPORTS_DIR)/network_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: network_$(TIMESTAMP).txt\033[0m\n"

scan-connections: $(REPORTS_DIR) ## Scan active network connections
	@printf "\033[33m[●] Scanning network connections...\033[0m\n"
	@echo "=== Network Connections Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@echo "--- Active Network Connections ---" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@netstat -an -ptcp >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt 2>/dev/null
	@echo "" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@netstat -an -pudp >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt 2>/dev/null
else
	@ss -tuln >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt 2>/dev/null || netstat -tuln >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@echo "--- Established Connections ---" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@netstat -an | grep ESTABLISHED >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt 2>/dev/null || echo "No established connections" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
else
	@ss -tun state established >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt 2>/dev/null || netstat -tun | grep ESTABLISHED >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@echo "--- Connection Summary ---" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@netstat -an | awk '/^tcp/ {print $$6}' | sort | uniq -c | sort -rn >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt 2>/dev/null || echo "Summary not available" >> $(REPORTS_DIR)/connections_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: connections_$(TIMESTAMP).txt\033[0m\n"

scan-listeners: $(REPORTS_DIR) ## Scan for listening ports and services
	@printf "\033[33m[●] Scanning listening services...\033[0m\n"
	@echo "=== Listening Services Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
	@echo "--- TCP Listeners ---" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@netstat -an -ptcp | grep LISTEN >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt 2>/dev/null || echo "No TCP listeners" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
else
	@ss -tln >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt 2>/dev/null || netstat -tln >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
	@echo "--- UDP Listeners ---" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@netstat -an -pudp >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt 2>/dev/null || echo "No UDP listeners" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
else
	@ss -uln >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt 2>/dev/null || netstat -uln >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
	@echo "--- Listening Processes (may require sudo) ---" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@lsof -iTCP -sTCP:LISTEN -P 2>/dev/null | head -30 >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt || echo "Process info not available (try with sudo)" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
else
	@ss -tlnp >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt 2>/dev/null || echo "Process info not available (try with sudo)" >> $(REPORTS_DIR)/listeners_$(TIMESTAMP).txt
endif
	@printf "\033[32m  ✓ Saved: listeners_$(TIMESTAMP).txt\033[0m\n"

scan-users: $(REPORTS_DIR) ## Scan user accounts and login activity
	@printf "\033[33m[●] Scanning user accounts...\033[0m\n"
	@echo "=== User Accounts Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "--- Currently Logged In Users ---" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@who >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null || echo "No users logged in" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "--- User Sessions ---" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@w >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null || echo "Session info not available" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "--- User Account Information ---" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@dscl . -list /Users UniqueID | sort -k2 -n >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null
else
	@cat /etc/passwd >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null
endif
	@echo "" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "--- Recent Login History (last 30) ---" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@last -30 >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null || echo "Login history not available" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "--- Users with Shell Access ---" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@dscl . -list /Users UserShell | grep -vE '(/usr/bin/false|/sbin/nologin)' >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null
else
	@grep -vE '(/usr/bin/false|/sbin/nologin|/bin/false)$$' /etc/passwd >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt 2>/dev/null
endif
	@echo "" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@echo "--- Sudoers (if readable) ---" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@cat /etc/sudoers 2>/dev/null | grep -v '^#' | grep -v '^$$' >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt || echo "Sudoers file not readable" >> $(REPORTS_DIR)/users_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: users_$(TIMESTAMP).txt\033[0m\n"

scan-files: $(REPORTS_DIR) ## Scan for suspicious files and permissions
	@printf "\033[33m[●] Scanning file system (this may take a moment)...\033[0m\n"
	@echo "=== File System Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- SUID/SGID Files (first 50) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@find / -type f \( -perm -4000 -o -perm -2000 \) -exec ls -la {} \; 2>/dev/null | head -50 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "Search completed" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- World-Writable Files (first 30) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@find /usr /etc /var -type f -perm -002 2>/dev/null | head -30 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found in searched paths" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- Recently Modified System Files (last 3 days) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@find /usr/local /etc -type f -mtime -3 2>/dev/null | head -30 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
else
	@find /usr /bin /sbin /etc -type f -mtime -3 2>/dev/null | head -30 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- Large Files in Temp Directories (>50MB) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@find /tmp /var/tmp -type f -size +50M 2>/dev/null >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: files_$(TIMESTAMP).txt\033[0m\n"

scan-memory: $(REPORTS_DIR) ## Scan memory usage and swap activity
	@printf "\033[33m[●] Scanning memory usage...\033[0m\n"
	@echo "=== Memory Usage Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@echo "--- Memory Information ---" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@vm_stat >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt 2>/dev/null
	@echo "" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@echo "Physical Memory:" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@sysctl hw.memsize | awk '{print $$2/1024/1024/1024 " GB"}' >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt 2>/dev/null
else
	@free -h >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt 2>/dev/null
endif
	@echo "" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@echo "--- Swap/VM Usage ---" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@sysctl vm.swapusage >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt 2>/dev/null || echo "Swap info not available" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
else
	@swapon -s >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt 2>/dev/null || cat /proc/swaps >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt 2>/dev/null || echo "Swap info not available" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
	@echo "--- Memory-Intensive Processes (Top 15) ---" >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@ps aux -m | head -16 >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
else
	@ps aux --sort=-%mem | head -16 >> $(REPORTS_DIR)/memory_$(TIMESTAMP).txt
endif
	@printf "\033[32m  ✓ Saved: memory_$(TIMESTAMP).txt\033[0m\n"

scan-startup: $(REPORTS_DIR) ## Scan startup services and boot processes
	@printf "\033[33m[●] Scanning startup services...\033[0m\n"
	@echo "=== Startup Services Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@echo "--- System LaunchDaemons ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@ls -la /Library/LaunchDaemons/ >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "None found" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- System LaunchAgents ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@ls -la /Library/LaunchAgents/ >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "None found" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- User LaunchAgents ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@ls -la ~/Library/LaunchAgents/ >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "None found" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- Login Items (Current User) ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@osascript -e 'tell application "System Events" to get the name of every login item' >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "Login items not accessible" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- Running LaunchAgents/Daemons ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@launchctl list | head -40 >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null
else
	@echo "--- Systemd Services (Enabled) ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@systemctl list-unit-files --type=service --state=enabled >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "Systemd not available" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- Init Scripts (SysV) ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@ls -la /etc/init.d/ >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "SysV init not available" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- Cron Jobs (Current User) ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@crontab -l >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "No user crontab" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@echo "--- System Cron Directories ---" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@ls -la /etc/cron.d/ >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt 2>/dev/null || echo "No cron.d directory" >> $(REPORTS_DIR)/startup_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: startup_$(TIMESTAMP).txt\033[0m\n"

scan-logs: $(REPORTS_DIR) ## Scan system logs for anomalies
	@printf "\033[33m[●] Scanning system logs...\033[0m\n"
	@echo "=== System Logs Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
	@echo "--- Recent System Messages ---" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@log show --last 30m --style syslog 2>/dev/null | tail -100 >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt || echo "System logs not accessible" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
else
	@tail -100 /var/log/syslog >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt 2>/dev/null || \
	 tail -100 /var/log/messages >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt 2>/dev/null || \
	 journalctl -n 100 >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt 2>/dev/null || \
	 echo "System logs not accessible" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
	@echo "--- Authentication/Security Logs ---" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@log show --predicate 'subsystem == "com.apple.securityd"' --last 30m 2>/dev/null | tail -50 >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt || echo "Security logs not accessible" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
else
	@tail -50 /var/log/auth.log >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt 2>/dev/null || \
	 tail -50 /var/log/secure >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt 2>/dev/null || \
	 echo "Auth logs not accessible" >> $(REPORTS_DIR)/logs_$(TIMESTAMP).txt
endif
	@printf "\033[32m  ✓ Saved: logs_$(TIMESTAMP).txt\033[0m\n"

scan-dns: $(REPORTS_DIR) ## Scan DNS configuration and cache
	@printf "\033[33m[●] Scanning DNS configuration...\033[0m\n"
	@echo "=== DNS Configuration Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/dns_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt
	@echo "--- DNS Servers ---" >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@scutil --dns | head -50 >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt 2>/dev/null
else
	@cat /etc/resolv.conf >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt 2>/dev/null
endif
	@echo "" >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt
	@echo "--- Hosts File ---" >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt
	@cat /etc/hosts >> $(REPORTS_DIR)/dns_$(TIMESTAMP).txt 2>/dev/null
	@printf "\033[32m  ✓ Saved: dns_$(TIMESTAMP).txt\033[0m\n"

scan-env: $(REPORTS_DIR) ## Scan environment variables
	@printf "\033[33m[●] Scanning environment...\033[0m\n"
	@echo "=== Environment Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@echo "--- Environment Variables ---" >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@env | sort >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@echo "--- PATH Analysis ---" >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@echo "$$PATH" | tr ':' '\n' >> $(REPORTS_DIR)/env_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: env_$(TIMESTAMP).txt\033[0m\n"

scan-suspicious: $(REPORTS_DIR) ## Look for common indicators of compromise
	@printf "\033[33m[●] Scanning for suspicious activity...\033[0m\n"
	@echo "=== Suspicious Activity Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "--- Hidden Files in Temp Directories ---" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@ls -la /tmp/.* /var/tmp/.* 2>/dev/null | grep -v '^\.' >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "No hidden files found" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "--- Processes from Unusual Locations ---" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@ps aux | grep -E '(/tmp/|/var/tmp/|/dev/shm/)' | grep -v grep >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "--- Connections to Known Suspicious Ports ---" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@netstat -an 2>/dev/null | grep -E ':(1337|4444|5555|6666|7777|8888|9999|31337|12345)' >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "--- Files with Suspicious Names in /tmp ---" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@find /tmp /var/tmp -maxdepth 2 \( -name "*backdoor*" -o -name "*hack*" -o -name "*exploit*" -o -name "*payload*" -o -name "*.sh" -name ".*" \) 2>/dev/null >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "--- Unusual Network Services ---" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@lsof -i -P 2>/dev/null | grep -E '(LISTEN|ESTABLISHED)' | head -30 >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "Cannot list network services" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
else
	@ss -tulnp 2>/dev/null | head -30 >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || netstat -tulnp 2>/dev/null | head -30 >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "Cannot list network services" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@echo "--- Recently Modified Executables in Home ---" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@find ~ -maxdepth 3 -type f -perm +111 -mtime -7 2>/dev/null | head -20 >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/suspicious_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: suspicious_$(TIMESTAMP).txt\033[0m\n"

quick-scan: $(REPORTS_DIR) ## Quick scan of most critical indicators
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@printf "\033[34m  Quick Security Scan - $(TIMESTAMP)\033[0m\n"
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@echo "=== Quick Scan Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@printf "\033[33m[1/5] Checking top processes...\033[0m\n"
	@echo "--- Top 10 CPU Processes ---" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@ps aux -r | head -11 >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
else
	@ps aux --sort=-%cpu | head -11 >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@printf "\033[33m[2/5] Checking network connections...\033[0m\n"
	@echo "--- Established Connections ---" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@netstat -an | grep ESTABLISHED | head -15 >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt 2>/dev/null || echo "No established connections" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@printf "\033[33m[3/5] Checking listening services...\033[0m\n"
	@echo "--- Listening Services ---" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@netstat -an -ptcp | grep LISTEN | head -15 >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt 2>/dev/null
else
	@ss -tln | head -15 >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt 2>/dev/null
endif
	@echo "" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@printf "\033[33m[4/5] Checking logged in users...\033[0m\n"
	@echo "--- Current Users ---" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@w >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@printf "\033[33m[5/5] Checking for suspicious activity...\033[0m\n"
	@echo "--- Quick Suspicious Check ---" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@ps aux | grep -E '(/tmp/|/var/tmp/)' | grep -v grep >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt || echo "No suspicious processes found" >> $(REPORTS_DIR)/quick_$(TIMESTAMP).txt
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@printf "\033[32m✓ Quick scan completed: $(REPORTS_DIR)/quick_$(TIMESTAMP).txt\033[0m\n"
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"

clean-reports: ## Clean up old report files (older than 7 days)
	@printf "\033[33m[●] Cleaning up old reports...\033[0m\n"
	@find $(REPORTS_DIR) -name "*.txt" -mtime +7 -delete 2>/dev/null; \
	 DELETED=$$(find $(REPORTS_DIR) -name "*.txt" -mtime +7 2>/dev/null | wc -l); \
	 printf "\033[32m✓ Cleaned up old reports\033[0m\n"

clean-all-reports: ## Remove ALL report files
	@printf "\033[31m[!] Removing all reports...\033[0m\n"
	@rm -f $(REPORTS_DIR)/*.txt 2>/dev/null || true
	@printf "\033[32m✓ All reports removed\033[0m\n"

monitor: ## Real-time monitoring (press Ctrl+C to stop)
	@printf "\033[34mStarting real-time monitoring (press Ctrl+C to stop)...\033[0m\n"
	@sleep 1
	@while true; do \
		clear; \
		printf "\033[34m╔══════════════════════════════════════════════════════════╗\033[0m\n"; \
		printf "\033[34m║  System Monitor - $$(date '+%Y-%m-%d %H:%M:%S')              ║\033[0m\n"; \
		printf "\033[34m╚══════════════════════════════════════════════════════════╝\033[0m\n"; \
		printf "\n\033[33m▶ Top CPU Processes:\033[0m\n"; \
		if [ "$$(uname)" = "Darwin" ]; then ps aux -r | head -8; else ps aux --sort=-%cpu | head -8; fi; \
		printf "\n\033[33m▶ Network Connections (ESTABLISHED):\033[0m\n"; \
		netstat -an 2>/dev/null | grep ESTABLISHED | head -6 || echo "No connections"; \
		printf "\n\033[33m▶ Memory:\033[0m\n"; \
		if [ "$$(uname)" = "Darwin" ]; then vm_stat | head -5; else free -h 2>/dev/null || echo "N/A"; fi; \
		printf "\n\033[33m▶ Disk Usage:\033[0m\n"; \
		df -h / | tail -1; \
		printf "\n\033[90mRefreshing every 5 seconds... Press Ctrl+C to stop\033[0m\n"; \
		sleep 5; \
	done

scan-advanced: $(REPORTS_DIR) ## Advanced security scanning (may require sudo)
	@printf "\033[31m[!] Running advanced security scan (may require elevated privileges)...\033[0m\n"
	@echo "=== Advanced Security Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@echo "--- Open Files by Network Processes ---" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@lsof -i 2>/dev/null | head -50 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt || echo "lsof not available or insufficient permissions" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@echo "--- Process Tree ---" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@pstree 2>/dev/null | head -50 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt || ps -axo user,pid,ppid,command | head -50 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
else
	@pstree -p 2>/dev/null | head -50 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt || ps auxf | head -50 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
	@echo "--- Kernel Extensions/Modules ---" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@kextstat | head -30 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot list kernel extensions" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
else
	@lsmod | head -30 >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot list kernel modules" >> $(REPORTS_DIR)/advanced_$(TIMESTAMP).txt
endif
	@printf "\033[32m  ✓ Saved: advanced_$(TIMESTAMP).txt\033[0m\n"

show-latest: ## Show the most recent scan reports
	@printf "\033[34mMost recent scan reports:\033[0m\n"
	@ls -lt $(REPORTS_DIR)/*.txt 2>/dev/null | head -10 || echo "No reports found"

summary: $(REPORTS_DIR) ## Generate a summary of system status
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@printf "\033[34m  System Summary - $(TIMESTAMP)\033[0m\n"
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
	@echo "=== System Summary - $(TIMESTAMP) ===" > $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "--- System Information ---" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@uname -a >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "--- Hostname ---" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@hostname >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "--- Uptime ---" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@uptime >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "--- Disk Usage ---" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@df -h >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
	@echo "--- Load Average ---" >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@sysctl -n vm.loadavg >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt 2>/dev/null
else
	@cat /proc/loadavg >> $(REPORTS_DIR)/summary_$(TIMESTAMP).txt 2>/dev/null
endif
	@printf "\033[32m✓ Summary generated: $(REPORTS_DIR)/summary_$(TIMESTAMP).txt\033[0m\n"
	@printf "\033[34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"
