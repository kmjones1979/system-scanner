# System Scanner Makefile
# Comprehensive system monitoring and security scanning tools
# Usage: make <target> or make help for available commands
# Cross-platform support: macOS (darwin) and Linux

.PHONY: help scan-all scan-processes scan-network scan-connections scan-listeners \
        scan-users scan-files scan-logs scan-memory scan-startup scan-suspicious \
        clean-reports quick-scan monitor scan-advanced show-latest summary \
        scan-dns scan-env scan-home scan-secrets scan-packages scan-threat-hunt version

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
VERSION := 1.3.0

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
	@$(MAKE) --no-print-directory scan-home
	@$(MAKE) --no-print-directory scan-secrets
	@$(MAKE) --no-print-directory scan-packages
	@$(MAKE) --no-print-directory scan-threat-hunt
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
	@printf "\033[33m[●] Scanning file system...\033[0m\n"
	@echo "=== File System Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- SUID/SGID Files (first 50) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@find /usr/local /usr/bin /usr/sbin /bin /sbin -type f \( -perm -4000 -o -perm -2000 \) -exec ls -la {} \; 2>/dev/null | head -50 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "Search completed" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
else
	@find /usr /bin /sbin -type f \( -perm -4000 -o -perm -2000 \) -exec ls -la {} \; 2>/dev/null | head -50 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "Search completed" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- World-Writable Files (first 30) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@find /usr/local /etc /var -maxdepth 4 -type f -perm -002 2>/dev/null | head -30 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found in searched paths" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- Recently Modified System Files (last 3 days) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@find /usr/local /etc -maxdepth 3 -type f -mtime -3 2>/dev/null | head -30 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
else
	@find /usr /bin /sbin /etc -maxdepth 3 -type f -mtime -3 2>/dev/null | head -30 >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@echo "--- Large Files in Temp Directories (>50MB) ---" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
	@find /tmp /var/tmp -maxdepth 3 -type f -size +50M 2>/dev/null >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/files_$(TIMESTAMP).txt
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

scan-home: $(REPORTS_DIR) ## Scan home directory for suspicious files, configs, and permissions
	@printf "\033[33m[●] Scanning home directory...\033[0m\n"
	@echo "=== Home Directory Security Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- SSH Keys and Configuration ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls -la ~/.ssh/ >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "No .ssh directory" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- SSH authorized_keys (remote access) ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@cat ~/.ssh/authorized_keys >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "No authorized_keys file" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- SSH config (host entries) ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@cat ~/.ssh/config >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "No SSH config" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Git Global Config ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@cat ~/.gitconfig >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "No global gitconfig" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Git Credential Helpers ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@git config --global --get credential.helper >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "No credential helper configured" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- NPM Global Packages ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@npm list -g --depth=0 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "npm not installed" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- NPM Global Config ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@npm config list >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || echo "npm not installed" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- .npmrc Files (may contain tokens) ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@find ~ -maxdepth 4 -name ".npmrc" -type f 2>/dev/null | while read f; do echo "FILE: $$f"; grep -c "authToken\|_auth\|token\|password" "$$f" 2>/dev/null | xargs -I{} echo "  contains {} line(s) with auth tokens"; done >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Yarn Global Packages ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@yarn global list 2>/dev/null | head -20 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "yarn not installed or no globals" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- pnpm Global Packages ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@pnpm list -g 2>/dev/null | head -20 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "pnpm not installed or no globals" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- pip/pip3 User Packages ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@pip3 list --user 2>/dev/null | head -30 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || pip list --user 2>/dev/null | head -30 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "pip not installed" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Homebrew Packages with Known Vulnerabilities ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@brew outdated 2>/dev/null | head -30 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "brew not installed" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Cargo (Rust) Global Installs ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls ~/.cargo/bin/ 2>/dev/null >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "No cargo installs" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Go Binaries ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls ~/go/bin/ 2>/dev/null >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "No go binaries" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Unusual Dotfiles (non-standard) ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls -d ~/.[!.]* 2>/dev/null | grep -vE '\.(CFUserTextEncoding|DS_Store|Trash|bash_history|bash_profile|bashrc|cache|cargo|cmake|conda|config|cups|cursor|docker|dotnet|gitconfig|gnupg|lesshst|local|nix|npm|npmrc|nvm|oh-my-zsh|profile|python_history|rustup|ssh|swiftpm|tldr|vim|viminfo|vimrc|yarnrc|zcompdump|zprofile|zsh_history|zsh_sessions|zshenv|zshrc|solana|anchor|nix-channels|nix-defexpr|nix-profile|claude)' >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- World-Writable Files in Home (first 20) ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@find ~ -maxdepth 3 -type f -perm -002 -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/Library/*" 2>/dev/null | head -20 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Executables in Hidden Directories (first 20) ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@find ~ -maxdepth 4 -path "*/.*" -type f -perm +111 -not -path "*/.cargo/*" -not -path "*/.rustup/*" -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/.nvm/*" -not -path "*/.cursor/*" -not -path "*/.nix*" -not -path "*/.oh-my-zsh/*" -not -path "*/.docker/*" -not -path "*/.local/*" -not -path "*/.npm/*" -not -path "*/.config/*" -not -path "*/.solana/*" -not -path "*/.cache/*" 2>/dev/null | head -20 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- Browser Extensions Directory ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls ~/Library/Application\ Support/Google/Chrome/Default/Extensions/ 2>/dev/null | wc -l | xargs -I{} echo "Chrome extensions: {}" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "Chrome not installed" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls ~/Library/Application\ Support/Firefox/Profiles/*/extensions/ 2>/dev/null | wc -l | xargs -I{} echo "Firefox extensions: {}" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt 2>/dev/null || true
	@echo "" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@echo "--- VS Code / Cursor Extensions ---" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls ~/.cursor/extensions/ 2>/dev/null | head -30 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "No Cursor extensions" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@ls ~/.vscode/extensions/ 2>/dev/null | head -30 >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt || echo "No VS Code extensions" >> $(REPORTS_DIR)/home_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: home_$(TIMESTAMP).txt\033[0m\n"

scan-secrets: $(REPORTS_DIR) ## Scan for exposed secrets, tokens, and credentials
	@printf "\033[33m[●] Scanning for exposed secrets...\033[0m\n"
	@echo "=== Secrets Exposure Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- .env Files in Home (may contain secrets) ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@find ~ -maxdepth 5 -name ".env" -o -name ".env.local" -o -name ".env.production" -o -name ".env.development" 2>/dev/null | grep -v node_modules | grep -v .git | head -30 >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- Processes Exposing Tokens on Command Line ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@ps auxww 2>/dev/null | grep -iE '(token|secret|password|api.key|auth)=' | grep -v grep | sed 's/\(token\|secret\|password\|api.key\|auth\)=[^ ]*/\1=<REDACTED>/gi' >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- Shell History Leaking Secrets (last 500 lines) ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@tail -500 ~/.zsh_history ~/.bash_history 2>/dev/null | grep -icE '(export.*(TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY)=|curl.*(-H|--header).*([Aa]uthorization|[Bb]earer))' | xargs -I{} echo "Found {} line(s) with potential secret references" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt || echo "No shell history issues" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- AWS Credentials ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@if [ -f ~/.aws/credentials ]; then echo "WARNING: ~/.aws/credentials exists"; wc -l < ~/.aws/credentials | xargs -I{} echo "  {} lines"; else echo "No AWS credentials file"; fi >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- GCP Service Account Keys ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@find ~ -maxdepth 4 -name "*service-account*.json" -o -name "*credentials*.json" -o -name "*keyfile*.json" 2>/dev/null | grep -v node_modules | grep -v .git | head -10 >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- Kubernetes Configs ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@if [ -f ~/.kube/config ]; then echo "~/.kube/config exists"; grep -c "client-certificate-data\|client-key-data\|token:" ~/.kube/config 2>/dev/null | xargs -I{} echo "  contains {} embedded credentials"; else echo "No kubeconfig"; fi >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- Docker Config (auth tokens) ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@if [ -f ~/.docker/config.json ]; then echo "~/.docker/config.json exists"; grep -c '"auth"' ~/.docker/config.json 2>/dev/null | xargs -I{} echo "  contains {} stored auth entries"; else echo "No Docker config"; fi >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@echo "--- Wallet/Crypto Key Files ---" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@find ~ -maxdepth 4 \( -name "*.pem" -o -name "*.key" -o -name "*wallet*.json" -o -name "*keystore*" -o -name "*.seed" \) -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/Library/*" 2>/dev/null | head -15 >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/secrets_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: secrets_$(TIMESTAMP).txt\033[0m\n"

scan-packages: $(REPORTS_DIR) ## Audit Node.js projects and package managers for vulnerabilities
	@printf "\033[33m[●] Auditing packages and dependencies...\033[0m\n"
	@echo "=== Package Audit Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- Node.js / npm Projects with package-lock.json (npm audit) ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@find ~ -maxdepth 4 -name "package-lock.json" -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/Library/*" -not -path "*/.cache/*" -not -path "*/.npm/*" 2>/dev/null | while read lockfile; do \
		dir=$$(dirname "$$lockfile"); \
		echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt; \
		echo "PROJECT: $$dir" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt; \
		(cd "$$dir" && npm audit --json 2>/dev/null | head -5 | grep -o '"vulnerabilities":{[^}]*}' || echo "  audit unavailable") >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt; \
	done || echo "No npm projects found" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- Yarn Projects with yarn.lock (yarn audit summary) ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@find ~ -maxdepth 4 -name "yarn.lock" -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/Library/*" -not -path "*/.cache/*" 2>/dev/null | while read lockfile; do \
		dir=$$(dirname "$$lockfile"); \
		echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt; \
		echo "PROJECT: $$dir" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt; \
		(cd "$$dir" && yarn audit --summary 2>&1 | tail -5) >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt 2>/dev/null || echo "  audit unavailable" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt; \
	done || echo "No yarn projects found" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- Node.js Versions Installed ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@node --version >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt 2>/dev/null || echo "node not installed" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@which node >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt 2>/dev/null
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- NVM Installed Versions ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@ls ~/.nvm/versions/node/ 2>/dev/null >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt || echo "nvm not installed" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- npx Cache (packages executed without install) ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@ls ~/.npm/_npx/ 2>/dev/null | head -20 >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt || echo "No npx cache" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- NPM Install Scripts Hook Packages ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "(Checking for preinstall/postinstall scripts in global packages)" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@npm root -g 2>/dev/null | xargs -I{} find {} -maxdepth 2 -name "package.json" -exec grep -l '"preinstall"\|"postinstall"\|"preuninstall"' {} \; 2>/dev/null | head -10 >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- Python Versions ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@python3 --version >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt 2>/dev/null || echo "python3 not installed" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@which python3 >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt 2>/dev/null
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- Cargo Audit (Rust) ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@cargo audit 2>/dev/null | tail -10 >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt || echo "cargo-audit not installed (run: cargo install cargo-audit)" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@echo "--- Recently Modified node_modules Binaries (last 3 days, first 20) ---" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@find ~ -maxdepth 5 -path "*/node_modules/.bin/*" -mtime -3 -not -path "*/Library/*" 2>/dev/null | head -20 >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/packages_$(TIMESTAMP).txt
	@printf "\033[32m  ✓ Saved: packages_$(TIMESTAMP).txt\033[0m\n"

scan-threat-hunt: $(REPORTS_DIR) ## Deep threat hunting for active compromise indicators
	@printf "\033[31m[●] Running deep threat hunt...\033[0m\n"
	@echo "=== Threat Hunt Report - $(TIMESTAMP) ===" > $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "OS: $(UNAME_S)" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 1: macOS Security Posture ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@echo "--- System Integrity Protection (SIP) ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@csrutil status >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check SIP" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Gatekeeper ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@spctl --status >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check Gatekeeper" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- FileVault ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@fdesetup status >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check FileVault" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- macOS Firewall ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check firewall" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- XProtect Version ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A2 -i "XProtect" | tail -6 >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "Cannot check XProtect" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
else
	@echo "--- SELinux / AppArmor ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@getenforce >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || aa-status >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Neither SELinux nor AppArmor detected" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- UFW / iptables ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ufw status >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || iptables -L -n 2>/dev/null | head -20 >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "Cannot check firewall" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 2: Reverse Shells, Miners, and Malicious Processes ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Reverse Shell / Miner / Hacking Tool Processes ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ps auxww 2>/dev/null | grep -iE 'nc -l|ncat|netcat|socat|reverse|miner|xmrig|cryptonight|stratum|minergate|coinhive|/dev/tcp|mkfifo|bash.*-i' | grep -v grep >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Processes Running from User-Writable Paths with Network ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@lsof -i -P 2>/dev/null | grep -E 'ESTABLISHED|LISTEN' | grep -iE '/tmp/|/var/tmp/' | grep -v grep >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Hidden Processes (names starting with .) ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ps aux | awk '{print $$11}' | grep -E '^\.\/' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 3: Network Threat Indicators ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Outbound Connections on Non-Standard Ports ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@netstat -an 2>/dev/null | grep ESTABLISHED | grep -vE '\.(443|80|5223|53|5353|993|995|587|465|143|110|25)\s' | grep -vE '127\.0\.0\.1|::1' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Established Connections with Process Names ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@lsof -i -P 2>/dev/null | grep ESTABLISHED | head -30 >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "Cannot list" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Localhost Listeners ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null | grep -v localhost | grep -v '::1' | grep '\*:' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Tunnel / Proxy Software ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ps aux 2>/dev/null | grep -iE 'ngrok|bore|localtunnel|telebit|cloudflared|frpc|chisel' | grep -v grep >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Tunnel Network Interfaces (tun/tap) ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ifconfig 2>/dev/null | grep -E '^(utun|tun|tap|bridge)[0-9]' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 4: Persistence Mechanisms ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Apple User LaunchAgents ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ls ~/Library/LaunchAgents/ 2>/dev/null | grep -vE '^com\.apple\.' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Apple System LaunchAgents ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ls /Library/LaunchAgents/ 2>/dev/null | grep -vE '^com\.apple\.' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Apple System LaunchDaemons ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ls /Library/LaunchDaemons/ 2>/dev/null | grep -vE '^com\.apple\.' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Apple LaunchAgent/Daemon Details ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@for f in ~/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do \
		if [ -f "$$f" ] && ! echo "$$f" | grep -q "com.apple."; then \
			echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt; \
			echo "PLIST: $$f" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt; \
			plutil -p "$$f" 2>/dev/null | grep -E 'Label|Program|ProgramArguments|RunAtLoad|KeepAlive|WatchPaths' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt; \
		fi; \
	done 2>/dev/null || true
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@echo "--- Login Hooks ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@defaults read com.apple.loginwindow LoginHook >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "No LoginHook set" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@defaults read com.apple.loginwindow LogoutHook >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "No LogoutHook set" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Authorization Plugins ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ls /Library/Security/SecurityAgentPlugins/ >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "No custom auth plugins" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Apple System Extensions ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@systemextensionsctl list 2>/dev/null | grep -v com.apple >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Non-Apple Kernel Extensions ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@kextstat 2>/dev/null | grep -v com.apple >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || kmutil showloaded 2>/dev/null | grep -v com.apple | head -20 >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "Cannot check kexts" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Configuration Profiles (MDM) ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@profiles list >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "No profiles installed" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 5: Proxy and DNS Hijacking ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@echo "--- Web Proxy Settings ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@networksetup -getwebproxy Wi-Fi >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Secure Web Proxy ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@networksetup -getsecurewebproxy Wi-Fi >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- SOCKS Proxy ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@networksetup -getsocksfirewallproxy Wi-Fi >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Auto Proxy ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@networksetup -getautoproxyurl Wi-Fi >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Proxy Environment Variables ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@env | grep -iE 'proxy' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "No proxy env vars set" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- /etc/hosts Hijacking Check ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@cat /etc/hosts | grep -v '^#' | grep -v '^$$' | grep -v 'localhost' | grep -v 'broadcasthost' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "Clean - no suspicious entries" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- DNS Resolver Nameservers ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@scutil --dns 2>/dev/null | grep "nameserver" | sort -u >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "Cannot check DNS" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
else
	@grep "nameserver" /etc/resolv.conf >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Cannot check DNS" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 6: SSH and Remote Access ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- SSH Authorized Keys ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@if [ -f ~/.ssh/authorized_keys ]; then wc -l < ~/.ssh/authorized_keys | xargs -I{} echo "Total authorized keys: {}"; cat ~/.ssh/authorized_keys; else echo "No authorized_keys file"; fi >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@echo "--- Screen Sharing / VNC / Remote Desktop ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@launchctl list 2>/dev/null | grep -iE 'screensharing|vnc|ARDAgent|RemoteDesktop' >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "No remote access services active" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- File Sharing (SMB) ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@sharing -l >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "No shares configured" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 7: Shell Config Injection ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Suspicious Patterns in Shell RC Files ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@grep -inE 'curl.*\|.*sh|wget.*\|.*sh|eval.*\$$\(|base64.*decode|exec.*<|/dev/tcp|python.*-c.*import|nc\s+-|ncat|socat' ~/.zshrc ~/.zshenv ~/.bash_profile ~/.bashrc 2>/dev/null >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Unusual PATH Directories ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "$$PATH" | tr ':' '\n' | grep -vE '^/usr/|^/bin|^/sbin|^/opt/homebrew|^/nix|^/Library|^/Applications|/\.nvm/|/\.cargo/|/go/|/\.local/|/\.solana/|/\.asdf/|/\.bun/|/\.foundry/|/\.pnpm|Cryptexes' | sort -u >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "PATH looks normal" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 8: Recently Installed Applications ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Applications Modified in Last 30 Days ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@find /Applications -maxdepth 1 -name "*.app" -mtime -30 2>/dev/null | while read app; do \
		echo "  $$(basename "$$app") (modified: $$(stat -f '%Sm' -t '%Y-%m-%d' "$$app"))"; \
	done >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Applications in ~/Applications ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@ls ~/Applications/ >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "None" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "--- Executables / Installers in Downloads (last 30 days) ---" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@find ~/Downloads -maxdepth 2 \( -name "*.sh" -o -name "*.command" -o -name "*.app" -o -name "*.pkg" -o -name "*.dmg" \) -mtime -30 2>/dev/null | head -20 >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None found" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
else
	@find /opt /usr/local/bin -maxdepth 1 -type f -mtime -30 2>/dev/null | head -20 >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt || echo "None" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "=== SECTION 9: Chrome Extensions ===" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
	@echo "" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
ifeq ($(UNAME_S),Darwin)
	@for d in ~/Library/Application\ Support/Google/Chrome/Default/Extensions/*/; do \
		ver=$$(ls -1 "$$d" 2>/dev/null | tail -1); \
		manifest="$$d$$ver/manifest.json"; \
		if [ -f "$$manifest" ]; then \
			name=$$(python3 -c "import json; print(json.load(open('$$manifest')).get('name','UNKNOWN'))" 2>/dev/null); \
			echo "  $$name"; \
		fi; \
	done >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt 2>/dev/null || echo "Chrome not installed" >> $(REPORTS_DIR)/threat_$(TIMESTAMP).txt
endif
	@printf "\033[32m  ✓ Saved: threat_$(TIMESTAMP).txt\033[0m\n"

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
