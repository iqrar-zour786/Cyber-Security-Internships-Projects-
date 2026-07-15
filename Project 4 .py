"""
DecodeLabs - System Vulnerability Checklist
Cybersecurity Project 4: Industrial Training Kit
Batch: 2026

A comprehensive GUI tool that performs security audits on Windows and macOS systems.
Follows the 4-step checklist: Identity Front Door, Patch Management, User Practices,
and Network Hygiene.

Author: DecodeLabs
"""

import os
import sys
import platform
import subprocess
import re
import json
import datetime
import threading
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, messagebox, filedialog
    import tkinter.font as tkfont
except ImportError:
    print("Tkinter is required. Please install python3-tk (Linux) or ensure Tkinter is available.")
    sys.exit(1)

# ============================================================================
# SECURITY AUDIT ENGINE
# ============================================================================

class SecurityAudit:
    """
    Core security audit engine that performs system vulnerability checks
    across Windows and macOS platforms.
    """

    def __init__(self):
        self.os_type = platform.system()
        self.results = {
            "step1": {"name": "Identity Front Door", "checks": {}},
            "step2": {"name": "Software Decay & Patch Management", "checks": {}},
            "step3": {"name": "Unsafe User Practices", "checks": {}},
            "step4": {"name": "Network & Endpoint Hygiene", "checks": {}},
        }
        self.report_data = {}
        self.audit_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _run_command(self, command, shell=True):
        """Run a shell command and return output."""
        try:
            result = subprocess.run(
                command,
                shell=shell,
                capture_output=True,
                text=True,
                timeout=30
            )
            return result.stdout.strip(), result.stderr.strip(), result.returncode
        except subprocess.TimeoutExpired:
            return "", "Command timed out", -1
        except Exception as e:
            return "", str(e), -1

    def _run_powershell(self, command):
        """Run a PowerShell command on Windows."""
        if self.os_type != "Windows":
            return "", "Not Windows", -1
        return self._run_command(f'powershell -Command "{command}"')

    # ------------------------------------------------------------------------
    # STEP 1: IDENTITY FRONT DOOR
    # ------------------------------------------------------------------------

    def audit_password_policy(self):
        """Check password policy strength."""
        checks = {}
        if self.os_type == "Windows":
            # Use net accounts to get password policy
            stdout, stderr, code = self._run_command("net accounts")
            if code == 0:
                lines = stdout.splitlines()
                for line in lines:
                    if "Minimum password length" in line:
                        match = re.search(r"(\d+)", line)
                        if match:
                            length = int(match.group(1))
                            checks["min_length"] = {
                                "status": "PASS" if length >= 8 else "FAIL",
                                "detail": f"Minimum password length: {length}",
                                "recommendation": "Set minimum password length to 8 or more."
                            }
                    if "Maximum password age" in line:
                        match = re.search(r"(\d+)", line)
                        if match:
                            age = int(match.group(1))
                            checks["max_age"] = {
                                "status": "PASS" if 30 <= age <= 90 else "WARNING",
                                "detail": f"Maximum password age: {age} days",
                                "recommendation": "Set password expiration between 30-90 days."
                            }
                    if "Password history" in line:
                        match = re.search(r"(\d+)", line)
                        if match:
                            history = int(match.group(1))
                            checks["history"] = {
                                "status": "PASS" if history >= 5 else "WARNING",
                                "detail": f"Password history remembered: {history}",
                                "recommendation": "Remember at least 5 previous passwords."
                            }
                if "min_length" not in checks:
                    checks["min_length"] = {
                        "status": "UNKNOWN",
                        "detail": "Could not determine password length policy",
                        "recommendation": "Check local security policy."
                    }
            else:
                checks["policy_check"] = {
                    "status": "ERROR",
                    "detail": f"Could not query password policy: {stderr}",
                    "recommendation": "Run as administrator."
                }
        else:  # macOS
            # Check password policy using pwpolicy
            stdout, stderr, code = self._run_command(
                "pwpolicy -getaccountpolicies 2>/dev/null | grep -A 5 'policyContent'"
            )
            if code == 0 and stdout:
                if "minChars" in stdout:
                    match = re.search(r"minChars\s*=\s*(\d+)", stdout)
                    if match:
                        length = int(match.group(1))
                        checks["min_length"] = {
                            "status": "PASS" if length >= 8 else "FAIL",
                            "detail": f"Minimum password length: {length}",
                            "recommendation": "Set minimum password length to 8 or more."
                        }
                if "requiresAlpha" in stdout:
                    checks["complexity"] = {
                        "status": "PASS",
                        "detail": "Password complexity requirements are enforced",
                        "recommendation": "Ensure complexity requirements remain enabled."
                    }
            else:
                # Fallback: check if password is set for current user
                stdout, stderr, code = self._run_command(
                    "dscl . -read /Users/$USER password 2>/dev/null"
                )
                if code == 0 and stdout and "********" in stdout:
                    checks["password_set"] = {
                        "status": "PASS",
                        "detail": "User password is set",
                        "recommendation": "Ensure strong password practices."
                    }
                else:
                    checks["password_set"] = {
                        "status": "WARNING",
                        "detail": "Could not verify password policy. Manual check recommended.",
                        "recommendation": "Check System Preferences > Users & Groups > Password."
                    }

        return checks

    def audit_mfa_status(self):
        """Check MFA/2FA status."""
        checks = {}
        if self.os_type == "Windows":
            # Check if Windows Hello or TPM is available
            stdout, stderr, code = self._run_powershell(
                "Get-WmiObject -Namespace 'Root\\CIMv2\\Security\\MicrosoftTpm' -Class Win32_Tpm | Select-Object IsEnabled_InitialValue"
            )
            if code == 0 and stdout:
                if "True" in stdout:
                    checks["tpm"] = {
                        "status": "PASS",
                        "detail": "TPM is enabled (supports Windows Hello/MFA)",
                        "recommendation": "Ensure Windows Hello is configured."
                    }
                else:
                    checks["tpm"] = {
                        "status": "WARNING",
                        "detail": "TPM is not enabled",
                        "recommendation": "Enable TPM in BIOS and configure Windows Hello."
                    }
            else:
                checks["tpm"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check TPM status",
                    "recommendation": "Verify TPM is enabled in BIOS."
                }
        else:  # macOS
            # Check if Touch ID or Apple Watch is enabled
            stdout, stderr, code = self._run_command(
                "bioutil -r 2>/dev/null | grep -i 'touch id'"
            )
            if code == 0 and stdout:
                checks["touch_id"] = {
                    "status": "PASS" if "enabled" in stdout.lower() else "WARNING",
                    "detail": f"Touch ID: {stdout.strip()}",
                    "recommendation": "Enable Touch ID for system login if available."
                }
            else:
                stdout, stderr, code = self._run_command(
                    "defaults read com.apple.loginwindow 2>/dev/null | grep -i 'auto'"
                )
                if "AutoLogin" not in stdout:
                    checks["auto_login"] = {
                        "status": "PASS",
                        "detail": "Auto-login is disabled (good for security)",
                        "recommendation": "Keep auto-login disabled."
                    }
                else:
                    checks["auto_login"] = {
                        "status": "FAIL",
                        "detail": "Auto-login appears to be enabled",
                        "recommendation": "Disable auto-login in System Preferences > Users & Groups."
                    }

        return checks

    def run_step1(self):
        """Execute Step 1: Identity Front Door audit."""
        self.results["step1"]["checks"] = {}
        checks = self.audit_password_policy()
        for key, value in checks.items():
            self.results["step1"]["checks"][key] = value

        mfa_checks = self.audit_mfa_status()
        for key, value in mfa_checks.items():
            self.results["step1"]["checks"][f"mfa_{key}"] = value

        if not self.results["step1"]["checks"]:
            self.results["step1"]["checks"]["info"] = {
                "status": "INFO",
                "detail": "No specific findings. Manual review recommended.",
                "recommendation": "Review system password policy and MFA configuration."
            }

        return self.results["step1"]

    # ------------------------------------------------------------------------
    # STEP 2: SOFTWARE DECAY & PATCH MANAGEMENT
    # ------------------------------------------------------------------------

    def audit_updates(self):
        """Check system update status."""
        checks = {}
        if self.os_type == "Windows":
            # Check Windows Update status
            stdout, stderr, code = self._run_powershell(
                "Get-WindowsUpdate -ErrorAction SilentlyContinue | Select-Object -First 5"
            )
            if code == 0:
                if "No updates" in stdout or not stdout:
                    checks["updates"] = {
                        "status": "PASS",
                        "detail": "System appears up to date",
                        "recommendation": "Continue regular update schedule."
                    }
                else:
                    checks["updates"] = {
                        "status": "WARNING",
                        "detail": f"Updates available: {stdout[:200]}...",
                        "recommendation": "Install pending Windows updates."
                    }
            else:
                # Fallback: check last update time
                stdout, stderr, code = self._run_powershell(
                    "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1 | ForEach-Object { $_.InstalledOn }"
                )
                if code == 0 and stdout:
                    checks["last_update"] = {
                        "status": "PASS",
                        "detail": f"Last update: {stdout.strip()}",
                        "recommendation": "Verify all critical updates are installed."
                    }
                else:
                    checks["updates"] = {
                        "status": "UNKNOWN",
                        "detail": "Could not check Windows Update status",
                        "recommendation": "Manually check Windows Update in Settings."
                    }

            # Check antivirus status
            stdout, stderr, code = self._run_powershell(
                "Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled"
            )
            if code == 0:
                if "True" in stdout:
                    checks["antivirus"] = {
                        "status": "PASS",
                        "detail": "Windows Defender is active",
                        "recommendation": "Ensure real-time protection is enabled."
                    }
                else:
                    checks["antivirus"] = {
                        "status": "FAIL",
                        "detail": "Antivirus appears to be disabled",
                        "recommendation": "Enable antivirus protection immediately."
                    }
            else:
                checks["antivirus"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check antivirus status",
                    "recommendation": "Verify antivirus is installed and active."
                }

        else:  # macOS
            # Check for software updates
            stdout, stderr, code = self._run_command(
                "softwareupdate -l 2>/dev/null | head -20"
            )
            if code == 0 and stdout:
                if "No new software available" in stdout:
                    checks["updates"] = {
                        "status": "PASS",
                        "detail": "System is up to date",
                        "recommendation": "Continue regular update schedule."
                    }
                else:
                    checks["updates"] = {
                        "status": "WARNING",
                        "detail": f"Updates available: {stdout[:200]}...",
                        "recommendation": "Install pending macOS updates."
                    }
            else:
                checks["updates"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check for updates",
                    "recommendation": "Manually check System Settings > Software Update."
                }

            # Check SIP status (System Integrity Protection)
            stdout, stderr, code = self._run_command("csrutil status")
            if code == 0 and stdout:
                if "enabled" in stdout.lower():
                    checks["sip"] = {
                        "status": "PASS",
                        "detail": "System Integrity Protection (SIP) is enabled",
                        "recommendation": "Keep SIP enabled for security."
                    }
                else:
                    checks["sip"] = {
                        "status": "FAIL",
                        "detail": "SIP is disabled",
                        "recommendation": "Enable SIP in Recovery Mode."
                    }

        return checks

    def run_step2(self):
        """Execute Step 2: Software Decay & Patch Management audit."""
        self.results["step2"]["checks"] = {}
        checks = self.audit_updates()
        for key, value in checks.items():
            self.results["step2"]["checks"][key] = value

        if not self.results["step2"]["checks"]:
            self.results["step2"]["checks"]["info"] = {
                "status": "INFO",
                "detail": "No specific findings. Manual review recommended.",
                "recommendation": "Check for pending OS and application updates."
            }

        return self.results["step2"]

    # ------------------------------------------------------------------------
    # STEP 3: UNSAFE USER PRACTICES
    # ------------------------------------------------------------------------

    def audit_user_practices(self):
        """Check for unsafe user practices."""
        checks = {}

        if self.os_type == "Windows":
            # Check screen saver lock
            stdout, stderr, code = self._run_powershell(
                "Get-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' | Select-Object ScreenSaverIsSecure, ScreenSaverTimeout"
            )
            if code == 0:
                if "1" in stdout:
                    checks["screen_saver_lock"] = {
                        "status": "PASS",
                        "detail": "Screen saver lock is enabled",
                        "recommendation": "Keep screen saver lock enabled."
                    }
                else:
                    checks["screen_saver_lock"] = {
                        "status": "FAIL",
                        "detail": "Screen saver lock is disabled",
                        "recommendation": "Enable screen saver lock in Settings."
                    }
                # Check timeout
                match = re.search(r"ScreenSaverTimeout\s+:\s+(\d+)", stdout)
                if match:
                    timeout = int(match.group(1))
                    checks["screen_saver_timeout"] = {
                        "status": "PASS" if timeout <= 15 else "WARNING",
                        "detail": f"Screen saver timeout: {timeout} minutes",
                        "recommendation": "Set screen saver timeout to 15 minutes or less."
                    }

            # Check for suspicious processes (simplified)
            stdout, stderr, code = self._run_powershell(
                "Get-Process | Where-Object { $_.ProcessName -match 'crypt|miner|bitcoin|tor|proxy' } | Select-Object -First 5"
            )
            if code == 0 and stdout and "ProcessName" in stdout:
                checks["suspicious_processes"] = {
                    "status": "WARNING",
                    "detail": f"Potential suspicious processes found: {stdout[:150]}...",
                    "recommendation": "Investigate these processes."
                }
            else:
                checks["suspicious_processes"] = {
                    "status": "PASS",
                    "detail": "No obvious suspicious processes detected",
                    "recommendation": "Continue monitoring for unusual activity."
                }

            # Check for auto-run apps
            stdout, stderr, code = self._run_powershell(
                "Get-CimInstance Win32_StartupCommand | Select-Object Name, Command | Format-Table -AutoSize"
            )
            if code == 0 and stdout and "Name" in stdout:
                checks["startup_apps"] = {
                    "status": "INFO",
                    "detail": f"Startup applications: {stdout[:200]}...",
                    "recommendation": "Review startup apps for unnecessary items."
                }

        else:  # macOS
            # Check screen saver lock
            stdout, stderr, code = self._run_command(
                "defaults read com.apple.screensaver askForPassword 2>/dev/null"
            )
            if code == 0:
                if "1" in stdout:
                    checks["screen_saver_lock"] = {
                        "status": "PASS",
                        "detail": "Screen saver password is required",
                        "recommendation": "Keep screen saver password enabled."
                    }
                else:
                    checks["screen_saver_lock"] = {
                        "status": "FAIL",
                        "detail": "Screen saver password is NOT required",
                        "recommendation": "Enable 'Require password after sleep or screen saver'."
                    }

            # Check screen saver timeout
            stdout, stderr, code = self._run_command(
                "defaults read com.apple.screensaver idleTime 2>/dev/null"
            )
            if code == 0 and stdout:
                try:
                    timeout = int(stdout.strip()) / 60  # Convert seconds to minutes
                    checks["screen_saver_timeout"] = {
                        "status": "PASS" if timeout <= 15 else "WARNING",
                        "detail": f"Screen saver timeout: {timeout:.0f} minutes",
                        "recommendation": "Set screen saver timeout to 15 minutes or less."
                    }
                except ValueError:
                    pass

            # Check firewall for inbound connections (application level)
            stdout, stderr, code = self._run_command(
                "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
            )
            if code == 0:
                if "enabled" in stdout.lower():
                    checks["app_firewall"] = {
                        "status": "PASS",
                        "detail": "Application Firewall is enabled",
                        "recommendation": "Keep application firewall enabled."
                    }
                else:
                    checks["app_firewall"] = {
                        "status": "FAIL",
                        "detail": "Application Firewall is disabled",
                        "recommendation": "Enable Application Firewall in System Settings."
                    }

            # Check for suspicious processes
            stdout, stderr, code = self._run_command(
                "ps aux | grep -E 'crypt|miner|bitcoin|tor|proxy' | grep -v grep | head -5"
            )
            if code == 0 and stdout:
                checks["suspicious_processes"] = {
                    "status": "WARNING",
                    "detail": f"Potential suspicious processes: {stdout[:150]}...",
                    "recommendation": "Investigate these processes."
                }
            else:
                checks["suspicious_processes"] = {
                    "status": "PASS",
                    "detail": "No obvious suspicious processes detected",
                    "recommendation": "Continue monitoring for unusual activity."
                }

        return checks

    def run_step3(self):
        """Execute Step 3: Unsafe User Practices audit."""
        self.results["step3"]["checks"] = {}
        checks = self.audit_user_practices()
        for key, value in checks.items():
            self.results["step3"]["checks"][key] = value

        if not self.results["step3"]["checks"]:
            self.results["step3"]["checks"]["info"] = {
                "status": "INFO",
                "detail": "No specific findings. Manual review recommended.",
                "recommendation": "Review user practices and system settings."
            }

        return self.results["step3"]

    # ------------------------------------------------------------------------
    # STEP 4: NETWORK & ENDPOINT HYGIENE
    # ------------------------------------------------------------------------

    def audit_network_endpoint(self):
        """Check network and endpoint hygiene."""
        checks = {}

        # --- Firewall ---
        if self.os_type == "Windows":
            stdout, stderr, code = self._run_powershell(
                "Get-NetFirewallProfile | Select-Object Name, Enabled"
            )
            if code == 0 and stdout:
                profiles = stdout.splitlines()
                all_enabled = all("True" in line for line in profiles if "Name" not in line and line.strip())
                if all_enabled:
                    checks["firewall"] = {
                        "status": "PASS",
                        "detail": "Windows Firewall is enabled on all profiles",
                        "recommendation": "Keep firewall enabled."
                    }
                else:
                    checks["firewall"] = {
                        "status": "FAIL",
                        "detail": "Firewall is disabled on one or more profiles",
                        "recommendation": "Enable firewall on all network profiles."
                    }
            else:
                checks["firewall"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check firewall status",
                    "recommendation": "Verify firewall is enabled."
                }
        else:  # macOS
            stdout, stderr, code = self._run_command(
                "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
            )
            if code == 0:
                if "enabled" in stdout.lower():
                    checks["firewall"] = {
                        "status": "PASS",
                        "detail": "Application Firewall is enabled",
                        "recommendation": "Keep firewall enabled."
                    }
                else:
                    checks["firewall"] = {
                        "status": "FAIL",
                        "detail": "Application Firewall is disabled",
                        "recommendation": "Enable Application Firewall."
                    }
            else:
                checks["firewall"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check firewall status",
                    "recommendation": "Verify firewall is enabled."
                }

        # --- Disk Encryption ---
        if self.os_type == "Windows":
            stdout, stderr, code = self._run_powershell(
                "Get-BitLockerVolume -ErrorAction SilentlyContinue | Select-Object ProtectionStatus"
            )
            if code == 0 and stdout:
                if "On" in stdout or "1" in stdout:
                    checks["encryption"] = {
                        "status": "PASS",
                        "detail": "BitLocker encryption is active",
                        "recommendation": "Keep BitLocker enabled."
                    }
                else:
                    checks["encryption"] = {
                        "status": "FAIL",
                        "detail": "BitLocker is not enabled",
                        "recommendation": "Enable BitLocker encryption."
                    }
            else:
                checks["encryption"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check BitLocker status",
                    "recommendation": "Verify BitLocker is enabled."
                }
        else:  # macOS
            stdout, stderr, code = self._run_command(
                "fdesetup status 2>/dev/null"
            )
            if code == 0 and stdout:
                if "On" in stdout or "Enabled" in stdout:
                    checks["encryption"] = {
                        "status": "PASS",
                        "detail": "FileVault encryption is active",
                        "recommendation": "Keep FileVault enabled."
                    }
                else:
                    checks["encryption"] = {
                        "status": "FAIL",
                        "detail": "FileVault is not enabled",
                        "recommendation": "Enable FileVault encryption."
                    }
            else:
                checks["encryption"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check FileVault status",
                    "recommendation": "Verify FileVault is enabled."
                }

        # --- Admin Rights ---
        if self.os_type == "Windows":
            stdout, stderr, code = self._run_powershell(
                "Get-LocalGroupMember -Group 'Administrators' | Select-Object Name"
            )
            if code == 0 and stdout:
                admin_count = len([line for line in stdout.splitlines() if line.strip() and "Name" not in line])
                checks["admin_users"] = {
                    "status": "PASS" if admin_count <= 3 else "WARNING",
                    "detail": f"Admin users: {admin_count}",
                    "recommendation": "Limit admin users to the minimum necessary."
                }
            else:
                checks["admin_users"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check admin users",
                    "recommendation": "Review admin user list manually."
                }
        else:  # macOS
            stdout, stderr, code = self._run_command(
                "dscl . -read /Groups/admin GroupMembership 2>/dev/null"
            )
            if code == 0 and stdout:
                admin_users = re.findall(r"GroupMembership:\s+(.+)", stdout)
                if admin_users:
                    count = len(admin_users[0].split())
                    checks["admin_users"] = {
                        "status": "PASS" if count <= 3 else "WARNING",
                        "detail": f"Admin users: {admin_users[0]}",
                        "recommendation": "Limit admin users to the minimum necessary."
                    }
            else:
                checks["admin_users"] = {
                    "status": "UNKNOWN",
                    "detail": "Could not check admin users",
                    "recommendation": "Review admin user list manually."
                }

        # --- Shadow IT (Unapproved Apps) ---
        # Check for common unapproved or suspicious apps
        suspicious_keywords = ["torrent", "crack", "keygen", "hack", "vpn", "proxy", "miner", "crypto"]
        found_suspicious = []

        if self.os_type == "Windows":
            stdout, stderr, code = self._run_powershell(
                "Get-ItemProperty -Path 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | "
                "Select-Object DisplayName | Where-Object { $_.DisplayName -ne $null }"
            )
            if code == 0 and stdout:
                for keyword in suspicious_keywords:
                    if keyword.lower() in stdout.lower():
                        found_suspicious.append(keyword)
        else:  # macOS
            stdout, stderr, code = self._run_command("ls /Applications 2>/dev/null")
            if code == 0 and stdout:
                for app in stdout.splitlines():
                    app_lower = app.lower()
                    for keyword in suspicious_keywords:
                        if keyword in app_lower:
                            found_suspicious.append(keyword)

        if found_suspicious:
            checks["shadow_it"] = {
                "status": "WARNING",
                "detail": f"Potential unapproved apps detected (keywords: {', '.join(set(found_suspicious))})",
                "recommendation": "Review installed applications for unauthorized software."
            }
        else:
            checks["shadow_it"] = {
                "status": "PASS",
                "detail": "No obvious unapproved applications detected",
                "recommendation": "Continue regular application reviews."
            }

        return checks

    def run_step4(self):
        """Execute Step 4: Network & Endpoint Hygiene audit."""
        self.results["step4"]["checks"] = {}
        checks = self.audit_network_endpoint()
        for key, value in checks.items():
            self.results["step4"]["checks"][key] = value

        if not self.results["step4"]["checks"]:
            self.results["step4"]["checks"]["info"] = {
                "status": "INFO",
                "detail": "No specific findings. Manual review recommended.",
                "recommendation": "Review firewall, encryption, and application settings."
            }

        return self.results["step4"]

    # ------------------------------------------------------------------------
    # RUN ALL STEPS
    # ------------------------------------------------------------------------

    def run_all_checks(self, progress_callback=None):
        """Run all 4 steps of the security audit."""
        steps = [
            ("step1", self.run_step1, "Identity Front Door"),
            ("step2", self.run_step2, "Software Decay & Patch Management"),
            ("step3", self.run_step3, "Unsafe User Practices"),
            ("step4", self.run_step4, "Network & Endpoint Hygiene"),
        ]

        for step_key, step_func, step_name in steps:
            if progress_callback:
                progress_callback(step_name)
            step_func()

        return self.results

    # ------------------------------------------------------------------------
    # REPORT GENERATION
    # ------------------------------------------------------------------------

    def generate_report(self):
        """Generate a professional vulnerability report."""
        report_lines = []
        report_lines.append("=" * 70)
        report_lines.append("  DECODELABS - SYSTEM VULNERABILITY CHECKLIST REPORT")
        report_lines.append("=" * 70)
        report_lines.append(f"  Audit Date: {self.audit_time}")
        report_lines.append(f"  System: {platform.system()} {platform.release()}")
        report_lines.append(f"  Hostname: {platform.node()}")
        report_lines.append("=" * 70)
        report_lines.append("")

        total_checks = 0
        passed = 0
        failed = 0
        warnings = 0
        unknown = 0
        info = 0

        for step_key in ["step1", "step2", "step3", "step4"]:
            step_data = self.results.get(step_key, {})
            step_name = step_data.get("name", step_key.upper())
            checks = step_data.get("checks", {})

            if not checks:
                continue

            report_lines.append(f"\n[{step_name}]")
            report_lines.append("-" * 50)

            for check_key, check_data in checks.items():
                status = check_data.get("status", "UNKNOWN")
                detail = check_data.get("detail", "")
                recommendation = check_data.get("recommendation", "")

                total_checks += 1
                if status == "PASS":
                    passed += 1
                elif status == "FAIL":
                    failed += 1
                elif status == "WARNING":
                    warnings += 1
                elif status == "INFO":
                    info += 1
                else:
                    unknown += 1

                status_symbol = {
                    "PASS": "✅",
                    "FAIL": "❌",
                    "WARNING": "⚠️",
                    "INFO": "ℹ️",
                    "UNKNOWN": "❓",
                    "ERROR": "🚫"
                }.get(status, "❓")

                report_lines.append(f"  {status_symbol} [{status}] {check_key.replace('_', ' ').title()}")
                report_lines.append(f"      {detail}")
                if recommendation:
                    report_lines.append(f"      → {recommendation}")
                report_lines.append("")

        # Summary
        report_lines.append("=" * 70)
        report_lines.append("  SUMMARY")
        report_lines.append("=" * 70)
        report_lines.append(f"  Total Checks: {total_checks}")
        report_lines.append(f"  ✅ Passed: {passed}")
        report_lines.append(f"  ❌ Failed: {failed}")
        report_lines.append(f"  ⚠️ Warnings: {warnings}")
        report_lines.append(f"  ℹ️ Info: {info}")
        report_lines.append(f"  ❓ Unknown: {unknown}")

        # Overall status
        if failed > 0:
            overall = "FAIL - Immediate action required"
        elif warnings > 0:
            overall = "WARNING - Review recommended"
        elif unknown > 0:
            overall = "INCOMPLETE - Some checks could not be performed"
        else:
            overall = "PASS - System appears secure"

        report_lines.append("")
        report_lines.append(f"  Overall Status: {overall}")
        report_lines.append("=" * 70)
        report_lines.append("")
        report_lines.append("  Report generated by DecodeLabs Security Audit Tool")
        report_lines.append("  For internal use only. Keep confidential.")
        report_lines.append("=" * 70)

        return "\n".join(report_lines)

    def save_report(self, filepath=None):
        """Save the report to a file."""
        if filepath is None:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = f"DecodeLabs_Vulnerability_Report_{timestamp}.txt"

        report = self.generate_report()
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(report)
        return filepath

    def get_summary(self):
        """Get a summary of the audit results."""
        total = 0
        passed = 0
        failed = 0
        warnings = 0
        unknown = 0

        for step_key in ["step1", "step2", "step3", "step4"]:
            checks = self.results.get(step_key, {}).get("checks", {})
            for check_data in checks.values():
                total += 1
                status = check_data.get("status", "UNKNOWN")
                if status == "PASS":
                    passed += 1
                elif status == "FAIL":
                    failed += 1
                elif status == "WARNING":
                    warnings += 1
                elif status == "UNKNOWN" or status == "ERROR":
                    unknown += 1

        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "unknown": unknown,
        }


# ============================================================================
# GUI APPLICATION
# ============================================================================

class AuditGUI:
    """Tkinter GUI for the System Vulnerability Checklist."""

    def __init__(self, root):
        self.root = root
        self.root.title("DecodeLabs - System Vulnerability Checklist")
        self.root.geometry("1100x750")
        self.root.minsize(900, 650)

        # Set up colors and styles
        self.colors = {
            "bg": "#1a1a2e",
            "bg_light": "#16213e",
            "bg_card": "#0f3460",
            "fg": "#e0e0e0",
            "fg_heading": "#ffffff",
            "accent": "#00d2ff",
            "accent_dark": "#0090b3",
            "pass": "#00e676",
            "fail": "#ff1744",
            "warning": "#ffea00",
            "info": "#2979ff",
            "unknown": "#9e9e9e",
        }

        # Style configuration
        self.setup_styles()

        # Audit engine
        self.audit = SecurityAudit()
        self.current_results = None
        self.report_text = None

        # Build the GUI
        self.build_header()
        self.build_main_content()
        self.build_status_bar()

        # Bind close event
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def setup_styles(self):
        """Configure ttk styles for a modern look."""
        style = ttk.Style()

        # Configure colors for ttk
        style.configure("TFrame", background=self.colors["bg"])
        style.configure("TLabel", background=self.colors["bg"], foreground=self.colors["fg"])
        style.configure("TNotebook", background=self.colors["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=self.colors["bg_light"], foreground=self.colors["fg"],
                        padding=[12, 4], font=("Segoe UI", 10))
        style.map("TNotebook.Tab", background=[("selected", self.colors["accent_dark"])])

        # Button styles
        style.configure("Accent.TButton", background=self.colors["accent"], foreground="white",
                        borderwidth=0, focusthickness=0, padding=8)
        style.map("Accent.TButton",
                  background=[("active", self.colors["accent_dark"])])

        style.configure("Success.TButton", background="#00c853", foreground="white",
                        borderwidth=0, focusthickness=0, padding=8)
        style.map("Success.TButton",
                  background=[("active", "#009624")])

        style.configure("Danger.TButton", background="#d50000", foreground="white",
                        borderwidth=0, focusthickness=0, padding=8)
        style.map("Danger.TButton",
                  background=[("active", "#aa0000")])

        # Status indicators
        style.configure("Pass.TLabel", background=self.colors["bg"], foreground=self.colors["pass"])
        style.configure("Fail.TLabel", background=self.colors["bg"], foreground=self.colors["fail"])
        style.configure("Warning.TLabel", background=self.colors["bg"], foreground=self.colors["warning"])
        style.configure("Info.TLabel", background=self.colors["bg"], foreground=self.colors["info"])

    def build_header(self):
        """Build the application header."""
        header_frame = tk.Frame(self.root, bg=self.colors["bg_light"], height=70)
        header_frame.pack(fill=tk.X, side=tk.TOP)

        # Title
        title = tk.Label(
            header_frame,
            text="🔒 DecodeLabs - System Vulnerability Checklist",
            font=("Segoe UI", 18, "bold"),
            bg=self.colors["bg_light"],
            fg=self.colors["fg_heading"]
        )
        title.pack(side=tk.LEFT, padx=20, pady=15)

        # Batch info
        batch = tk.Label(
            header_frame,
            text="Batch: 2026 | Powered by DecodeLabs",
            font=("Segoe UI", 10),
            bg=self.colors["bg_light"],
            fg=self.colors["fg"]
        )
        batch.pack(side=tk.RIGHT, padx=20)

    def build_main_content(self):
        """Build the main tabbed content area."""
        # Main container
        main_frame = tk.Frame(self.root, bg=self.colors["bg"])
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Create notebook (tabs)
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Create tabs for each step
        self.tabs = {}
        self.result_widgets = {}

        for step_key, step_name, step_desc in [
            ("step1", "Identity Front Door", "Password & MFA Audit"),
            ("step2", "Patch Management", "Software Updates & AV"),
            ("step3", "User Practices", "Unsafe User Behavior"),
            ("step4", "Network Hygiene", "Firewall & Encryption"),
        ]:
            tab = tk.Frame(self.notebook, bg=self.colors["bg"])
            self.notebook.add(tab, text=f"  {step_name}  ")
            self.tabs[step_key] = tab
            self.build_tab_content(tab, step_key, step_name, step_desc)

        # Report tab
        report_tab = tk.Frame(self.notebook, bg=self.colors["bg"])
        self.notebook.add(report_tab, text="  📄 Report  ")
        self.build_report_tab(report_tab)

        # Control buttons
        control_frame = tk.Frame(main_frame, bg=self.colors["bg"], height=50)
        control_frame.pack(fill=tk.X, pady=(10, 0))

        # Left side: Run button
        btn_frame = tk.Frame(control_frame, bg=self.colors["bg"])
        btn_frame.pack(side=tk.LEFT)

        self.run_all_btn = ttk.Button(
            btn_frame,
            text="🚀 Run All Checks",
            command=self.run_all_checks,
            style="Accent.TButton"
        )
        self.run_all_btn.pack(side=tk.LEFT, padx=5)

        self.run_step_btn = ttk.Button(
            btn_frame,
            text="▶ Run Current Step",
            command=self.run_current_step,
            style="Accent.TButton"
        )
        self.run_step_btn.pack(side=tk.LEFT, padx=5)

        # Right side: Action buttons
        action_frame = tk.Frame(control_frame, bg=self.colors["bg"])
        action_frame.pack(side=tk.RIGHT)

        self.save_report_btn = ttk.Button(
            action_frame,
            text="💾 Save Report",
            command=self.save_report,
            style="Success.TButton"
        )
        self.save_report_btn.pack(side=tk.LEFT, padx=5)

        self.copy_report_btn = ttk.Button(
            action_frame,
            text="📋 Copy Report",
            command=self.copy_report,
            style="Info.TButton"
        )
        self.copy_report_btn.pack(side=tk.LEFT, padx=5)

        # Progress indicator
        self.progress_var = tk.StringVar(value="Ready")
        progress_label = tk.Label(
            control_frame,
            textvariable=self.progress_var,
            font=("Segoe UI", 9),
            bg=self.colors["bg"],
            fg=self.colors["fg"]
        )
        progress_label.pack(side=tk.LEFT, padx=20)

    def build_tab_content(self, parent, step_key, step_name, step_desc):
        """Build content for a step tab."""
        # Description
        desc_frame = tk.Frame(parent, bg=self.colors["bg_light"])
        desc_frame.pack(fill=tk.X, padx=10, pady=(10, 5))

        tk.Label(
            desc_frame,
            text=f"Step: {step_name}",
            font=("Segoe UI", 14, "bold"),
            bg=self.colors["bg_light"],
            fg=self.colors["fg_heading"]
        ).pack(side=tk.LEFT, padx=15, pady=8)

        tk.Label(
            desc_frame,
            text=step_desc,
            font=("Segoe UI", 10),
            bg=self.colors["bg_light"],
            fg=self.colors["fg"]
        ).pack(side=tk.LEFT, padx=15)

        # Results area
        result_frame = tk.Frame(parent, bg=self.colors["bg"])
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Scrolled text widget for results
        result_text = scrolledtext.ScrolledText(
            result_frame,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg=self.colors["bg_card"],
            fg=self.colors["fg"],
            insertbackground=self.colors["fg"],
            relief=tk.FLAT,
            borderwidth=0
        )
        result_text.pack(fill=tk.BOTH, expand=True)

        # Store the text widget
        self.result_widgets[step_key] = result_text

        # Initial message
        result_text.insert(tk.END, f"🔍 {step_name} - Click 'Run All Checks' or 'Run Current Step' to audit.\n")
        result_text.insert(tk.END, "=" * 50 + "\n")
        result_text.config(state=tk.DISABLED)

        # Status indicator in the tab
        status_frame = tk.Frame(parent, bg=self.colors["bg"])
        status_frame.pack(fill=tk.X, padx=10, pady=(0, 10))

        # Create a status label for this step
        status_label = tk.Label(
            status_frame,
            text="⏳ Not started",
            font=("Segoe UI", 9),
            bg=self.colors["bg"],
            fg=self.colors["fg"]
        )
        status_label.pack(side=tk.LEFT)

        # Store status label reference
        self.result_widgets[f"{step_key}_status"] = status_label

    def build_report_tab(self, parent):
        """Build the report tab."""
        # Header
        header = tk.Frame(parent, bg=self.colors["bg_light"])
        header.pack(fill=tk.X, padx=10, pady=(10, 5))

        tk.Label(
            header,
            text="📄 Vulnerability Report",
            font=("Segoe UI", 14, "bold"),
            bg=self.colors["bg_light"],
            fg=self.colors["fg_heading"]
        ).pack(side=tk.LEFT, padx=15, pady=8)

        tk.Label(
            header,
            text="Complete audit report with all findings",
            font=("Segoe UI", 10),
            bg=self.colors["bg_light"],
            fg=self.colors["fg"]
        ).pack(side=tk.LEFT, padx=15)

        # Report content
        report_frame = tk.Frame(parent, bg=self.colors["bg"])
        report_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.report_text_widget = scrolledtext.ScrolledText(
            report_frame,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg=self.colors["bg_card"],
            fg=self.colors["fg"],
            insertbackground=self.colors["fg"],
            relief=tk.FLAT,
            borderwidth=0
        )
        self.report_text_widget.pack(fill=tk.BOTH, expand=True)
        self.report_text_widget.insert(tk.END, "Run the audit to generate a report.\n")
        self.report_text_widget.config(state=tk.DISABLED)

        # Store reference
        self.result_widgets["report"] = self.report_text_widget

    def build_status_bar(self):
        """Build the status bar at the bottom."""
        status_bar = tk.Frame(self.root, bg=self.colors["bg_light"], height=28)
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

        self.status_label = tk.Label(
            status_bar,
            text="Ready",
            font=("Segoe UI", 9),
            bg=self.colors["bg_light"],
            fg=self.colors["fg"]
        )
        self.status_label.pack(side=tk.LEFT, padx=15)

        # System info
        sys_info = f"{platform.system()} {platform.release()}"
        tk.Label(
            status_bar,
            text=sys_info,
            font=("Segoe UI", 9),
            bg=self.colors["bg_light"],
            fg=self.colors["fg"]
        ).pack(side=tk.RIGHT, padx=15)

    # ------------------------------------------------------------------------
    # GUI ACTIONS
    # ------------------------------------------------------------------------

    def update_progress(self, step_name):
        """Update progress indicator."""
        self.progress_var.set(f"Running: {step_name}...")
        self.root.update_idletasks()

    def run_all_checks(self):
        """Run all security checks in a separate thread."""
        self.status_label.config(text="Running full audit...")
        self.progress_var.set("Starting audit...")

        # Disable buttons during run
        self.run_all_btn.config(state=tk.DISABLED)
        self.run_step_btn.config(state=tk.DISABLED)

        # Run in thread to keep GUI responsive
        thread = threading.Thread(target=self._run_all_checks_thread, daemon=True)
        thread.start()

    def _run_all_checks_thread(self):
        """Thread function for running all checks."""
        try:
            # Clear previous results
            for step_key in ["step1", "step2", "step3", "step4"]:
                if step_key in self.result_widgets:
                    widget = self.result_widgets[step_key]
                    widget.config(state=tk.NORMAL)
                    widget.delete(1.0, tk.END)
                    widget.config(state=tk.DISABLED)

            # Run the audit
            self.audit.run_all_checks(progress_callback=self.update_progress)

            # Display results
            self.root.after(0, self._display_all_results)

            # Generate report
            self.root.after(0, self._generate_report)

            self.root.after(0, lambda: self.status_label.config(text="Audit complete"))
            self.progress_var.set("Done")

        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", f"Audit failed: {str(e)}"))
            self.root.after(0, lambda: self.status_label.config(text="Error"))
        finally:
            self.root.after(0, lambda: self.run_all_btn.config(state=tk.NORMAL))
            self.root.after(0, lambda: self.run_step_btn.config(state=tk.NORMAL))

    def run_current_step(self):
        """Run the currently selected step."""
        current_tab = self.notebook.index(self.notebook.select())
        step_keys = ["step1", "step2", "step3", "step4"]

        if current_tab < len(step_keys):
            step_key = step_keys[current_tab]
            self.status_label.config(text=f"Running {step_key}...")
            self.progress_var.set(f"Running {step_key}...")

            # Run in thread
            thread = threading.Thread(target=self._run_step_thread, args=(step_key,), daemon=True)
            thread.start()
        else:
            messagebox.showinfo("Info", "Please select a step tab to run.")

    def _run_step_thread(self, step_key):
        """Thread function for running a single step."""
        try:
            # Clear previous results for this step
            if step_key in self.result_widgets:
                widget = self.result_widgets[step_key]
                widget.config(state=tk.NORMAL)
                widget.delete(1.0, tk.END)
                widget.config(state=tk.DISABLED)

            # Run the step
            step_methods = {
                "step1": self.audit.run_step1,
                "step2": self.audit.run_step2,
                "step3": self.audit.run_step3,
                "step4": self.audit.run_step4,
            }

            if step_key in step_methods:
                step_methods[step_key]()

            # Display results for this step
            self.root.after(0, lambda: self._display_step_results(step_key))

            self.root.after(0, lambda: self.status_label.config(text=f"{step_key} complete"))
            self.progress_var.set("Done")

        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", f"Step failed: {str(e)}"))
            self.root.after(0, lambda: self.status_label.config(text="Error"))

    def _display_step_results(self, step_key):
        """Display results for a specific step."""
        step_data = self.audit.results.get(step_key, {})
        checks = step_data.get("checks", {})

        widget = self.result_widgets.get(step_key)
        if not widget:
            return

        widget.config(state=tk.NORMAL)
        widget.delete(1.0, tk.END)

        # Header
        step_name = step_data.get("name", step_key.upper())
        widget.insert(tk.END, f"🔍 {step_name}\n", "header")
        widget.insert(tk.END, "=" * 60 + "\n\n")

        if not checks:
            widget.insert(tk.END, "No checks performed yet. Run the audit.\n")
            widget.config(state=tk.DISABLED)
            return

        # Display each check
        for check_key, check_data in checks.items():
            status = check_data.get("status", "UNKNOWN")
            detail = check_data.get("detail", "")
            recommendation = check_data.get("recommendation", "")

            # Status symbol
            symbols = {
                "PASS": "✅",
                "FAIL": "❌",
                "WARNING": "⚠️",
                "INFO": "ℹ️",
                "UNKNOWN": "❓",
                "ERROR": "🚫"
            }
            symbol = symbols.get(status, "❓")

            # Color coding
            tag = f"status_{status}"
            widget.tag_configure(tag, foreground=self._get_status_color(status))

            widget.insert(tk.END, f"{symbol} [{status}] ", tag)
            widget.insert(tk.END, f"{check_key.replace('_', ' ').title()}\n")
            widget.insert(tk.END, f"   {detail}\n")
            if recommendation:
                widget.insert(tk.END, f"   → {recommendation}\n")
            widget.insert(tk.END, "\n")

        widget.config(state=tk.DISABLED)

        # Update status label
        status_label = self.result_widgets.get(f"{step_key}_status")
        if status_label:
            # Count statuses
            statuses = [c.get("status", "UNKNOWN") for c in checks.values()]
            if all(s == "PASS" for s in statuses):
                status_label.config(text="✅ All checks passed", fg=self.colors["pass"])
            elif any(s == "FAIL" for s in statuses):
                status_label.config(text="❌ Some checks failed", fg=self.colors["fail"])
            elif any(s == "WARNING" for s in statuses):
                status_label.config(text="⚠️ Some warnings", fg=self.colors["warning"])
            else:
                status_label.config(text="ℹ️ Review results", fg=self.colors["info"])

    def _display_all_results(self):
        """Display results for all steps."""
        for step_key in ["step1", "step2", "step3", "step4"]:
            self._display_step_results(step_key)

    def _get_status_color(self, status):
        """Get color for a status."""
        colors = {
            "PASS": self.colors["pass"],
            "FAIL": self.colors["fail"],
            "WARNING": self.colors["warning"],
            "INFO": self.colors["info"],
            "UNKNOWN": self.colors["unknown"],
            "ERROR": self.colors["fail"],
        }
        return colors.get(status, self.colors["fg"])

    def _generate_report(self):
        """Generate and display the report."""
        report = self.audit.generate_report()

        widget = self.result_widgets.get("report")
        if widget:
            widget.config(state=tk.NORMAL)
            widget.delete(1.0, tk.END)
            widget.insert(tk.END, report)
            widget.config(state=tk.DISABLED)

        self.report_text = report

    def save_report(self):
        """Save the report to a file."""
        if not self.report_text:
            messagebox.showinfo("Info", "Please run the audit first to generate a report.")
            return

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        default_filename = f"DecodeLabs_Vulnerability_Report_{timestamp}.txt"

        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=default_filename
        )

        if filepath:
            try:
                self.audit.save_report(filepath)
                messagebox.showinfo("Success", f"Report saved to:\n{filepath}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save report: {str(e)}")

    def copy_report(self):
        """Copy the report to clipboard."""
        if not self.report_text:
            messagebox.showinfo("Info", "Please run the audit first to generate a report.")
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(self.report_text)
        messagebox.showinfo("Success", "Report copied to clipboard.")

    def on_close(self):
        """Handle window close."""
        self.root.destroy()


# ============================================================================
# MAIN
# ============================================================================

def main():
    """Main entry point."""
    root = tk.Tk()

    # Set application icon (if available)
    try:
        root.iconbitmap(default='icon.ico')
    except:
        pass

    app = AuditGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
