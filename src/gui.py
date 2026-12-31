"""GUI and application orchestrator for Network Security Auditor."""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog, simpledialog
import subprocess
import os
import queue
import threading
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from html import escape
import json

from scanner import WiFiSecurityScanner, NetworkDeviceScanner, wifi_scan_readiness
from password_tools import (CredentialStrengthAnalyzer, SecurityStrengthEstimator,
                            CredentialValidationSimulator, ExposureDatabaseChecker)
from recovery import CredentialAuditTool, WPSConfigurationChecker, ActiveCredentialValidator
from attacks import SecurityAssessmentEngine, SecurityDemo
from standards import (SecurityStandardsChecker, RemediationReportGenerator,
                       ManualNetworkAnalyzer, NetworkScorecard, RouterConfigurationChecker)
from reports import SecurityReportGenerator, RemediationEngine
from core.wordlist_manager import WordlistManager, builtin_candidates
from core.hibp_checker import HIBPChecker
from core.session_logger import SessionLogger
from core.config import AppConfig
from core.candidate_sources import (
    CACHE_NAME, COMMON_URL, download_common_candidates, prepared_candidates,
)
from core.task_control import TaskControl
from core.risk_score import calculate_risk_score
from core.engagement import EngagementStore, normalize_domain
from core.domain_checks import assess_domain
from core.local_checks import assess_logs, assess_repository
from core.network_utils import normalize_mac
from core.offline_pmkid import load_pmkid_record, verify_record
from core.passive_pmkid import capture_interfaces, capture_pmkid
from core.saved_wifi_audit import (
    assess_password_breach, assess_wifi_credential, list_saved_profiles,
    read_saved_passphrase, review_passphrase,
)
from core.wireless_checks import assess_wireless


class NetworkSecurityAuditor:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Security Auditor & Remediation Tool")
        self.window_width = min(1200, max(800, root.winfo_screenwidth() - 60))
        self.window_height = min(800, max(600, root.winfo_screenheight() - 80))
        self.root.geometry(f"{self.window_width}x{self.window_height}")
        self.root.configure(bg="#2c3e50")

        self.scanned_networks = []
        self.selected_network = None
        self.analyzed_networks = []

        wordlist_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'wordlists')
        log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs')
        os.makedirs(wordlist_dir, exist_ok=True)
        os.makedirs(log_dir, exist_ok=True)
        self.wordlist_dir = wordlist_dir

        self.config = AppConfig()
        self.session_logger = SessionLogger(log_dir)
        self.engagements = EngagementStore()
        self.wordlist_manager = WordlistManager(wordlist_dir)
        self.task_control = TaskControl()
        self.wifi_scanner = WiFiSecurityScanner()
        self.credential_analyzer = CredentialStrengthAnalyzer()
        self.credential_audit = CredentialAuditTool()
        self.wps_checker = WPSConfigurationChecker()
        self.strength_estimator = SecurityStrengthEstimator()
        self.credential_validator = CredentialValidationSimulator(self.wordlist_manager)
        self.manual_analyzer = ManualNetworkAnalyzer()
        self.exposure_checker = ExposureDatabaseChecker()
        self.hibp_checker = HIBPChecker()
        self.active_validator = ActiveCredentialValidator(self.wordlist_manager, self.task_control, self.config)
        self.router_checker = RouterConfigurationChecker()
        self.device_scanner = NetworkDeviceScanner()
        self.security_engine = SecurityAssessmentEngine()
        self.standards_checker = SecurityStandardsChecker()
        self.security_demo = SecurityDemo(self.wordlist_manager, self.task_control, self.config)
        self.remediation_reporter = RemediationReportGenerator()
        self.report_generator = SecurityReportGenerator()
        self.remediation_engine = RemediationEngine()
        self.current_demo_network = None
        self._log_queue = queue.Queue()
        self._assessment_running = False
        self._scan_running = False
        self._proof_probe_running = False
        self._log_history = []
        self._log_window = None
        self.results_text = None

        self._build_gui()
        self._process_log_queue()

    # =====================================================================
    # GUI
    # =====================================================================

    def _build_gui(self):
        ink, slate, paper = "#193c3e", "#2b5050", "#eef2ee"
        main_frame = tk.Frame(self.root, bg=paper)
        main_frame.pack(fill=tk.BOTH, expand=True)
        hf = tk.Frame(main_frame, bg=ink, height=82)
        hf.pack(fill=tk.X)
        hf.pack_propagate(False)
        tk.Label(hf, text="NETWORK / SECURITY AUDITOR",
                 font=("Georgia", 21, "bold"), bg=ink, fg="#f4f2e9").pack(
                     side=tk.LEFT, padx=26, pady=20)
        self.selected_label = tk.Label(
            hf, text="No network selected", font=("Trebuchet MS", 10),
            bg="#b8523d", fg="white", padx=12, pady=6,
        )
        self.selected_label.pack(side=tk.RIGHT, padx=24, pady=20)

        cf = tk.Frame(main_frame, bg=paper)
        cf.pack(fill=tk.BOTH, expand=True, padx=16, pady=16)
        sc = tk.Frame(cf, bg=slate, width=195)
        sc.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 16))
        sc.pack_propagate(False)
        tk.Label(sc, text="WORKSPACE", font=("Trebuchet MS", 11, "bold"),
                 bg=slate, fg="#abd8c0").pack(anchor=tk.W, padx=16, pady=(22, 8))
        tk.Label(sc, text="Owned Wi-Fi only.\nEvidence, not guesses.",
                 font=("Trebuchet MS", 10), bg=slate, fg="#e4eee8",
                 justify=tk.LEFT).pack(anchor=tk.W, padx=16, pady=5)
        self._log_count_var = tk.StringVar(value="Activity log")
        tk.Button(sc, textvariable=self._log_count_var, command=self._show_log_window,
                  font=("Trebuchet MS", 10), bg="#d9e9dc", fg=ink,
                  relief=tk.FLAT, pady=8).pack(fill=tk.X, padx=10, pady=(28, 5))
        tk.Button(sc, text="Advanced tools", command=self._show_advanced_tools,
                  font=("Trebuchet MS", 10), bg="#d9e9dc", fg=ink,
                  relief=tk.FLAT, pady=8).pack(fill=tk.X, padx=10, pady=5)
        tk.Label(sc, text="Legacy active checks stay off until scope, "
                 "network-state recovery and evidence are reliable.",
                 font=("Trebuchet MS", 9), bg=slate, fg="#c6d9cf",
                 wraplength=165, justify=tk.LEFT).pack(anchor=tk.W, padx=16, pady=(30, 10))

        ca = tk.Frame(cf, bg=paper)
        ca.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tk.Label(ca, text="Your assessment, one step at a time",
                 font=("Georgia", 19, "bold"), bg=paper, fg=ink).pack(anchor=tk.W, pady=(2, 4))
        tk.Label(ca, text="Select an owned AP. Confirm scope. Choose the proof that fits its security mode.",
                 font=("Trebuchet MS", 10), bg=paper, fg=slate).pack(anchor=tk.W, pady=(0, 16))
        grid = tk.Frame(ca, bg=paper)
        grid.pack(fill=tk.X)
        grid.columnconfigure(0, weight=1, uniform="steps")
        grid.columnconfigure(1, weight=1, uniform="steps")

        def card(row, column, number, title, detail, actions):
            frame = tk.Frame(grid, bg="#ffffff", highlightbackground="#c7d5c9",
                             highlightthickness=1)
            frame.grid(row=row, column=column, sticky="nsew", padx=6, pady=6)
            tk.Label(frame, text=f"{number}  /  {title.upper()}",
                     font=("Trebuchet MS", 10, "bold"), bg="#ffffff",
                     fg="#246a56").pack(anchor=tk.W, padx=16, pady=(15, 6))
            tk.Label(frame, text=detail, font=("Trebuchet MS", 10),
                     bg="#ffffff", fg=ink, wraplength=max(230, (self.window_width - 300) // 2),
                     justify=tk.LEFT).pack(anchor=tk.W, padx=16, pady=(0, 10))
            for label, command in actions:
                tk.Button(frame, text=label, command=command, bg="#246a56",
                          fg="white", font=("Trebuchet MS", 10, "bold"),
                          relief=tk.FLAT, pady=7).pack(fill=tk.X, padx=16, pady=(0, 10))

        card(0, 0, "01", "Discover", "Scan nearby networks and explicitly choose your company's AP.",
             (("Scan & choose network", self._scan_wifi),))
        card(0, 1, "02", "Assess", "Confirm authorization, then check advertised security without connecting.",
             (("Assess owned network", self._guided_audit),))
        card(1, 0, "03", "Prove", "Review the checks this network supports; no key is assumed from a scan.",
             (("Choose proof check", self._show_proof_options),))
        card(1, 1, "04", "Deliver", "Review evidence and gaps, then export the fix-and-retest report.",
             (("View results & fixes", self._view_results),
              ("Export client report", self._export_report)))

        self._summary_var = tk.StringVar(
            value="Ready to begin.\nNo network selected and no findings recorded. "
                  "Scan an owned network to see supported checks."
        )
        summary = tk.Frame(ca, bg="#dce9df")
        summary.pack(fill=tk.BOTH, expand=True, padx=6, pady=(15, 2))
        tk.Label(summary, text="CURRENT PICTURE", font=("Trebuchet MS", 10, "bold"),
                 bg="#dce9df", fg="#246a56").pack(anchor=tk.W, padx=17, pady=(14, 5))
        tk.Label(summary, textvariable=self._summary_var, font=("Trebuchet MS", 11),
                 bg="#dce9df", fg=ink, justify=tk.LEFT,
                 wraplength=self.window_width - 300).pack(anchor=tk.W, padx=17, pady=(0, 15))

        # Progress bar
        progress_frame = tk.Frame(main_frame, bg=ink, height=35)
        progress_frame.pack(fill=tk.X)
        progress_frame.pack_propagate(False)
        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        self.cancel_btn = tk.Button(progress_frame, text="Cancel", command=self._cancel_task,
                                     font=("Arial", 9), bg="#e74c3c", fg="white", relief=tk.FLAT,
                                     padx=10, cursor="hand2", state=tk.DISABLED)
        self.cancel_btn.pack(side=tk.RIGHT, padx=(0, 5))
        self.progress_label = tk.Label(progress_frame, text="", font=("Arial", 9),
                                        bg=ink, fg="#bdc3c7")
        self.progress_label.pack(side=tk.LEFT)

        self.status_bar = tk.Label(main_frame, text="Ready - choose Scan & choose network",
                                   font=("Trebuchet MS", 10), bg="#246a56", fg="white")
        self.status_bar.pack(fill=tk.X)
        self._welcome()

    def _show_log_window(self):
        if self._log_window is not None and self._log_window.winfo_exists():
            self._log_window.lift()
            self._log_window.focus_set()
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Assessment activity")
        dialog.geometry("880x590")
        dialog.transient(self.root)
        text = scrolledtext.ScrolledText(dialog, font=("Consolas", 10),
                                        bg="#193c3e", fg="#f4f2e9", wrap=tk.WORD)
        text.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        for entry in self._log_history:
            text.insert(tk.END, entry + "\n")
        text.see(tk.END)
        self._log_window = dialog
        self.results_text = text

        def close():
            self.results_text = None
            self._log_window = None
            dialog.destroy()

        dialog.protocol("WM_DELETE_WINDOW", close)

    def _view_results(self):
        if not self.engagements.engagement:
            messagebox.showinfo("Assessment results", "Assess an owned network or load an engagement first.")
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Findings, coverage and recommended fixes")
        dialog.geometry("880x590")
        dialog.transient(self.root)
        text = scrolledtext.ScrolledText(dialog, font=("Consolas", 10),
                                        bg="#f7f9f5", fg="#193c3e", wrap=tk.WORD)
        text.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        text.insert(tk.END, self.engagements.report())
        text.config(state=tk.DISABLED)

    # =====================================================================
    # Helpers
    # =====================================================================

    def _log(self, text):
        """Thread-safe logging via queue."""
        self._log_queue.put(text)

    def _set_dashboard(self, text):
        self._summary_var.set(text)

    def _process_log_queue(self):
        """Process log messages from the queue on the main thread."""
        try:
            while True:
                msg = self._log_queue.get_nowait()
                if isinstance(msg, tuple):
                    kind, value = msg
                    if kind == "status":
                        self.status_bar.config(text=value)
                    elif kind == "progress":
                        self.progress_var.set(min(100, value))
                    elif kind == "stop":
                        self.task_control.finish()
                        self.progress_var.set(0)
                        self.progress_label.config(text="")
                        self.cancel_btn.config(state=tk.DISABLED)
                    elif kind == "selection_reset":
                        self._update_indicator()
                    elif kind == "scan_done":
                        self._scan_running = False
                        networks, error = value
                        if error:
                            self._log(error)
                            self._status("Wi-Fi scan unavailable")
                            self._set_dashboard(f"Scan unavailable.\n{error}")
                        else:
                            self.scanned_networks = networks
                            self._log(self.wifi_scanner.format_scan_report(networks))
                            try:
                                self.session_logger.log_scan(len(networks), [])
                            except OSError:
                                self._log("Could not write the optional scan count log.")
                            if networks:
                                self._status(f"Found {len(networks)} networks - choose an owned one")
                                self._set_dashboard(
                                    f"{len(networks)} nearby network(s) observed. "
                                    "Choose an owned SSID/BSSID to continue; nearby does not mean authorized."
                                )
                                self.root.after(0, self._select_network)
                            else:
                                self._log("No nearby networks were reported by Windows.")
                                self._status("No Wi-Fi networks found")
                                self._set_dashboard("No nearby Wi-Fi networks were reported by Windows.")
                    elif kind == "proof_options_ready":
                        (engagement_id, network, saved, capture_ready, dialog) = value
                        self._proof_probe_running = False
                        if not dialog.winfo_exists():
                            continue
                        current = self.engagements.engagement
                        same_selection = (
                            self.selected_network
                            and self.selected_network.get("ssid") == network.get("ssid")
                            and {
                                normalize_mac(b.get("bssid", ""))
                                for b in self.selected_network.get("bssids", [])
                            } == {
                                normalize_mac(b.get("bssid", ""))
                                for b in network.get("bssids", [])
                            }
                        )
                        if not current or current.id != engagement_id or not same_selection:
                            dialog.destroy()
                            self._log("Proof options discarded because the selected engagement or AP changed.")
                            continue
                        dialog.destroy()
                        self._display_proof_options(network, saved, capture_ready)
                    elif kind == "pmkid_progress":
                        dialog, attempts = value
                        if dialog.winfo_exists():
                            dialog.status_label.config(text=f"Checked {attempts:,} candidates...")
                    elif kind == "candidate_progress":
                        dialog, count = value
                        if dialog.winfo_exists():
                            dialog.status_label.config(text=f"Prepared {count:,} common candidates...")
                    elif kind == "pmkid_listening":
                        dialog, remaining = value
                        if dialog.winfo_exists():
                            dialog.status_label.config(
                                text=f"Listening for an approved WPA2 PMKID ({remaining}s left)..."
                            )
                    elif kind == "pmkid_done":
                        self._assessment_running = False
                        engagement_id, proof, error, dialog, cancelled = value
                        if dialog.winfo_exists():
                            dialog.destroy()
                        if cancelled.is_set() or (proof and proof.status == "cancelled"):
                            self._log("Offline verification cancelled. No finding recorded.")
                            self._status("Offline verification cancelled")
                            self._set_dashboard("Offline proof cancelled. No finding was recorded.")
                        elif error:
                            self._log(f"Offline verification did not complete: {error}")
                            self._status("Offline verification failed")
                            self._set_dashboard(f"Offline proof did not complete.\n{error}")
                        elif not self.engagements.engagement or self.engagements.engagement.id != engagement_id:
                            self._log("Offline result discarded: engagement changed.")
                            self._set_dashboard("Offline proof discarded because the engagement changed.")
                        else:
                            try:
                                self.engagements.record(proof.assessment())
                                self._log(self.engagements.report())
                                self._status("Offline WPA2 check recorded")
                                if proof.status == "matched":
                                    self._set_dashboard(
                                        f"{proof.ssid} / {proof.bssid}: a candidate matched the scoped "
                                        "PMKID record. Key shown privately; confirm capture provenance "
                                        "before calling it a live-network finding."
                                    )
                                    self._show_recovered_pmkid_key(proof)
                                else:
                                    self._set_dashboard(
                                        f"{proof.ssid}: no candidate matched the bounded list. "
                                        "The result is inconclusive, not a secure-password verdict."
                                    )
                            except (OSError, ValueError, PermissionError) as exc:
                                self._log(f"Could not record offline result: {exc}")
                    elif kind == "breach_done":
                        self._assessment_running = False
                        engagement_id, assessment, error = value
                        if error:
                            self._log(f"Breach lookup could not be recorded: {error}")
                            self._status("Exposure lookup failed")
                        elif not self.engagements.engagement or self.engagements.engagement.id != engagement_id:
                            self._log("Breach result discarded: engagement changed during the lookup.")
                        else:
                            try:
                                self.engagements.record(assessment)
                                self._log(self.engagements.report())
                                if assessment.outcome == "confirmed":
                                    self._status("Candidate matched Pwned Passwords")
                                    self._set_dashboard(
                                        f"{assessment.target}: the PMKID-verified candidate also "
                                        "matched Pwned Passwords. Rotate it; the report stores no key."
                                    )
                                elif assessment.outcome == "not_detected":
                                    self._status("No Pwned Passwords match found")
                                    self._set_dashboard(
                                        f"{assessment.target}: no match in the queried Pwned Passwords "
                                        "corpus. This is not proof that the key is safe."
                                    )
                                else:
                                    self._status("Pwned Passwords result inconclusive")
                                    self._set_dashboard(
                                        f"{assessment.target}: exposure lookup unavailable; "
                                        "no breach conclusion was recorded."
                                    )
                            except (OSError, ValueError, PermissionError) as exc:
                                self._log(f"Could not record breach result: {exc}")
                    elif kind == "assessment_done":
                        self._assessment_running = False
                        engagement_id, results, error = value
                        if error:
                            self._log(f"Assessment failed: {error}")
                            self._status("Assessment failed")
                            self._set_dashboard(f"Assessment failed: {error}")
                        elif not self.engagements.engagement or self.engagements.engagement.id != engagement_id:
                            self._log("Assessment results discarded: engagement changed during the check.")
                        else:
                            try:
                                for result in results:
                                    self.engagements.record(result)
                                self._log(self.engagements.report())
                                self._status("Assessment recorded")
                                self._set_dashboard(
                                    f"{len(results)} scoped check(s) recorded. "
                                    "View results for evidence, peer review and fixes."
                                )
                            except (OSError, ValueError, PermissionError) as exc:
                                self._log(f"Could not record assessment: {exc}")
                else:
                    self._log_history.append(msg)
                    if len(self._log_history) > 400:
                        self._log_history.pop(0)
                    self._log_count_var.set(f"Activity log ({len(self._log_history)})")
                    if self.results_text is not None and self.results_text.winfo_exists():
                        self.results_text.insert(tk.END, msg + "\n")
                        self.results_text.see(tk.END)
        except queue.Empty:
            pass
        self.root.after(100, self._process_log_queue)

    def _clear(self):
        # Keep earlier activity available in the pop-up when a new step starts.
        pass

    def _status(self, msg):
        self._log_queue.put(("status", msg))

    def _start_progress(self, total, message=""):
        self.task_control.start(total, message)
        self.progress_var.set(0)
        self.progress_label.config(text=message)
        self.cancel_btn.config(state=tk.NORMAL)

    def _update_progress(self, progress=None, message=None):
        if progress is not None:
            self._log_queue.put(("progress", progress))
        if message is not None:
            self._log_queue.put(("status", message))

    def _stop_progress(self):
        self._log_queue.put(("stop", None))

    def _cancel_task(self):
        self.task_control.cancel()
        self._log("\n[ CANCELLED by user ]")
        self._stop_progress()
        self._status("Cancelled")

    def _redact(self, password):
        return self.config.redact(password)

    def _update_indicator(self):
        if self.selected_network:
            ssid = self.selected_network.get('ssid', 'Unknown')
            self.selected_label.config(text=f"SELECTED: {ssid}", bg="#27ae60", fg="white")
        else:
            self.selected_label.config(text="No network selected", bg="#b8523d", fg="white")

    def _need_sel(self):
        if not self.selected_network:
            self._log("No network selected. First: Scan WiFi Networks, Then: Select Network")
            return False
        if not self.engagements.engagement or not self.engagements.engagement.permits(self.selected_network):
            self._log("Selected SSID/BSSID is not in an active, unexpired engagement. Create or load an engagement first.")
            return False
        return True

    def _engagement_dialog(self):
        from tkinter import simpledialog
        choice = messagebox.askyesno("Engagement", "Create a new engagement?\nChoose No to load one by ID.")
        if not choice:
            engagement_id = simpledialog.askstring("Load engagement", "Engagement ID:", parent=self.root)
            if engagement_id:
                try:
                    self.engagements.load(engagement_id)
                    self._log(self.engagements.report())
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    messagebox.showerror("Engagement", str(exc))
            return
        if not self.selected_network:
            messagebox.showinfo("Engagement", "Scan and select a network first. Only owned assets may be added.")
            return
        bssids = [b.get("bssid", "") for b in self.selected_network.get("bssids", [])]
        if not bssids:
            messagebox.showerror("Engagement", "The scan did not provide a BSSID; cannot authorize this target.")
            return
        organization = simpledialog.askstring("Engagement", "Organization:", parent=self.root)
        operator = simpledialog.askstring("Engagement", "Authorized operator:", parent=self.root)
        bssid = simpledialog.askstring("Engagement", f"Owned BSSID (from scan: {', '.join(bssids)}):", parent=self.root)
        if not organization or not operator or not bssid:
            return
        if bssid.upper() not in [b.upper() for b in bssids]:
            messagebox.showerror("Engagement", "BSSID must match the selected scan.")
            return
        if not messagebox.askyesno("Confirm ownership",
                f"Confirm you have written authorization to assess {self.selected_network['ssid']} ({bssid}) "
                f"for {organization}. This local declaration is not proof of ownership."):
            return
        expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        try:
            engagement = self.engagements.create(
                organization, operator, self.selected_network["ssid"], bssid, expiry
            )
            self._log(f"Engagement created: {engagement.id}\nExpires: {expiry}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Engagement", str(exc))

    def _guided_audit(self):
        if not self.selected_network:
            messagebox.showinfo("Guided audit", "First scan and select your organization's Wi-Fi network.")
            return
        if self.engagements.engagement and self.engagements.engagement.permits(self.selected_network):
            if self._assess_selected():
                self._show_proof_options()
            return
        bssids = sorted({normalize_mac(b.get("bssid", ""))
                         for b in self.selected_network.get("bssids", [])} - {""})
        if not bssids:
            messagebox.showerror("Guided audit", "No usable BSSID was found for this network.")
            return
        if self.engagements.engagement and not messagebox.askyesno(
            "Switch engagement",
            "This network is not in the currently loaded engagement. "
            "Create a new one? The existing engagement stays saved on disk."
        ):
            return
        organization = simpledialog.askstring("Guided audit", "Organization:", parent=self.root)
        operator = simpledialog.askstring("Guided audit", "Authorized operator:", parent=self.root)
        if not organization or not operator:
            return
        bssid = simpledialog.askstring(
            "Guided audit", f"Owned BSSID from this scan:\n{', '.join(bssids)}",
            initialvalue=bssids[0] if len(bssids) == 1 else "",
            parent=self.root,
        )
        if not bssid:
            return
        bssid = normalize_mac(bssid)
        if bssid not in bssids:
            messagebox.showerror("Guided audit", "BSSID must match one in the selected scan.")
            return
        if not messagebox.askyesno(
            "Confirm authorization",
            f"Confirm written authorization to assess {self.selected_network['ssid']} ({bssid}) "
            f"for {organization}. This performs only read-only checks; it does not recover passwords."
        ):
            return
        try:
            expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            self.engagements.create(organization, operator, self.selected_network["ssid"], bssid, expiry)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Guided audit", str(exc))
            return
        if self._assess_selected():
            self._show_proof_options()

    def _show_proof_options(self):
        if not self._need_sel():
            return
        if self._proof_probe_running:
            self._status("Still checking local Wi-Fi capabilities...")
            return
        network = deepcopy(self.selected_network)
        engagement_id = self.engagements.engagement.id
        ssid = network["ssid"]
        auth = network.get("authentication", "").lower()
        dialog = tk.Toplevel(self.root)
        dialog.title("Checking local capabilities")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.status_label = tk.Label(
            dialog, text="Checking saved profiles and optional capture support...",
            padx=22, pady=18,
        )
        dialog.status_label.pack()
        tk.Button(dialog, text="Close", command=dialog.destroy).pack(pady=(0, 12))
        self._proof_probe_running = True
        self._status("Checking local Wi-Fi capabilities...")

        def probe():
            try:
                saved = ssid in list_saved_profiles()
            except Exception:
                saved = False
            capture_ready = False
            if "wpa2" in auth and "personal" in auth:
                try:
                    capture_ready = bool(capture_interfaces())
                except Exception:
                    capture_ready = False
            self._log_queue.put((
                "proof_options_ready",
                (engagement_id, network, saved, capture_ready, dialog),
            ))

        threading.Thread(target=probe, daemon=True).start()

    def _display_proof_options(self, network, saved, capture_ready):
        ssid = network["ssid"]
        auth = network.get("authentication", "").lower()
        findings = [
            item for item in self.engagements.current_assessments()
            if item.target == ssid and item.bssid in self.engagements.engagement.authorized_bssids(ssid)
        ]
        confirmed = sum(item.outcome == "confirmed" for item in findings)
        unknown = sum(item.outcome in {"error", "inconclusive"} for item in findings)
        dlg = tk.Toplevel(self.root)
        dlg.title("Choose the next useful check")
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.geometry("560x450")
        tk.Label(dlg, text=f"{ssid}  |  {network.get('authentication', 'Unknown')}",
                 font=("Arial", 13, "bold")).pack(padx=16, pady=(14, 6))
        tk.Label(
            dlg, text=f"Latest recorded checks: {confirmed} observed finding(s), "
                      f"{unknown} inconclusive. A scan does not reveal a passphrase.",
            wraplength=520, justify=tk.LEFT,
        ).pack(padx=16, pady=6)

        def option(label, action):
            def run():
                dlg.destroy()
                action()
            tk.Button(dlg, text=label, command=run, bg="#27ae60", fg="white",
                      pady=5).pack(fill=tk.X, padx=22, pady=3)

        if "personal" in auth and ("wpa2" in auth or "wpa3" in auth):
            if saved:
                option("Review this PC's saved Wi-Fi key", self._audit_saved_wifi)
            option("Check a key supplied by the network owner", self._audit_entered_wifi)
        if "wpa2" in auth and "personal" in auth:
            if capture_ready:
                option("Try passive PMKID proof (monitor adapter required)", self._capture_wpa2_pmkid)
            else:
                tk.Label(dlg, text="Passive PMKID capture unavailable here: Scapy and a "
                         "configured monitor-mode adapter/driver are required.",
                         wraplength=510, justify=tk.LEFT).pack(padx=20, pady=8)
            option("Verify an already captured PMKID record", self._verify_wpa2_capture)
        elif "wpa3" in auth:
            tk.Label(dlg, text="WPA3-Personal: this tool cannot recover an unknown "
                     "passphrase from a passive scan.", wraplength=510).pack(padx=20, pady=8)
        elif "open" in auth:
            tk.Label(dlg, text="Open network: there is no Wi-Fi passphrase to recover. "
                     "Review the authentication finding and remediation.",
                     wraplength=510).pack(padx=20, pady=8)
        else:
            tk.Label(dlg, text="The scan did not identify a supported WPA2-Personal "
                     "credential proof path; check the AP's configuration.",
                     wraplength=510).pack(padx=20, pady=8)
        option("View all evidence, gaps and fixes", self._show_coverage)
        tk.Button(dlg, text="Close", command=dlg.destroy).pack(pady=8)

    def _show_advanced_tools(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("Advanced tools")
        dlg.transient(self.root)
        dlg.geometry("500x550")
        canvas = tk.Canvas(dlg, highlightthickness=0)
        scrollbar = tk.Scrollbar(dlg, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        container = tk.Frame(canvas)
        container.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=container, anchor=tk.NW, width=475)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        groups = (
            ("Engagement", (
                ("Create / load engagement", self._engagement_dialog),
                ("Select from last scan", lambda: self._select_network(start_audit=False)),
                ("Add selected AP to scope", self._add_target),
                ("Exclude a BSSID", self._exclude_bssid),
                ("Assessment plan", self._show_plan),
                ("Review finding", self._review_finding),
                ("Track remediation", self._track_remediation),
                ("Decepticon handoff", self._decepticon_handoff),
            )),
            ("Credential proof", (
                ("Saved Wi-Fi key", self._audit_saved_wifi),
                ("Owner-entered key", self._audit_entered_wifi),
                ("Passive WPA2 PMKID capture", self._capture_wpa2_pmkid),
                ("Import WPA2 PMKID record", self._verify_wpa2_capture),
            )),
            ("Owned source and logs", (
                ("New local engagement", self._new_local_engagement),
                ("Add authorized folder", self._add_folder),
                ("Inspect repository", self._inspect_repository),
                ("Triage local logs", self._triage_logs),
            )),
            ("Owned domain", (
                ("New domain engagement", self._new_domain_engagement),
                ("Add domain", self._add_domain),
                ("Exclude domain", self._exclude_domain),
                ("DNS and TLS check", self._inspect_domain),
            )),
            ("Other", (
                ("Settings", self._show_settings),
            )),
        )
        for heading, actions in groups:
            tk.Label(container, text=heading, font=("Arial", 11, "bold")).pack(
                anchor=tk.W, padx=16, pady=(14, 5))
            for label, action in actions:
                def run(callback=action):
                    dlg.destroy()
                    callback()
                tk.Button(container, text=label, command=run, anchor=tk.W,
                          padx=10, pady=3).pack(fill=tk.X, padx=16, pady=2)
        tk.Label(container, text="Legacy attack routines remain in the source, but "
                 "are not enabled: they need reliable scope, state restoration "
                 "and credential-safe evidence before use.",
                 wraplength=445, justify=tk.LEFT).pack(padx=16, pady=18)

    def _choose_candidate_source(self):
        try:
            prepared_count = len(prepared_candidates(self.wordlist_dir, self.wordlist_manager))
        except (OSError, ValueError):
            prepared_count = 0
        options = []
        if prepared_count:
            options.append((f"Use prepared candidates ({prepared_count:,})", "prepared"))
        options.extend([
            ("Download up to 5,000 common candidates", "download"),
            ("Use a local text file", "file"),
            ("Use only the small built-in list", "builtin"),
        ])
        dlg = tk.Toplevel(self.root)
        dlg.title("Choose offline candidate source")
        dlg.transient(self.root)
        dlg.grab_set()
        tk.Label(
            dlg, text="Candidates are checked against an authorized WPA2 PMKID only; "
                      "they are not tried by connecting to the Wi-Fi network.",
            wraplength=490, justify=tk.LEFT,
        ).pack(padx=16, pady=12)
        label = tk.StringVar(value=options[0][0])
        ttk.Combobox(dlg, textvariable=label, values=[item[0] for item in options],
                     state="readonly", width=48).pack(padx=16, pady=8)
        chosen = []

        def submit():
            chosen.append(dict(options).get(label.get()))
            dlg.destroy()

        tk.Button(dlg, text="Continue", command=submit).pack(pady=10)
        tk.Button(dlg, text="Cancel", command=dlg.destroy).pack(pady=(0, 12))
        dlg.wait_window()
        if not chosen or not chosen[0]:
            return None
        if chosen[0] == "download" and not messagebox.askyesno(
            "Approve candidate download",
            f"Download a bounded common-word list from\n{COMMON_URL}?\n"
            "No SSID, capture or network key is sent to this source."
        ):
            return None
        if chosen[0] == "file":
            path = filedialog.askopenfilename(
                title="Choose a UTF-8 candidate list (5,000 entries maximum)",
                filetypes=[("Text wordlist", "*.txt"), ("All files", "*.*")],
            )
            return ("file", path) if path else None
        return (chosen[0], None)

    def _load_candidate_source(self, choice, dialog):
        kind, path = choice
        if kind == "file":
            return path, None
        if kind == "download":
            try:
                count = download_common_candidates(self.wordlist_dir)
            except OSError:
                raise RuntimeError(
                    "Could not download the public list. Retry with built-in or local candidates."
                ) from None
            self._log_queue.put(("candidate_progress", (dialog, count)))
        if kind == "builtin":
            return None, builtin_candidates()
        candidates = prepared_candidates(self.wordlist_dir, self.wordlist_manager)
        if not candidates:
            raise ValueError("No valid WPA2 candidates are available")
        return None, candidates

    def _capture_wpa2_pmkid(self):
        if not self._need_sel() or self._assessment_running:
            return
        network = self.selected_network
        if "wpa2" not in network.get("authentication", "").lower() or \
                "personal" not in network.get("authentication", "").lower():
            messagebox.showinfo("Passive capture", "Only WPA2-Personal PMKIDs are supported.")
            return
        try:
            interfaces = capture_interfaces()
        except RuntimeError as exc:
            messagebox.showerror("Capture prerequisites", str(exc))
            return
        if not interfaces:
            messagebox.showerror("Capture prerequisites", "No capture interface available.")
            return
        interface = simpledialog.askstring(
            "Monitor adapter", "Enter a separately configured monitor-mode interface:\n"
            + "\n".join(interfaces), parent=self.root,
        )
        if not interface:
            return
        if interface not in interfaces:
            messagebox.showerror("Capture prerequisites", "Select an interface from the list.")
            return
        candidate_choice = self._choose_candidate_source()
        if candidate_choice is None:
            return
        if not messagebox.askyesno(
            "Authorize passive capture",
            "Confirm written permission for this exact SSID/BSSID and capture interface. "
            "This listens for up to 60 seconds; it will not switch adapter modes, tune channels, "
            "deauthenticate clients or connect. The adapter must already be tuned to this AP. "
            "No PMKID may be observed even when the network is in range.",
        ):
            return
        engagement = self.engagements.engagement
        cancelled = threading.Event()
        dialog = tk.Toplevel(self.root)
        dialog.title("Passive WPA2 PMKID capture")
        dialog.transient(self.root)
        dialog.status_label = tk.Label(dialog, text="Preparing offline candidates...")
        dialog.status_label.pack(padx=20, pady=14)

        def cancel():
            cancelled.set()
            dialog.status_label.config(text="Stopping capture...")

        tk.Button(dialog, text="Cancel", command=cancel).pack(pady=10)
        dialog.protocol("WM_DELETE_WINDOW", cancel)
        self._assessment_running = True

        def worker():
            try:
                wordlist, candidates = self._load_candidate_source(candidate_choice, dialog)
                record = capture_pmkid(
                    interface, network, engagement, timeout=60, cancel=cancelled,
                    progress=lambda remaining: self._log_queue.put(
                        ("pmkid_listening", (dialog, remaining))
                    ),
                )
                if not record:
                    proof, error = None, "No approved PMKID observed (not proof of safety)."
                else:
                    proof = verify_record(
                        record, wordlist, network, engagement, cancelled,
                        lambda attempts: self._log_queue.put(
                            ("pmkid_progress", (dialog, attempts))
                        ),
                        source="passively observed", candidates=candidates,
                    )
                    error = ""
            except (OSError, ValueError, PermissionError, RuntimeError) as exc:
                proof, error = None, str(exc)
            self._log_queue.put(("pmkid_done", (engagement.id, proof, error, dialog, cancelled)))

        threading.Thread(target=worker, daemon=True).start()

    def _verify_wpa2_capture(self):
        if not self._need_sel() or self._assessment_running:
            return
        network = self.selected_network
        if "wpa2" not in network.get("authentication", "").lower() or \
                "personal" not in network.get("authentication", "").lower():
            messagebox.showinfo("Offline WPA2 proof", "Only WPA2-Personal PMKID records are supported.")
            return
        capture = filedialog.askopenfilename(
            title="Choose one authorized WPA2 PMKID record",
            filetypes=[("PMKID record", "*.22000 *.hc22000"), ("All files", "*.*")],
        )
        if not capture:
            return
        try:
            record = load_pmkid_record(capture)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Offline WPA2 proof", str(exc))
            return
        if (record.ssid != network["ssid"]
                or record.bssid not in self.engagements.engagement.authorized_bssids(record.ssid)
                or record.bssid not in {normalize_mac(b.get("bssid", ""))
                                        for b in network.get("bssids", [])}):
            messagebox.showerror("Offline WPA2 proof", "Capture SSID/BSSID is not the approved, selected AP.")
            return
        candidate_choice = self._choose_candidate_source()
        if candidate_choice is None:
            return
        if not messagebox.askyesno(
            "Confirm authorization",
            f"Confirm written authorization for offline password verification of "
            f"{record.ssid} ({record.bssid}). The app will NOT capture radio traffic, "
            "disconnect Wi-Fi or join a network. The imported record's origin must be validated separately."
        ):
            return
        engagement = self.engagements.engagement
        cancelled = threading.Event()
        dialog = tk.Toplevel(self.root)
        dialog.title("Offline WPA2 verification")
        dialog.transient(self.root)
        dialog.status_label = tk.Label(dialog, text="Preparing offline candidates...")
        dialog.status_label.pack(padx=20, pady=14)

        def cancel():
            cancelled.set()
            dialog.status_label.config(text="Stopping after the current candidate...")

        tk.Button(dialog, text="Cancel", command=cancel).pack(pady=10)
        dialog.protocol("WM_DELETE_WINDOW", cancel)
        self._assessment_running = True

        def worker():
            try:
                wordlist, candidates = self._load_candidate_source(candidate_choice, dialog)
                proof = verify_record(
                    record, wordlist, network, engagement, cancelled,
                    lambda attempts: self._log_queue.put(("pmkid_progress", (dialog, attempts))),
                    candidates=candidates,
                )
                error = ""
            except (OSError, ValueError, PermissionError, RuntimeError) as exc:
                proof, error = None, str(exc)
            self._log_queue.put(("pmkid_done", (engagement.id, proof, error, dialog, cancelled)))

        threading.Thread(target=worker, daemon=True).start()

    def _show_recovered_pmkid_key(self, proof):
        dialog = tk.Toplevel(self.root)
        dialog.title("Privately verified WPA2 candidate")
        dialog.transient(self.root)
        dialog.grab_set()
        tk.Label(dialog, text=f"Offline match for {proof.ssid} ({proof.bssid})").pack(padx=16, pady=12)
        key_field = tk.Entry(dialog, show="*", width=48)
        key_field.insert(0, proof.password)
        key_field.pack(padx=16, pady=5)
        reveal = tk.Button(dialog, text="Hold to reveal matched key")
        reveal.pack(pady=5)
        reveal.bind("<ButtonPress-1>", lambda _event: key_field.config(show=""))
        reveal.bind("<ButtonRelease-1>", lambda _event: key_field.config(show="*"))
        reveal.bind("<Leave>", lambda _event: key_field.config(show="*"))
        dialog.bind("<FocusOut>", lambda _event: key_field.config(show="*"))
        tk.Label(
            dialog, wraplength=530,
            text="The candidate matched the imported PMKID. The key was not saved to the report. "
                 "Confirm the capture came from this AP before claiming the current network uses this key.",
        ).pack(padx=16, pady=10)

        def close():
            key_field.delete(0, tk.END)
            dialog.destroy()

        def check_exposure():
            if self._assessment_running:
                messagebox.showinfo("Breach lookup", "Wait for the current assessment to finish.", parent=dialog)
                return
            engagement = self.engagements.engagement
            if (not engagement
                    or proof.bssid not in engagement.authorized_bssids(proof.ssid)):
                messagebox.showerror(
                    "Breach lookup", "The PMKID result is no longer in the active engagement.",
                    parent=dialog,
                )
                return
            if not messagebox.askyesno(
                "Optional exposure lookup",
                "Check this PMKID-verified candidate against Pwned Passwords?\n\n"
                "Only the first 5 characters of its SHA-1 hash are sent. "
                "The full key and network details are not sent. A no-match result "
                "does not prove the key is safe.",
                parent=dialog,
            ):
                return
            engagement_id = engagement.id
            candidate = proof.password
            self._assessment_running = True
            self._status("Checking candidate exposure (hash prefix only)...")
            close()

            def worker():
                try:
                    result = assess_password_breach(
                        candidate, proof.ssid, proof.bssid, self.hibp_checker,
                        origin="PMKID-verified candidate",
                    )
                    error = ""
                except (OSError, ValueError, PermissionError) as exc:
                    result, error = None, str(exc)
                self._log_queue.put(("breach_done", (engagement_id, result, error)))

            threading.Thread(target=worker, daemon=True).start()

        tk.Button(
            dialog, text="Check exposure corpus (optional)", command=check_exposure,
        ).pack(pady=5)
        tk.Button(dialog, text="Close and clear display", command=close).pack(pady=10)
        dialog.protocol("WM_DELETE_WINDOW", close)

    def _audit_saved_wifi(self):
        if not messagebox.askyesno(
            "Local credential audit",
            "Only inspect a Wi-Fi profile on this PC that you are authorized to manage.\n"
            "The selected key will be read locally and shown masked, not logged or exported.\nContinue?"
        ):
            return
        try:
            profiles = list_saved_profiles()
        except RuntimeError as exc:
            messagebox.showerror("Saved Wi-Fi profiles", str(exc))
            return
        if not profiles:
            messagebox.showinfo("Saved Wi-Fi profiles", "No readable saved profiles found.")
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Choose an authorized saved profile")
        dialog.transient(self.root)
        dialog.grab_set()
        tk.Label(dialog, text="Select a profile saved on this Windows PC:").pack(padx=16, pady=12)
        choice = ttk.Combobox(dialog, values=profiles, state="readonly", width=46)
        choice.pack(padx=16, pady=5)
        if self.selected_network and self.selected_network.get("ssid") in profiles:
            choice.set(self.selected_network["ssid"])

        def inspect():
            profile = choice.get()
            if not profile:
                return
            try:
                password = read_saved_passphrase(profile)
            except (RuntimeError, ValueError) as exc:
                messagebox.showerror("Saved Wi-Fi profile", str(exc), parent=dialog)
                return
            dialog.destroy()
            if password is None:
                messagebox.showinfo(
                    "No local key available",
                    "Windows did not provide a saved key for this profile. "
                    "Enterprise/open networks and insufficient access are possible; "
                    "this is not a successful password check."
                )
                return
            self._show_private_password_review(profile, password, "saved_on_this_pc")

        tk.Button(dialog, text="Inspect Selected Profile", command=inspect).pack(pady=14)

    def _audit_entered_wifi(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Check your own Wi-Fi passphrase")
        dialog.transient(self.root)
        dialog.grab_set()
        tk.Label(dialog, text="Enter a Wi-Fi passphrase you are authorized to review:").pack(padx=16, pady=12)
        entry = tk.Entry(dialog, show="*", width=42)
        entry.pack(padx=16, pady=5)

        def inspect():
            password = entry.get()
            entry.delete(0, tk.END)
            dialog.destroy()
            if password:
                self._show_private_password_review("Entered passphrase", password, "owner_entered")

        tk.Button(dialog, text="Assess Locally", command=inspect).pack(pady=14)

    def _show_private_password_review(self, profile, password, source):
        """Deliberately separate from session logging and engagement export."""
        review = review_passphrase(password, profile)
        dialog = tk.Toplevel(self.root)
        dialog.title("Private Wi-Fi credential review")
        dialog.transient(self.root)
        dialog.grab_set()
        tk.Label(dialog, text=f"Local key review: {profile}", font=("Arial", 12, "bold")).pack(padx=16, pady=8)
        secret = tk.Entry(dialog, show="*", width=48)
        secret.insert(0, password)
        secret.pack(padx=16, pady=4)
        reveal = tk.Button(dialog, text="Hold to reveal key")
        reveal.pack(pady=4)
        reveal.bind("<ButtonPress-1>", lambda _event: secret.config(show=""))
        reveal.bind("<ButtonRelease-1>", lambda _event: secret.config(show="*"))
        reveal.bind("<Leave>", lambda _event: secret.config(show="*"))
        dialog.bind("<FocusOut>", lambda _event: secret.config(show="*"))
        details = "\n".join((
            f"Length: {review.length} | {review.verdict}",
            *(f"- {reason}" for reason in review.reasons),
            "",
            "Recommended fixes:",
            *(f"- {fix}" for fix in review.fixes),
            "",
            "Heuristics only; no router was contacted and no breach lookup was made.",
            "For a report, select an authorized AP and record redacted evidence.",
        ))
        tk.Label(dialog, text=details, justify=tk.LEFT, wraplength=580).pack(padx=16, pady=12)

        def record_proof():
            if not self._need_sel() or self._assessment_running:
                messagebox.showinfo("Credential evidence", "Select an authorized network and finish other checks first.")
                return
            network = self.selected_network
            if source == "saved_on_this_pc" and profile != network["ssid"]:
                messagebox.showerror(
                    "Credential evidence", "The saved profile must exactly match the selected SSID.",
                    parent=dialog,
                )
                return
            authorized = sorted(
                {normalize_mac(b.get("bssid", "")) for b in network.get("bssids", [])}
                .intersection(self.engagements.engagement.authorized_bssids(network["ssid"]))
            )
            if not authorized:
                messagebox.showerror("Credential evidence", "No authorized BSSID is in this scan.", parent=dialog)
                return
            bssid = authorized[0] if len(authorized) == 1 else simpledialog.askstring(
                "Choose an AP", f"Enter the owned BSSID for this key:\n{', '.join(authorized)}", parent=dialog
            )
            if not bssid:
                return
            bssid = normalize_mac(bssid)
            if bssid not in authorized:
                messagebox.showerror("Credential evidence", "BSSID is not in scope.", parent=dialog)
                return
            if not messagebox.askyesno(
                "Confirm evidence source",
                f"Confirm you control the key for {network['ssid']} ({bssid}). "
                "This checks a key you supplied or saved; it does NOT recover one from Wi-Fi traffic.",
                parent=dialog,
            ):
                return
            lookup = messagebox.askyesnocancel(
                "Optional breach lookup",
                "Query Have I Been Pwned Pwned Passwords? Only the first 5 characters "
                "of the key's SHA-1 hash are sent to its API. "
                "Yes: check; No: local patterns only; Cancel: stop.",
                parent=dialog,
            )
            if lookup is None:
                return
            candidate = secret.get()
            secret.delete(0, tk.END)
            dialog.destroy()
            checker = self.hibp_checker if lookup else None
            self._start_scoped_check(
                network,
                lambda target, engagement: assess_wifi_credential(
                    candidate, target, engagement, bssid, source, checker, profile
                ),
            )

        tk.Button(dialog, text="Record redacted evidence for selected AP",
                  command=record_proof).pack(pady=4)

        def close():
            secret.delete(0, tk.END)
            dialog.destroy()

        tk.Button(dialog, text="Close and clear display", command=close).pack(pady=10)
        dialog.protocol("WM_DELETE_WINDOW", close)

    def _new_local_engagement(self):
        from tkinter import simpledialog
        folder = filedialog.askdirectory(title="Select folder you are authorized to inspect")
        if not folder:
            return
        kind = "repository" if messagebox.askyesno(
            "Folder type", "Inspect this as a source repository?\nChoose No for local logs."
        ) else "logs"
        organization = simpledialog.askstring("Engagement", "Organization:", parent=self.root)
        operator = simpledialog.askstring("Engagement", "Authorized operator:", parent=self.root)
        if not organization or not operator:
            return
        try:
            canonical = EngagementStore._canonical_folder(folder)
            if not messagebox.askyesno(
                "Confirm scope", f"Confirm authorization to read {kind} files in\n{canonical}\n"
                "Only bounded, offline checks will run."
            ):
                return
            expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            engagement = self.engagements.create_local(
                organization, operator, canonical, kind, expiry
            )
            self._log(f"Local engagement created: {engagement.id}\nFolder: {canonical}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Engagement", str(exc))

    def _add_folder(self):
        if not self.engagements.engagement:
            self._log("Create or load an engagement first.")
            return
        folder = filedialog.askdirectory(title="Select authorized local folder")
        if not folder:
            return
        kind = "repository" if messagebox.askyesno(
            "Folder type", "Add this folder as source code?\nChoose No for local logs."
        ) else "logs"
        try:
            canonical = EngagementStore._canonical_folder(folder)
            if not messagebox.askyesno(
                "Confirm scope", f"Confirm authorization to add {kind} folder:\n{canonical}"
            ):
                return
            self.engagements.add_folder(canonical, kind)
            self._log(f"Authorized {kind} folder: {canonical}")
        except (OSError, ValueError, PermissionError) as exc:
            messagebox.showerror("Scope", str(exc))

    def _new_domain_engagement(self):
        from tkinter import simpledialog
        domain = simpledialog.askstring("Owned domain", "Exact public domain (no URL or wildcard):", parent=self.root)
        if not domain:
            return
        organization = simpledialog.askstring("Engagement", "Organization:", parent=self.root)
        operator = simpledialog.askstring("Engagement", "Authorized operator:", parent=self.root)
        if not organization or not operator:
            return
        try:
            canonical = normalize_domain(domain)
            if not messagebox.askyesno(
                "Confirm scope", f"Confirm written authorization to check DNS and TLS for {canonical}."
            ):
                return
            expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            engagement = self.engagements.create_domain(
                organization, operator, canonical, expiry
            )
            self._log(f"Domain engagement created: {engagement.id}\nTarget: {canonical}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Engagement", str(exc))

    def _add_domain(self):
        from tkinter import simpledialog
        if not self.engagements.engagement:
            self._log("Create or load an engagement first.")
            return
        domain = simpledialog.askstring("Owned domain", "Exact public domain to authorize:", parent=self.root)
        if not domain:
            return
        try:
            canonical = normalize_domain(domain)
            if not messagebox.askyesno("Confirm scope", f"Confirm authorization for {canonical}."):
                return
            self.engagements.add_domain(canonical)
            self._log(f"Authorized domain: {canonical}")
        except (OSError, ValueError, PermissionError) as exc:
            messagebox.showerror("Scope", str(exc))

    def _exclude_domain(self):
        from tkinter import simpledialog
        if not self.engagements.engagement:
            self._log("Create or load an engagement first.")
            return
        domain = simpledialog.askstring("Exclude domain", "Exact domain to exclude:", parent=self.root)
        if not domain:
            return
        try:
            canonical = normalize_domain(domain)
            if not messagebox.askyesno("Confirm exclusion", f"Exclude {canonical} from future checks?"):
                return
            self.engagements.exclude_domain(canonical)
            self._log(f"Excluded domain: {canonical}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Scope", str(exc))

    def _start_scoped_check(self, target, check):
        if self._assessment_running or not self.engagements.engagement:
            self._log("Load an engagement and finish the current assessment first.")
            return
        engagement = self.engagements.engagement
        self._assessment_running = True
        self._status("Running bounded assessment...")

        def worker():
            try:
                results = check(target, engagement)
                self._log_queue.put(("assessment_done", (engagement.id, results, "")))
            except (OSError, ValueError, PermissionError) as exc:
                self._log_queue.put(("assessment_done", (engagement.id, [], str(exc))))
        threading.Thread(target=worker, daemon=True).start()

    def _inspect_repository(self):
        folder = filedialog.askdirectory(title="Choose an authorized repository folder")
        if folder:
            self._start_scoped_check(folder, assess_repository)

    def _triage_logs(self):
        folder = filedialog.askdirectory(title="Choose an authorized local log folder")
        if folder:
            self._start_scoped_check(folder, assess_logs)

    def _inspect_domain(self):
        from tkinter import simpledialog
        engagement = self.engagements.engagement
        if not engagement:
            self._log("Create or load an engagement first.")
            return
        domain = simpledialog.askstring(
            "Owned domain", f"Choose an authorized domain:\n{', '.join(engagement.domains)}",
            parent=self.root
        )
        if not domain:
            return
        try:
            canonical = normalize_domain(domain)
            if not engagement.permits_domain(canonical):
                raise PermissionError("Domain is not authorized or engagement expired")
            if not messagebox.askyesno(
                "Network connection", f"Resolve DNS and connect to {canonical}:443? "
                "No HTTP request or redirect will be followed."
            ):
                return
            self._start_scoped_check(canonical, assess_domain)
        except (ValueError, PermissionError) as exc:
            messagebox.showerror("Scope", str(exc))

    def _assess_selected(self):
        if not self._need_sel():
            return
        try:
            self.engagements.observe(self.selected_network)
            results = assess_wireless(self.selected_network, self.engagements.engagement)
            for result in results:
                self.engagements.record(result)
            lines = [f"READ-ONLY ASSESSMENT: {self.selected_network['ssid']}",
                     f"Engagement: {self.engagements.engagement.id}"]
            for result in results:
                lines.append(f"[{result.outcome.upper()}] {result.check_id} on {result.bssid}")
                lines.append(f"  Evidence: {result.evidence}")
                if result.recommendation:
                    lines.append(f"  Fix/check: {result.recommendation}")
            lines.extend([
                "Not assessed: WPS, PMF, router access, device access, or unknown Wi-Fi passwords.",
                "For credential evidence, audit a locally saved or owner-entered key; "
                "a scan alone cannot reveal a WPA2/WPA3 password.",
                "For the full history and coverage gaps, choose Assessment Coverage or Export Report.",
            ])
            self._log("\n".join(lines))
            self._status(f"Read-only assessment complete: {self.selected_network['ssid']}")
            fixes = list(dict.fromkeys(result.recommendation for result in results
                                      if result.outcome == "confirmed" and result.recommendation))
            findings = sum(result.outcome == "confirmed" for result in results)
            inconclusive = sum(result.outcome in {"error", "inconclusive"} for result in results)
            summary = (
                f"{self.selected_network['ssid']} | "
                f"{len(results)} advertised-security checks | {findings} observed findings | "
                f"{inconclusive} inconclusive.\n"
            )
            summary += ("Fix first: " + "; ".join(fixes[:2]) + ".\n") if fixes else (
                "No weakness found in these limited scan fields; other checks remain untested.\n"
            )
            self._set_dashboard(summary + "Choose a proof check for credential evidence, "
                                "or view the full findings and coverage.")
            return True
        except (OSError, ValueError, PermissionError) as exc:
            messagebox.showerror("Assessment", str(exc))
            return False

    def _add_target(self):
        from tkinter import simpledialog
        if not self.engagements.engagement or not self.selected_network:
            messagebox.showinfo("Scope", "Load an engagement, then select a scanned network.")
            return
        bssids = [b.get("bssid", "") for b in self.selected_network.get("bssids", [])]
        bssid = simpledialog.askstring(
            "Add owned AP", f"Observed BSSID to authorize:\n{', '.join(bssids)}", parent=self.root
        )
        if not bssid:
            return
        if normalize_mac(bssid) not in {normalize_mac(b) for b in bssids}:
            messagebox.showerror("Scope", "BSSID must be present in the selected scan.")
            return
        if not messagebox.askyesno(
            "Confirm scope change",
            f"Confirm written authorization to add {self.selected_network['ssid']} ({bssid}) "
            "to this organization's engagement."
        ):
            return
        try:
            self.engagements.add_target(self.selected_network["ssid"], bssid)
            self._log(f"Added authorized AP: {self.selected_network['ssid']} / {bssid}")
        except (OSError, ValueError, PermissionError) as exc:
            messagebox.showerror("Scope", str(exc))

    def _exclude_bssid(self):
        from tkinter import simpledialog
        if not self.engagements.engagement:
            self._log("Load an engagement first.")
            return
        bssid = simpledialog.askstring("Exclude BSSID", "BSSID to exclude from this engagement:", parent=self.root)
        if not bssid:
            return
        if not messagebox.askyesno("Confirm exclusion", f"Exclude {bssid} from future assessments?"):
            return
        try:
            self.engagements.exclude_bssid(bssid)
            self._log(f"Excluded BSSID: {bssid}. Historical observations remain in the local audit.")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Scope", str(exc))

    def _show_plan(self):
        if not self.engagements.engagement:
            self._log("Load an engagement first.")
            return
        self._log(f"READ-ONLY ASSESSMENT PLAN (revision {self.engagements.plan_revision})")
        for item in self.engagements.plan.values():
            self._log(f"{item['ssid']} / {item['bssid']}: {item['check_id']} - {item['status']}")
        self._log("Run checks by selecting and assessing an authorized AP; "
                  "blocked checks may be retried after a new scan.")

    def _track_remediation(self):
        from tkinter import simpledialog
        findings = [a for a in self.engagements.current_assessments()
                    if a.outcome == "confirmed" and a.status == "open"
                    and a.review_decision == "verified"]
        if not findings:
            self._log("No open confirmed findings. Assess the authorized network first.")
            return
        options = "\n".join(f"{a.id}: {a.check_id} ({a.target})" for a in findings)
        finding_id = simpledialog.askstring("Track remediation", f"Enter finding ID:\n{options}", parent=self.root)
        if not finding_id:
            return
        owner = simpledialog.askstring("Track remediation", "Owner / team:", parent=self.root)
        if not owner:
            return
        try:
            self.engagements.mark_for_retest(finding_id, owner)
            self._log("Marked awaiting retest. After changing the router, scan and assess again to verify.")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Tracking", str(exc))

    def _review_finding(self):
        from tkinter import simpledialog
        findings = [a for a in self.engagements.current_assessments()
                    if a.outcome == "confirmed" and not a.review_decision]
        if not findings:
            self._log("No unreviewed observed findings.")
            return
        options = "\n".join(f"{a.id}: {a.check_id} ({a.target})" for a in findings)
        finding_id = simpledialog.askstring("Review finding", f"Finding ID:\n{options}", parent=self.root)
        if not finding_id:
            return
        reviewer = simpledialog.askstring("Review finding", "Independent reviewer:", parent=self.root)
        evidence = simpledialog.askstring(
            "Review finding", "Evidence supporting decision (never paste a password):",
            parent=self.root
        )
        if not reviewer or not evidence:
            return
        decision = "verified" if messagebox.askyesno(
            "Review finding", "Did independent verification confirm this finding?\n"
            "Choose No to record it as rejected."
        ) else "rejected"
        try:
            self.engagements.review(finding_id, reviewer, decision, evidence)
            self._log(f"Finding review recorded: {decision}.")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Review", str(exc))

    def _show_coverage(self):
        if not self.engagements.engagement:
            self._log("Create or load an engagement first.")
            return
        self._log(self.engagements.report())

    def _decepticon_handoff(self):
        if not self.engagements.engagement:
            self._log("Create or load an engagement first.")
            return
        path = filedialog.asksaveasfilename(
            title="Export context only (not an approved Decepticon scope)",
            defaultextension=".json", filetypes=[("JSON", "*.json")]
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self.engagements.handoff(), handle, indent=2)
            self._log(f"Context saved: {path}\nDo NOT use as RoE. "
                      "Create and approve the target scope separately in Decepticon.")
        except OSError as exc:
            messagebox.showerror("Handoff", str(exc))

    def _run_bg(self, title, func):
        self._clear(); self._status(f"Running {title}...")
        self._log(f"{title}\n{'='*60}\n")
        def w():
            try:
                r = func()
                self._log(r); self._status(f"{title} complete")
            except Exception as e:
                self._log(f"Error: {str(e)}"); self._status("Failed")
        threading.Thread(target=w, daemon=True).start()

    def _dialog_entry(self, title, fields, callback, bg="#34495e"):
        dlg = tk.Toplevel(self.root); dlg.title(title); dlg.configure(bg=bg)
        dlg.transient(self.root); dlg.grab_set()
        dlg.geometry("450x" + str(100 + len(fields)*50))
        entries = {}
        for label, show in fields:
            tk.Label(dlg, text=label, font=("Arial", 11), bg=bg, fg="#bdc3c7").pack(pady=(10, 0))
            e = tk.Entry(dlg, font=("Arial", 12), show=show or "", width=35)
            e.pack(pady=5); entries[label] = e
        def submit():
            vals = {k: v.get() for k, v in entries.items()}; dlg.destroy(); callback(vals)
        tk.Button(dlg, text="Submit", command=submit, font=("Arial", 12),
                  bg="#27ae60", fg="white").pack(pady=15)

    def _welcome(self):
        self._clear(); self._log("""
NETWORK SECURITY AUDITOR

START HERE:
  1. Scan & choose your organization's network.
  2. Confirm written scope once. Advertised Wi-Fi security is assessed.
  3. Pick an applicable password-proof check from the suggested next steps.
  4. Review findings and export the evidence and remediation report.

Advanced tools contain scope editing, peer review, local files and domain checks.
Older attack routines still exist in source but are disabled in this UI because
some change Wi-Fi state or misstate results. No network is joined automatically.
Scanning alone cannot reveal an unknown WPA2/WPA3 key.
""")

    # =====================================================================
    # STEP 1: DISCOVER
    # =====================================================================

    def _scan_wifi(self):
        if self._scan_running or self._assessment_running:
            self._log("Finish the current task before starting another scan.")
            return
        self._scan_running = True
        self.scanned_networks = []
        self.selected_network = None
        self._update_indicator()
        self._clear(); self._status("Scanning WiFi networks...")
        self._set_dashboard("Scanning nearby networks. No network will be assessed without your selection.")
        self._log("SCANNING WIFI NETWORKS...\n")
        def w():
            try:
                ready, reason = wifi_scan_readiness()
                if not ready:
                    self._log_queue.put(("scan_done", ([], reason)))
                    return
                r = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                 capture_output=True, text=True, timeout=20)
                if r.returncode != 0:
                    self._log_queue.put(("scan_done", (
                        [], "Scan failed. Check the Wi-Fi adapter, WLAN service, and permissions."
                    )))
                    return
                self._log_queue.put(("scan_done", (self.wifi_scanner.parse_networks(r.stdout), "")))
            except (OSError, ValueError, subprocess.SubprocessError):
                self._log_queue.put(("scan_done", ([], "Wi-Fi scan could not complete.")))
        threading.Thread(target=w, daemon=True).start()

    def _select_network(self, start_audit=True):
        if not self.scanned_networks:
            self._clear(); self._log("No networks scanned yet. Click 'Scan WiFi Networks' first.")
            self._status("Scan first"); return

        selectable = [
            net for net in self.scanned_networks
            if net.get("ssid") and any(normalize_mac(b.get("bssid", ""))
                                       for b in net.get("bssids", []))
        ]
        if not selectable:
            self._log("No network has both an SSID and BSSID; assessment cannot establish scope.")
            return
        self._clear()
        self._log("SELECT NETWORK TO ANALYZE\n" + "="*60 + "\n")
        self._log(self.wifi_scanner.format_scan_report(self.scanned_networks))

        dlg = tk.Toplevel(self.root); dlg.title("Select Network"); dlg.geometry("550x300")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()

        tk.Label(dlg, text="Select Network to Analyze", font=("Arial", 14, "bold"),
                 bg="#34495e", fg="#ecf0f1").pack(pady=15)

        choices = []
        for i, net in enumerate(selectable):
            ssid = net.get('ssid', 'Unknown'); auth = net.get('authentication', 'Unknown')
            bssids = net.get('bssids', [])
            signal = bssids[0].get('signal', 'N/A') if bssids else 'N/A'
            rating, icon = self.wifi_scanner.get_security_rating(net)
            choices.append(f"{i+1}. {ssid}  |  {auth}  |  Signal: {signal}  |  {icon} {rating}")

        sv = tk.StringVar(value=choices[0] if choices else "")
        ttk.Combobox(dlg, textvariable=sv, values=choices, state="readonly",
                     width=55, font=("Consolas", 10)).pack(pady=15)

        def select():
            idx = choices.index(sv.get())
            self.selected_network = selectable[idx]
            ssid = self.selected_network.get('ssid', 'Unknown')
            dlg.destroy()
            self._clear()
            self._log(f"SELECTED NETWORK: {ssid}\n{'='*60}")
            self._log(self.wifi_scanner.format_single_network(self.selected_network))
            self._log(f"\nAll analysis now focused on: {ssid}")
            self._log("NEXT: Confirm written authorization for this AP to assess it.")
            self._set_dashboard(
                f"Selected: {ssid} | {self.selected_network.get('authentication', 'Unknown')} | "
                f"{self.selected_network.get('encryption', 'Unknown')}.\n"
                "Confirm scope to assess advertised settings; no password has been tested."
            )
            self._update_indicator(); self._status(f"Selected: {ssid}")
            if start_audit:
                self.root.after(0, self._guided_audit)

        tk.Button(dlg, text="Select This Network", command=select,
                  font=("Arial", 12, "bold"), bg="#27ae60", fg="white",
                  padx=25, pady=8).pack(pady=10)

    # =====================================================================
    # STEP 2: ANALYZE
    # =====================================================================

    def _auto_validate(self):
        if not self._need_sel(): return
        self._clear(); self._status("Auto-cracking...")
        ssid = self.selected_network.get('ssid')
        self._log(f"AUTO-CRACK: {ssid}\n{'='*60}\n")
        self._log(f"Wordlist: {self.wordlist_manager.count()} passwords loaded\n")
        self._start_progress(4, "Auto-cracking password...")
        def w():
            try:
                if not self.task_control.is_cancelled():
                    self._update_progress(25, "Checking saved profiles...")
                    self.active_validator.validate_credentials(self.selected_network, self._log)
                if self.task_control.is_cancelled():
                    self._log("\n[ CANCELLED by user ]")
                else:
                    self.session_logger.log('AUTO_VALIDATE', 'Full auto-crack attempt', ssid, True,
                                            {'wordlist_size': self.wordlist_manager.count()})
            except Exception as e:
                self._log(f"Error: {str(e)}")
            finally:
                self._stop_progress()
                self._status("Auto-crack complete")
        threading.Thread(target=w, daemon=True).start()

    def _manage_wordlists(self):
        self._clear(); self._status("Wordlist Manager...")
        self._log(f"WORDLIST MANAGER\n{'='*60}\n")
        stats = self.wordlist_manager.get_stats()
        self._log(f"DB: {stats['total']:,} passwords | {len(stats['sources'])} sources\n")

        dlg = tk.Toplevel(self.root); dlg.title("Wordlist Manager"); dlg.geometry("550x400")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Password Wordlist Manager", font=("Arial", 14, "bold"),
                 bg="#34495e", fg="#ecf0f1").pack(pady=15)

        tk.Label(dlg, text=f"Database: {stats['total']:,} unique passwords | {len(stats['sources'])} sources",
                 font=("Arial", 10, "bold"), bg="#34495e", fg="#2ecc71").pack(pady=5)

        sources = [
            ("SecLists Top 10K", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt", "SecLists-10K"),
            ("NCSC Top 100K", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt", "NCSC-100K"),
            ("DarkWeb 2017 10K", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/darkweb2017_top-10000.txt", "DarkWeb-10K"),
        ]

        def download(name, url, src):
            self._log(f"\nDownloading {name}...")
            def w():
                try:
                    c = self.wordlist_manager.download_wordlist(url, src, self._log)
                    self._log(f"   DB now has {c:,} passwords"); self._status(f"Imported {name}")
                except Exception as e:
                    self._log(f"   Failed: {str(e)[:100]}"); self._status("Failed")
            threading.Thread(target=w, daemon=True).start()

        def update(name, url, src):
            self._log(f"\nUpdating {name}...")
            def w():
                try:
                    c = self.wordlist_manager.update_source(src, self._log)
                    self._log(f"   Updated: {c:,} passwords"); self._status(f"Updated {name}")
                except Exception as e:
                    self._log(f"   Failed: {str(e)[:100]}"); self._status("Failed")
            threading.Thread(target=w, daemon=True).start()

        for name, url, src_name in sources:
            bf = tk.Frame(dlg, bg="#34495e"); bf.pack(fill=tk.X, padx=20, pady=2)
            already = any(s[0] == src_name for s in stats['sources'])
            tk.Label(bf, text=name, font=("Arial", 10), bg="#34495e", fg="#ecf0f1",
                    width=20, anchor=tk.W).pack(side=tk.LEFT)
            if already:
                tk.Button(bf, text="Update", command=lambda n=name, u=url, s=src_name: update(n, u, s),
                         font=("Arial", 9), bg="#f39c12", fg="white", padx=8).pack(side=tk.RIGHT)
            else:
                tk.Button(bf, text="Import", command=lambda n=name, u=url, s=src_name: download(n, u, s),
                         font=("Arial", 9), bg="#3498db", fg="white", padx=8).pack(side=tk.RIGHT)

        def load_local():
            fp = filedialog.askopenfilename(title="Select Wordlist", filetypes=[("Text", "*.txt"), ("All", "*.*")])
            if fp:
                c = self.wordlist_manager.load_local_file(fp)
                self._log(f"\nLoaded {c} passwords from: {fp}")
            dlg.destroy()

        tk.Button(dlg, text="Load Local Wordlist File", command=load_local,
                  font=("Arial", 10), bg="#8e44ad", fg="white", padx=15, pady=5).pack(pady=10)
        tk.Button(dlg, text="Close", command=dlg.destroy,
                  font=("Arial", 10), bg="#7f8c8d", fg="white", padx=15, pady=3).pack(pady=10)

    def _check_saved(self):
        if not self._need_sel(): return
        self._run_bg(f"SAVED PASSWORD CHECK: {self.selected_network.get('ssid')}",
                     lambda: self.credential_audit.audit_credentials(self.selected_network))

    def _check_wps(self):
        if not self._need_sel(): return
        self._run_bg(f"WPS CHECK: {self.selected_network.get('ssid')}",
                     lambda: self.wps_checker.scan_single_network(self.selected_network))

    def _crack_time(self):
        if not self._need_sel(): return
        self._clear(); self._status("Crack Time Estimator...")
        self._log(f"CRACK TIME ESTIMATOR\n{'='*60}\nTarget: {self.selected_network.get('ssid')}\n")

        def cb(vals):
            pw = vals.get("Enter password:", ""); method = vals.get("Attack method:", "GPU (RTX 4090)")
            self._log(f"Password: {'*' * len(pw)}\n")
            def w():
                r = self.strength_estimator.estimate_compromise_time(pw, method)
                self._log(r); self._status("Crack time estimated")
            threading.Thread(target=w, daemon=True).start()

        dlg = tk.Toplevel(self.root); dlg.title("Crack Time"); dlg.geometry("450x250")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Enter password:", font=("Arial", 11), bg="#34495e", fg="#ecf0f1").pack(pady=15)
        pw = tk.Entry(dlg, font=("Arial", 12), show="*", width=35); pw.pack(pady=8)
        tk.Label(dlg, text="Method:", font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        mv = tk.StringVar(value="GPU (RTX 4090)")
        ttk.Combobox(dlg, textvariable=mv, values=["CPU (slow)", "GPU (RTX 4090)", "Cloud cluster", "Supercomputer"],
                     state="readonly", width=25).pack(pady=5)
        def submit():
            dlg.destroy(); cb({"Enter password:": pw.get(), "Attack method:": mv.get()})
        tk.Button(dlg, text="Estimate", command=submit, font=("Arial", 12), bg="#27ae60", fg="white").pack(pady=15)

    def _dict_attack(self):
        if not self._need_sel(): return
        self._clear(); self._status("Dictionary Attack...")
        self._log(f"DICTIONARY ATTACK\n{'='*60}\nTarget: {self.selected_network.get('ssid')}\n")
        dlg = tk.Toplevel(self.root); dlg.title("Dictionary Attack"); dlg.geometry("450x250")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Enter password to test:", font=("Arial", 11), bg="#34495e", fg="#ecf0f1").pack(pady=15)
        pw = tk.Entry(dlg, font=("Arial", 12), show="*", width=35); pw.pack(pady=8)
        tk.Label(dlg, text="Dictionary:", font=("Arial", 10), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        dv = tk.StringVar(value="Common passwords")
        ttk.Combobox(dlg, textvariable=dv, values=["Common passwords", "RockYou leak", "Extended dictionary", "Combined wordlists"],
                     state="readonly", width=25).pack(pady=5)
        def submit():
            dlg.destroy(); self._log(f"Testing: {'*' * len(pw.get())}\n")
            def w():
                r = self.credential_validator.run_validation(pw.get(), dv.get())
                self._log(r); self._status("Dictionary attack complete")
            threading.Thread(target=w, daemon=True).start()
        tk.Button(dlg, text="Run", command=submit, font=("Arial", 12), bg="#e67e22", fg="white").pack(pady=15)

    def _pwd_analysis(self):
        if not self._need_sel(): return
        self._clear(); self._status("Password Analysis...")
        self._log(f"DEEP PASSWORD ANALYSIS\n{'='*60}\nTarget: {self.selected_network.get('ssid')}\n")
        dlg = tk.Toplevel(self.root); dlg.title("Password Analysis"); dlg.geometry("400x180")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Enter password:", font=("Arial", 11), bg="#34495e", fg="#ecf0f1").pack(pady=20)
        pw = tk.Entry(dlg, font=("Arial", 12), show="*", width=30); pw.pack(pady=10)
        def submit():
            dlg.destroy(); self._log(f"Password: {'*' * len(pw.get())}\n")
            def w():
                r = self.credential_analyzer.analyze_credential(pw.get())
                self._log(r); self._status("Analysis complete")
            threading.Thread(target=w, daemon=True).start()
        tk.Button(dlg, text="Analyze", command=submit, font=("Arial", 12), bg="#27ae60", fg="white").pack(pady=20)

    def _router_check(self):
        if not self._need_sel(): return
        self._run_bg("ROUTER CONFIG", self.router_checker.check_configuration)

    def _device_scan(self):
        if not self._need_sel(): return
        self._run_bg("DEVICE SCAN", self.device_scanner.scan_devices)

    # =====================================================================
    # STEP 3: MY NETWORKS
    # =====================================================================

    def _manual_analysis(self):
        self._clear(); self._status("Manual Analyzer...")
        self._log("ANALYZE MY NETWORK\n" + "="*60 + "\n")
        dlg = tk.Toplevel(self.root); dlg.title("Analyze My Network"); dlg.geometry("500x380")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Analyze Any Network You Own", font=("Arial", 14, "bold"),
                 bg="#34495e", fg="#ecf0f1").pack(pady=15)
        fields = [("SSID:", ""), ("Password:", "*"), ("Encryption:", ""), ("Router Brand:", "")]
        entries = {}
        for label, show in fields:
            tk.Label(dlg, text=label, font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
            e = tk.Entry(dlg, font=("Arial", 12), show=show, width=35); e.pack(pady=5); entries[label] = e
        enc_var = tk.StringVar(value="WPA2-Personal")
        ttk.Combobox(dlg, textvariable=enc_var, width=30,
                     values=["WPA3-Personal", "WPA2-Personal", "WPA-Personal", "WEP", "Open"],
                     state="readonly").pack(pady=5)
        def submit():
            ssid = entries["SSID:"].get().strip(); pw = entries["Password:"].get()
            enc = enc_var.get(); brand = entries["Router Brand:"].get().strip()
            dlg.destroy()
            if not ssid: self._log("Enter a network name"); return
            self._log(f"Analyzing: {ssid}\n")
            def w():
                r = self.manual_analyzer.analyze_network(ssid, pw, enc, brand)
                self._log(r)
                score = self.manual_analyzer.last_score
                if score: self.analyzed_networks.append({'ssid': ssid, 'score': score, 'encryption': enc, 'brand': brand})
                self.session_logger.log_analysis('Manual Network Analysis', ssid, score.get('score', 0) if score else 0)
                self._status("Manual analysis complete")
            threading.Thread(target=w, daemon=True).start()
        tk.Button(dlg, text="Analyze Network Security", command=submit,
                  font=("Arial", 12, "bold"), bg="#e67e22", fg="white", padx=20, pady=8).pack(pady=15)

    def _exposure_check(self):
        self._clear(); self._status("Exposure check...")
        self._log("EXPOSURE DATABASE CHECK\n" + "="*60 + "\n")
        dlg = tk.Toplevel(self.root); dlg.title("Exposure Check"); dlg.geometry("500x250")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Check Credential Against Exposure Database",
                 font=("Arial", 14, "bold"), bg="#34495e", fg="#ecf0f1").pack(pady=15)
        tk.Label(dlg, text="Enter password:", font=("Arial", 11), bg="#34495e", fg="#bdc3c7").pack(pady=(10, 0))
        pw = tk.Entry(dlg, font=("Arial", 12), show="*", width=35); pw.pack(pady=5)
        tk.Label(dlg, text="Uses HaveIBeenPwned API (k-anonymity - credential NEVER sent)",
                 font=("Arial", 9), bg="#34495e", fg="#95a5a6").pack(pady=10)
        def submit():
            pwd = pw.get()
            dlg.destroy(); self._log(f"Checking: {'*' * len(pwd)}\nQuerying HIBP API...")
            def w():
                count, info = self.hibp_checker.check_password(pwd)
                self.session_logger.log_breach_check(pwd, count)
                if count == -1: self._log(f"API unavailable: {info}")
                elif count == 0: self._log(f"Not found in 800M+ exposed credentials")
                else: self._log(f"FOUND in exposure databases! {info}\nCHANGE THIS CREDENTIAL!")
                self._status("Exposure check complete")
            threading.Thread(target=w, daemon=True).start()
        tk.Button(dlg, text="Check Exposure Database", command=submit,
                  font=("Arial", 12, "bold"), bg="#e74c3c", fg="white", padx=20, pady=8).pack(pady=15)

    def _scorecard(self):
        self._clear(); self._status("Scorecard...")
        self._log("NETWORK SCORECARD\n" + "="*60 + "\n")
        def w():
            r = NetworkScorecard().generate_scorecard(self.analyzed_networks)
            self._log(r); self._status("Scorecard complete")
        threading.Thread(target=w, daemon=True).start()

    # =====================================================================
    # STEP 4: ATTACKS & DEMOS
    # =====================================================================

    def _security_posture(self):
        if not self._need_sel(): return
        self._run_bg("ATTACK SURFACE",
                     lambda: self.security_engine.assess_security_posture(self.selected_network, self.scanned_networks))

    def _standards(self):
        if not self._need_sel(): return
        self._run_bg("SECURITY STANDARDS",
                     lambda: self.standards_checker.check_standards(self.selected_network))

    def _demo_wps(self):
        if not self._need_sel(): return
        self._clear(); self._status("WPS Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(4, "WPS Attack Demo")
        def w():
            self._update_progress(25, "Scanning for WPS...")
            r = self.security_demo.demo_wps_config_test(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'WPS PIN Attack', ssid, success,
                                    {'method': 'netsh wps=yes'})
            self._log(r); self._stop_progress(); self._status("WPS Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_dict(self):
        if not self._need_sel(): return
        self._clear(); self._status("Dictionary Demo...")
        ssid = self.selected_network.get('ssid')
        max_attempts = self.config.get('demo_max_attempts', 300)
        self._start_progress(max_attempts, f"Dictionary Attack (max {max_attempts})")
        def w():
            r = self.security_demo.demo_credential_validation(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            pw = None
            if success:
                import re; m = re.search(r"YOUR PASSWORD: '([^']+)'", r)
                if m: pw = m.group(1)
            self.session_logger.log('SECURITY_DEMO', 'Dictionary Attack', ssid, success,
                                    {'wordlist_size': self.wordlist_manager.count(),
                                     'found_password': self._redact(pw) if pw else None})
            self._log(r); self._stop_progress(); self._status("Dictionary Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_extract(self):
        if not self._need_sel(): return
        self._clear(); self._status("Extraction Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "Extracting saved passwords...")
        def w():
            self._update_progress(33, "Listing profiles...")
            r = self.security_demo.demo_credential_audit(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'Password Extraction', ssid, success,
                                    {'method': 'netsh key=clear'})
            self._log(r); self._stop_progress(); self._status("Extraction Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_router(self):
        if not self._need_sel(): return
        self._clear(); self._status("Router Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(7, "Router Takeover Demo")
        def w():
            r = self.security_demo.demo_router_config_check(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            pw = None
            if success:
                import re; m = re.search(r'Credentials: ([^\s]+) / ([^\s]+)', r)
                if m: pw = self._redact(f"{m.group(1)}/{m.group(2)}")
            self.session_logger.log('SECURITY_DEMO', 'Router Takeover', ssid, success,
                                    {'found_credentials': pw})
            self._log(r); self._stop_progress(); self._status("Router Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_deauth(self):
        if not self._need_sel(): return
        self._clear(); self._status("Deauth Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(5, "Deauth & Handshake Capture Demo")
        def w():
            self._update_progress(20, "Checking PMF protection...")
            r = self.security_demo.demo_disconnect_handshake(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'Deauth & Handshake', ssid, success,
                                    {'method': 'PMF detection + forced disconnect'})
            self._log(r); self._stop_progress(); self._status("Deauth Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_pmkid(self):
        if not self._need_sel(): return
        self._clear(); self._status("PMKID Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "PMKID Attack Demo")
        def w():
            self._update_progress(33, "Checking PMKID vulnerability...")
            r = self.security_demo.demo_pmkid_assessment(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'PMKID Attack', ssid, success,
                                    {'method': 'netsh trace + PMKID detection'})
            self._log(r); self._stop_progress(); self._status("PMKID Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_evil_twin(self):
        if not self._need_sel(): return
        self._clear(); self._status("Evil Twin Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(4, "Evil Twin / Rogue AP Demo")
        def w():
            self._update_progress(25, "Fingerprinting target...")
            r = self.security_demo.demo_evil_twin(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'Evil Twin / Rogue AP', ssid, success,
                                    {'method': 'SSID scan + hosted network demo'})
            self._log(r); self._stop_progress(); self._status("Evil Twin Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_krack(self):
        if not self._need_sel(): return
        self._clear(); self._status("KRACK Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "KRACK Attack Demo")
        def w():
            self._update_progress(33, "Analyzing encryption...")
            r = self.security_demo.demo_krack_assessment(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'KRACK Attack', ssid, success,
                                    {'method': 'CVE check + patch detection'})
            self._log(r); self._stop_progress(); self._status("KRACK Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_fragattacks(self):
        if not self._need_sel(): return
        self._clear(); self._status("FragAttacks Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "FragAttacks Demo")
        def w():
            self._update_progress(33, "Checking WiFi driver...")
            r = self.security_demo.demo_fragattack_assessment(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'FragAttacks', ssid, success,
                                    {'method': 'Driver version + update check'})
            self._log(r); self._stop_progress(); self._status("FragAttacks Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_pmf(self):
        if not self._need_sel(): return
        self._clear(); self._status("PMF Detection...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "PMF (802.11w) Detection")
        def w():
            self._update_progress(33, "Scanning for PMF...")
            r = self.security_demo.demo_pmf_detection(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'PMF Detection', ssid, success,
                                    {'method': 'netsh BSSID + interface scan'})
            self._log(r); self._stop_progress(); self._status("PMF Detection complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_dragonblood(self):
        if not self._need_sel(): return
        self._clear(); self._status("Dragonblood Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "WPA3 Dragonblood Demo")
        def w():
            self._update_progress(33, "Checking WPA3 config...")
            r = self.security_demo.demo_dragonblood(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'WPA3 Dragonblood', ssid, success,
                                    {'method': 'WPA3 transition mode + SAE check'})
            self._log(r); self._stop_progress(); self._status("Dragonblood Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_beacon_flood(self):
        if not self._need_sel(): return
        self._clear(); self._status("Beacon Flood Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "Beacon Flood / SSID Confusion Demo")
        def w():
            self._update_progress(33, "Counting beacons...")
            r = self.security_demo.demo_beacon_density_check(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'Beacon Flood', ssid, success,
                                    {'method': 'Beacon count + SSID similarity'})
            self._log(r); self._stop_progress(); self._status("Beacon Flood Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_hidden_ssid(self):
        if not self._need_sel(): return
        self._clear(); self._status("Hidden SSID Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(3, "Hidden SSID Exposure Demo")
        def w():
            self._update_progress(33, "Scanning for hidden networks...")
            r = self.security_demo.demo_hidden_ssid(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'Hidden SSID', ssid, success,
                                    {'method': 'BSSID scan + probe request analysis'})
            self._log(r); self._stop_progress(); self._status("Hidden SSID Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_dns_security(self):
        if not self._need_sel(): return
        self._clear(); self._status("DNS Security Demo...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(4, "DNS Security Analysis Demo")
        def w():
            self._update_progress(25, "Identifying DNS servers...")
            r = self.security_demo.demo_dns_security(self.selected_network, self._log)
            self._update_progress(100, "Complete")
            success = 'EXPOSURE CONFIRMED' in r or 'VULNERABILITY CONFIRMED' in r
            self.session_logger.log('SECURITY_DEMO', 'DNS Security', ssid, success,
                                    {'method': 'nslookup + DNS leak test'})
            self._log(r); self._stop_progress(); self._status("DNS Security Demo complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_all(self):
        if not self._need_sel(): return
        self._clear(); self._status("Running ALL Demos...")
        ssid = self.selected_network.get('ssid')
        self._start_progress(14, "Running all 14 attack demos")
        def w():
            r = self.security_demo.demo_all_assessments(self.selected_network, self.scanned_networks, self._log)
            self._log(r)
            self._update_progress(100, "All demos complete")
            findings = [e for e in self.session_logger.get_events() if e['event_type'] == 'SECURITY_DEMO']
            successful = [f for f in findings if f['success']]
            self._log(f"\nSESSION SUMMARY:")
            self._log(f"  Total attacks: {len(findings)}")
            self._log(f"  Successful: {len(successful)}")
            for f in successful:
                pw = f.get('values_used', {}).get('found_password', 'N/A')
                self._log(f"  - {f['action']}: {self._redact(pw) if pw else 'N/A'}")
            self._log(f"\nReport: logs/session_log.json  |  Detail: logs/session_detail.txt")
            self._stop_progress(); self._status("All Demos complete")
        threading.Thread(target=w, daemon=True).start()

    def _demo_mode(self):
        self._log("Automatic targeting and active demos are disabled. "
                  "Select an owned network and create an engagement instead.")

    def _show_risk_score(self):
        """Calculate and display risk score dashboard"""
        if not self.selected_network: return
        attack_results = {}
        for e in self.session_logger.get_events():
            if e['event_type'] == 'SECURITY_DEMO':
                attack_results[e['action']] = e['success']
        result = calculate_risk_score(self.selected_network, None, attack_results)
        self._log(f"\n{'='*50}")
        self._log(f"RISK SCORE DASHBOARD: {result['ssid']}")
        self._log(f"{'='*50}")
        self._log(f"  Score: {result['score']}/100  [{result['grade']}]")
        self._log(f"  Status: {result['label']}")
        self._log(f"\n  Breakdown:")
        for penalty, reason in result['breakdown']:
            self._log(f"    {penalty}: {reason}")
        self.session_logger.log('RISK_SCORE', f"Risk Score: {result['score']}/100", result['ssid'],
                                True, {'score': result['score'], 'grade': result['grade']})

    def _show_settings(self):
        """Settings dialog"""
        self._clear(); self._status("Settings...")
        self._log("SETTINGS\n" + "="*60 + "\n")
        dlg = tk.Toplevel(self.root); dlg.title("Settings"); dlg.geometry("500x400")
        dlg.configure(bg="#34495e"); dlg.transient(self.root); dlg.grab_set()
        tk.Label(dlg, text="Settings", font=("Arial", 14, "bold"),
                 bg="#34495e", fg="#ecf0f1").pack(pady=15)

        vars_dict = {}
        def add_setting(label, key, default):
            f = tk.Frame(dlg, bg="#34495e"); f.pack(fill=tk.X, padx=20, pady=5)
            tk.Label(f, text=label, font=("Arial", 10), bg="#34495e", fg="#bdc3c7",
                    width=30, anchor=tk.W).pack(side=tk.LEFT)
            if isinstance(default, bool):
                v = tk.BooleanVar(value=self.config.get(key, default))
                tk.Checkbutton(f, variable=v, bg="#34495e", fg="white",
                              selectcolor="#34495e").pack(side=tk.RIGHT)
            else:
                v = tk.StringVar(value=str(self.config.get(key, default)))
                tk.Entry(f, textvariable=v, font=("Arial", 10), width=15).pack(side=tk.RIGHT)
            vars_dict[key] = v

        add_setting("Max dictionary attempts (demo)", "demo_max_attempts", 300)
        add_setting("Max deep scan attempts", "deep_scan_max_attempts", 5000)
        add_setting("Redact passwords in UI/logs", "password_redact", True)
        add_setting("Show TRY IT YOURSELF commands", "show_try_yourself", True)
        add_setting("Client name", "client_name", "")
        add_setting("Company name", "company_name", "Network Security Auditor")

        def save():
            for key, var in vars_dict.items():
                val = var.get()
                if isinstance(val, bool):
                    self.config.set(key, val)
                elif val.isdigit():
                    self.config.set(key, int(val))
                else:
                    self.config.set(key, val)
            self._log("\nSettings saved to config.json")
            self._status("Settings saved")
            dlg.destroy()

        tk.Button(dlg, text="Save", command=save, font=("Arial", 12),
                  bg="#27ae60", fg="white", padx=20, pady=5).pack(pady=15)
        tk.Button(dlg, text="Cancel", command=dlg.destroy, font=("Arial", 10),
                  bg="#7f8c8d", fg="white").pack()

    # =====================================================================
    # STEP 5: REPORT
    # =====================================================================

    def _full_audit(self):
        if not self._need_sel(): return
        self._assess_selected()
        self._log("Read-only scan assessment complete. Legacy active modules are excluded.")

    def _remediation_report(self):
        if not self._need_sel(): return
        self._run_bg("REMEDIATION REPORT",
                     lambda: self.remediation_reporter.generate_report(self.selected_network, self.scanned_networks))

    def _show_remediation(self):
        self._run_bg("REMEDIATION GUIDE", self.remediation_engine.get_remediation_guide)

    def _final_report(self):
        self._clear()
        self._log(self.engagements.report())
        self._status("Engagement report generated")

    def _export_report(self):
        if not self.engagements.engagement:
            self._log("Create or load an engagement before exporting.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".html",
                                          filetypes=[("HTML Report (Print to PDF)", "*.html"),
                                                    ("JSON Data", "*.json"), ("Text Report", "*.txt")])
        if fp:
            try:
                with open(fp, 'w', encoding='utf-8') as f:
                    if fp.lower().endswith('.json'):
                        from dataclasses import asdict
                        json.dump({"engagement": asdict(self.engagements.engagement),
                                   "assessments": [asdict(a) for a in self.engagements.assessments],
                                   "assets": self.engagements.assets,
                                   "plan": self.engagements.plan,
                                   "plan_revision": self.engagements.plan_revision,
                                   "coverage": self.engagements.coverage(),
                                   "local_coverage": self.engagements.local_coverage(),
                                   "domain_coverage": self.engagements.domain_coverage()}, f, indent=2)
                    elif fp.lower().endswith('.html'):
                        f.write("<!doctype html><meta charset='utf-8'><title>Wireless Audit</title>"
                                "<pre>" + escape(self.engagements.report()) + "</pre>")
                    else:
                        f.write(self.engagements.report())
            except OSError as exc:
                messagebox.showerror("Export failed", str(exc))
                return
            self._log(f"Report saved: {fp}"); self._status("Report exported")
        else:
            self._status("Export cancelled")
