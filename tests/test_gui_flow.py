import queue
import tkinter as tk
import time
import unittest
from threading import Event, get_ident
from unittest.mock import Mock
from unittest.mock import patch

from gui import NetworkSecurityAuditor
from scanner import WiFiSecurityScanner


class GuidedGuiTests(unittest.TestCase):
    def test_dashboard_keeps_log_history_when_pop_up_is_closed(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk desktop is unavailable on this host")
        self.addCleanup(root.destroy)
        root.withdraw()
        app = object.__new__(NetworkSecurityAuditor)
        app.root = root
        app._log_queue = queue.Queue()
        app._log_history = []
        app._log_window = None
        app.results_text = None
        app._scan_running = False
        app._assessment_running = False
        app.window_width = 1100
        app._build_gui()
        app._process_log_queue()

        self.assertIsNone(app.results_text)
        app._log("A scoped check completed")
        app._process_log_queue()
        app._show_log_window()
        self.assertIn("A scoped check completed", app.results_text.get("1.0", tk.END))

        app._log_window.destroy()
        app._log("Later evidence is still available")
        app._process_log_queue()
        app._show_log_window()
        content = app.results_text.get("1.0", tk.END)
        self.assertIn("A scoped check completed", content)
        self.assertIn("Later evidence is still available", content)

    def test_completed_scan_guides_user_to_network_selection(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk desktop is unavailable on this host")
        self.addCleanup(root.destroy)
        root.withdraw()
        app = object.__new__(NetworkSecurityAuditor)
        app.root = root
        app._log_queue = queue.Queue()
        app._log_history = []
        app._log_window = None
        app.results_text = None
        app._scan_running = True
        app._assessment_running = False
        app.window_width = 1100
        app.selected_network = None
        app.session_logger = Mock()
        app.wifi_scanner = WiFiSecurityScanner()
        app._build_gui()
        app._process_log_queue()
        app._select_network = Mock()
        network = {"ssid": "Owned lab", "authentication": "WPA2-Personal",
                   "encryption": "CCMP", "bssids": [{"bssid": "00:11:22:33:44:55"}]}
        app._log_queue.put(("scan_done", ([network], "")))
        app._process_log_queue()
        root.update()
        self.assertFalse(app._scan_running)
        self.assertEqual(app.scanned_networks, [network])
        app._select_network.assert_called_once_with()
        self.assertIn("1 nearby network", app._summary_var.get())
        app.session_logger.log_scan.assert_called_once_with(1, [])

    def test_proof_capability_probes_run_off_the_tk_thread(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk desktop is unavailable on this host")
        self.addCleanup(root.destroy)
        root.withdraw()
        app = object.__new__(NetworkSecurityAuditor)
        app.root = root
        app._log_queue = queue.Queue()
        app._log_history = []
        app._log_window = None
        app.results_text = None
        app._scan_running = False
        app._assessment_running = False
        app._proof_probe_running = False
        app.window_width = 1100
        app._build_gui()
        app.engagements = Mock()
        app.engagements.engagement.id = "engagement-1"
        app.engagements.engagement.permits.return_value = True
        app.engagements.engagement.authorized_bssids.return_value = {"00:11:22:33:44:55"}
        app.engagements.current_assessments.return_value = []
        app.selected_network = {
            "ssid": "Owned lab", "authentication": "WPA2-Personal",
            "bssids": [{"bssid": "00:11:22:33:44:55"}],
        }
        app._process_log_queue()

        main_thread = get_ident()
        probe_threads = []
        started = Event()
        release = Event()
        self.addCleanup(release.set)

        def profile_probe():
            probe_threads.append(get_ident())
            started.set()
            release.wait(2)
            return ["Owned lab"]

        def capture_probe():
            probe_threads.append(get_ident())
            return ["monitor0"]

        with patch("gui.list_saved_profiles", side_effect=profile_probe), \
                patch("gui.capture_interfaces", side_effect=capture_probe):
            app._show_proof_options()
            self.assertTrue(started.wait(1))
            responsive = Event()
            root.after(0, responsive.set)
            root.update()
            self.assertTrue(responsive.is_set())
            self.assertTrue(app._proof_probe_running)
            release.set()

            deadline = time.monotonic() + 2
            while app._proof_probe_running and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)

        self.assertFalse(app._proof_probe_running)
        self.assertTrue(probe_threads)
        self.assertTrue(all(thread_id != main_thread for thread_id in probe_threads))
        self.assertTrue(any(
            isinstance(child, tk.Toplevel)
            and child.title() == "Choose the next useful check"
            for child in root.winfo_children()
        ))


if __name__ == "__main__":
    unittest.main()
