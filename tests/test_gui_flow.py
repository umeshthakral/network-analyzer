import queue
import tkinter as tk
import unittest
from unittest.mock import Mock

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


if __name__ == "__main__":
    unittest.main()
