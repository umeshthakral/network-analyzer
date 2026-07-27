"""Entry point for Network Security Auditor."""

import tkinter as tk
from gui import NetworkSecurityAuditor


def main():
    root = tk.Tk()
    app = NetworkSecurityAuditor(root)
    root.mainloop()


if __name__ == "__main__":
    main()
