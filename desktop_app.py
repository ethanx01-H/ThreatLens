"""Native desktop interface for ThreatLens incident triage."""

import contextlib
import io
import ipaddress
import json
import os
import signal
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import config
from rep_tool import investigate_domain, investigate_ip, is_domain, is_ip
from report_gen import (generate_bulk_docx_report, generate_bulk_txt_report,
                        generate_report, generate_txt_report)
from updater import download_release_installer, get_latest_release, parse_version

# rep_tool installs a CLI Ctrl+C handler during import; the desktop app uses
# the normal Python handler instead.
signal.signal(signal.SIGINT, signal.default_int_handler)

BG = "#0a1020"
PANEL = "#101a2c"
PANEL_2 = "#17243a"
LINE = "#273751"
FG = "#edf3ff"
MUTED = "#91a1bb"
CYAN = "#56c8f5"
GREEN = "#9bdd73"
AMBER = "#f5bd63"
RED = "#ff637d"
VIOLET = "#8177f5"
APP_VERSION = "1.0.9"


def _get_app_version():
    """Read the installer-stamped version, with a source-run fallback."""
    if getattr(sys, "frozen", False):
        version_file = Path(sys.executable).resolve().parent / "version.txt"
        try:
            return version_file.read_text(encoding="utf-8").strip() or APP_VERSION
        except OSError:
            pass
    return APP_VERSION


APP_VERSION = _get_app_version()


def _asset_path(name):
    """Return a bundled asset path for source and PyInstaller runs."""
    base_path = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base_path / name


def demo_result():
    """Return clearly fictional sample data without making network requests."""
    return {
        "demo": True,
        "target": "203.0.113.42",
        "target_type": "ip",
        "elapsed_seconds": 1.8,
        "abuseipdb": {
            "source": "AbuseIPDB", "abuse_confidence_score": 91,
            "total_reports": 34, "error": None, "status": "SUCCESS",
        },
        "ipinfo": {"asn": "AS64500", "isp": "Example Hosting", "country": "Example"},
        "risk": {
            "score": 86,
            "classification": "CRITICAL",
            "coverage": {"checked": 5, "total": 7},
            "source_statuses": {
                "IPInfo": "SUCCESS", "OTX": "SUCCESS", "AbuseIPDB": "SUCCESS",
                "VirusTotal": "SUCCESS", "Shodan": "NO_API_KEY",
                "ThreatFox": "SUCCESS", "URLhaus": "NOT_FOUND",
            },
            "not_checked_sources": ["Shodan (NO_API_KEY)"],
            "signals": [
                {"source": "VirusTotal", "signal": "8/72 engines flagged malicious", "tier": 1,
                 "interpretation": "Direct reputation evidence from multiple engines."},
                {"source": "AbuseIPDB", "signal": "Abuse confidence: 91% (34 reports)", "tier": 1,
                 "interpretation": "Multiple recent abuse reports."},
                {"source": "ThreatFox", "signal": "1 direct IOC association — malware: ExampleLoader", "tier": 1,
                 "interpretation": "Direct IOC match in threat intelligence."},
            ],
            "recommended_actions": [
                "Validate the indicator against endpoint and network telemetry.",
                "Search recent DNS, proxy, firewall, and EDR events for this IP.",
                "If confirmed in your environment, contain affected hosts and follow your incident process.",
            ],
        },
        "recon": {"port_scan": {"open_ports": [443, 8080]}},
    }


class ThreatLensApp:
    def __init__(self, root):
        self.root = root
        self.root.title("ThreatLens | Incident Response Triage")
        self.root.geometry("1100x740")
        self.root.minsize(700, 600)
        self.root.configure(bg=BG)
        try:
            self.root.iconbitmap(default=str(_asset_path("ThreatLens.ico")))
        except (OSError, tk.TclError):
            pass
        self.last_result = None
        self._configure_style()
        self._build_ui()

    def _configure_style(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=FG, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))
        style.configure("Panel.TLabel", background=PANEL, foreground=FG, font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=BG, foreground=FG, font=("Segoe UI", 22, "bold"))
        style.configure("SubTitle.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 8), background=PANEL_2, foreground=FG)
        style.map("TButton", background=[("active", "#253a54"), ("disabled", "#202a38")])
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), padding=(14, 8),
                        background=CYAN, foreground="#061423")
        style.map("Accent.TButton", background=[("active", "#88defa"), ("disabled", "#54717f")])
        style.configure("TEntry", fieldbackground="#09111f", foreground=FG, insertcolor=FG, padding=9)
        style.configure("TCheckbutton", background=BG, foreground=MUTED)
        style.map("TCheckbutton", background=[("active", BG)], foreground=[("active", FG)])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL_2, foreground=MUTED, padding=(14, 8))
        style.map("TNotebook.Tab", background=[("selected", PANEL)], foreground=[("selected", CYAN)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG,
                        rowheight=28, borderwidth=0)
        style.configure("Treeview.Heading", background=PANEL_2, foreground=FG, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#264054")])

    def _build_ui(self):
        outer = ttk.Frame(self.root, padding=(24, 18))
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x", pady=(0, 20))
        brand = ttk.Frame(top)
        brand.pack(side="left")
        tk.Label(brand, text="◉", bg="#102a3b", fg=CYAN, font=("Segoe UI", 19, "bold"),
                 width=2, height=1, relief="flat").pack(side="left", padx=(0, 11))
        titles = ttk.Frame(brand)
        titles.pack(side="left")
        ttk.Label(titles, text="ThreatLens", style="Title.TLabel").pack(anchor="w")
        ttk.Label(titles, text="SECURITY OPERATIONS  /  IOC INVESTIGATION", style="SubTitle.TLabel").pack(anchor="w")
        self.update_button = ttk.Button(top, text="Check for updates", command=self.check_for_updates)
        self.update_button.pack(side="right", padx=(8, 0), anchor="center")
        ttk.Button(top, text="API key settings", command=self.open_settings).pack(side="right", anchor="center")
        self.export_button = ttk.Button(top, text="Export report", command=self._show_export_menu)
        self.export_button.pack(side="right", padx=(0, 8), anchor="center")

        self.layout = ttk.Frame(outer)
        self.layout.pack(fill="both", expand=True)
        self.sidebar = tk.Frame(self.layout, bg=PANEL, highlightbackground=LINE, highlightthickness=1, width=190)
        self.sidebar.pack(side="left", fill="y", padx=(0, 16))
        self.sidebar.pack_propagate(False)
        self.workspace = ttk.Frame(self.layout)
        self.workspace.pack(side="left", fill="both", expand=True)
        self._build_sidebar()

        ttk.Label(self.workspace, text="Investigation workspace", style="Title.TLabel").pack(anchor="w", pady=(0, 3))
        ttk.Label(self.workspace, text="Reputation, evidence, and response guidance in one view.",
                  style="SubTitle.TLabel").pack(anchor="w", pady=(0, 14))

        search = tk.Frame(self.workspace, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        search.pack(fill="x", pady=(0, 12))
        row = tk.Frame(search, bg=PANEL)
        row.pack(fill="x", padx=12, pady=12)
        self.target = ttk.Entry(row, font=("Segoe UI", 12))
        self.target.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.target.insert(0, "Enter an IP address or domain")
        self.target.bind("<FocusIn>", self._clear_placeholder)
        self.analyze_button = ttk.Button(row, text="Investigate", style="Accent.TButton", command=self.start_investigation)
        self.analyze_button.pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Show demo", command=lambda: self.display_result(demo_result())).pack(side="left")
        options = tk.Frame(search, bg=PANEL)
        options.pack(fill="x", padx=15, pady=(0, 11))
        self.scan_ports = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="Include active port scan", variable=self.scan_ports).pack(side="left")
        self.bulk_entry_button = ttk.Button(options, text="Bulk analyze", command=self.open_bulk_analyzer)
        self.bulk_entry_button.pack(side="left", padx=(14, 0))
        tk.Label(options, text="Port scan is off by default · only scan authorized targets.", bg=PANEL,
                 fg=AMBER, font=("Segoe UI", 9)).pack(side="right")

        self.status = tk.StringVar(value="Ready")
        tk.Label(self.workspace, textvariable=self.status, bg=BG, fg=MUTED, anchor="w", font=("Segoe UI", 9)).pack(fill="x", pady=(0, 9))

        self.summary = tk.Frame(self.workspace, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        self.summary_top = tk.Frame(self.summary, bg=PANEL)
        self.summary_top.pack(fill="x", padx=16, pady=(13, 5))
        self.summary_target = tk.Label(self.summary_top, text="No indicator selected", bg=PANEL, fg=FG,
                                       font=("Segoe UI", 13, "bold"), anchor="w")
        self.summary_target.pack(side="left", fill="x", expand=True)
        self.demo_label = tk.Label(self.summary_top, text="", bg=PANEL, fg=AMBER, font=("Segoe UI", 9, "bold"))
        self.demo_label.pack(side="right", padx=(8, 0))
        self.metric_row = tk.Frame(self.summary, bg=PANEL)
        self.metric_row.pack(fill="x", padx=12, pady=(0, 12))
        self.metric_verdict = self._metric_card(self.metric_row, "VERDICT", "—", RED)
        self.metric_score = self._metric_card(self.metric_row, "RISK SCORE", "—", CYAN)
        self.metric_coverage = self._metric_card(self.metric_row, "SOURCE COVERAGE", "—", VIOLET)
        self.summary.pack_forget()

        self.tabs = ttk.Notebook(self.workspace)
        self.tabs.pack(fill="both", expand=True)
        self.overview_text = self._text_tab("Overview")
        self.evidence_text = self._evidence_tab()
        self.sources_tree = self._sources_tab()
        self.profile_text = self._text_tab("Indicator profile")
        self.bulk_tree = self._bulk_results_tab()
        self.bulk_results = {}
        self.bulk_report_results = []
        self.bulk_running = False

        bottom = ttk.Frame(self.workspace)
        bottom.pack(fill="x", pady=(10, 0))
        ttk.Label(bottom, text="Intelligence supports investigation; validate findings against your environment.",
                  style="Muted.TLabel").pack(side="left")
        self.root.bind("<Configure>", self._responsive_layout)

    def _metric_card(self, parent, label, value, color):
        card = tk.Frame(parent, bg=PANEL_2, highlightbackground=LINE, highlightthickness=1)
        card.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(card, text=label, bg=PANEL_2, fg=MUTED, font=("Segoe UI", 8, "bold"),
                 anchor="w").pack(fill="x", padx=10, pady=(8, 1))
        value_label = tk.Label(card, text=value, bg=PANEL_2, fg=color, font=("Segoe UI", 13, "bold"),
                               anchor="w")
        value_label.pack(fill="x", padx=10, pady=(0, 8))
        return value_label

    def _build_sidebar(self):
        tk.Label(self.sidebar, text="WORKSPACE", bg=PANEL, fg=MUTED, font=("Segoe UI", 8, "bold"),
                 anchor="w").pack(fill="x", padx=14, pady=(18, 9))
        items = [("◉   Overview", 0), ("⌕   Threat evidence", 1),
                 ("≡   Source checks", 2), ("⌘   Indicator profile", 3)]
        self.nav_buttons = []
        for label, index in items:
            button = tk.Button(self.sidebar, text=label, command=lambda i=index: self.tabs.select(self.tabs.tabs()[i]),
                               bg=PANEL, fg=FG if index == 0 else MUTED, activebackground=PANEL_2,
                               activeforeground=CYAN, relief="flat", bd=0, anchor="w",
                               font=("Segoe UI", 10), padx=14, pady=10, cursor="hand2")
            button.pack(fill="x", padx=6, pady=1)
            self.nav_buttons.append(button)
        tk.Frame(self.sidebar, bg=LINE, height=1).pack(fill="x", padx=12, pady=16)
        tk.Label(self.sidebar, text="QUICK ACTIONS", bg=PANEL, fg=MUTED, font=("Segoe UI", 8, "bold"),
                 anchor="w").pack(fill="x", padx=14, pady=(0, 8))
        tk.Button(self.sidebar, text="＋   New investigation", command=lambda: self.target.focus_set(),
                  bg=PANEL, fg=CYAN, activebackground=PANEL_2, activeforeground=CYAN,
                  relief="flat", bd=0, anchor="w", font=("Segoe UI", 10), padx=14,
                  pady=10, cursor="hand2").pack(fill="x", padx=6)
        tk.Button(self.sidebar, text="⚙   API key settings", command=self.open_settings,
                  bg=PANEL, fg=MUTED, activebackground=PANEL_2, activeforeground=CYAN,
                  relief="flat", bd=0, anchor="w", font=("Segoe UI", 10), padx=14,
                  pady=10, cursor="hand2").pack(fill="x", padx=6)
        tk.Label(self.sidebar, text="LOCAL DESKTOP APP\nNo browser or server required", bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 8), justify="left", anchor="w").pack(side="bottom", fill="x", padx=14, pady=15)

    def _responsive_layout(self, event):
        if event.widget is not self.root:
            return
        if event.width < 930 and self.sidebar.winfo_manager():
            self.sidebar.pack_forget()
        elif event.width >= 930 and not self.sidebar.winfo_manager():
            self.sidebar.pack(side="left", fill="y", padx=(0, 16), before=self.workspace)

    def _text_tab(self, title):
        frame = ttk.Frame(self.tabs, padding=10)
        text = ScrolledText(frame, bg=PANEL, fg=FG, insertbackground=FG, relief="flat", wrap="word",
                            font=("Segoe UI", 10), padx=12, pady=10, state="disabled")
        text.pack(fill="both", expand=True)
        self.tabs.add(frame, text=title)
        return text

    def _evidence_tab(self):
        frame = ttk.Frame(self.tabs, padding=10)
        chart_frame = tk.Frame(frame, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        chart_frame.pack(fill="x", pady=(0, 10))
        self.abuse_chart = tk.Canvas(chart_frame, height=176, bg=PANEL, highlightthickness=0)
        self.abuse_chart.pack(fill="x", expand=True, padx=8, pady=6)
        self.abuseipdb_table = ttk.Treeview(frame, columns=("metric", "value"), show="headings", height=5)
        self.abuseipdb_table.heading("metric", text="AbuseIPDB field")
        self.abuseipdb_table.heading("value", text="Value")
        self.abuseipdb_table.column("metric", width=190, minwidth=100, stretch=False)
        self.abuseipdb_table.column("value", width=480, minwidth=150, stretch=False)
        self.abuseipdb_xscroll = ttk.Scrollbar(frame, orient="horizontal",
                                               command=self.abuseipdb_table.xview)
        self.abuseipdb_table.configure(xscrollcommand=self.abuseipdb_xscroll.set)
        self.abuseipdb_table.pack(fill="x", pady=(0, 10))
        self.abuseipdb_xscroll.pack(fill="x", pady=(0, 8))
        self.abuseipdb_table.bind("<Configure>", self._resize_abuseipdb_table)
        self.abuseipdb_data = None
        self.abuse_chart.bind("<Configure>", lambda _event: self._draw_abuseipdb_chart())

        text = ScrolledText(frame, bg=PANEL, fg=FG, insertbackground=FG, relief="flat", wrap="word",
                            font=("Segoe UI", 10), padx=12, pady=10, state="disabled")
        text.pack(fill="both", expand=True)
        self.tabs.add(frame, text="Threat evidence")
        self._draw_abuseipdb_chart()
        return text

    def _resize_abuseipdb_table(self, event):
        """Keep table columns proportional to the available evidence pane width."""
        if event.widget is not self.abuseipdb_table:
            return
        available = max(250, event.width - 4)
        metric_width = max(100, min(220, int(available * 0.34)))
        value_width = max(150, available - metric_width)
        self.abuseipdb_table.column("metric", width=metric_width)
        self.abuseipdb_table.column("value", width=value_width)

    def _draw_abuseipdb_chart(self, abuseipdb=None):
        """Draw AbuseIPDB confidence and report count on independent scales."""
        if abuseipdb is not None:
            self.abuseipdb_data = abuseipdb
        abuseipdb = self.abuseipdb_data
        canvas = getattr(self, "abuse_chart", None)
        if canvas is None or not canvas.winfo_exists():
            return

        canvas.delete("all")
        width = max(canvas.winfo_width(), 420)
        plot_left = 164
        plot_right = max(plot_left + 150, width - 132)
        plot_width = plot_right - plot_left

        canvas.create_text(16, 16, text="ABUSEIPDB REPUTATION", anchor="nw", fill=FG,
                           font=("Segoe UI", 9, "bold"))
        if not abuseipdb or abuseipdb.get("error"):
            message = "AbuseIPDB is available for IP investigations; configure its API key in API key settings."
            if abuseipdb and abuseipdb.get("error"):
                message = f"AbuseIPDB data unavailable · {abuseipdb['error']}"
            canvas.create_text(16, 83, text=message, anchor="w", fill=MUTED,
                               font=("Segoe UI", 10))
            return

        try:
            confidence = max(0, min(100, float(abuseipdb.get("abuse_confidence_score", 0))))
        except (TypeError, ValueError):
            confidence = 0
        try:
            reports = max(0, int(abuseipdb.get("total_reports", 0)))
        except (TypeError, ValueError):
            reports = 0

        report_max = next((limit for limit in (10, 25, 50, 100, 250, 500, 1000, 2500, 5000,
                                               10000, 25000, 50000, 100000)
                           if reports <= limit), 100000)
        if reports > report_max:
            report_max = ((reports + 99999) // 100000) * 100000

        def draw_bar(label, value_text, fraction, y, color, ticks):
            canvas.create_text(16, y + 7, text=label, anchor="w", fill=MUTED,
                               font=("Segoe UI", 9, "bold"))
            canvas.create_rectangle(plot_left, y, plot_right, y + 14,
                                    fill=PANEL_2, outline=PANEL_2)
            canvas.create_rectangle(plot_left, y, plot_left + plot_width * fraction, y + 14,
                                    fill=color, outline=color)
            canvas.create_text(width - 16, y + 7, text=value_text, anchor="e", fill=FG,
                               font=("Segoe UI", 10, "bold"))
            for tick_value, tick_label in ticks:
                x = plot_left + plot_width * tick_value
                canvas.create_line(x, y + 16, x, y + 19, fill=MUTED)
                canvas.create_text(x, y + 22, text=tick_label, anchor="n", fill=MUTED,
                                   font=("Segoe UI", 8))

        confidence_color = RED if confidence >= 75 else AMBER if confidence >= 40 else GREEN
        draw_bar("CONFIDENCE", f"{confidence:g}%", confidence / 100, 45, confidence_color,
                 [(0, "0%"), (0.5, "50%"), (1, "100%")])
        midpoint = report_max / 2
        draw_bar("TOTAL REPORTS", f"{reports:,}", reports / report_max, 112, CYAN,
                 [(0, "0"), (0.5, f"{midpoint:,.0f}"), (1, f"{report_max:,}")])

    def _sources_tab(self):
        frame = ttk.Frame(self.tabs, padding=10)
        tree = ttk.Treeview(frame, columns=("source", "status"), show="headings")
        tree.heading("source", text="Source")
        tree.heading("status", text="Source status")
        tree.column("source", width=220, stretch=True)
        tree.column("status", width=300, stretch=True)
        tree.pack(fill="both", expand=True)
        self.tabs.add(frame, text="Source checks")
        return tree

    def _bulk_results_tab(self):
        frame = ttk.Frame(self.tabs, padding=10)
        self.bulk_progress = tk.StringVar(value="No bulk analysis has been run.")
        ttk.Label(frame, textvariable=self.bulk_progress, style="Muted.TLabel").pack(anchor="w", pady=(0, 8))
        columns = ("target", "type", "classification", "score", "abuse", "reports", "status")
        tree = ttk.Treeview(frame, columns=columns, show="headings")
        headings = (("target", "Indicator", 190), ("type", "Type", 75),
                    ("classification", "Verdict", 110), ("score", "Risk", 70),
                    ("abuse", "Abuse confidence", 125), ("reports", "Reports", 75),
                    ("status", "Status", 150))
        for column, title, width in headings:
            tree.heading(column, text=title)
            tree.column(column, width=width, minwidth=65, stretch=True)
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=yscroll.set)
        tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")
        tree.bind("<<TreeviewSelect>>", self.select_bulk_result)
        self.tabs.add(frame, text="Bulk results")
        return tree

    @staticmethod
    def _clear_placeholder(event):
        if event.widget.get() == "Enter an IP address or domain":
            event.widget.delete(0, "end")

    @staticmethod
    def _put_text(widget, content):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def start_investigation(self):
        target = self.target.get().strip().rstrip(".")
        if not target or target == "Enter an IP address or domain":
            messagebox.showinfo("Enter an indicator", "Enter one IP address or domain to investigate.", parent=self.root)
            return
        if not (is_ip(target) or is_domain(target)):
            messagebox.showerror("Invalid indicator", "Enter a valid IP address or domain name.", parent=self.root)
            return
        if is_ip(target):
            target = str(ipaddress.ip_address(target))

        self.analyze_button.configure(state="disabled")
        self.status.set(f"Investigating {target} across configured sources…")
        threading.Thread(target=self._investigate_worker,
                         args=(target, self.scan_ports.get()), daemon=True).start()

    def _investigate_worker(self, target, scan_ports):
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                if is_ip(target):
                    result = investigate_ip(target, skip_ports=not scan_ports)
                else:
                    result = investigate_domain(target, skip_ports=not scan_ports)
            self.root.after(0, self.display_result, result)
        except Exception as exc:
            self.root.after(0, self._investigation_failed, str(exc))

    def _investigation_failed(self, error):
        self.status.set("Investigation failed")
        self.analyze_button.configure(state="normal")
        messagebox.showerror("Investigation failed", error, parent=self.root)

    def open_bulk_analyzer(self):
        window = tk.Toplevel(self.root)
        window.title("Bulk analysis | ThreatLens")
        window.geometry("680x430")
        window.minsize(520, 360)
        window.configure(bg=BG)
        self.bulk_window = window

        ttk.Label(window, text="Bulk analysis", style="Title.TLabel").pack(anchor="w", padx=18, pady=(16, 3))
        ttk.Label(window, text="Paste IP addresses and domains or load a .txt file. Use one indicator per line; commas and spaces also work.\n"
                              "Bulk lookups run sequentially; active port scans are skipped. Results appear on the main page.",
                  style="SubTitle.TLabel").pack(anchor="w", padx=18, pady=(0, 10))

        input_frame = ttk.Frame(window, padding=(18, 0, 18, 8))
        input_frame.pack(fill="x")
        self.bulk_input = ScrolledText(input_frame, height=7, bg=PANEL, fg=FG, insertbackground=FG,
                                       relief="flat", wrap="word", font=("Consolas", 10), padx=10, pady=8)
        self.bulk_input.pack(fill="x", expand=True)

        controls = ttk.Frame(window, padding=(18, 0, 18, 8))
        controls.pack(fill="x")
        self.bulk_load_button = ttk.Button(controls, text="Load .txt file", command=self.load_bulk_ips)
        self.bulk_load_button.pack(side="left")
        self.bulk_run_button = ttk.Button(controls, text="Analyze indicators", style="Accent.TButton",
                                          command=self.start_bulk_analysis)
        self.bulk_run_button.pack(side="left", padx=(8, 0))

    def load_bulk_ips(self):
        path = filedialog.askopenfilename(parent=self.bulk_window, title="Load IP list",
                                          filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        try:
            content = Path(path).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            messagebox.showerror("Could not load IP list", str(exc), parent=self.bulk_window)
            return
        self.bulk_input.delete("1.0", "end")
        self.bulk_input.insert("1.0", content)

    @staticmethod
    def _parse_bulk_indicators(content):
        indicators = []
        invalid = []
        seen = set()
        for line in content.splitlines():
            line = line.split("#", 1)[0]
            for token in line.replace(",", " ").replace(";", " ").split():
                token = token.strip().rstrip(".")
                try:
                    normalized = str(ipaddress.ip_address(token.strip()))
                    kind = "ip"
                except ValueError:
                    if is_domain(token):
                        normalized = token.lower()
                        kind = "domain"
                    else:
                        invalid.append(token)
                        continue
                if normalized not in seen:
                    seen.add(normalized)
                    indicators.append((normalized, kind))
        return indicators, invalid

    def start_bulk_analysis(self):
        indicators, invalid = self._parse_bulk_indicators(self.bulk_input.get("1.0", "end"))
        if invalid:
            preview = ", ".join(invalid[:8])
            extra = f" and {len(invalid) - 8} more" if len(invalid) > 8 else ""
            messagebox.showerror("Invalid entries", f"These entries are not valid IP addresses or domains: {preview}{extra}",
                                 parent=self.bulk_window)
            return
        if not indicators:
            messagebox.showinfo("No indicators", "Paste IP addresses or domains, or load a list first.",
                                parent=self.bulk_window)
            return

        self.bulk_results.clear()
        self.bulk_report_results.clear()
        for row in self.bulk_tree.get_children():
            self.bulk_tree.delete(row)
        self.bulk_tree.selection_remove(*self.bulk_tree.selection())
        self.bulk_run_button.configure(state="disabled")
        self.bulk_load_button.configure(state="disabled")
        self.bulk_input.configure(state="disabled")
        self.bulk_entry_button.configure(state="disabled")
        self.bulk_running = True
        self.tabs.select(self.bulk_tree.master)
        self.bulk_progress.set(f"Analyzing {len(indicators)} indicators…")
        self.status.set(f"Bulk analysis started · {len(indicators)} indicators")
        self.analyze_button.configure(state="disabled")
        window = self.bulk_window
        self.bulk_window = None
        window.destroy()
        threading.Thread(target=self._bulk_investigation_worker, args=(indicators,), daemon=True).start()

    def _bulk_investigation_worker(self, indicators):
        for index, (target, kind) in enumerate(indicators, 1):
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    if kind == "ip":
                        result = investigate_ip(target, skip_ports=True, skip_tor=True)
                    else:
                        result = investigate_domain(target, skip_ports=True)
                self.root.after(0, self._add_bulk_result, index, len(indicators), target, kind, result, None)
            except Exception as exc:
                self.root.after(0, self._add_bulk_result, index, len(indicators), target, kind, None, str(exc))
        self.root.after(0, self._bulk_analysis_finished, len(indicators))

    def _add_bulk_result(self, index, total, target, kind, result, error):
        if error:
            self.bulk_tree.insert("", "end", iid=target,
                                  values=(target, kind.upper(), "—", "—", "—", "—", f"Failed: {error}"))
            self.bulk_report_results.append({
                "target": target,
                "target_type": kind,
                "risk": {"classification": "ERROR", "score": 0, "signals": [],
                         "recommended_actions": [], "source_statuses": {}},
                "analysis_error": error,
            })
        else:
            risk = result.get("risk") or {}
            abuse = result.get("abuseipdb") or {}
            confidence = "Unavailable" if abuse.get("error") else f"{abuse.get('abuse_confidence_score', 0)}%"
            reports = "—" if abuse.get("error") else abuse.get("total_reports", 0)
            self.bulk_results[target] = result
            self.bulk_report_results.append(result)
            self.bulk_tree.insert("", "end", iid=target,
                                  values=(target, kind.upper(), risk.get("classification", "UNKNOWN"),
                                          f"{risk.get('score', 0)}/100", confidence, reports, "Complete"))
        self.bulk_progress.set(f"Analyzed {index} of {total} indicators…")

    def _bulk_analysis_finished(self, total):
        self.bulk_running = False
        self.analyze_button.configure(state="normal")
        self.bulk_entry_button.configure(state="normal")
        self.bulk_progress.set(f"Finished · {len(self.bulk_results)} of {total} successful. Select a row to inspect it.")
        self.status.set(f"Bulk analysis complete · {len(self.bulk_results)} of {total} successful")

    def select_bulk_result(self, _event=None):
        selection = self.bulk_tree.selection()
        if not selection:
            return
        result = self.bulk_results.get(selection[0])
        if result:
            self.display_result(result)

    def display_result(self, data):
        self.last_result = data
        if not self.bulk_running:
            self.analyze_button.configure(state="normal")
        risk = data.get("risk") or {}
        score = risk.get("score", 0)
        classification = risk.get("classification", "UNKNOWN")
        coverage = risk.get("coverage", {})
        demo = data.get("demo", False)
        self.status.set("DEMO DATA — fictional sample; no live lookups made" if demo
                        else f"Investigation complete · {data.get('elapsed_seconds', '—')} seconds")

        self.summary.pack(fill="x", pady=(0, 12), before=self.tabs)
        badge_color = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": AMBER, "LOW": GREEN,
                       "UNKNOWN": "#c4a5ff"}.get(classification, MUTED)
        self.summary_target.configure(text=data.get("target", ""))
        self.demo_label.configure(text="DEMO SAMPLE · FICTIONAL" if demo else "")
        self.metric_verdict.configure(text=classification, fg=badge_color)
        self.metric_score.configure(text=f"{score} / 100", fg=CYAN)
        self.metric_coverage.configure(text=f"{coverage.get('checked', 0)} / {coverage.get('total', 0)}", fg=VIOLET)

        signals = risk.get("signals", [])
        overview = ["RECOMMENDED RESPONSE", "=" * 22]
        overview.extend(f"{i}. {action}" for i, action in enumerate(risk.get("recommended_actions", []), 1))
        if risk.get("mitigations"):
            overview.extend(["", "MITIGATING FACTORS", "=" * 18])
            overview.extend(f"• {item}" for item in risk["mitigations"])
        overview.extend(["", "ASSESSMENT", "=" * 10,
                         f"Classification: {classification}", f"Risk score: {score}/100",
                         f"Indicator type: {data.get('target_type', 'unknown')}",
                         f"Indicator: {data.get('target', '')}"])
        if demo:
            overview.insert(0, "DEMO DATA — fictional example only; do not use as a real assessment.")
            overview.insert(1, "")
        self._put_text(self.overview_text, "\n".join(overview))

        evidence = []
        if not signals:
            evidence.append("No significant threat signals were returned. Review source coverage before treating this as clean.")
        for i, item in enumerate(signals, 1):
            evidence.extend([f"{i}. [{item.get('severity', 'INFO')}] {item.get('source', 'Source')}",
                             f"   {item.get('signal', '')}",
                             f"   Tier {item.get('tier', '—')} · {item.get('interpretation', '')}", ""])
        self._put_text(self.evidence_text, "\n".join(evidence))
        self._draw_abuseipdb_chart(data.get("abuseipdb"))
        for row in self.abuseipdb_table.get_children():
            self.abuseipdb_table.delete(row)
        abuse = data.get("abuseipdb") or {}
        if data.get("target_type") != "ip" and not abuse:
            abuse = {"error": "AbuseIPDB checks IP addresses only; this domain was not queried."}
        abuse_details = [
            ("Indicator IP", abuse.get("ip") or data.get("target", "—")),
            ("Distinct reporters", abuse.get("num_distinct_users", "—")),
            ("Last reported", abuse.get("last_reported_at") or "—"),
            ("ISP / domain", " / ".join(value for value in (abuse.get("isp"), abuse.get("domain")) if value) or "—"),
            ("Country / usage", " / ".join(value for value in (abuse.get("country_code"), abuse.get("usage_type")) if value) or "—"),
            ("Lookup status", abuse.get("error") or str(abuse.get("status", "—"))),
        ]
        for metric, value in abuse_details:
            self.abuseipdb_table.insert("", "end", values=(metric, value))

        for row in self.sources_tree.get_children():
            self.sources_tree.delete(row)
        for name, value in (risk.get("source_statuses") or {}).items():
            self.sources_tree.insert("", "end", values=(name, value))

        recon = data.get("recon") or {}
        if data.get("target_type") == "ip":
            info = data.get("ipinfo") or {}
            profile = [f"ASN: {info.get('asn') or '—'}", f"Provider: {info.get('isp') or '—'}",
                       f"Country: {info.get('country') or '—'}", f"Hostname: {info.get('hostname') or '—'}"]
        else:
            dns = recon.get("dns") or {}
            whois = recon.get("whois") or {}
            profile = [f"IPv4: {', '.join(dns.get('a_records', [])) or '—'}",
                       f"IPv6: {', '.join(dns.get('aaaa_records', [])) or '—'}",
                       f"Name servers: {', '.join(dns.get('ns_records', [])) or '—'}",
                       f"Mail servers: {', '.join(str(item[0]) for item in dns.get('mx_records', [])) or '—'}",
                       f"Registrar: {whois.get('registrar') or '—'}",
                       f"Created: {whois.get('creation_date') or '—'}"]
        port_scan = recon.get("port_scan") or {}
        if port_scan.get("open_ports"):
            profile.append(f"Open ports: {', '.join(str(port) for port in port_scan['open_ports'])}")
        not_checked = risk.get("not_checked_sources") or []
        if not_checked:
            profile.extend(["", "Sources not checked:", *[f"• {source}" for source in not_checked]])
        self._put_text(self.profile_text, "\n".join(profile))

    def _show_export_menu(self):
        menu = tk.Menu(self.root, tearoff=False, bg=PANEL_2, fg=FG,
                       activebackground="#264054", activeforeground=FG)
        if self.last_result:
            menu.add_command(label="Current result — Word (.docx)", command=lambda: self.export_report(".docx"))
            menu.add_command(label="Current result — Text (.txt)", command=lambda: self.export_report(".txt"))
            menu.add_command(label="Current result — JSON (.json)", command=lambda: self.export_report(".json"))
        if self.bulk_report_results:
            menu.add_separator()
            menu.add_command(label="All bulk results — Word (.docx)",
                             command=lambda: self.export_bulk_report(".docx"))
            menu.add_command(label="All bulk results — Text (.txt)",
                             command=lambda: self.export_bulk_report(".txt"))
            menu.add_command(label="All bulk results — JSON (.json)",
                             command=lambda: self.export_bulk_report(".json"))
        if not self.last_result and not self.bulk_report_results:
            menu.add_command(label="Run an investigation to enable report export", state="disabled")
        x = self.export_button.winfo_rootx()
        y = self.export_button.winfo_rooty() + self.export_button.winfo_height()
        menu.tk_popup(x, y)

    def export_report(self, extension):
        if not self.last_result:
            messagebox.showinfo("Nothing to export", "Run an investigation or show the demo before exporting a report.",
                                parent=self.root)
            return
        target = str(self.last_result.get("target") or "investigation")
        safe_target = "".join(char if char.isalnum() or char in "._-" else "_" for char in target)
        path = filedialog.asksaveasfilename(parent=self.root, title="Export investigation",
                                            defaultextension=extension,
                                            filetypes={".docx": [("Word report", "*.docx")],
                                                       ".txt": [("Text report", "*.txt")],
                                                       ".json": [("JSON data", "*.json")]}[extension],
                                            initialfile=f"ThreatLens-{safe_target}{extension}")
        if not path:
            return
        try:
            extension = Path(path).suffix.lower()
            if extension == ".json":
                with open(path, "w", encoding="utf-8") as output:
                    json.dump(self.last_result, output, indent=2, default=str)
            elif extension in {".docx", ".txt"}:
                data = self.last_result
                report_args = {
                    "target": data.get("target", "Unknown"),
                    "target_type": data.get("target_type", "unknown"),
                    "risk_assessment": data.get("risk") or {},
                    "ipinfo": data.get("ipinfo"),
                    "otx": data.get("otx"),
                    "abuseipdb": data.get("abuseipdb"),
                    "vt": data.get("vt"),
                    "shodan": data.get("shodan"),
                    "threatfox": data.get("threatfox"),
                    "urlhaus": data.get("urlhaus"),
                    "recon": data.get("recon"),
                    "output_path": path,
                }
                generator = generate_report if extension == ".docx" else generate_txt_report
                generator(**report_args)
            else:
                raise ValueError("Choose a DOCX, TXT, or JSON export format.")
            self.status.set(f"Investigation exported to {path}")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)

    def export_bulk_report(self, extension):
        if not self.bulk_report_results:
            messagebox.showinfo("Nothing to export", "Run a bulk analysis before exporting its results.",
                                parent=self.root)
            return
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export all bulk results",
            defaultextension=extension,
            filetypes={".docx": [("Word report", "*.docx")],
                       ".txt": [("Text report", "*.txt")],
                       ".json": [("JSON data", "*.json")]}[extension],
            initialfile=f"ThreatLens-Bulk-Report{extension}")
        if not path:
            return
        try:
            extension = Path(path).suffix.lower()
            if extension == ".json":
                with open(path, "w", encoding="utf-8") as output:
                    json.dump(self.bulk_report_results, output, indent=2, default=str)
            elif extension == ".docx":
                generate_bulk_docx_report(self.bulk_report_results, path)
            elif extension == ".txt":
                generate_bulk_txt_report(self.bulk_report_results, path)
            else:
                raise ValueError("Choose a DOCX, TXT, or JSON bulk export format.")
            self.status.set(f"Bulk report exported · {len(self.bulk_report_results)} indicators")
        except Exception as exc:
            messagebox.showerror("Bulk report export failed", str(exc), parent=self.root)

    def check_for_updates(self):
        self.update_button.configure(state="disabled", text="Checking…")
        self.status.set("Checking GitHub for a newer ThreatLens release…")
        threading.Thread(target=self._check_updates_worker, daemon=True).start()

    def _check_updates_worker(self):
        try:
            update = get_latest_release()
            self.root.after(0, self._show_update_result, update)
        except Exception as exc:
            self.root.after(0, self._update_check_failed, str(exc))

    def _show_update_result(self, update):
        self.update_button.configure(state="normal", text="Check for updates")
        if update["version"] <= parse_version(APP_VERSION):
            self.status.set(f"ThreatLens is up to date · v{APP_VERSION}")
            messagebox.showinfo("No update available", f"ThreatLens v{APP_VERSION} is up to date.",
                                parent=self.root)
            return

        latest = update["tag"].lstrip("v")
        self.status.set(f"ThreatLens v{latest} is available")
        if messagebox.askyesno(
                "Update available",
                f"ThreatLens v{latest} is available (installed: v{APP_VERSION}).\n\n"
                "Download the Windows installer and open it now? ThreatLens will close while it updates.",
                parent=self.root):
            self.update_button.configure(state="disabled", text="Downloading…")
            self.status.set(f"Downloading ThreatLens v{latest}…")
            threading.Thread(target=self._download_update_worker, args=(update,), daemon=True).start()

    def _download_update_worker(self, update):
        try:
            installer_path = download_release_installer(update, config.APPDATA_DIR / "updates")
            self.root.after(0, self._launch_update_installer, installer_path, update["tag"])
        except Exception as exc:
            self.root.after(0, self._update_download_failed, str(exc))

    def _launch_update_installer(self, installer_path, release_tag):
        self.update_button.configure(state="normal", text="Check for updates")
        if os.name != "nt":
            self.status.set(f"Windows installer downloaded: {installer_path}")
            messagebox.showinfo("Installer downloaded", f"Windows installer saved to:\n{installer_path}",
                                parent=self.root)
            return
        try:
            flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            subprocess.Popen(["msiexec.exe", "/i", str(installer_path)], creationflags=flags,
                             close_fds=True)
            self.status.set(f"Starting the v{release_tag.lstrip('v')} installer…")
            self.root.after(700, self.root.destroy)
        except OSError as exc:
            messagebox.showerror("Could not start installer", str(exc), parent=self.root)

    def _update_check_failed(self, error):
        self.update_button.configure(state="normal", text="Check for updates")
        self.status.set("Update check failed")
        messagebox.showerror("Update check failed", error, parent=self.root)

    def _update_download_failed(self, error):
        self.update_button.configure(state="normal", text="Check for updates")
        self.status.set("Update download failed")
        messagebox.showerror("Update download failed", error, parent=self.root)

    def open_settings(self):
        window = tk.Toplevel(self.root)
        window.title("ThreatLens API key settings")
        window.configure(bg=BG)
        window.resizable(False, False)
        window.transient(self.root)
        window.grab_set()
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="API key settings", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Keys are saved in your Windows user profile. Existing values are never shown.",
                  style="SubTitle.TLabel", wraplength=470).pack(anchor="w", pady=(3, 16))
        entries = {}
        for key, item in config.api_key_status().items():
            line = ttk.Frame(frame)
            line.pack(fill="x", pady=5)
            label = ttk.Label(line, text=f"{item['label']}  {'(configured)' if item['configured'] else '(not configured)'}",
                              width=28)
            label.pack(side="left")
            entry = ttk.Entry(line, show="*", width=34)
            entry.pack(side="left", fill="x", expand=True)
            entries[key] = entry

        notice = tk.StringVar(value="Blank fields keep their saved key.")
        tk.Label(frame, textvariable=notice, bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(10, 5))

        def save():
            updates = {key: entry.get().strip() for key, entry in entries.items() if entry.get().strip()}
            if not updates:
                notice.set("Enter at least one API key to save.")
                return
            try:
                config.save_api_keys(updates)
                notice.set("Saved. New investigations will use the updated keys.")
                for entry in entries.values():
                    entry.delete(0, "end")
            except (ValueError, OSError) as exc:
                messagebox.showerror("Could not save keys", str(exc), parent=window)

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(buttons, text="Save keys", style="Accent.TButton", command=save).pack(side="right")
        ttk.Button(buttons, text="Close", command=window.destroy).pack(side="right", padx=(0, 8))
        window.update_idletasks()
        window.geometry(f"{max(590, window.winfo_reqwidth())}x{window.winfo_reqheight()}")


def main():
    root = tk.Tk()
    ThreatLensApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
