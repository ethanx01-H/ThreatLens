"""Native desktop interface for ThreatLens incident triage."""

import contextlib
import io
import ipaddress
import json
import signal
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import config
from rep_tool import investigate_domain, investigate_ip, is_domain, is_ip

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


def demo_result():
    """Return clearly fictional sample data without making network requests."""
    return {
        "demo": True,
        "target": "203.0.113.42",
        "target_type": "ip",
        "elapsed_seconds": 1.8,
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
        ttk.Button(top, text="API key settings", command=self.open_settings).pack(side="right", anchor="center")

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
        tk.Label(options, text="Port scan is off by default; scan only authorized targets.", bg=PANEL,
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
        self.evidence_text = self._text_tab("Threat evidence")
        self.sources_tree = self._sources_tab()
        self.profile_text = self._text_tab("Indicator profile")

        bottom = ttk.Frame(self.workspace)
        bottom.pack(fill="x", pady=(10, 0))
        ttk.Label(bottom, text="Intelligence supports investigation; validate findings against your environment.",
                  style="Muted.TLabel").pack(side="left")
        self.export_button = ttk.Button(bottom, text="Export JSON", command=self.export_json, state="disabled")
        self.export_button.pack(side="right")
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
        self.export_button.configure(state="disabled")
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

    def display_result(self, data):
        self.last_result = data
        self.analyze_button.configure(state="normal")
        self.export_button.configure(state="normal")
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

    def export_json(self):
        if not self.last_result:
            return
        path = filedialog.asksaveasfilename(parent=self.root, title="Export investigation",
                                            defaultextension=".json",
                                            filetypes=[("JSON", "*.json")],
                                            initialfile="ThreatLens-investigation.json")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as output:
                json.dump(self.last_result, output, indent=2, default=str)
            self.status.set(f"Investigation exported to {path}")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)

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
