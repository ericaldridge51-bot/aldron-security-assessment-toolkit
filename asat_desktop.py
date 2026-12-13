"""
ASAT Desktop
Aldron Security Assessment Toolkit

Copyright (c) Aldron Technologies.

Windows desktop application for authorized,
read-only local security assessment.

The desktop launches existing ASAT CLI commands.
It does not perform network scanning independently.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser

from collections import Counter
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any


# ==================================================
# APPLICATION BRANDING
# ==================================================

APP_NAME = "ASAT"
APP_FULL_NAME = "Aldron Security Assessment Toolkit"
COMPANY = "ALDRON TECHNOLOGIES"

TAGLINE = (
    "Cybersecurity  |  Cloud Solutions  |  "
    "Managed IT Services"
)

VERSION = "1.1 Desktop Beta"

BLUE = "#2346C7"
BLUE_DARK = "#18359B"
BLUE_LIGHT = "#E8EEFF"

BACKGROUND = "#F2F5FA"
WHITE = "#FFFFFF"

TEXT = "#14243D"
MUTED = "#687A91"

GREEN = "#14845A"
ORANGE = "#B87514"
RED = "#C43737"

BORDER = "#DFE5EF"

ASSESSMENT_TIMEOUT_SECONDS = 180
DIAGNOSTICS_TIMEOUT_SECONDS = 240

REFRESH_INTERVAL_MS = 5000
PROCESS_POLL_INTERVAL_MS = 250

REPORT_EXTENSIONS = {
    ".pdf",
    ".html",
    ".json",
    ".csv",
}

REPORT_PREFIXES = (
    "ASAT-WINDOWS-LOCAL-",
    "ASAT-DIAGNOSTICS-",
)


# ==================================================
# APPLICATION STORAGE
# ==================================================

def application_directory() -> Path:
    """
    Keep user reports outside the installed package.

    Windows:
      LocalAppData/Aldron Technologies/ASAT

    Linux development:
      ~/.local/share/aldron-technologies/asat
    """

    if os.name == "nt":
        base = Path(
            os.environ.get(
                "LOCALAPPDATA",
                str(Path.home() / "AppData" / "Local"),
            )
        )

        root = base / "Aldron Technologies" / "ASAT"

    else:
        root = (
            Path.home()
            / ".local"
            / "share"
            / "aldron-technologies"
            / "asat"
        )

    root.mkdir(parents=True, exist_ok=True)

    return root


APP_DIRECTORY = application_directory()

REPORT_DIRECTORY = APP_DIRECTORY / "reports"
LOG_DIRECTORY = APP_DIRECTORY / "logs"

REPORT_DIRECTORY.mkdir(
    parents=True,
    exist_ok=True,
)

LOG_DIRECTORY.mkdir(
    parents=True,
    exist_ok=True,
)


# ==================================================
# SAFE REPORT DISCOVERY
# ==================================================


def report_files():
    return asat_discover_reports()


def validate_report(path: Path) -> Path:
    """
    Prevent report history from opening files
    outside the approved report directory.
    """

    target = path.resolve()
    root = REPORT_DIRECTORY.resolve()

    if target.parent != root:
        raise ValueError(
            "Report is outside the ASAT report folder."
        )

    if not target.is_file():
        raise FileNotFoundError(
            "The selected report no longer exists."
        )

    if target.suffix.lower() not in REPORT_EXTENSIONS:
        raise ValueError(
            "Unsupported report format."
        )

    return target


def open_local_file(path: Path) -> None:

    target = validate_report(path)

    if os.name == "nt":
        os.startfile(str(target))

    else:
        webbrowser.open(target.as_uri())


# ==================================================
# ASSESSMENT SUMMARY PARSING
# ==================================================

VALID_STATUSES = {
    "PASS",
    "FAIL",
    "REVIEW",
    "UNKNOWN",
}


def normalize_status(value: Any) -> str:

    if not isinstance(value, str):
        return "UNKNOWN"

    value = value.upper().strip()

    if value in VALID_STATUSES:
        return value

    return "UNKNOWN"




def extract_statuses(data):
    return asat_extract_metrics(data)



def latest_assessment():
    return asat_latest_evaluated_report()


# ==================================================
# DESKTOP APPLICATION
# ==================================================


# ============================================================
# ASAT UNIFIED REPORT ENGINE
# Supports legacy and evaluated assessment reports.
# ============================================================

def asat_report_directories():
    import os
    from pathlib import Path

    home = Path.home()

    locations = [
        home / "Downloads" / "ASAT-Results" / "reports",
        home / "Downloads" / "reports",
    ]

    local = os.environ.get("LOCALAPPDATA")

    if local:
        locations.append(
            Path(local)
            / "Aldron Technologies"
            / "ASAT"
            / "reports"
        )

    existing = globals().get("REPORT_DIRECTORY")

    if existing:
        locations.append(Path(existing))

    unique = []
    seen = set()

    for location in locations:
        try:
            resolved = location.resolve()
            key = str(resolved).lower()

            if key not in seen:
                seen.add(key)
                unique.append(resolved)
        except (OSError, RuntimeError):
            continue

    return unique


def asat_discover_reports():
    from pathlib import Path

    reports = []
    seen = set()

    for directory in asat_report_directories():
        if not directory.is_dir():
            continue

        try:
            candidates = directory.iterdir()
        except OSError:
            continue

        for path in candidates:
            try:
                if not path.is_file():
                    continue

                if path.suffix.lower() not in (
                    ".json",
                    ".pdf",
                    ".html",
                    ".csv",
                ):
                    continue

                if not path.name.upper().startswith("ASAT-"):
                    continue

                key = str(path.resolve()).lower()

                if key in seen:
                    continue

                seen.add(key)
                reports.append(path)

            except OSError:
                continue

    def sort_key(path):
        try:
            return path.stat().st_mtime
        except OSError:
            return 0

    return sorted(
        reports,
        key=sort_key,
        reverse=True,
    )


def asat_read_report(path):
    import json

    try:
        with open(
            path,
            "r",
            encoding="utf-8-sig",
        ) as handle:
            result = json.load(handle)

        return result if isinstance(result, dict) else {}

    except (
        OSError,
        ValueError,
        UnicodeError,
    ):
        return {}


def asat_normalize_result(value):
    value = str(value or "").strip().upper()

    if value in ("PASS", "PASSED"):
        return "PASS"

    if value in ("FAIL", "FAILED"):
        return "FAIL"

    if value in ("REVIEW", "WARNING", "WARN"):
        return "REVIEW"

    if value in ("UNKNOWN", "ERROR", "UNAVAILABLE"):
        return "UNKNOWN"

    return "UNKNOWN"


def asat_extract_metrics(report):
    """
    Return actual security evaluation counts.

    Collection-only checks are not security PASS results.
    """

    counts = {
        "PASS": 0,
        "FAIL": 0,
        "REVIEW": 0,
        "UNKNOWN": 0,
    }

    if not isinstance(report, dict):
        return counts

    # Evaluated findings are the preferred source.
    candidates = []

    findings = report.get("findings")

    if isinstance(findings, list):
        candidates = findings

    # Some ASAT versions nest evaluated results.
    if not candidates:
        evaluations = report.get("evaluations")

        if isinstance(evaluations, dict):
            nested = evaluations.get("findings")

            if isinstance(nested, list):
                candidates = nested

        elif isinstance(evaluations, list):
            candidates = evaluations

    if candidates:
        for finding in candidates:
            if not isinstance(finding, dict):
                continue

            result = finding.get(
                "result",
                finding.get("status"),
            )

            status = asat_normalize_result(result)
            counts[status] += 1

        return counts

    # Explicit evaluated summaries can also be used.
    summary = report.get("summary")

    if isinstance(summary, dict):
        found = False

        for key, value in summary.items():
            status = str(key).upper()

            if status in counts:
                try:
                    counts[status] += max(0, int(value))
                    found = True
                except (TypeError, ValueError):
                    pass

        if found:
            return counts

    # Legacy reports contain collected configuration
    # observations, not evaluated security findings.
    # Show their checks as UNKNOWN rather than PASS.
    checks = report.get("checks")

    if isinstance(checks, list):
        counts["UNKNOWN"] = len(checks)

    return counts


def asat_latest_evaluated_report():
    """
    Prefer the newest Windows assessment with evaluated
    findings or an explicit security summary.
    """

    for path in asat_discover_reports():
        if path.suffix.lower() != ".json":
            continue

        if not path.name.upper().startswith(
            "ASAT-WINDOWS-LOCAL-"
        ):
            continue

        data = asat_read_report(path)

        if not data:
            continue

        findings = data.get("findings")
        evaluations = data.get("evaluations")
        summary = data.get("summary")

        evaluated = (
            isinstance(findings, list)
            and len(findings) > 0
        )

        evaluated = evaluated or (
            isinstance(evaluations, list)
            and len(evaluations) > 0
        )

        evaluated = evaluated or (
            isinstance(evaluations, dict)
            and isinstance(
                evaluations.get("findings"),
                list,
            )
            and len(evaluations["findings"]) > 0
        )

        evaluated = evaluated or (
            isinstance(summary, dict)
            and any(
                str(key).upper()
                in ("PASS", "FAIL", "REVIEW", "UNKNOWN")
                for key in summary
            )
        )

        if evaluated:
            return path, asat_extract_metrics(data)

    return None, {
        "PASS": 0,
        "FAIL": 0,
        "REVIEW": 0,
        "UNKNOWN": 0,
    }


def asat_report_health():
    reports = asat_discover_reports()

    return {
        "report_count": len(reports),
        "directories": [
            str(p)
            for p in asat_report_directories()
            if p.is_dir()
        ],
        "latest": (
            str(reports[0])
            if reports
            else None
        ),
    }


class Desktop:

    def __init__(self, root: tk.Tk):

        self.root = root

        self.root.title(
            f"{APP_NAME} | {APP_FULL_NAME}"
        )

        self.root.geometry("1400x880")
        self.root.minsize(1050, 650)

        self.root.configure(
            background=BACKGROUND
        )

        self.active_page = "dashboard"

        self.process = None
        self.process_started = None
        self.process_timeout = None

        self.running = False
        self.current_command = None

        self.events = queue.Queue()

        self.report_paths = []
        self.nav_buttons = {}

        self.metric_labels = {}

        self.status_var = tk.StringVar(
            value="Ready for assessment"
        )

        self.last_report_var = tk.StringVar(
            value="No assessment loaded"
        )

        self.configure_styles()
        self.configure_icon()

        self.build_layout()
        self.show_dashboard()

        self.refresh_reports()
        self.refresh_metrics()

        self.root.after(
            PROCESS_POLL_INTERVAL_MS,
            self.poll_events,
        )

        self.root.after(
            REFRESH_INTERVAL_MS,
            self.periodic_refresh,
        )

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.close_application,
        )

    # ----------------------------------------------
    # STYLES
    # ----------------------------------------------

    def configure_styles(self):

        style = ttk.Style(self.root)

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "ASAT.Horizontal.TProgressbar",
            troughcolor="#D9E0EB",
            background=BLUE,
            bordercolor="#D9E0EB",
            lightcolor=BLUE,
            darkcolor=BLUE,
        )

        style.configure(
            "ASAT.Treeview",
            background=WHITE,
            foreground=TEXT,
            fieldbackground=WHITE,
            rowheight=32,
            font=("Segoe UI", 10),
        )

        style.configure(
            "ASAT.Treeview.Heading",
            background=BLUE_LIGHT,
            foreground=TEXT,
            font=("Segoe UI", 10, "bold"),
        )

    # ----------------------------------------------
    # ICON
    # ----------------------------------------------

    def configure_icon(self):

        self.logo_image = None

        try:
            from importlib.resources import files

            asset = (
                files("asat_data")
                .joinpath("aldron_logo.png")
            )

            if asset.is_file():

                from PIL import Image, ImageTk

                with asset.open("rb") as stream:
                    image = Image.open(stream)
                    image.load()

                image = image.convert("RGBA")
                image.thumbnail((160, 110))

                self.logo_image = ImageTk.PhotoImage(
                    image,
                    master=self.root,
                )

                self.root.iconphoto(
                    True,
                    self.logo_image,
                )

        except (
            ImportError,
            OSError,
            ValueError,
            tk.TclError,
        ):
            pass

    # ----------------------------------------------
    # MAIN LAYOUT
    # ----------------------------------------------

    def build_layout(self):

        self.shell = tk.Frame(
            self.root,
            bg=BACKGROUND,
        )

        self.shell.pack(
            fill="both",
            expand=True,
        )

        self.sidebar = tk.Frame(
            self.shell,
            bg=BLUE,
            width=260,
        )

        self.sidebar.pack(
            side="left",
            fill="y",
        )

        self.sidebar.pack_propagate(False)

        self.main = tk.Frame(
            self.shell,
            bg=BACKGROUND,
        )

        self.main.pack(
            side="left",
            fill="both",
            expand=True,
        )

        self.build_sidebar()
        self.build_header()

        self.content = tk.Frame(
            self.main,
            bg=BACKGROUND,
        )

        self.content.pack(
            fill="both",
            expand=True,
        )

    # ----------------------------------------------
    # SIDEBAR
    # ----------------------------------------------

    def build_sidebar(self):

        brand = tk.Frame(
            self.sidebar,
            bg=BLUE,
        )

        brand.pack(
            fill="x",
            padx=24,
            pady=(38, 40),
        )

        tk.Label(
            brand,
            text="ASAT",
            bg=BLUE,
            fg=WHITE,
            font=("Segoe UI", 31, "bold"),
            anchor="w",
        ).pack(
            fill="x",
        )

        tk.Label(
            brand,
            text="Aldron Security\nAssessment Toolkit",
            bg=BLUE,
            fg="#DBE5FF",
            font=("Segoe UI", 10),
            anchor="w",
            justify="left",
        ).pack(
            fill="x",
            pady=(5, 0),
        )

        pages = [
            (
                "dashboard",
                "Security Dashboard",
                self.show_dashboard,
            ),
            (
                "assessment",
                "Windows Assessment",
                self.show_assessment,
            ),
            (
                "diagnostics",
                "Advanced Diagnostics",
                self.show_diagnostics,
            ),
            (
                "history",
                "Report History",
                self.show_history,
            ),
        ]

        for key, title, callback in pages:

            button = tk.Button(
                self.sidebar,
                text=title,
                command=callback,
                anchor="w",
                relief="flat",
                borderwidth=0,
                bg=BLUE,
                fg=WHITE,
                activebackground=BLUE_DARK,
                activeforeground=WHITE,
                font=("Segoe UI", 11),
                padx=30,
                pady=18,
                cursor="hand2",
            )

            button.pack(
                fill="x",
                padx=12,
                pady=3,
            )

            self.nav_buttons[key] = button

        tk.Label(
            self.sidebar,
            text=COMPANY,
            bg=BLUE,
            fg=WHITE,
            font=("Segoe UI", 9, "bold"),
        ).pack(
            side="bottom",
            anchor="w",
            padx=25,
            pady=24,
        )

    # ----------------------------------------------
    # TOP HEADER
    # ----------------------------------------------

    def build_header(self):

        header = tk.Frame(
            self.main,
            bg=WHITE,
            height=145,
        )

        header.pack(
            fill="x",
        )

        header.pack_propagate(False)

        inner = tk.Frame(
            header,
            bg=WHITE,
        )

        inner.pack(
            fill="both",
            expand=True,
            padx=35,
            pady=22,
        )

        if self.logo_image is not None:

            tk.Label(
                inner,
                image=self.logo_image,
                bg=WHITE,
            ).pack(
                side="left",
                padx=(0, 25),
            )

        text_area = tk.Frame(
            inner,
            bg=WHITE,
        )

        text_area.pack(
            side="left",
            fill="both",
            expand=True,
        )

        tk.Label(
            text_area,
            text=COMPANY,
            bg=WHITE,
            fg=BLUE,
            font=("Segoe UI", 23, "bold"),
            anchor="w",
        ).pack(
            fill="x",
        )

        tk.Label(
            text_area,
            text=TAGLINE,
            bg=WHITE,
            fg=MUTED,
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(
            fill="x",
            pady=(8, 0),
        )

        tk.Label(
            header,
            bg=BORDER,
            height=1,
        ).pack(
            side="bottom",
            fill="x",
        )

    # ----------------------------------------------
    # PAGE UTILITIES
    # ----------------------------------------------

    def clear_page(self, name):

        self.active_page = name

        for child in self.content.winfo_children():
            child.destroy()

        for key, button in self.nav_buttons.items():

            button.configure(
                bg=(
                    BLUE_DARK
                    if key == name
                    else BLUE
                )
            )

    def page_heading(self, title, subtitle):

        area = tk.Frame(
            self.content,
            bg=BACKGROUND,
        )

        area.pack(
            fill="x",
            padx=30,
            pady=(25, 15),
        )

        tk.Label(
            area,
            text=title,
            bg=BACKGROUND,
            fg=BLUE,
            font=("Segoe UI", 23, "bold"),
            anchor="w",
        ).pack(
            fill="x",
        )

        tk.Label(
            area,
            text=subtitle,
            bg=BACKGROUND,
            fg=MUTED,
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(
            fill="x",
            pady=(7, 0),
        )

    def panel(self, parent=None):

        if parent is None:
            parent = self.content

        return tk.Frame(
            parent,
            bg=WHITE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )

    def action_button(
        self,
        parent,
        title,
        callback,
        primary=False,
    ):

        return tk.Button(
            parent,
            text=title,
            command=callback,
            bg=BLUE if primary else BLUE_LIGHT,
            fg=WHITE if primary else BLUE_DARK,
            activebackground=BLUE_DARK,
            activeforeground=WHITE,
            relief="flat",
            borderwidth=0,
            padx=20,
            pady=13,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )

    # ----------------------------------------------
    # DASHBOARD
    # ----------------------------------------------

    def show_dashboard(self):

        self.clear_page("dashboard")

        self.page_heading(
            "Security Dashboard",
            "Windows endpoint security overview",
        )

        metric_row = tk.Frame(
            self.content,
            bg=BACKGROUND,
        )

        metric_row.pack(
            fill="x",
            padx=30,
            pady=(0, 18),
        )

        metrics = [
            ("CHECKS", "checks"),
            ("PASSED", "passed"),
            ("REVIEW", "review"),
            ("OTHER", "other"),
        ]

        for index, (title, key) in enumerate(metrics):

            metric_row.grid_columnconfigure(
                index,
                weight=1,
                uniform="metrics",
            )

            card = self.panel(metric_row)

            card.grid(
                row=0,
                column=index,
                sticky="nsew",
                padx=(0, 12 if index < 3 else 0),
            )

            tk.Label(
                card,
                text=title,
                bg=WHITE,
                fg=MUTED,
                font=("Segoe UI", 10, "bold"),
            ).pack(
                anchor="w",
                padx=22,
                pady=(19, 10),
            )

            value = tk.Label(
                card,
                text="—",
                bg=WHITE,
                fg=BLUE,
                font=("Segoe UI", 30, "bold"),
            )

            value.pack(
                anchor="w",
                padx=22,
                pady=(0, 20),
            )

            self.metric_labels[key] = value

        actions = self.panel()

        actions.pack(
            fill="x",
            padx=30,
            pady=(0, 18),
        )

        tk.Label(
            actions,
            text="Quick Actions",
            bg=WHITE,
            fg=TEXT,
            font=("Segoe UI", 16, "bold"),
        ).pack(
            anchor="w",
            padx=22,
            pady=(20, 10),
        )

        buttons = tk.Frame(
            actions,
            bg=WHITE,
        )

        buttons.pack(
            anchor="w",
            padx=22,
            pady=(0, 22),
        )

        self.action_button(
            buttons,
            "Run Security Assessment",
            lambda: self.start_assessment("scan-local"),
            primary=True,
        ).pack(
            side="left",
            padx=(0, 10),
        )

        self.action_button(
            buttons,
            "Advanced Diagnostics",
            lambda: self.start_assessment("diagnostics"),
        ).pack(
            side="left",
            padx=(0, 10),
        )

        self.action_button(
            buttons,
            "Open Reports",
            self.open_reports_folder,
        ).pack(
            side="left",
        )

        status_panel = self.panel()

        status_panel.pack(
            fill="x",
            padx=30,
            pady=(0, 18),
        )

        tk.Label(
            status_panel,
            text="Assessment Status",
            bg=WHITE,
            fg=TEXT,
            font=("Segoe UI", 14, "bold"),
        ).pack(
            anchor="w",
            padx=22,
            pady=(18, 8),
        )

        tk.Label(
            status_panel,
            textvariable=self.status_var,
            bg=WHITE,
            fg=MUTED,
            font=("Segoe UI", 10),
        ).pack(
            anchor="w",
            padx=22,
        )

        self.progress = ttk.Progressbar(
            status_panel,
            style="ASAT.Horizontal.TProgressbar",
            mode="indeterminate",
        )

        self.progress.pack(
            fill="x",
            padx=22,
            pady=(12, 18),
        )

        if self.running:
            self.progress.start(15)

        tk.Label(
            self.content,
            text="Recent Reports",
            bg=BACKGROUND,
            fg=BLUE,
            font=("Segoe UI", 15, "bold"),
        ).pack(
            anchor="w",
            padx=30,
            pady=(0, 8),
        )

        recent = self.panel()

        recent.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=(0, 22),
        )

        self.recent_list = tk.Listbox(
            recent,
            font=("Segoe UI", 10),
            bg=WHITE,
            fg=TEXT,
            borderwidth=0,
            highlightthickness=0,
            selectbackground=BLUE,
            selectforeground=WHITE,
        )

        self.recent_list.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=12,
        )

        self.recent_list.bind(
            "<Double-Button-1>",
            lambda event: self.open_recent_report(),
        )

        self.refresh_metrics()
        self.refresh_reports()

    # ----------------------------------------------
    # WINDOWS ASSESSMENT PAGE
    # ----------------------------------------------

    def show_assessment(self):

        self.clear_page("assessment")

        self.page_heading(
            "Windows Security Assessment",
            "Read-only endpoint configuration checks",
        )

        card = self.panel()

        card.pack(
            fill="x",
            padx=30,
            pady=15,
        )

        tk.Label(
            card,
            text="Local Security Assessment",
            bg=WHITE,
            fg=TEXT,
            font=("Segoe UI", 17, "bold"),
        ).pack(
            anchor="w",
            padx=25,
            pady=(25, 10),
        )

        description = (
            "Evaluate available Windows security settings, "
            "including endpoint protection, firewall, "
            "encryption and related configuration evidence."
        )

        tk.Label(
            card,
            text=description,
            bg=WHITE,
            fg=MUTED,
            font=("Segoe UI", 11),
            wraplength=650,
            justify="left",
        ).pack(
            anchor="w",
            padx=25,
            pady=(0, 20),
        )

        self.action_button(
            card,
            "Start Windows Assessment",
            lambda: self.start_assessment("scan-local"),
            primary=True,
        ).pack(
            anchor="w",
            padx=25,
            pady=(0, 25),
        )

        self.add_status_section()

    # ----------------------------------------------
    # DIAGNOSTICS PAGE
    # ----------------------------------------------

    def show_diagnostics(self):

        self.clear_page("diagnostics")

        self.page_heading(
            "Advanced Diagnostics",
            "Detailed Windows configuration inventory",
        )

        card = self.panel()

        card.pack(
            fill="x",
            padx=30,
            pady=15,
        )

        tk.Label(
            card,
            text="Diagnostic Evidence Collection",
            bg=WHITE,
            fg=TEXT,
            font=("Segoe UI", 17, "bold"),
        ).pack(
            anchor="w",
            padx=25,
            pady=(25, 10),
        )

        description = (
            "Collect operating system, Defender, firewall, "
            "TPM, Secure Boot, local account, startup, "
            "software and listening-port evidence."
        )

        tk.Label(
            card,
            text=description,
            bg=WHITE,
            fg=MUTED,
            font=("Segoe UI", 11),
            wraplength=650,
            justify="left",
        ).pack(
            anchor="w",
            padx=25,
            pady=(0, 20),
        )

        self.action_button(
            card,
            "Run Advanced Diagnostics",
            lambda: self.start_assessment("diagnostics"),
            primary=True,
        ).pack(
            anchor="w",
            padx=25,
            pady=(0, 25),
        )

        self.add_status_section()

    def add_status_section(self):

        card = self.panel()

        card.pack(
            fill="x",
            padx=30,
            pady=15,
        )

        tk.Label(
            card,
            text="Current Activity",
            bg=WHITE,
            fg=TEXT,
            font=("Segoe UI", 14, "bold"),
        ).pack(
            anchor="w",
            padx=20,
            pady=(18, 10),
        )

        tk.Label(
            card,
            textvariable=self.status_var,
            bg=WHITE,
            fg=MUTED,
            font=("Segoe UI", 11),
            wraplength=650,
        ).pack(
            anchor="w",
            padx=20,
            pady=(0, 20),
        )

    # ----------------------------------------------
    # REPORT HISTORY
    # ----------------------------------------------

    def show_history(self):

        self.clear_page("history")

        self.page_heading(
            "Report History",
            "Browse previous ASAT assessments",
        )

        controls = tk.Frame(
            self.content,
            bg=BACKGROUND,
        )

        controls.pack(
            fill="x",
            padx=30,
            pady=(0, 15),
        )

        self.action_button(
            controls,
            "Open Selected Report",
            self.open_selected_report,
            primary=True,
        ).pack(
            side="left",
            padx=(0, 10),
        )

        self.action_button(
            controls,
            "Refresh Reports",
            self.refresh_reports,
        ).pack(
            side="left",
            padx=(0, 10),
        )

        self.action_button(
            controls,
            "Open Reports Folder",
            self.open_reports_folder,
        ).pack(
            side="left",
        )

        card = self.panel()

        card.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=(0, 25),
        )

        columns = (
            "name",
            "type",
            "modified",
            "size",
        )

        self.report_tree = ttk.Treeview(
            card,
            columns=columns,
            show="headings",
            style="ASAT.Treeview",
            selectmode="browse",
        )

        headings = {
            "name": "Report Name",
            "type": "Type",
            "modified": "Created / Modified",
            "size": "Size",
        }

        widths = {
            "name": 500,
            "type": 90,
            "modified": 190,
            "size": 90,
        }

        for column in columns:

            self.report_tree.heading(
                column,
                text=headings[column],
            )

            self.report_tree.column(
                column,
                width=widths[column],
                anchor="w",
            )

        scrollbar = ttk.Scrollbar(
            card,
            orient="vertical",
            command=self.report_tree.yview,
        )

        self.report_tree.configure(
            yscrollcommand=scrollbar.set,
        )

        scrollbar.pack(
            side="right",
            fill="y",
        )

        self.report_tree.pack(
            side="left",
            fill="both",
            expand=True,
            padx=12,
            pady=12,
        )

        self.report_tree.bind(
            "<Double-Button-1>",
            lambda event: self.open_selected_report(),
        )

        self.refresh_reports()

    # ----------------------------------------------
    # REPORT REFRESH
    # ----------------------------------------------

    def refresh_reports(self):

        try:
            self.report_paths = report_files()

        except OSError as exc:
            self.status_var.set(
                f"Unable to read reports: {exc}"
            )
            return

        if hasattr(self, "recent_list"):

            try:
                if self.recent_list.winfo_exists():

                    self.recent_list.delete(
                        0,
                        tk.END,
                    )

                    for path in self.report_paths[:12]:
                        self.recent_list.insert(
                            tk.END,
                            path.name,
                        )

            except tk.TclError:
                pass

        if hasattr(self, "report_tree"):

            try:
                if self.report_tree.winfo_exists():

                    for item in self.report_tree.get_children():
                        self.report_tree.delete(item)

                    for index, path in enumerate(
                        self.report_paths
                    ):

                        stat = path.stat()

                        modified = datetime.fromtimestamp(
                            stat.st_mtime
                        ).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )

                        size = f"{stat.st_size / 1024:.1f} KB"

                        self.report_tree.insert(
                            "",
                            "end",
                            iid=str(index),
                            values=(
                                path.name,
                                path.suffix.upper(),
                                modified,
                                size,
                            ),
                        )

            except (tk.TclError, OSError):
                pass

    # ----------------------------------------------
    # DASHBOARD METRICS
    # ----------------------------------------------

    def refresh_metrics(self):

        path, counts = latest_assessment()

        if path is None:
            values = {
                "checks": "—",
                "passed": "—",
                "review": "—",
                "other": "—",
            }

            self.last_report_var.set(
                "No completed assessment found"
            )

        else:
            total = sum(counts.values())

            values = {
                "checks": str(total),
                "passed": str(counts["PASS"]),
                "review": str(counts["REVIEW"]),
                "other": str(
                    counts["FAIL"] + counts["UNKNOWN"]
                ),
            }

            self.last_report_var.set(
                path.name
            )

        for key, label in self.metric_labels.items():

            try:
                if label.winfo_exists():
                    label.configure(
                        text=values[key]
                    )

            except tk.TclError:
                pass

    # ----------------------------------------------
    # REPORT OPENING
    # ----------------------------------------------

    def open_selected_report(self):

        if not hasattr(self, "report_tree"):
            return

        selection = self.report_tree.selection()

        if not selection:
            messagebox.showinfo(
                "ASAT",
                "Select a report first.",
            )
            return

        try:
            index = int(selection[0])
            path = self.report_paths[index]
            open_local_file(path)

        except (
            IndexError,
            ValueError,
            OSError,
        ) as exc:

            messagebox.showerror(
                "Report Error",
                str(exc),
            )

    def open_recent_report(self):

        selection = self.recent_list.curselection()

        if not selection:
            return

        try:
            path = self.report_paths[selection[0]]
            open_local_file(path)

        except (
            IndexError,
            ValueError,
            OSError,
        ) as exc:

            messagebox.showerror(
                "Report Error",
                str(exc),
            )

    def open_reports_folder(self):

        try:
            REPORT_DIRECTORY.mkdir(
                parents=True,
                exist_ok=True,
            )

            if os.name == "nt":
                os.startfile(
                    str(REPORT_DIRECTORY)
                )

            else:
                webbrowser.open(
                    REPORT_DIRECTORY.as_uri()
                )

        except OSError as exc:
            messagebox.showerror(
                "ASAT",
                str(exc),
            )

    # ----------------------------------------------
    # ASSESSMENT EXECUTION
    # ----------------------------------------------

    def start_assessment(self, command):

        if self.running:

            messagebox.showwarning(
                "Assessment Already Running",
                "Wait for the current assessment "
                "to finish before starting another.",
            )

            return

        if command not in {
            "scan-local",
            "diagnostics",
        }:
            return

        self.running = True

        self.current_command = command

        self.process_started = time.monotonic()

        self.process_timeout = (
            ASSESSMENT_TIMEOUT_SECONDS
            if command == "scan-local"
            else DIAGNOSTICS_TIMEOUT_SECONDS
        )

        self.status_var.set(
            f"Starting {command}..."
        )

        if hasattr(self, "progress"):

            try:
                if self.progress.winfo_exists():
                    self.progress.start(15)

            except tk.TclError:
                pass

        thread = threading.Thread(
            target=self.assessment_worker,
            args=(command,),
            daemon=True,
        )

        thread.start()

    def assessment_worker(self, command):

        """
        Execute the existing ASAT CLI in a
        separate process.

        No Tkinter calls are made from this thread.
        """

        args = [
            sys.executable,
            "-m",
            "asat",
            command,
        ]

        try:
            process = subprocess.Popen(
                args,
                cwd=str(APP_DIRECTORY),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=(
                    subprocess.CREATE_NO_WINDOW
                    if os.name == "nt"
                    else 0
                ),
            )

            self.process = process

            try:
                output, _ = process.communicate(
                    timeout=self.process_timeout
                )

                self.events.put(
                    (
                        "finished",
                        process.returncode,
                        output[-12000:],
                    )
                )

            except subprocess.TimeoutExpired:

                process.kill()

                output, _ = process.communicate()

                self.events.put(
                    (
                        "timeout",
                        -1,
                        output[-12000:],
                    )
                )

        except Exception as exc:

            self.events.put(
                (
                    "error",
                    -1,
                    f"{type(exc).__name__}: {exc}",
                )
            )

        finally:
            self.process = None

    # ----------------------------------------------
    # PROCESS EVENTS
    # ----------------------------------------------

    def poll_events(self):

        try:
            while True:

                event_type, returncode, output = (
                    self.events.get_nowait()
                )

                if event_type == "finished":

                    self.finish_assessment(
                        returncode,
                        output,
                    )

                elif event_type == "timeout":

                    self.running = False

                    self.status_var.set(
                        "Assessment exceeded its time limit."
                    )

                    self.stop_progress()

                    self.write_activity_log(
                        "TIMEOUT",
                        output,
                    )

                    messagebox.showwarning(
                        "ASAT Timeout",
                        "The assessment exceeded its "
                        "configured time limit.\n\n"
                        "Check the activity log for details.",
                    )

                elif event_type == "error":

                    self.running = False

                    self.status_var.set(
                        "Assessment failed to start."
                    )

                    self.stop_progress()

                    self.write_activity_log(
                        "ERROR",
                        output,
                    )

                    messagebox.showerror(
                        "ASAT Error",
                        output,
                    )

        except queue.Empty:
            pass

        self.root.after(
            PROCESS_POLL_INTERVAL_MS,
            self.poll_events,
        )

    def finish_assessment(
        self,
        returncode,
        output,
    ):

        self.running = False

        self.stop_progress()

        self.write_activity_log(
            f"EXIT-{returncode}",
            output,
        )

        self.refresh_reports()
        self.refresh_metrics()

        if returncode == 0:

            self.status_var.set(
                "Assessment completed successfully."
            )

        else:

            self.status_var.set(
                f"Assessment failed (exit {returncode})."
            )

            messagebox.showerror(
                "ASAT Assessment Failed",
                "The assessment returned an error.\n\n"
                "Review the activity log in the "
                "ASAT logs folder.",
            )

    def stop_progress(self):

        if hasattr(self, "progress"):

            try:
                if self.progress.winfo_exists():
                    self.progress.stop()

            except tk.TclError:
                pass

    # ----------------------------------------------
    # ACTIVITY LOGGING
    # ----------------------------------------------

    def write_activity_log(
        self,
        status,
        output,
    ):

        timestamp = datetime.now().strftime(
            "%Y%m%d-%H%M%S"
        )

        path = (
            LOG_DIRECTORY
            / f"ASAT-DESKTOP-{timestamp}.log"
        )

        try:
            path.write_text(
                (
                    f"ASAT Desktop Activity\n"
                    f"Time: {timestamp}\n"
                    f"Command: {self.current_command}\n"
                    f"Status: {status}\n\n"
                    f"{output}\n"
                ),
                encoding="utf-8",
            )

        except OSError:
            pass

    # ----------------------------------------------
    # AUTOMATIC REFRESH
    # ----------------------------------------------

    def periodic_refresh(self):

        self.refresh_reports()
        self.refresh_metrics()

        if self.running and self.process_started:

            elapsed = int(
                time.monotonic()
                - self.process_started
            )

            self.status_var.set(
                f"Assessment running: {elapsed} seconds"
            )

        self.root.after(
            REFRESH_INTERVAL_MS,
            self.periodic_refresh,
        )

    # ----------------------------------------------
    # APPLICATION SHUTDOWN
    # ----------------------------------------------

    def close_application(self):

        if self.running:

            approved = messagebox.askyesno(
                "ASAT",
                "An assessment is running.\n\n"
                "Close ASAT and stop the assessment?",
            )

            if not approved:
                return

            if self.process is not None:

                try:
                    self.process.kill()

                except OSError:
                    pass

        self.root.destroy()


# ==================================================
# APPLICATION ENTRY POINT
# ==================================================


# ============================================================
# ASAT DASHBOARD REFRESH ENHANCEMENT
# ============================================================

def asat_install_dashboard_refresh():
    original = Desktop.periodic_refresh

    def improved_refresh(self):
        try:
            self.refresh_reports()
        except Exception as exc:
            print("ASAT report refresh:", exc)

        try:
            self.refresh_metrics()
        except Exception as exc:
            print("ASAT metric refresh:", exc)

        try:
            self.root.after(
                5000,
                self.periodic_refresh,
            )
        except Exception:
            pass

    Desktop.periodic_refresh = improved_refresh

    original_finish = Desktop.finish_assessment

    def improved_finish(self, *args, **kwargs):
        result = original_finish(
            self,
            *args,
            **kwargs,
        )

        try:
            self.refresh_reports()
            self.refresh_metrics()
        except Exception as exc:
            print("ASAT completion refresh:", exc)

        return result

    Desktop.finish_assessment = improved_finish


asat_install_dashboard_refresh()



import asat_dashboard_repair
asat_dashboard_repair.install(Desktop)



import asat_updates_1_2
asat_updates_1_2.install(Desktop)


def main():

    root = tk.Tk()

    Desktop(root)

    root.mainloop()


if __name__ == "__main__":
    main()
