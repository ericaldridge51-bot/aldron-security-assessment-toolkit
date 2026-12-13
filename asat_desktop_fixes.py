
"""ASAT desktop enhancements: reporting and branding."""
import ctypes
import json
import os
import tkinter as tk
from collections import Counter
from pathlib import Path

def install_icon(window):
    """Set the Windows window/taskbar icon."""
    if os.name == "nt":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                "AldronTechnologies.ASAT.Desktop"
            )
        except (AttributeError, OSError):
            pass

    try:
        from importlib.resources import files
        icon = files("asat_data").joinpath("asat_icon.png")
        with icon.open("rb") as source:
            import base64
            encoded = base64.b64encode(source.read())
        window._asat_icon = tk.PhotoImage(data=encoded)
        window.root.iconphoto(True, window._asat_icon)
    except (OSError, ValueError, tk.TclError,
            ImportError, TypeError):
        pass

def latest_metrics(folder):
    """Read the newest usable Windows assessment JSON."""
    folder = Path(folder)
    candidates = sorted(
        folder.glob("ASAT-WINDOWS-LOCAL-*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True
    )
    for path in candidates:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            counts = extract_counts(payload)
            if counts:
                return counts
        except (OSError, ValueError, TypeError):
            continue
    return None

def extract_counts(obj):
    """Count only explicit security evaluation results."""
    statuses = Counter()
    valid = {"PASS", "FAIL", "REVIEW", "UNKNOWN"}

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key.lower() in ("evaluations", "findings", "checks"):
                    if isinstance(item, (list, dict)):
                        collect(item)
                elif isinstance(item, (dict, list)):
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    def collect(value):
        if isinstance(value, list):
            for item in value:
                collect(item)
        elif isinstance(value, dict):
            status = value.get("status")
            if status is None:
                status = value.get("result")
            if isinstance(status, str) and status.upper() in valid:
                statuses[status.upper()] += 1
            else:
                for item in value.values():
                    if isinstance(item, (dict, list)):
                        collect(item)

    walk(obj)
    return dict(statuses) if statuses else None


def update_dashboard(window):
    """Refresh dashboard metrics from the newest assessment."""
    folder = getattr(window, "folder", None)
    if folder is None:
        return

    metrics = latest_metrics(Path(folder) / "reports")
    if not metrics:
        return

    values = {
        "CHECKS": str(sum(metrics.values())),
        "PASSED": str(metrics.get("PASS", 0)),
        "REVIEW": str(metrics.get("REVIEW", 0)),
        "OTHER": str(
            metrics.get("FAIL", 0) +
            metrics.get("UNKNOWN", 0)
        ),
    }

    def traverse(widget):
        try:
            for child in widget.winfo_children():
                yield child
                yield from traverse(child)
        except tk.TclError:
            return

    for widget in traverse(window.root):
        if not isinstance(widget, tk.Label):
            continue

        try:
            heading = str(widget.cget("text")).strip().upper()
        except tk.TclError:
            continue

        if heading not in values:
            continue

        parent = widget.master
        labels = [
            child for child in parent.winfo_children()
            if isinstance(child, tk.Label) and child is not widget
        ]

        for label in labels:
            try:
                current = str(label.cget("text")).strip()
                if current in ("—", "-", "--") or current.isdigit():
                    label.configure(text=values[heading])
                    break
            except tk.TclError:
                continue


def attach(window):
    install_icon(window)

    def refresh():
        try:
            update_dashboard(window)
        finally:
            try:
                if window.root.winfo_exists():
                    window.root.after(3000, refresh)
            except tk.TclError:
                pass

    window.root.after(300, refresh)
