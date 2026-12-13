
"""
ASAT Phase 3
Dashboard synchronization and assessment lifecycle.

Aldron Technologies
"""

import json
import logging
import threading
import time
from pathlib import Path

import asat_phase2


LOGGER = logging.getLogger("asat.phase3")


class DashboardController:

    def __init__(self, root, refresh_callback=None):
        self.root = root
        self.refresh_callback = refresh_callback

        self.active = True
        self.running = False

        self.last_summary = {}
        self.last_reports = []

        self.refresh_interval = 10000

        self.runner = asat_phase2.AssessmentRunner()

        self._refresh_job = None
        self._completion_queue = []

        self._queue_lock = threading.Lock()

    def start(self):
        self.refresh()
        self.schedule_refresh()

    def stop(self):
        self.active = False

        if self._refresh_job is not None:
            try:
                self.root.after_cancel(
                    self._refresh_job
                )
            except Exception:
                pass

    def schedule_refresh(self):
        if not self.active:
            return

        self._refresh_job = self.root.after(
            self.refresh_interval,
            self._scheduled_refresh
        )

    def _scheduled_refresh(self):
        self.refresh()
        self.schedule_refresh()

    def refresh(self):
        try:
            summary = asat_phase2.assessment_summary()

            reports = asat_phase2.list_reports()

            self.last_summary = summary
            self.last_reports = reports

            if self.refresh_callback:
                self.refresh_callback(
                    summary,
                    reports,
                )

            return summary

        except Exception:
            LOGGER.exception(
                "Dashboard refresh failed"
            )
            return {}

    def run_assessment(
        self,
        command,
        on_status=None,
        on_complete=None,
        on_error=None,
        timeout=180,
    ):
        if self.running:
            raise RuntimeError(
                "An assessment is already running"
            )

        self.running = True

        if on_status:
            on_status("Assessment running")

        def completed(output):
            self._enqueue(
                "complete",
                output,
                on_status,
                on_complete,
                on_error,
            )

        def failed(error):
            self._enqueue(
                "error",
                error,
                on_status,
                on_complete,
                on_error,
            )

        try:
            self.runner.start(
                command,
                on_complete=completed,
                on_error=failed,
                timeout=timeout,
            )

        except Exception:
            self.running = False
            raise

        self.root.after(
            200,
            self._process_events,
        )

    def _enqueue(
        self,
        event,
        payload,
        on_status,
        on_complete,
        on_error,
    ):
        with self._queue_lock:
            self._completion_queue.append(
                (
                    event,
                    payload,
                    on_status,
                    on_complete,
                    on_error,
                )
            )

    def _process_events(self):
        with self._queue_lock:
            events = list(self._completion_queue)
            self._completion_queue.clear()

        for (
            event,
            payload,
            on_status,
            on_complete,
            on_error,
        ) in events:

            self.running = False

            self.refresh()

            if event == "complete":
                if on_status:
                    on_status("Assessment completed")

                if on_complete:
                    on_complete(payload)

            else:
                if on_status:
                    on_status("Assessment failed")

                if on_error:
                    on_error(payload)

        if self.running and self.active:
            self.root.after(
                200,
                self._process_events,
            )


def report_statistics():
    return asat_phase2.assessment_summary()


def report_history():
    return asat_phase2.list_reports()


def open_selected_report(path):
    return asat_phase2.open_report(path)


def phase3_status():
    return {
        "phase": 3,
        "dashboard_refresh_seconds": 10,
        "assessment_timeout_seconds": 180,
        "reports": len(report_history()),
        "statistics": report_statistics(),
    }


if __name__ == "__main__":
    print(
        json.dumps(
            phase3_status(),
            indent=2,
        )
    )
