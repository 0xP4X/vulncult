"""The production worker process: schedules and daily tasks, no on-demand queue."""
from __future__ import annotations

import tomllib
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.core.management import call_command
from django.test import SimpleTestCase


class WorkerCommandTests(SimpleTestCase):
    @mock.patch("scanner.ledger.maybe_checkpoint")
    @mock.patch("scanner.management.commands.process_assessment_jobs.run_daily_tasks", return_value=False)
    @mock.patch("scanner.management.commands.process_assessment_jobs.process_due_schedules", return_value=0)
    @mock.patch("scanner.management.commands.process_assessment_jobs.process_queued_jobs")
    def test_schedules_only_skips_the_on_demand_queue(self, queued, due, daily, checkpoint):
        call_command("process_assessment_jobs", "--once", "--schedules-only")
        queued.assert_not_called()
        due.assert_called_once()
        daily.assert_called_once()

    @mock.patch("scanner.ledger.maybe_checkpoint")
    @mock.patch("scanner.management.commands.process_assessment_jobs.run_daily_tasks", return_value=False)
    @mock.patch("scanner.management.commands.process_assessment_jobs.process_due_schedules", return_value=0)
    def test_once_runs_the_daily_tasks_inline(self, due, daily, checkpoint):
        call_command("process_assessment_jobs", "--once", "--schedules-only")
        daily.assert_called_once_with(background=False)

    @mock.patch("scanner.ledger.maybe_checkpoint")
    @mock.patch(
        "scanner.management.commands.process_assessment_jobs.run_daily_tasks",
        side_effect=RuntimeError("daily broke"),
    )
    @mock.patch("scanner.management.commands.process_assessment_jobs.process_due_schedules", return_value=0)
    def test_daily_task_failure_never_stops_the_loop(self, due, daily, checkpoint):
        with self.assertLogs("scanner.management.commands.process_assessment_jobs", "ERROR"):
            call_command("process_assessment_jobs", "--once", "--schedules-only")
        daily.assert_called_once()

    def test_fly_config_runs_a_worker(self):
        cfg = tomllib.loads(Path(settings.BASE_DIR, "fly.toml").read_text())
        self.assertIn("process_assessment_jobs --schedules-only", cfg["processes"]["worker"])
        self.assertIn("gunicorn", cfg["processes"]["app"])
        self.assertEqual(cfg["http_service"]["processes"], ["app"])
