# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from tunnelboard.errors import TunnelBoardError
from tunnelboard.localization import message
from tunnelboard.operations import OperationExecutor, OperationStore


class OperationTestCase(unittest.TestCase):
    def wait_settled(self, store, operation_id):
        deadline = time.monotonic() + 2
        record = store.get(operation_id)
        while record.status not in {"succeeded", "failed"} and time.monotonic() < deadline:
            time.sleep(0.01)
            record = store.get(operation_id)
        return record

    def test_shutdown_settles_queued_work_and_refuses_new_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store, max_workers=1)
            release = threading.Event()
            running = executor.submit("slow", lambda _update: (release.wait(5), {})[1])
            queued = executor.submit("queued", lambda _update: {})
            executor.shutdown()
            with self.assertRaisesRegex(TunnelBoardError, "shutting down"):
                executor.submit("late", lambda _update: {})
            release.set()
            self.assertEqual(self.wait_settled(store, running.id).status, "succeeded")
            record = self.wait_settled(store, queued.id)
            self.assertEqual(record.status, "failed")
            self.assertEqual(record.error_code, "operation.interrupted")
            # Workers are daemon threads, so a pending wait never holds up an exit.
            self.assertTrue(
                all(
                    thread.daemon
                    for thread in threading.enumerate()
                    if thread.name.startswith("tunnelboard-operation")
                )
            )

    def test_a_result_that_cannot_be_stored_still_settles_the_operation(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store, max_workers=1)
            with redirect_stderr(io.StringIO()):
                operation = executor.submit("odd", lambda _update: {"value": object()})
                record = self.wait_settled(store, operation.id)
            executor.shutdown()
            self.assertEqual(record.status, "failed")

    def test_settled_operations_are_pruned(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "operations.sqlite3"
            store = OperationStore(path)
            for _ in range(5):
                record = store.create("old")
                store.update(
                    record.id,
                    status="succeeded",
                    step="complete",
                    operator_message=message("operation.completed"),
                )
            pending = store.create("pending")
            self.assertEqual(store.prune(keep=2), 3)
            self.assertEqual(store.get(pending.id).status, "queued")
            self.assertEqual(store.prune(retention_days=-1, keep=100), 2)

    def test_operation_progress_and_result_are_persisted(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store, max_workers=1)
            operation = executor.submit(
                "test",
                lambda update: (update("working", "operation.started"), {"ok": True})[1],
            )
            deadline = time.monotonic() + 2
            record = store.get(operation.id)
            while record.status not in {"succeeded", "failed"} and time.monotonic() < deadline:
                time.sleep(0.01)
                record = store.get(operation.id)
            executor.shutdown()
            self.assertEqual(record.status, "succeeded")
            self.assertEqual(record.result, {"ok": True})

    def test_pending_sign_ins_do_not_queue_other_operations(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store)
            released = threading.Event()
            blocked = []
            try:
                # Two connections waiting for the operator to sign in hold their
                # workers for minutes. A stop, removal, or route reapply submitted
                # meanwhile must still run instead of waiting in the queue.
                for _ in range(2):
                    blocked.append(
                        executor.submit("start", lambda _update: (released.wait(5), {})[1])
                    )
                operation = executor.submit("remove_container", lambda _update: {"ok": True})
                deadline = time.monotonic() + 2
                record = store.get(operation.id)
                while record.status != "succeeded" and time.monotonic() < deadline:
                    time.sleep(0.01)
                    record = store.get(operation.id)
                self.assertEqual(record.status, "succeeded")
            finally:
                released.set()
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and any(
                    store.get(item.id).status != "succeeded" for item in blocked
                ):
                    time.sleep(0.01)
                executor.shutdown()

    def test_failed_operations_log_the_stage_and_redacted_cause(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store, max_workers=1)
            record = store.create("apply_routes")
            detail = "invalid_config: unsupported field; password=private-value"

            def work(update):
                update("reloading_sing_box", "operation.routes.activating")
                try:
                    raise ValueError(detail)
                except ValueError as cause:
                    raise TunnelBoardError("route activation failed") from cause

            output = io.StringIO()
            try:
                with redirect_stderr(output):
                    executor._run(record.id, record.kind, work)
            finally:
                executor.shutdown()
            diagnostic = output.getvalue()
            self.assertIn(record.id, diagnostic)
            self.assertIn("apply_routes failed (last step: reloading_sing_box)", diagnostic)
            self.assertIn("invalid_config: unsupported field", diagnostic)
            self.assertIn("route activation failed", diagnostic)
            self.assertNotIn("private-value", diagnostic)
            self.assertIn("[REDACTED]", diagnostic)
            failed = store.get(record.id)
            self.assertEqual(failed.status, "failed")
            self.assertEqual(failed.error_code, "error.invalid_request")
            self.assertNotIn("private-value", str(failed.to_dict()))

    def test_failure_messages_come_from_the_cause_and_unexpected_errors_are_internal(self):
        from tunnelboard.credentials import CredentialStoreError, CredentialStoreReadiness

        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store, max_workers=1)

            def wrapped(_update):
                try:
                    raise CredentialStoreError(CredentialStoreReadiness.LOCKED_OR_DENIED, "get")
                except CredentialStoreError as cause:
                    raise TunnelBoardError("could not read the credential") from cause

            def unexpected(_update):
                raise KeyError("bug")

            try:
                with redirect_stderr(io.StringIO()):
                    for work, expected in (
                        (wrapped, "error.credential_store.locked_or_denied"),
                        (unexpected, "error.internal"),
                    ):
                        record = store.create("start")
                        executor._run(record.id, record.kind, work)
                        self.assertEqual(store.get(record.id).error_code, expected)
            finally:
                executor.shutdown()

    def test_an_operation_a_departed_process_left_running_is_failed(self):
        # A record is advanced by a thread in the process that owns it, so one still
        # marked running when a process starts is not slow: it is orphaned, and the
        # interface would poll it forever. The reloader restarting the application
        # mid-operation is the everyday way this happens.
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "operations.sqlite3"
            store = OperationStore(path)
            interrupted = store.create("start")
            store.update(
                interrupted.id,
                status="running",
                step="starting_container",
                operator_message=message("operation.container.starting"),
            )
            settled = store.create("start")
            store.update(
                settled.id,
                status="succeeded",
                step="complete",
                operator_message=message("operation.completed"),
            )

            reopened = OperationStore(path)
            self.assertEqual(reopened.abandon_running(), 1)

            record = reopened.get(interrupted.id)
            self.assertEqual(record.status, "failed")
            self.assertEqual(record.error_code, "operation.interrupted")
            self.assertEqual(record.error_arguments, {})
            # A settled record is history and is left exactly as it was.
            self.assertEqual(reopened.get(settled.id).status, "succeeded")
            self.assertEqual(reopened.abandon_running(), 0)

    def test_operation_records_contain_no_presentation_prose(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            record = store.create("test")
            self.assertEqual(record.message_code, "operation.queued")
            self.assertEqual(record.message_arguments, {})
            self.assertNotIn("message", record.to_dict())
            self.assertNotIn("error", record.to_dict())


if __name__ == "__main__":
    unittest.main()
