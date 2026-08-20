import tempfile
import time
import unittest
from pathlib import Path

from tunnelboard.operations import OperationExecutor, OperationStore, sanitize_message


class OperationTestCase(unittest.TestCase):
    def test_operation_progress_and_result_are_persisted(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = OperationStore(Path(temporary) / "operations.sqlite3")
            executor = OperationExecutor(store, max_workers=1)
            operation = executor.submit(
                "test",
                lambda update: (update("working", "Safe progress"), {"ok": True})[1],
            )
            deadline = time.monotonic() + 2
            record = store.get(operation.id)
            while record.status not in {"succeeded", "failed"} and time.monotonic() < deadline:
                time.sleep(0.01)
                record = store.get(operation.id)
            executor.shutdown()
            self.assertEqual(record.status, "succeeded")
            self.assertEqual(record.result, {"ok": True})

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
                message="Starting alpha",
            )
            settled = store.create("start")
            store.update(
                settled.id, status="succeeded", step="complete", message="Done"
            )

            reopened = OperationStore(path)
            self.assertEqual(reopened.abandon_running(), 1)

            record = reopened.get(interrupted.id)
            self.assertEqual(record.status, "failed")
            self.assertIn("interrupted", record.error)
            # A settled record is history and is left exactly as it was.
            self.assertEqual(reopened.get(settled.id).status, "succeeded")
            self.assertEqual(reopened.abandon_running(), 0)

    def test_errors_are_sanitized_and_bounded(self):
        self.assertEqual(sanitize_message("first\nsecond\x00"), "first second")
        self.assertEqual(len(sanitize_message("x" * 1000)), 500)


if __name__ == "__main__":
    unittest.main()
