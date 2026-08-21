import tempfile
import time
import unittest
from pathlib import Path

from tunnelboard.localization import message
from tunnelboard.operations import OperationExecutor, OperationStore


class OperationTestCase(unittest.TestCase):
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
