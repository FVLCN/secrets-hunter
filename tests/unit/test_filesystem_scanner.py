import unittest
from pathlib import Path
from unittest.mock import Mock, call

from secrets_hunter.config import DEFAULT_SCAN_OPTIONS
from secrets_hunter.models import FileLocation, ScanFailure, ScanResult
from secrets_hunter.scanning.cancellation import ScanCancellation
from secrets_hunter.scanning.control import ScanControl
from secrets_hunter.scanning.modes.filesystem.collector import FilesystemCollector
from secrets_hunter.scanning.modes.filesystem.reader import FileReader
from secrets_hunter.scanning.modes.filesystem.scanner import FilesystemScanner
from secrets_hunter.scanning.progress import NullScanProgressObserver
from secrets_hunter.scanning.session import ScanSession
from secrets_hunter.scanning.source_identity import SourceIdentity
from secrets_hunter.scanning.source_scanner import SourceScanner
from secrets_hunter.scanning.work import ScanWorkItem


class TestFilesystemScanner(unittest.TestCase):
    def setUp(self):
        self.test_file = Path(__file__).resolve()
        self.root = self.test_file.parent
        self.collector = Mock(spec=FilesystemCollector)
        self.reader = Mock(spec=FileReader)
        self.source_scanner = Mock(spec=SourceScanner)
        self.session = ScanSession(
            options=DEFAULT_SCAN_OPTIONS,
            control=ScanControl(ScanCancellation(), NullScanProgressObserver()),
            executor=Mock(),
            source_scanner=self.source_scanner,
        )

    def make_plan(self, target, entries):
        self.collector.iter_entries.return_value = iter(entries)
        scanner = FilesystemScanner(self.session, self.collector, self.reader, str(target))
        return scanner.create_work_plan()

    def test_collector_failure_is_a_plan_event(self):
        target = self.root / "missing.env"
        failure = ScanFailure(label=str(target), message="file does not exist")

        plan = self.make_plan(target, [failure])

        self.assertEqual(plan.total_items, 1)
        self.assertEqual(tuple(plan.events), (failure,))
        self.reader.read_file.assert_not_called()
        self.source_scanner.scan.assert_not_called()

    def test_single_source_depends_on_target_type(self):
        for target, single_source in ((self.test_file, True), (self.root, False)):
            with self.subTest(target=target):
                plan = self.make_plan(target, [self.test_file])

                self.assertEqual(plan.total_items, 1)
                self.assertEqual(plan.single_source, single_source)
                item, = plan.events
                self.assertIsInstance(item, ScanWorkItem)
                self.assertEqual(item.label, str(self.test_file))

    def test_directory_work_items_scan_their_own_files(self):
        paths = (self.root / "a.env", self.root / "nested" / "b.env")
        line_streams = (iter(["first\n"]), iter(["second\n"]))
        self.reader.read_file.side_effect = line_streams
        results = (
            ScanResult(total_items=1, attempted_items=1, successful_items=1),
            ScanResult(total_items=1, attempted_items=1, aborted=True),
        )
        self.source_scanner.scan.side_effect = results

        plan = self.make_plan(self.root, paths)
        items = tuple(plan.events)

        self.assertEqual(plan.total_items, 2)
        self.assertEqual([item.label for item in items], [str(path) for path in paths])
        self.reader.read_file.assert_not_called()
        self.assertEqual(tuple(item.run() for item in items), results)
        self.assertEqual(self.reader.read_file.call_args_list, [call(path) for path in paths])
        expected_scans = [
            call(lines, SourceIdentity(
                display_label=str(path),
                location=FileLocation(path=str(path.relative_to(self.root)), line=1),
            ))
            for path, lines in zip(paths, line_streams, strict=True)
        ]
        self.assertEqual(self.source_scanner.scan.call_args_list, expected_scans)
