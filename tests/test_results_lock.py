"""
Regression test: saving results from several threads at once must not crash.

The web server runs each request in its own thread. Before RESULTS_LOCK was
added, this exact test produced ~200 "OrderedDict mutated during iteration"
errors in 5 seconds.
Run:  python -m unittest tests.test_results_lock -v
"""
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import app  # noqa: E402



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class ResultsLockTests(unittest.TestCase):
    def test_parallel_saves_do_not_crash_or_corrupt_the_file(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(app, "RESULTS_FILE", Path(tmp) / "results.json"), \
                mock.patch.object(app, "RESULTS", app.OrderedDict()):
            errors, stop = [], time.time() + 2
            payload = {"kind": "firewall", "rows": list(range(3000))}

            def saver():
                while time.time() < stop:
                    try:
                        app._save(dict(payload))
                        app._persist()
                    except Exception as exc:          # pragma: no cover - the bug
                        errors.append(repr(exc))

            threads = [threading.Thread(target=saver) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            self.assertLessEqual(len(app.RESULTS), app.MAX_KEPT_RESULTS)
            saved = json.loads(app.RESULTS_FILE.read_text(encoding="utf-8"))
            self.assertEqual(set(saved), set(app.RESULTS))


if __name__ == "__main__":
    unittest.main()
