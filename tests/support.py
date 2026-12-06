"""
Shared test setup. Use it in any test module that runs the app or the AI:

    from tests import support
    def setUpModule(): support.start()
    def tearDownModule(): support.stop()

While started:
  * no request reaches Groq or Ollama (tests are fast, work offline and never
    send data anywhere, even if GROQ_API_KEY is set in your terminal);
  * results are saved to a temporary file, never to the real
    sentrylog_results.json in the project folder.
It also puts scripts/ on the import path (make_sample_pcap, generate_logs...).
"""
from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT, ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

_patchers: list = []
_tmp = None


def start() -> None:
    global _tmp
    if _patchers:
        return
    import requests
    import app

    _tmp = tempfile.mkdtemp(prefix="sentrylog-test-")
    offline = requests.ConnectionError("tests run offline")
    _patchers.extend([
        mock.patch("ai_analyzer.requests.post", side_effect=offline),
        mock.patch("ai_analyzer.requests.get", side_effect=offline),
        mock.patch.object(app, "RESULTS_FILE", Path(_tmp) / "results.json"),
    ])
    for p in _patchers:
        p.start()


def stop() -> None:
    global _tmp
    while _patchers:
        _patchers.pop().stop()
    if _tmp:
        shutil.rmtree(_tmp, ignore_errors=True)
        _tmp = None
