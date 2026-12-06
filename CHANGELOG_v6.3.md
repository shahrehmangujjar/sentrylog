# SentryLog AI v6.3: what changed

Four additions that make the results easier to understand and to take away.
No detection rule was changed: `evaluate.py` still gives 21 found, 0 false alarms, 0 missed.

## 1. Underlined words explain themselves
- New `glossary.py`: a plain-English meaning for all 24 attack types and about 30
  technical words (port, ufw, iptables, HTTPS, DNS, JA4, QUIC, tracker...).
- Point at an underlined word, tap it on a phone, or reach it with the Tab key to see the
  meaning. Works without JavaScript too (the browser's own tooltip).
- A test fails if a new attack type is added without a meaning.

## 2. "Why it was flagged"
- New `reasons.py`: one sentence per finding with the real numbers and the limit crossed,
  e.g. "Tried 73 different ports within 1 minute. The limit is 10 ports in 1 minute."
- Firewall/capture limits come from `thresholds.py`, website limits from the top of
  `website_detector.py`, so the sentence always matches the rule that fired. No AI.
- Shown on the results page, the website page, the network-wide cards, the Markdown report
  and the CSV export.
- Small supporting changes: `detector.detect()` now passes the finding's numbers
  (`details`) to the pipeline, and the website HTTP-flood finding records which flood rule
  fired (`details["rate"]`).

## 3. Save / Export button
- On the firewall/capture results, website results and traffic report pages.
- Choices: Print or save as PDF, table for Excel (CSV), all data (JSON), text report
  (Markdown, where there is one).
- New routes: `/export/<id>.csv`, `/export/<id>.json`, `/export/<id>/traffic.csv`.
- CSV safety: a cell that starts with = + - @ gets a leading apostrophe, so a value from
  the attacker's log line (e.g. `=HYPERLINK(...)` in a user agent) can't run as an Excel
  formula. JSON leaves out internal fields.
- Printing: a print stylesheet hides menus and buttons, opens every folded section and
  keeps tables and charts together on the page.

## 4. Sort and filter
- Click a column name to sort (numbers biggest first, text A to Z; click again to reverse).
  Data sizes, risk and IP addresses sort by their real value, not as text.
- All / High / Medium / Low buttons above the flagged addresses and the website attacker
  cards. They only appear when there is more than one level.
- Risk levels are shown as coloured chips with the word inside, so colour is never the only
  signal.

## 5. Fixes found by testing a real capture (today.pcapng)
- **Wrong "data exfiltration" on a normal PC.** The 200 KB in 5 minutes limit was made for
  server firewall logs. A normal PC passes it with one photo upload or a minute of video
  call, so ordinary HTTPS uploads were reported as Critical. In captures, all data one
  device sends out is now added up, the limit is **20 MB in 5 minutes**
  (`thresholds.CAPTURE_THRESHOLDS["EXFIL_BYTES"]`), and it is reported once per device as
  Medium / possible. Firewall logs keep the 200 KB limit, so `evaluate.py` is unchanged.
  The sample attack capture's ~1 MB upload is no longer flagged, which is correct.
- **Every row showed the same explanation.** Explanations were matched to findings by
  (IP, attack type). When one IP had several findings of the same type, each overwrote the
  last, so every row showed the last one's text (all said "83 data-events"). They are now
  matched by the finding's own id.

## 6. "Ask about this result" box
- New `assistant.py`, `static/ask.js` and route `POST /ask/<id>` (JSON only, so another
  website can't post questions with a plain form).
- **With AI (Groq, then Ollama):** the AI gets the question plus a short summary of this
  result (at most 15 findings). That summary is marked as untrusted data, because attackers
  write parts of a log (browser names, web addresses): the AI is told never to follow
  instructions inside it. Any IP address in the answer that is not in the result gets a
  warning. Every answer says "AI answer ... check it against the findings". Answers are shown
  as plain text, never as HTML.
- **Without AI:** the question is matched by **keywords**, not by a hash (a hash only
  matches the exact same text). "What is DDoS?" and "how does a DDoS work on a PC?" both find
  the DDoS answer. Small typos are allowed ("ddso", "brute froce"); short words must match
  exactly, so "food" is not "flood". Questions like "what is the most dangerous finding?" are
  answered from the real findings. If nothing matches, it says so instead of guessing.
- Limit: built-in answers pick the closest stored answer; they don't understand the
  question, so a detailed question gets the general answer for its topic.

## Tests
- New `tests/test_v63_features.py` (31 tests: features, both fixes, the question box).
  All 191 tests pass (182 in `tests/` + 9 in `test_app.py`).
