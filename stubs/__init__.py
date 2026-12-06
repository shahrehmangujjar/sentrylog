"""Stand-in modules so the web interface runs before the other members' code is ready.

pipeline.py prefers a real top-level module (log_parser, detector, ai_analyzer,
rule_generator, report) and only falls back to the file of the same name in here.
"""
