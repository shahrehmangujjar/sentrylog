"""Stand-in for report.py. Contract: build_markdown(summary, analyzed, rules) -> str."""
from __future__ import annotations


def build_markdown(summary: dict, analyzed: list[dict], rules: list[dict]) -> str:
    out = [
        "# SentryLog AI security report",
        "",
        f"Source: {summary.get('source_name', 'uploaded log')}",
        f"Events parsed: {summary.get('total_events', 0)}",
        f"Flagged addresses: {len(analyzed)}",
        f"Activity span: {summary.get('span_text', 'n/a')}",
        "",
        "## Flagged addresses",
        "",
    ]
    if not analyzed:
        out += ["No brute-force or port-scan activity was detected.", ""]
    for a in analyzed:
        ports = a.get("ports", [])
        port_txt = ", ".join(map(str, ports[:8])) + (" ..." if len(ports) > 8 else "")
        out += [
            f"### {a['ip']} ({a.get('attack_label', a['attack_type'])}, "
            f"risk {a.get('risk_level', 'n/a')} {a.get('risk_score', '')})",
            "",
            f"- Blocked hits: {a.get('hit_count', 0)}",
            f"- Ports: {port_txt}",
            f"- Time span: {a.get('first_seen', '')} to {a.get('last_seen', '')}",
            f"- Evidence: {a.get('evidence', '')}",
            "",
            a.get("explanation", ""),
            "",
        ]
    out += ["## Suggested rules (review before applying)", ""]
    if not rules:
        out += ["No rules suggested.", ""]
    for r in rules:
        out += [f"### {r['ip']}", "", "```", r["ufw"], r["iptables"], "```", ""]
    out += ["Nothing in this report has been applied to a live system.", ""]
    return "\n".join(out)
