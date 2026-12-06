"""
report.py
---------
Builds the Markdown security report shown on the results page and offered
as a download. Contract (see pipeline.py):

    build_markdown(summary, analyzed, rules, network=None) -> str
"""
from __future__ import annotations


def _ports_text(ports) -> str:
    ports = list(ports or [])
    return ", ".join(map(str, ports[:8])) + (" ..." if len(ports) > 8 else "") or "n/a"


def build_markdown(summary: dict, analyzed: list[dict], rules: list[dict],
                   network: list[dict] | None = None) -> str:
    network = network or []
    out = [
        "# SentryLog AI security report",
        "",
        f"- Source: {summary.get('source_name', 'uploaded log')}",
        f"- Events parsed: {summary.get('total_events', 0)}",
        f"- Flagged addresses: {len(analyzed)}",
        f"- Network-wide findings: {len(network)}",
        f"- Activity span: {summary.get('span_text', 'n/a')}",
        "",
        "## Flagged addresses",
        "",
    ]
    if not analyzed:
        out += ["No attack from a single address was detected.", ""]
    for a in analyzed:
        out += [
            f"### {a['ip']}: {a.get('attack_label', a['attack_type'])} "
            f"(risk {a.get('risk_level', 'n/a')}, {a.get('risk_score', '')}/100)",
            "",
            *([f"- Why flagged: {a['why']}"] if a.get("why") else []),
            f"- Events: {a.get('hit_count', 0)}",
            f"- Ports: {_ports_text(a.get('ports'))}",
            f"- Time span: {a.get('first_seen', '')} to {a.get('last_seen', '')}",
            "",
            a.get("explanation", ""),
            "",
        ]
        lines = a.get("evidence_lines") or ([a["evidence"]] if a.get("evidence") else [])
        if lines:
            out += ["Evidence (sample log lines):", "", "```", *lines, "```", ""]

    if network:
        out += ["## Network-wide findings", ""]
        for n in network:
            out += [f"### {n.get('label', n['type'])} ({n.get('severity', '')})", "",
                    n.get("text", ""), ""]
            if n.get("why"):
                out += [f"- Why flagged: {n['why']}"]
            if n.get("top_sources"):
                out += [f"- Busiest sources: {', '.join(n['top_sources'])}"]
            out += [f"- Time span: {n.get('first_seen', '')} to {n.get('last_seen', '')}",
                    f"- What to do: {n.get('advice', '')}", ""]

    out += ["## Suggested actions (review before applying)", ""]
    if not rules:
        out += ["No rules suggested.", ""]
    for r in rules:
        title = r["ip"] if r.get("direction") != "out" or not r.get("target") else \
            f"{r['ip']} -> {r['target']} (block outgoing traffic)"
        out += [f"### {title}: {r.get('attack_label', '')}", ""]
        cmds = [c for c in (r.get("ufw"), r.get("iptables"), r.get("windows")) if c]
        if cmds:
            out += ["```", *cmds, "```", ""]
        for note in (r.get("caution"), r.get("advice")):
            if note:
                out += [note, ""]
    out += ["Nothing in this report has been applied to a live system.", ""]
    return "\n".join(out)
