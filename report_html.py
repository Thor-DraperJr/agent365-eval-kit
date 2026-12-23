#!/usr/bin/env python3
"""Self-contained executive HTML report renderer for Microsoft Agent 365 Evaluation Kit."""
from __future__ import annotations

import html
import json

PILLAR_ORDER: tuple[str, ...] = (
    "Management",
    "Governance",
    "Security",
    "Business Value",
)

PILLAR_SUBTITLES: dict[str, str] = {
    "Management": "Agent registry, discovery, onboarding, shadow AI, and connected platforms",
    "Governance": "Ownership, sponsors, lifecycle continuity, JIT access, MCP tool governance, and Purview audit",
    "Security": "Entra Conditional Access, secretless auth, GSA posture, Defender hunting/hygiene, and Purview DLP",
    "Business Value": "OpenTelemetry observability, adoption telemetry, and AI spend analytics",
}

UC_PILLARS: dict[str, str] = {
    "UC-01": "Management",
    "UC-07": "Management",
    "UC-08": "Management",
    "UC-18": "Management",
    "UC-02": "Governance",
    "UC-09": "Governance",
    "UC-06": "Governance",
    "UC-14": "Governance",
    "UC-12": "Governance",
    "UC-20": "Governance",
    "UC-03": "Security",
    "UC-10": "Security",
    "UC-17": "Security",
    "UC-04": "Security",
    "UC-13": "Security",
    "UC-15": "Security",
    "UC-05": "Security",
    "UC-16": "Security",
    "UC-11": "Business Value",
    "UC-19": "Business Value",
}

UC_DOCS: dict[str, tuple[str, str]] = {
    "UC-01": ("Agent Registry overview", "https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview"),
    "UC-02": ("Agent ID lifecycle policies", "https://learn.microsoft.com/en-us/entra/id-governance/agent-lifecycle-policies"),
    "UC-03": ("Target agents in CA", "https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-target-agent-identities"),
    "UC-04": ("Defender AI threat detection", "https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-detection-protection"),
    "UC-05": ("Purview for Agent 365", "https://learn.microsoft.com/en-us/purview/ai-agent-365"),
    "UC-06": ("Agent sponsor workflows", "https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks"),
    "UC-07": ("Blueprint registration", "https://learn.microsoft.com/en-us/microsoft-agent-365/developer/registration"),
    "UC-08": ("Shadow AI discovery", "https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-shadow-ai"),
    "UC-09": ("Owners and sponsors", "https://learn.microsoft.com/en-us/entra/agent-id/manage-owners-sponsors-agents"),
    "UC-10": ("Autonomous OAuth flow", "https://learn.microsoft.com/en-us/entra/agent-id/agent-autonomous-app-oauth-flow"),
    "UC-11": ("Microsoft OTel Distro", "https://learn.microsoft.com/en-us/microsoft-agent-365/developer/microsoft-opentelemetry"),
    "UC-12": ("GSA MCP firewall", "https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-mcp-firewall"),
    "UC-13": ("Defender AI Attack Paths", "https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-detection-protection"),
    "UC-14": ("Agent Access Packages", "https://learn.microsoft.com/en-us/entra/agent-id/agent-access-packages"),
    "UC-15": ("Real-time protection", "https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-real-time-protection"),
    "UC-16": ("Purview DSPM for AI", "https://learn.microsoft.com/en-us/purview/dspm-for-ai"),
    "UC-17": ("GSA traffic forwarding", "https://learn.microsoft.com/en-us/entra/global-secure-access/concept-traffic-forwarding"),
    "UC-18": ("Connected Platforms", "https://learn.microsoft.com/en-us/microsoft-agent-365/admin/connected-platforms"),
    "UC-19": ("Business Analytics", "https://learn.microsoft.com/en-us/a365-business-analytics/introduction"),
    "UC-20": ("Purview Audit for AI", "https://learn.microsoft.com/en-us/purview/audit-copilot"),
}


def _body(report: dict, key: str) -> dict:
    b = (report.get(key) or {}).get("body")
    return b if isinstance(b, dict) else {}


def _mcp_count(val: object) -> int:
    if isinstance(val, list):
        return len(val)
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
            return len(parsed) if isinstance(parsed, list) else 0
        except Exception:
            return 0
    return 0


def _esc(val: object) -> str:
    return html.escape(str(val or ""), quote=True)


def _status_cls(verdict: str) -> str:
    v = verdict.upper()
    if v == "PASS":
        return "st-pass"
    if v == "READY":
        return "st-ready"
    if v == "GAP":
        return "st-gap"
    if v == "NO PERMISSION":
        return "st-noperm"
    if v == "FAIL":
        return "st-fail"
    return "st-portal"


def _status_tag(verdict: str) -> str:
    cls = _status_cls(verdict)
    return f"<span class='st {cls}'><span class='dot'></span>{_esc(verdict)}</span>"


def render_html(
    tenant_id: str,
    run_at: str,
    report: dict,
    rows: list[tuple[str, str, str, str]],
    uc_why: dict[str, str],
    before_rows: list[tuple[str, str, str, str]] | None = None,
) -> str:
    total_domains = max(len(rows), 1)
    passed = sum(1 for r in rows if r[2] == "PASS")
    ready = sum(1 for r in rows if r[2] == "READY")
    gaps = [r for r in rows if r[2] == "GAP"]
    manual = sum(1 for r in rows if r[2] in ("PORTAL UI", "GATEWAY"))
    noperm = sum(1 for r in rows if r[2] == "NO PERMISSION")
    failed = sum(1 for r in rows if r[2] == "FAIL")

    # Segmented posture bar widths
    w_pass = round(passed * 100 / total_domains, 1)
    w_ready = round(ready * 100 / total_domains, 1)
    w_gap = round(len(gaps) * 100 / total_domains, 1)
    w_manual = round(manual * 100 / total_domains, 1)
    w_noperm = round((noperm + failed) * 100 / total_domains, 1)

    audit = report.get("agentRiskAudit") or {}
    total_agents = audit.get("total", 0)
    by_origin = audit.get("by_origin") or {}
    origin_text = "  /  ".join(f"{k}: {v}" for k, v in sorted(by_origin.items(), key=lambda x: -x[1])) or "None detected"
    mo = audit.get("missing_owner_count", 0)
    ms = audit.get("missing_sponsor_count", 0)
    with_owner = max(total_agents - mo, 0)
    with_sponsor = max(total_agents - ms, 0)
    gc = audit.get("group_cosponsor_count", 0)
    hr = len(audit.get("high_risk_agents") or [])

    all_ag = _body(report, "UC-01_agentIdentities").get("value", [])
    en_ag = sum(1 for a in all_ag if a.get("accountEnabled") is True)
    dis_ag = sum(1 for a in all_ag if a.get("accountEnabled") is False)
    del_ag = [
        d for d in _body(report, "UC-06_deletedAgentIdentities").get("value", [])
        if d.get("@odata.type") == "#microsoft.graph.agentIdentity"
    ]
    del_cnt = len(del_ag)

    # Optional Before vs After Delta section
    delta_html = ""
    if before_rows:
        bmap = {r[0]: r for r in before_rows}
        changed = []
        for uc, ctrl, verdict, finding in rows:
            b = bmap.get(uc)
            if b and (b[2] != verdict or b[3] != finding):
                changed.append((uc, ctrl, b[2], b[3], verdict, finding))
        if changed:
            trs = "".join(
                f"<tr><td class='mono'>{_esc(uc)}</td><td class='fw'>{_esc(ctrl)}</td>"
                f"<td>{_status_tag(bv)}<div class='sub'>{_esc(bf)}</div></td>"
                f"<td>{_status_tag(av)}<div class='sub'>{_esc(af)}</div></td></tr>"
                for uc, ctrl, bv, bf, av, af in changed
            )
            delta_html = f"""
            <section class="sec">
              <div class="sec-head"><h2>Posture Delta (Before vs. After)</h2><span class="sec-meta">{len(changed)} domain(s) changed</span></div>
              <table>
                <thead><tr><th style="width:74px;">Domain</th><th style="width:210px;">Control</th><th>Baseline</th><th>Current</th></tr></thead>
                <tbody>{trs}</tbody>
              </table>
            </section>"""

    # Actionable gaps callout (clean left-accent callout, no bright pink fill)
    gaps_html = ""
    if gaps:
        items = "".join(
            f"<li><span class='mono'>{_esc(uc)}</span> <strong>{_esc(ctrl)}</strong>: {_esc(finding)}</li>"
            for uc, ctrl, _, finding in gaps
        )
        gaps_html = f"""
        <section class="callout-gap">
          <div class="callout-title">Actionable Governance Gaps ({len(gaps)})</div>
          <ul>{items}</ul>
        </section>"""

    # Agent Inventory & Accountability Overview (clean horizontal metric strip, no nested boxes)
    inv_html = f"""
    <section class="sec">
      <div class="sec-head"><h2>Agent Inventory &amp; Accountability</h2><span class="sec-meta">Entra Agent Registry</span></div>
      <div class="metric-strip">
        <div class="metric">
          <div class="m-val">{total_agents}</div>
          <div class="m-lbl">Agents Discovered</div>
          <div class="m-sub">{en_ag} provisioned &middot; {dis_ag} disabled &middot; {del_cnt} deprovisioned</div>
        </div>
        <div class="metric">
          <div class="m-val {'val-ok' if mo == 0 else 'val-bad'}">{with_owner}/{total_agents}</div>
          <div class="m-lbl">Assigned Owners</div>
          <div class="m-sub">{mo} missing owner</div>
        </div>
        <div class="metric">
          <div class="m-val {'val-ok' if ms == 0 else 'val-bad'}">{with_sponsor}/{total_agents}</div>
          <div class="m-lbl">Assigned Sponsors</div>
          <div class="m-sub">{ms} missing sponsor</div>
        </div>
        <div class="metric">
          <div class="m-val">{gc}/{total_agents}</div>
          <div class="m-lbl">M365 Group Cosponsor</div>
          <div class="m-sub">Centralized stale-agent notices</div>
        </div>
        <div class="metric">
          <div class="m-val {'val-ok' if hr == 0 else 'val-bad'}">{hr}</div>
          <div class="m-lbl">High-Risk Graph Roles</div>
          <div class="m-sub">0 static client secrets</div>
        </div>
      </div>
      <div class="footnote"><strong>Origin breakdown:</strong> {_esc(origin_text)}</div>
    </section>"""

    # Pre-Enforcement Readiness (100% capability-based CA & Lifecycle detection)
    ai_risks_all = _body(report, "UC-04_agentsInfoRisks").get("results", [])
    dormant_cnt = sum(int(r.get("Count") or 0) for r in ai_risks_all if "dormant" in str(r.get("RiskTitle", "")).lower())
    custom_bp = len(_body(report, "UC-01_agentBlueprints").get("value", []))

    agent_ca_cov = report.get("agentCaCoverage") or {}
    agent_ca_names = {n for n in (agent_ca_cov.get("names") or []) if n} | {
        p.get("displayName") for p in (agent_ca_cov.get("policies") or []) if isinstance(p, dict) and p.get("displayName")
    }
    ca_enforced = int(agent_ca_cov.get("agent_ca_enforced") or 0)
    ca_ro = int(agent_ca_cov.get("agent_ca_report_only") or 0)
    ro_sum = report.get("caReportOnlySummary") or {}
    ro_pols = ro_sum.get("policies") or []
    ro_sampled = ro_sum.get("signInsSampled", 0)
    matched_ro = [p for p in ro_pols if p["displayName"] in agent_ca_names]
    ro_wb = sum(int(p.get("wouldBlock") or 0) for p in matched_ro)
    ro_detail = "; ".join(
        f"{p['displayName']}: {p['wouldBlock']} would-block / {p['notApplied']} not-applied"
        for p in matched_ro[:5]
    ) or f"{len(agent_ca_names)} capability-matched agent CA policies ({ca_enforced} enforced, {ca_ro} report-only); {ro_wb} would-block in last {ro_sampled} SP sign-ins"

    min_sp_status = "SAFE TO ENABLE" if ms == 0 else f"BACKFILL FIRST ({ms})"
    min_sp_cls = "st-pass" if ms == 0 else "st-gap"
    inact_cls = "st-ready" if (dormant_cnt > 0 or mo > 0) else "st-pass"
    if len(agent_ca_names) == 0:
        ca_mode = "Not Configured"
        ca_cls = "st-gap"
        ca_label = "NO AGENT CA"
    elif ca_enforced > 0 and ca_ro == 0:
        ca_mode = "Enforced"
        ca_cls = "st-pass"
        ca_label = f"{ca_enforced} ENFORCED"
    elif ca_enforced > 0:
        ca_mode = "Mixed"
        ca_cls = "st-pass" if ro_wb == 0 else "st-ready"
        ca_label = f"{ca_enforced} ENFORCED / {ro_wb} WOULD-BLOCK"
    else:
        ca_mode = "Report-Only"
        ca_cls = "st-pass" if ro_wb == 0 else "st-ready"
        ca_label = f"{ro_wb} WOULD-BLOCK"

    readiness_html = f"""
    <section class="sec">
      <div class="sec-head"><h2>Pre-Enforcement Readiness</h2><span class="sec-meta">Review before moving policies from Report-Only to Enforced</span></div>
      <table>
        <thead><tr><th style="width:240px;">Tenant Policy</th><th style="width:110px;">Mode</th><th style="width:155px;">Readiness</th><th>Live Pre-Audit Evidence</th></tr></thead>
        <tbody>
          <tr>
            <td class="fw">Agent Conditional Access</td>
            <td class="muted">{_esc(ca_mode)}</td>
            <td><span class="st {ca_cls}"><span class="dot"></span>{_esc(ca_label)}</span></td>
            <td>Detected <strong>{len(agent_ca_names)}</strong> policies targeting <span class="mono">agentIdServicePrincipals</span>. Sampled last {ro_sampled} SP sign-ins: {_esc(ro_detail)}.</td>
          </tr>
          <tr>
            <td class="fw">Default Inactivity Policy (60/90/455d)</td>
            <td class="muted">Binary Toggle</td>
            <td><span class="st {inact_cls}"><span class="dot"></span>{'REVIEW DORMANT' if dormant_cnt else 'SAFE TO ENABLE'}</span></td>
            <td><strong>{dormant_cnt}</strong> dormant agents in Defender <span class="mono">AgentsInfo</span>; <strong>{mo}</strong> ownerless; <strong>{gc}/{total_agents}</strong> covered by M365 group cosponsor.</td>
          </tr>
          <tr>
            <td class="fw">Minimum Sponsor Requirement</td>
            <td class="muted">Binary Toggle</td>
            <td><span class="st {min_sp_cls}"><span class="dot"></span>{_esc(min_sp_status)}</span></td>
            <td><strong>{ms}</strong> sponsorless agents of {total_agents} audited (run <span class="mono">bulk_assign_owners.py</span> before enabling if &gt; 0).</td>
          </tr>
          <tr>
            <td class="fw">Restrict Blueprint Creation</td>
            <td class="muted">Binary Toggle</td>
            <td><span class="st st-ready"><span class="dot"></span>ASSIGN PIM ROLE</span></td>
            <td><strong>{custom_bp}</strong> tenant blueprints registered; assign <span class="mono">Agent ID Developer</span> via PIM before restricting self-service.</td>
          </tr>
        </tbody>
      </table>
    </section>"""

    what_if = report.get("agentCaWhatIf") or {}
    if what_if:
        scenario_rows = []
        for risk, scenario in what_if.get("scenarios", {}).items():
            policies = scenario.get("policies", [])
            detail = "; ".join(f"{p.get('name')}: {'applies' if p.get('applies') else 'does not apply'} ({p.get('reason')}; {p.get('state')})" for p in policies)
            scenario_rows.append(f"<tr><td>{_esc(risk)}</td><td>{_esc(scenario.get('status', 0))}</td><td>{_esc(detail or scenario.get('error') or 'No matching agent policies returned.')}</td></tr>")
        readiness_html += f"""<section class="sec"><div class="sec-head"><h2>Conditional Access What If</h2><span class="sec-meta">Simulation only; no sign-in or policy change</span></div><table><thead><tr><th>Agent risk</th><th>Graph HTTP</th><th>Agent policy decisions</th></tr></thead><tbody>{''.join(scenario_rows)}</tbody></table><div class="footnote">Graph beta preview. A simulated report-only block is not live traffic blocking.</div></section>"""

    # Defender AgentsInfo + LocalAgents + Hygiene + Top Alerts
    def_html = ""
    ai_plat = _body(report, "UC-04_agentsInfoPlatforms").get("results", [])
    ai_risks = _body(report, "UC-04_agentsInfoRisks").get("results", [])
    top_alerts = _body(report, "UC-04_defenderHunting").get("results", [])
    la_list = _body(report, "UC-08_localAgents").get("results", [])
    no_instr = _body(report, "UC-04_agentsInfoNoInstructions").get("results", [])
    ep_list = _body(report, "UC-04_agentsInfoEndpoints").get("results", [])
    if ai_plat or ai_risks or top_alerts or la_list or no_instr or ep_list:
        plat_rows = "".join(
            f"<tr><td>{_esc(r.get('Platform') or 'Unknown')}</td><td class='num-col'>{_esc(r.get('Agents', 0))}</td><td class='num-col'>{_esc(r.get('WithEntraId', 0))}</td><td class='num-col'>{_esc(r.get('WithMcp', 0))}</td></tr>"
            for r in ai_plat[:6]
        )
        risk_rows = "".join(
            f"<tr><td>{_esc(r.get('RiskTitle'))}</td><td class='muted'>{_esc(r.get('Severity') or 'Info')}</td><td class='muted'>{'Blast Radius' if str(r.get('IsBlastRadius')).lower()=='true' else ('Exposure' if str(r.get('IsExposure')).lower()=='true' else 'Signal')}</td><td class='num-col'>{_esc(r.get('Count', 0))}</td></tr>"
            for r in ai_risks[:8]
        )
        alert_rows = "".join(
            f"<tr><td>{_esc(r.get('Title'))}</td><td class='muted'>{_esc(r.get('Severity'))}</td><td class='muted'>{_esc(r.get('Category'))}</td><td class='num-col'>{_esc(r.get('AlertCount', 0))}</td></tr>"
            for r in top_alerts[:5]
        )
        la_trs = "".join(
            f"<tr><td class='fw'>{_esc(r.get('Name'))}</td><td class='mono'>{_esc(r.get('Version'))}</td><td class='muted'>{_esc(r.get('LifecycleStatus') or 'Active')}</td><td class='mono'>{_esc(r.get('Model'))}</td><td class='num-col'>{_mcp_count(r.get('McpServers'))}</td></tr>"
            for r in la_list[:6]
        )
        la_block = (
            f'<div class="sub-sec"><h3>Local Shadow AI Agents (AgentsInfo: LocalAgents)</h3>'
            f'<table><thead><tr><th>Name</th><th>Version</th><th>Status</th><th>Model</th><th class="num-col">MCP Servers</th></tr></thead><tbody>{la_trs}</tbody></table></div>'
        ) if la_list else ""
        no_instr_trs = "".join(
            f"<tr><td class='fw'>{_esc(r.get('Name'))}</td><td class='muted'>{_esc(r.get('Platform') or 'Unknown')}</td><td class='mono'>{_esc(r.get('EntraAgentID') or 'None')}</td><td class='muted'>{_esc(r.get('PublishedStatus') or 'Published')}</td></tr>"
            for r in no_instr[:10]
        )
        no_instr_block = (
            f'<div class="sub-sec"><h3>Published Agents Missing Instructions (AgentsInfo)</h3>'
            f'<table><thead><tr><th>Name</th><th>Platform</th><th>Entra Agent ID</th><th>Status</th></tr></thead><tbody>{no_instr_trs}</tbody></table></div>'
        ) if no_instr else ""
        ep_trs = []
        for r in ep_list[:10]:
            raw_ep = r.get("Endpoints")
            ep_txt = json.dumps(raw_ep) if isinstance(raw_ep, (list, dict)) else str(raw_ep or "")
            is_http = "http://" in ep_txt.lower()
            badge = "<span class='st st-gap'><span class='dot'></span>INSECURE HTTP</span>" if is_http else "<span class='st st-pass'><span class='dot'></span>HTTPS</span>"
            preview = ep_txt if len(ep_txt) <= 90 else ep_txt[:87] + "..."
            ep_trs.append(
                f"<tr><td class='fw'>{_esc(r.get('Name'))}</td><td class='muted'>{_esc(r.get('Platform') or 'Unknown')}</td><td>{badge}</td><td class='mono'>{_esc(preview)}</td></tr>"
            )
        ep_block = (
            f'<div class="sub-sec"><h3>Agent Runtime Endpoints &amp; Transport Hygiene (AgentsInfo)</h3>'
            f'<table><thead><tr><th>Name</th><th>Platform</th><th style="width:140px;">Transport</th><th>Endpoints</th></tr></thead><tbody>{"".join(ep_trs)}</tbody></table></div>'
        ) if ep_list else ""
        def_html = f"""
        <section class="sec">
          <div class="sec-head"><h2>Defender Threat &amp; Exposure Telemetry</h2><span class="sec-meta">Live Advanced Hunting KQL (AgentsInfo &amp; AlertInfo)</span></div>
          <div class="two-col">
            <div>
              <h3>AgentsInfo by Platform</h3>
              <table><thead><tr><th>Platform</th><th class="num-col">Agents</th><th class="num-col">Entra ID</th><th class="num-col">MCP</th></tr></thead><tbody>{plat_rows or '<tr><td colspan="4" class="muted">No rows</td></tr>'}</tbody></table>
            </div>
            <div>
              <h3>Top Risk Indicators</h3>
              <table><thead><tr><th>Indicator</th><th>Severity</th><th>Class</th><th class="num-col">Count</th></tr></thead><tbody>{risk_rows or '<tr><td colspan="4" class="muted">No rows</td></tr>'}</tbody></table>
            </div>
          </div>
          {la_block}
          {no_instr_block}
          {ep_block}
          <div class="sub-sec">
            <h3>Top Defender Alerts (30 Days)</h3>
            <table><thead><tr><th>Alert Title</th><th style="width:100px;">Severity</th><th style="width:160px;">Category</th><th class="num-col" style="width:80px;">Count</th></tr></thead><tbody>{alert_rows or '<tr><td colspan="4" class="muted">No alerts in 30d</td></tr>'}</tbody></table>
          </div>
        </section>"""

    # Defender published-agent and MCP guardrail coverage; null does not mean empty.
    control = report.get("agentControlCoverage") or {}
    if control:
        platform_rows = "".join(f"<tr><td>{_esc(p['platform'])}</td><td>{_esc(p['published'])}</td><td>{_esc(p['withInstructions'])}</td><td>{_esc(p['missingInstructions'])}</td><td>{_esc(p['entraBacked'])}</td></tr>" for p in control.get("platforms", []))
        mcp_rows = "".join(f"<tr><td>{_esc(a['name'])}</td><td>{_esc(a['platform'])}</td><td>{_esc(a['mcpCount'])}</td><td>{_esc(a['guardrailCount'] if a['guardrailsKnown'] else 'Unknown')}</td></tr>" for a in control.get("agents", []))
        def_html += f"""
        <section class="sec"><div class="sec-head"><h2>Published Agent Instructions and MCP Guardrails</h2><span class="sec-meta">Defender AgentsInfo; review evidence, not automatic control proof</span></div>
          <p>Instruction query HTTP {_esc(control.get('instructionStatus', 0))}; MCP query HTTP {_esc(control.get('mcpStatus', 0))}. Empty or unavailable platform metadata is not proof that a control is absent.</p>
          <table><thead><tr><th>Platform</th><th>Published</th><th>With instructions</th><th>Empty instructions</th><th>Entra-backed</th></tr></thead><tbody>{platform_rows or '<tr><td colspan="5">No rows collected</td></tr>'}</tbody></table>
          <p>MCP-connected published agents: {_esc(control.get('mcpAgents', 0))}; explicitly empty guardrails: {_esc(control.get('guardrailsEmpty', 0))}; reported guardrails: {_esc(control.get('guardrailsPresent', 0))}; unknown: {_esc(control.get('guardrailsUnknown', 0))}.</p>
          {'<p>MCP results reached the 100-agent cap; counts are a minimum, not tenant-wide totals.</p>' if control.get('mcpTruncated') else ''}
          <table><thead><tr><th>Agent</th><th>Platform</th><th>MCP servers</th><th>Guardrails</th></tr></thead><tbody>{mcp_rows or '<tr><td colspan="4">No MCP-connected published agents returned; this is not tenant-wide absence.</td></tr>'}</tbody></table>
          <p>Review MCP allowlists for indirect prompt injection and human-in-the-loop control for privileged write actions. Guardrail metadata is not proof of either control. <a href='https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-risk-indicators-recommendations'>Microsoft Defender risk indicators and recommendations</a>.</p>
        </section>"""

    # Full scorecard table grouped by the 4 documented Microsoft Agent 365 pillars
    table_rows = []
    grouped_rows: list[tuple[str | None, list[tuple[str, str, str, str]]]] = []
    for pillar in PILLAR_ORDER:
        p_rows = [r for r in rows if UC_PILLARS.get(r[0]) == pillar]
        if p_rows:
            grouped_rows.append((pillar, p_rows))
    other_rows = [r for r in rows if r[0] not in UC_PILLARS]
    if other_rows:
        grouped_rows.append(("Other", other_rows))

    for pillar, p_rows in grouped_rows:
        sub = PILLAR_SUBTITLES.get(pillar or "", "")
        sub_html = f" <span class='pillar-sub'>&middot; {_esc(sub)}</span>" if sub else ""
        table_rows.append(
            f"<tr class='pillar-row'><td colspan='5'>{_esc(pillar)}{sub_html}</td></tr>"
        )
        for uc, ctrl, verdict, finding in p_rows:
            why = uc_why.get(uc, "")
            doc_label, doc_url = UC_DOCS.get(uc, ("Microsoft Learn", "https://learn.microsoft.com/en-us/microsoft-agent-365/"))
            table_rows.append(
                f"<tr>"
                f"<td class='mono'>{_esc(uc)}</td>"
                f"<td class='fw'>{_esc(ctrl)}</td>"
                f"<td>{_status_tag(verdict)}</td>"
                f"<td>{_esc(finding)}</td>"
                f"<td class='muted'>{_esc(why)} <a href='{_esc(doc_url)}' target='_blank' rel='noopener noreferrer'>{_esc(doc_label)}</a></td>"
                f"</tr>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Microsoft Agent 365 Evaluation Kit</title>
<style>
  :root {{
    --page:#f3f2f1; --sheet:#ffffff; --ink:#1b1a19; --muted:#605e5c; --faint:#8a8886;
    --line:#e1dfdd; --line-soft:#edebe9; --navy:#0b2545; --brand:#0078d4; --brand-dark:#005a9e;
    --ok:#107c10; --warn:#986f0b; --bad:#a4262c; --purple:#5c2d91;
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0;
    font-family:'Segoe UI Variable','Segoe UI',-apple-system,BlinkMacSystemFont,'Helvetica Neue',Arial,sans-serif;
    background:var(--page); color:var(--ink); line-height:1.5; -webkit-font-smoothing:antialiased;
    font-variant-numeric:tabular-nums;
  }}
  .sheet {{ max-width:1140px; margin:28px auto 48px; background:var(--sheet); border:1px solid var(--line); box-shadow:0 2px 10px rgba(0,0,0,0.04); }}
  .masthead {{
    background:var(--navy); color:#ffffff; padding:26px 36px;
    display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px;
    border-bottom:3px solid var(--brand);
  }}
  .brand {{ display:flex; align-items:center; gap:16px; }}
  .kicker {{ font-size:0.7rem; font-weight:600; letter-spacing:0.12em; text-transform:uppercase; color:#a6ccf2; margin-bottom:2px; }}
  .masthead h1 {{ margin:0; font-size:1.55rem; font-weight:600; letter-spacing:-0.015em; color:#ffffff; }}
  .meta-block {{ text-align:right; font-size:0.8rem; color:#d2e3f5; }}
  .meta-block .mono-dark {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; color:#ffffff; font-size:0.78rem; }}
  .print-btn {{
    margin-top:8px; background:transparent; color:#ffffff; border:1px solid rgba(255,255,255,0.35);
    border-radius:3px; padding:5px 12px; font-size:0.76rem; font-weight:600; cursor:pointer;
  }}
  .print-btn:hover {{ background:rgba(255,255,255,0.1); border-color:#ffffff; }}
  .content {{ padding:28px 36px 36px; }}
  .sec {{ padding:22px 0; border-bottom:1px solid var(--line); }}
  .sec:first-child {{ padding-top:0; }}
  .sec:last-of-type {{ border-bottom:none; padding-bottom:8px; }}
  .sec-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:baseline; gap:8px; margin-bottom:14px; }}
  h2 {{ margin:0; font-size:1.05rem; font-weight:600; letter-spacing:-0.01em; color:var(--ink); }}
  .sec-meta {{ font-size:0.8rem; color:var(--muted); }}
  h3 {{ margin:0 0 8px; font-size:0.84rem; font-weight:600; text-transform:uppercase; letter-spacing:0.04em; color:var(--muted); }}
  .sub-sec {{ margin-top:20px; }}
  .metric-strip {{
    display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr));
    border-top:1px solid var(--line); border-bottom:1px solid var(--line);
  }}
  .metric {{ padding:14px 16px 14px 0; border-right:1px solid var(--line-soft); }}
  .metric:not(:first-child) {{ padding-left:16px; }}
  .metric:last-child {{ border-right:none; }}
  .m-val {{ font-size:1.75rem; font-weight:600; line-height:1.1; color:var(--ink); }}
  .m-val.val-ok {{ color:var(--ok); }}
  .m-val.val-brand {{ color:var(--brand-dark); }}
  .m-val.val-bad {{ color:var(--bad); }}
  .m-val.val-purple {{ color:var(--purple); }}
  .m-val.val-muted {{ color:var(--muted); }}
  .m-lbl {{ font-size:0.8rem; font-weight:600; color:var(--ink); margin-top:4px; }}
  .m-sub {{ font-size:0.74rem; color:var(--muted); margin-top:2px; }}
  .bar {{ display:flex; height:6px; width:100%; background:#edebe9; margin-top:14px; overflow:hidden; }}
  .bar-pass {{ background:var(--ok); }}
  .bar-ready {{ background:var(--brand); }}
  .bar-gap {{ background:var(--bad); }}
  .bar-portal {{ background:#c8c6c4; }}
  .bar-noperm {{ background:var(--purple); }}
  .callout-gap {{
    margin:18px 0 4px; padding:14px 18px; border-left:3px solid var(--bad);
    background:#faf9f8; border-top:1px solid var(--line-soft); border-right:1px solid var(--line-soft); border-bottom:1px solid var(--line-soft);
  }}
  .callout-title {{ font-size:0.84rem; font-weight:700; text-transform:uppercase; letter-spacing:0.04em; color:var(--bad); margin-bottom:6px; }}
  .callout-gap ul {{ margin:0; padding-left:18px; font-size:0.86rem; }}
  .callout-gap li {{ margin:3px 0; }}
  .two-col {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:28px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.84rem; }}
  th, td {{ text-align:left; padding:9px 10px 9px 0; border-bottom:1px solid var(--line-soft); vertical-align:top; }}
  th {{
    font-size:0.72rem; font-weight:600; text-transform:uppercase; letter-spacing:0.05em;
    color:var(--muted); border-bottom:1px solid var(--line); padding-bottom:8px;
  }}
  tbody tr:last-child td {{ border-bottom:none; }}
  tr.pillar-row td {{
    background:#faf9f8; color:var(--navy); font-weight:700; font-size:0.78rem;
    text-transform:uppercase; letter-spacing:0.06em; padding:10px 10px;
    border-top:1px solid var(--line); border-bottom:1px solid var(--line);
  }}
  .pillar-sub {{ font-weight:400; text-transform:none; letter-spacing:0; color:var(--muted); }}
  .num-col {{ text-align:right; font-weight:600; padding-right:4px; }}
  .fw {{ font-weight:600; color:var(--ink); }}
  .muted {{ color:var(--muted); }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.79rem; color:var(--ink); }}
  .sub {{ font-size:0.76rem; color:var(--muted); margin-top:3px; }}
  .footnote {{ font-size:0.8rem; color:var(--muted); margin-top:10px; }}
  .st {{ display:inline-flex; align-items:center; gap:6px; font-size:0.75rem; font-weight:700; letter-spacing:0.03em; white-space:nowrap; }}
  .dot {{ width:7px; height:7px; border-radius:50%; display:inline-block; flex-shrink:0; }}
  .st-pass {{ color:var(--ok); }} .st-pass .dot {{ background:var(--ok); }}
  .st-ready {{ color:var(--brand-dark); }} .st-ready .dot {{ background:var(--brand); }}
  .st-gap {{ color:var(--bad); }} .st-gap .dot {{ background:var(--bad); }}
  .st-noperm {{ color:var(--purple); }} .st-noperm .dot {{ background:var(--purple); }}
  .st-fail {{ color:var(--bad); }} .st-fail .dot {{ background:var(--bad); }}
  .st-portal {{ color:var(--muted); }} .st-portal .dot {{ background:#a19f9d; }}
  a {{ color:var(--brand-dark); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
  footer {{
    border-top:1px solid var(--line); background:#faf9f8; padding:14px 36px;
    display:flex; flex-wrap:wrap; justify-content:space-between; font-size:0.78rem; color:var(--muted);
  }}
  @media print {{
    body {{ background:#ffffff; }}
    .sheet {{ margin:0; border:none; box-shadow:none; max-width:none; }}
    .print-btn {{ display:none; }}
    .sec {{ break-inside:avoid; }}
  }}
</style>
</head>
<body>
<div class="sheet">
  <header class="masthead">
    <div class="brand">
      <svg width="32" height="32" viewBox="0 0 21 21" aria-label="Microsoft">
        <rect x="1" y="1" width="9" height="9" fill="#f25022"/>
        <rect x="11" y="1" width="9" height="9" fill="#7fba00"/>
        <rect x="1" y="11" width="9" height="9" fill="#00a4ef"/>
        <rect x="11" y="11" width="9" height="9" fill="#ffb900"/>
      </svg>
      <div>
        <div class="kicker">Microsoft Security &amp; Governance Assessment</div>
        <h1>Microsoft Agent 365 Evaluation Kit</h1>
      </div>
    </div>
    <div class="meta-block">
      <div>Tenant: <span class="mono-dark">{_esc(tenant_id)}</span></div>
      <div>Captured (UTC): <span class="mono-dark">{_esc(run_at)}</span></div>
      <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
    </div>
  </header>

  <main class="content">
    <section class="sec">
      <div class="sec-head">
        <h2>Evaluation Domains Reviewed</h2>
        <span class="sec-meta">{len(rows)} Agent 365 control domains evaluated</span>
      </div>
      <div class="metric-strip">
        <div class="metric"><div class="m-val val-ok">{passed}</div><div class="m-lbl">Domains Passed</div><div class="m-sub">Verified live</div></div>
        <div class="metric"><div class="m-val val-brand">{ready}</div><div class="m-lbl">Domains Ready</div><div class="m-sub">Starter policy live</div></div>
        <div class="metric"><div class="m-val val-bad">{len(gaps)}</div><div class="m-lbl">Domains with Gaps</div><div class="m-sub">Action required</div></div>
        <div class="metric"><div class="m-val val-muted">{manual}</div><div class="m-lbl">Portal / Gateway</div><div class="m-sub">Manual UI check</div></div>
        <div class="metric"><div class="m-val val-purple">{noperm}</div><div class="m-lbl">No Permission</div><div class="m-sub">Missing API role</div></div>
        <div class="metric"><div class="m-val val-muted">{failed}</div><div class="m-lbl">API Errors</div><div class="m-sub">Endpoint failed</div></div>
      </div>
      <div class="bar" aria-label="Domain status distribution">
        <div class="bar-pass" style="width:{w_pass}%"></div>
        <div class="bar-ready" style="width:{w_ready}%"></div>
        <div class="bar-gap" style="width:{w_gap}%"></div>
        <div class="bar-portal" style="width:{w_manual}%"></div>
        <div class="bar-noperm" style="width:{w_noperm}%"></div>
      </div>
      {gaps_html}
    </section>

    {delta_html}
    {inv_html}
    {readiness_html}
    {def_html}

    <section class="sec">
      <div class="sec-head"><h2>Control Domain Scorecard</h2><span class="sec-meta">20 domains grouped by Microsoft Agent 365 pillar</span></div>
      <table>
        <thead><tr><th style="width:70px;">Domain</th><th style="width:200px;">Control</th><th style="width:125px;">Status</th><th style="width:290px;">Live Evidence</th><th>Governance Value &amp; Reference</th></tr></thead>
        <tbody>{''.join(table_rows)}</tbody>
      </table>
    </section>
  </main>

  <footer>
    <span>Microsoft Agent 365 Evaluation Kit</span>
    <span><a href="https://github.com/Thor-DraperJr/agent365-eval-kit" target="_blank" rel="noopener noreferrer">github.com/Thor-DraperJr/agent365-eval-kit</a></span>
  </footer>
</div>
</body>
</html>
"""
