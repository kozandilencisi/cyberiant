"""Detection-engineering exports — turn an engagement's ATT&CK-mapped findings and
harvested entities into deployable blue-team artifacts: an ATT&CK Navigator layer
(JSON), draft Sigma rule stubs, and IoCs (CSV + MISP JSON). Open formats, local."""
from __future__ import annotations

from . import investigation as inv

# coarse kill-chain phase -> representative ATT&CK technique id
_PHASE_TECH = {
    "reconnaissance": "T1595", "resource-development": "T1587", "initial-access": "T1190",
    "execution": "T1059", "persistence": "T1505", "privilege-escalation": "T1068",
    "defense-evasion": "T1070", "credential-access": "T1552", "discovery": "T1046",
    "lateral-movement": "T1021", "collection": "T1005", "command-and-control": "T1071",
    "exfiltration": "T1041", "impact": "T1486",
}
_MISP_TYPE = {"ipv4": "ip-dst", "domain": "domain", "url": "url", "md5": "md5",
              "sha1": "sha1", "sha256": "sha256", "email": "email-src"}


def navigator_layer(engagement_id: int) -> dict:
    """ATT&CK Navigator layer JSON: techniques touched by this engagement's findings."""
    ov = inv.overview(engagement_id)
    counts: dict[str, int] = {}
    for f in ov.get("findings", []):
        tech = _PHASE_TECH.get(f.get("phase") or "")
        if tech:
            counts[tech] = counts.get(tech, 0) + 1
    mx = max(counts.values(), default=1)
    return {
        "name": f"CYBERIANT — {ov['engagement']['name']}",
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
        "domain": "enterprise-attack",
        "description": ov["engagement"].get("goal", ""),
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": mx},
        "techniques": [{"techniqueID": t, "score": c, "comment": f"{c} finding(s)"}
                       for t, c in counts.items()],
    }


def iocs(engagement_id: int) -> list[dict]:
    """IoCs from harvested entities (ip/domain/url/hash/email)."""
    try:
        from . import entities as ent
        conn = ent._conn()
        try:
            rows = conn.execute(
                "SELECT DISTINCT e.kind,e.name FROM entities e JOIN entity_links l ON l.entity_id=e.id "
                "WHERE l.engagement_id=? AND e.kind IN ('ipv4','domain','url','md5','sha1','sha256','email')",
                (engagement_id,)).fetchall()
            return [{"type": r["kind"], "value": r["name"]} for r in rows]
        finally:
            conn.close()
    except Exception:
        return []


def iocs_csv(engagement_id: int) -> str:
    return "\n".join(["type,value"] + [f"{i['type']},{i['value']}" for i in iocs(engagement_id)])


def misp_event(engagement_id: int) -> dict:
    ov = inv.overview(engagement_id)
    attrs = [{"type": _MISP_TYPE.get(i["type"], "other"), "value": i["value"],
              "category": "Network activity", "to_ids": True} for i in iocs(engagement_id)]
    return {"Event": {"info": f"CYBERIANT — {ov['engagement']['name']}", "Attribute": attrs}}


def sigma_stubs(engagement_id: int) -> list[str]:
    """Draft Sigma rule stubs from findings (the operator completes the detection)."""
    ov = inv.overview(engagement_id)
    out = []
    for f in ov.get("findings", []):
        tech = _PHASE_TECH.get(f.get("phase") or "")
        rule = (
            f"title: {f.get('vulnclass', 'finding')} ({ov['engagement']['name']})\n"
            "status: experimental\n"
            f"description: {(f.get('summary') or '')[:200]}\n"
            "tags:\n"
            f"  - attack.{(f.get('phase') or 'unknown').replace('-', '_')}\n"
            + (f"  - attack.{tech.lower()}\n" if tech else "")
            + "logsource:\n  category: webserver\n"
            "detection:\n  selection:\n    # TODO: fill indicators for this finding\n"
            "  condition: selection\n"
            f"level: {(f.get('severity') or 'medium').lower()}\n"
        )
        out.append(rule)
    return out
