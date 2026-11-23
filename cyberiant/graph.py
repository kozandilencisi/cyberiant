"""Knowledge graph (NetworkX), persisted to db/graph.json.

Auto-populated from CVE records — CVE -> product (affects), CVE -> CWE
(weakness), CVE -> severity — so you can pivot across related vulnerabilities,
technologies and weakness classes.
"""
from __future__ import annotations

import json

import networkx as nx

from . import db
from .paths import GRAPH_PATH


def _load() -> nx.DiGraph:
    if GRAPH_PATH.exists():
        try:
            data = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
            try:
                return nx.node_link_graph(data, directed=True, edges="links")
            except TypeError:
                return nx.node_link_graph(data, directed=True)
        except Exception:
            pass
    return nx.DiGraph()


def _save(g: nx.DiGraph) -> None:
    GRAPH_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = nx.node_link_data(g, edges="links")
    except TypeError:
        data = nx.node_link_data(g)
    GRAPH_PATH.write_text(json.dumps(data), encoding="utf-8")


def build() -> dict:
    g = _load()
    conn = db.connect()
    try:
        rows = conn.execute("SELECT cve_id,products,root_cause,severity FROM cve").fetchall()
    finally:
        conn.close()
    for r in rows:
        cve = r["cve_id"]
        g.add_node(cve, kind="cve")
        for p in (r["products"] or "").split(";"):
            p = p.strip()
            if p:
                g.add_node(p, kind="product")
                g.add_edge(cve, p, rel="affects")
        for w in (r["root_cause"] or "").split(","):
            w = w.strip()
            if w:
                g.add_node(w, kind="cwe")
                g.add_edge(cve, w, rel="weakness")
        sev = (r["severity"] or "").strip()
        if sev:
            g.add_node(sev, kind="severity")
            g.add_edge(cve, sev, rel="severity")
    _save(g)
    return {"nodes": g.number_of_nodes(), "edges": g.number_of_edges()}


def neighbors(node: str) -> dict | None:
    g = _load()
    if node not in g:
        match = next((n for n in g.nodes if n.lower() == node.lower()), None)
        if not match:
            return None
        node = match
    out = [{"rel": g.edges[node, nb].get("rel"), "kind": g.nodes[nb].get("kind"), "name": nb}
           for nb in g.successors(node)]
    inn = [{"rel": g.edges[nb, node].get("rel"), "kind": g.nodes[nb].get("kind"), "name": nb}
           for nb in g.predecessors(node)]
    return {"node": node, "kind": g.nodes[node].get("kind"), "out": out, "in": inn}


def stats() -> dict:
    g = _load()
    kinds: dict[str, int] = {}
    for _, d in g.nodes(data=True):
        k = d.get("kind", "?")
        kinds[k] = kinds.get(k, 0) + 1
    return {"nodes": g.number_of_nodes(), "edges": g.number_of_edges(), "kinds": kinds}
