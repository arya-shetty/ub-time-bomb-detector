"""
Supporting — control-flow-graph extraction.

Builds a simple CFG (nodes = basic blocks, edges = branch targets) for the O0
and optimized IR of a function and reports which blocks the optimizer removed.
Used by the frontend's CFG viewer; pure-Python (networkx), no native deps.
"""
from __future__ import annotations

from typing import Dict, Optional

import networkx as nx

from core.ir_analyzer import IRFunction, parse_ir_functions


def _graph(func: IRFunction) -> nx.DiGraph:
    g = nx.DiGraph()
    for name, block in func.blocks.items():
        g.add_node(name, instructions=len(block.instructions))
    for name, block in func.blocks.items():
        for succ in block.successors:
            if succ in func.blocks:
                g.add_edge(name, succ)
    return g


def cfg_for_function(o0_ir: str, opt_ir: str, func_name: Optional[str] = None) -> Optional[dict]:
    """Return a JSON-able CFG comparison for the first (or named) function."""
    f0 = parse_ir_functions(o0_ir)
    fo = parse_ir_functions(opt_ir)
    if not f0:
        return None
    name = func_name if (func_name and func_name in f0) else next(iter(f0))

    g0 = _graph(f0[name])
    go = _graph(fo[name]) if name in fo else nx.DiGraph()
    eliminated = sorted(set(g0.nodes) - set(go.nodes))

    def dump(g: nx.DiGraph) -> dict:
        return {
            "nodes": [{"id": n, "instructions": g.nodes[n].get("instructions", 0)} for n in g.nodes],
            "edges": [{"from": u, "to": v} for u, v in g.edges],
        }

    return {
        "function": name,
        "o0": dump(g0),
        "opt": dump(go),
        "eliminated_blocks": eliminated,
    }
