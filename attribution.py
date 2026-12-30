# attribution.py
# Scientific contribution attribution and reputation
# Apache-2.0

import hashlib
from collections import defaultdict, deque
from typing import Dict, List, Optional, Set, Tuple


class Contribution:
    """Represents a single scientific contribution."""

    def __init__(self, content: str, parents: Optional[List['Contribution']] = None):
        self.content = content
        self.content_hash = hashlib.sha256(content.encode('utf-8')).hexdigest()
        self.parents = parents if parents is not None else []
        self.attribution_score: float = 0.0

    def __repr__(self):
        return f"Contribution(hash={self.content_hash[:8]}..., parents={len(self.parents)})"


class AttributionGraph:
    """Directed acyclic graph of contributions with attribution computation."""

    def __init__(self):
        self.nodes: Dict[str, Contribution] = {}
        self.edges: Dict[str, List[str]] = defaultdict(list)  # child_hash -> list of parent_hashes
        self.reverse_edges: Dict[str, List[str]] = defaultdict(list)  # parent_hash -> list of child_hashes

    def add_contribution(self, contrib: Contribution) -> bool:
        """Add a contribution to the graph. Returns False if duplicate hash or cycle detected."""
        if contrib.content_hash in self.nodes:
            return False  # duplicate content
        # Check for cycle: if any parent is a descendant of this new node, reject
        # We do a quick BFS from each parent to see if we can reach the new node's hash
        # (but the new node isn't in the graph yet, so we check if any parent is reachable from itself?)
        # Actually, we need to ensure that adding this node does not create a cycle.
        # Since the new node has no children yet, a cycle would require that one of its parents
        # is reachable from the new node. That's impossible because the new node has no outgoing edges.
        # However, if a parent is the new node itself (self-loop), we reject.
        for parent in contrib.parents:
            if parent.content_hash == contrib.content_hash:
                return False  # self-loop
        # Also check that all parents exist in the graph (optional, but good practice)
        for parent in contrib.parents:
            if parent.content_hash not in self.nodes:
                return False  # parent not in graph
        # Add node
        self.nodes[contrib.content_hash] = contrib
        for parent in contrib.parents:
            self.edges[contrib.content_hash].append(parent.content_hash)
            self.reverse_edges[parent.content_hash].append(contrib.content_hash)
        return True

    def compute_attribution(self) -> Dict[str, float]:
        """Compute attribution scores for all nodes using topological order.
        Each node gets 1.0 base credit, then distributes its credit equally to its parents.
        This prevents double-counting because credit flows only along unique paths.
        """
        # Topological sort using Kahn's algorithm
        in_degree: Dict[str, int] = {}
        for node_hash in self.nodes:
            in_degree[node_hash] = 0
        for child_hash, parent_hashes in self.edges.items():
            for parent_hash in parent_hashes:
                in_degree[parent_hash] = in_degree.get(parent_hash, 0) + 1

        queue = deque([h for h in self.nodes if in_degree.get(h, 0) == 0])
        topo_order = []
        while queue:
            current = queue.popleft()
            topo_order.append(current)
            for child_hash in self.reverse_edges.get(current, []):
                in_degree[child_hash] -= 1
                if in_degree[child_hash] == 0:
                    queue.append(child_hash)

        if len(topo_order) != len(self.nodes):
            raise ValueError("Graph contains a cycle; attribution cannot be computed.")

        # Initialize scores: each node gets 1.0 base credit
        scores: Dict[str, float] = {h: 1.0 for h in self.nodes}

        # Propagate credit from leaves to roots (reverse topological order)
        for node_hash in reversed(topo_order):
            node = self.nodes[node_hash]
            parents = self.edges.get(node_hash, [])
            if parents:
                # Distribute this node's credit equally among its parents
                credit_per_parent = scores[node_hash] / len(parents)
                for parent_hash in parents:
                    scores[parent_hash] += credit_per_parent

        # Store scores in nodes
        for h, score in scores.items():
            self.nodes[h].attribution_score = score

        return scores

    def get_attribution(self, content_hash: str) -> Optional[float]:
        """Get attribution score for a given content hash."""
        node = self.nodes.get(content_hash)
        if node:
            return node.attribution_score
        return None


def compute_attribution(contributions: List[Contribution]) -> Dict[str, float]:
    """Convenience function: build graph from a list of contributions and compute attribution.
    Contributions must be added in topological order (parents before children).
    """
    graph = AttributionGraph()
    for contrib in contributions:
        if not graph.add_contribution(contrib):
            raise ValueError(f"Failed to add contribution {contrib}")
    return graph.compute_attribution()