# Scientific Contribution Attribution Protocol v0.1.0

## Status: Draft

## 1. Purpose

This document specifies a protocol for attributing reusable scientific contributions without double-counting copied work or allowing colluding identities to manufacture reputation. The protocol is designed to be simple, verifiable, and resistant to copy and collusion attacks.

## 2. Data Model

Each contribution is represented as a node in a directed acyclic graph (DAG):

- **Content**: A string representing the scientific contribution (e.g., a paper, dataset, code snippet).
- **Content Hash**: SHA-256 hash of the content. Used as a unique identifier.
- **Parents**: A list of parent contributions that this contribution builds upon.

## 3. Graph Construction

- A contribution can only be added if its content hash is unique (no duplicate content).
- All parent contributions must already exist in the graph.
- Self-loops (a contribution listing itself as a parent) are forbidden.
- The graph must remain acyclic; cycles are detected during topological sort.

## 4. Attribution Computation

Attribution is computed via a topological sort of the DAG:

1. Each node receives a base credit of 1.0.
2. Process nodes in reverse topological order (from leaves to roots).
3. For each node, distribute its current credit equally among its parents.
4. The final score for each node is the sum of its base credit and all credits received from children.

This ensures that credit flows only along unique paths, preventing double-counting of identical content.

## 5. Attack Resistance

### Copy Attack
- **Attack**: An adversary copies an existing contribution and submits it as new.
- **Defense**: The content hash is the same, so the duplicate is rejected.

### Collusion Attack (Cycle)
- **Attack**: Multiple identities create a cycle of references to inflate reputation.
- **Defense**: The graph must remain acyclic; cycles are detected and rejected.

### Collusion Attack (Mutual Reference)
- **Attack**: Two identities reference each other's work to boost scores.
- **Defense**: Mutual reference creates a cycle (A->B and B->A), which is rejected.

## 6. What Remains Unproven

- **Sybil Resistance**: The protocol does not prevent an adversary from creating multiple identities and submitting distinct but low-quality contributions. Attribution scores may be inflated by sheer volume.
- **Timing Attacks**: An adversary could front-run the submission of a contribution by quickly submitting a similar idea with a different wording.
- **Game-Theoretic Collusion**: Rational adversaries could collude by referencing each other's work in a chain (A->B->C->A) that is not a simple cycle but still forms a cycle when combined with other nodes. Our cycle detection would catch this if the cycle is explicit, but a longer cycle might be harder to detect if the graph is large.
- **External Identity Collusion**: The protocol assumes all identities are known and registered. In an open system, an adversary could use external identities to create a fake reputation.

## 7. Version History

- v0.1.0 (2025-03-30): Initial draft.

## 8. License

This specification is licensed under Apache-2.0.