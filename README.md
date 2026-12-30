# Scientific Contribution Attribution and Reputation

## Overview

This repository provides a CPU-only Python reference implementation for attributing reusable scientific contributions without double-counting copied work or allowing colluding identities to manufacture reputation.

## Files

- `attribution.py`: Core module with `Contribution`, `AttributionGraph`, and `compute_attribution()`.
- `test_attribution.py`: Pytest test suite.
- `SPEC.md`: Versioned method note (v0.1.0).
- `requirements.txt`: Dependencies.

## Usage

```python
from attribution import Contribution, compute_attribution

# Create contributions
root = Contribution("Original idea")
child = Contribution("Extension", parents=[root])

# Compute attribution
scores = compute_attribution([root, child])
print(scores)
# Output: {root_hash: 2.0, child_hash: 1.0}
```

## Testing

```bash
pip install -r requirements.txt
pytest test_attribution.py -v
```

## License

Apache-2.0