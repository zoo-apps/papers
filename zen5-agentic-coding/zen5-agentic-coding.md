# Zen 5: Ultra-Sparse Agentic Coding, MoE++ Zero-Compute Routing, Asymmetric Single-Node Quantization, and BF16-First Training

**Authors:** Antje Worring (CEO, Hanzo AI, Inc.), Zach Kelling (Founding CTO, Hanzo AI, Inc.), Hanzo AI Research & Zoo Labs Foundation  
**Affiliation:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))  
**Date:** May 2026  
**Contact:** `research@hanzo.ai`

---

## Abstract

**Zen 5** consolidates the Zen family around ultra-sparse Mixture-of-Experts routing (`35B-A3B` Default, `80B-A3B` Coder, `230B-A10B` Mini, `284B-A37B` Pro, plus `4B` Flash) with MoE++ zero-computation experts, ReMoE ReLU routing, hybrid linear/full attention, and asymmetric `IQ2_XXS-imatrix` quantization compressing `Zen5-Pro 284B-A37B` to **81 GB** on a single node. On agentic benchmarks, `Zen5-Mini 230B-A10B` lifts SWE-bench Verified by **+9.0 pp** over `Zen4-Coder-Pro` (`71.2% -> 80.2%`) and reaches **76.3%** on BrowseComp while activating only 10B parameters per token.

---

## 1. Advancements Over Zen 4

1. **Ultra-Sparse Active Compute (`35B-A3B` & `230B-A10B`):** Cut active parameter ratio from 25% (`72B-A18B`) to 4.3% (`230B-A10B`) while lifting SWE-bench Verified `+9.0 pp` (`80.2%`) and reaching `76.3%` BrowseComp.
2. **MoE++ Zero-Compute Experts & ReMoE ReLU Routing:** Dynamic per-token compute allocation over a `~3.1T` heterogeneous MoDE pool (`394M` router parameters, T0 `0.8B` → T4 `100B+` active).
3. **Hybrid Linear + Full Attention Pool:** Moved past discrete HHA anchors toward recurrent linear + full attention hybrids.
4. **Single-Node Asymmetric Quantization:** Compressed `Zen5-Pro 284B-A37B` to an `81 GB` `IQ2_XXS-imatrix` GGUF fitting a single 128 GB unified-memory workstation or 80 GB H100.

---

## 2. Architecture & Benchmark Summary

| Zen 5 SKU | Total / Active | Context | Footprint / Latency | Verified Benchmarks | Primary Role |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **Zen5-Flash** | 4B / 4B dense | 32K | `<100 ms` TTFT | — | Edge triage & completion |
| **Zen5 Default** | 35B / 3B MoE | 256K | Apache-2.0 blueprint | — | Local coding & agents |
| **Zen5-Coder** | 80B / 3B MoE | 256K | 148.41 GiB GGUF | — | Multi-file refactoring |
| **Zen5-Mini** | 230B / 10B MoE | 192K | 128.84 GiB GGUF | **SWE-Bench V: 80.2%**; **BrowseComp: 76.3%** | Autonomous SWE & web research |
| **Zen5-Pro** | 284B / 37B MoE | 1M | **81 GB** `IQ2_XXS-imatrix` | — | Single-node 1M architecture |

---

## 3. Limitations & Future Work

Zen 5's post-training experiments demonstrate that primary capability and alignment updates must run on canonical 16-bit BF16 weights before fresh quantization rather than adapting directly atop quantized checkpoints. Key next steps include standardizing uniform linear-recurrent + full-attention ratios across all tiers, scaling sparse KV indexing to multi-million-token contexts, and developing BF16-teacher QAT recovery for extreme low-bit dense edge checkpoints.
