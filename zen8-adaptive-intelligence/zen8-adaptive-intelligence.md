# Zen 8: Architecture-Native Titans TTT-MLP Upcycling with Query-Conditioned Gating, Kai-Gated QSA Eviction Absorption, Family-Disjoint SEI RFT, and Post-Quantum DAO Governance

**Series:** Zen 1 → Zen 8 Technical Report Series (Paper 08 of 08 · Research Preview)  
> **Authors:** **Antje Worring** (CEO, Hanzo AI), **Zach Kelling** (Founding CTO, Hanzo AI), **Hanzo AI Research & Zoo Labs Foundation**  
> **Entity:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) · Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo)) · `research@hanzo.ai`  
> **Date:** December 25, 2026 · **Companion LaTeX:** [`zen8-adaptive-intelligence.tex`](zen8-adaptive-intelligence.tex)

---

## Abstract

Pretraining a frontier architecture from scratch to add nonlinear Test-Time Training (`TTT`) fast weights forfeits billions of dollars of pretrained reasoning capability, while naive LoRA adapters fail to provide fixed-size cross-session episodic consolidation. We present **Zen 8**, an architecture-native **Titans TTT-MLP upcycling** and adaptive-intelligence protocol built directly atop frozen **Zen 7 (`35B-A3B`)** slow weights with **zero LoRA tensors** and **bit-exact `0.0` Step-0 Zen 7 identity**, operated via the unified `hanzo` CLI (`hanzo model`, `hanzo science`, `hanzo memory`).

We derive six interlocking pillars: (1) **Causal Next-State Predictive TTT-MLP** ($f(k_t; W) \to v_{t+1}$) with orthogonal upcycle initialization ($W_Q = W_K$, $W_O = W_V^\top$, $\gamma_{\text{TTT}} = 0$); (2) **Query-Conditioned Readout Gating** $\gamma_{\text{ttt}}(q)$ with RMS-bounded readout eliminating streaming perplexity overhead (`1.453 / 1.416 / 1.432` matching Zen 7 `1.454 / 1.417 / 1.434` at `32× / 64× / 128× W`, routine/needle gate ratio `0.01 / 3.02`); (3) **Unsupervised Kai Cross-Half Epistemic Generalization Gating** ($\Delta_{\text{gen}}$) with sparse `softplus(6z)/6` + NLMS updates rejecting **`560/560` (`100%`)** random distractors while sustaining **`100% / 92% / 92%` (Metal)** and **`100% / 92% / 96%` (ROCm)** unseen out-of-window needle recall across `32× / 64× / 128× W` (`zen8-rs@26eca34`); (4) **3-Way Cross-Backend Rust `hanzo-ml` Parity (`Metal`, `ROCm`, `NVIDIA CUDA sm_121`)** (`hanzoai/ml@3c8a5e937`, **`18,839.3 tok/s`** forward / `3,771.2 tok/s` full train step on NVIDIA Blackwell GB10 CUDA with **`6.00e-08` 3-way parity** at `D = 2048`, plus weight-grounded 10-layer QSA CUDA overlay training reducing 4-domain NLL from **`19.45 → 4.45`** in **`< 5.9 GiB` VRAM** with `0.0` base drift); (5) **Scaled Wave Z2 Family-Disjoint `SEI v1.0` RFT Harvest** (**`200` problems / `800` rollouts** across **`70/70` disjoint families**, `0` timeouts, `0` blind-panel overlap) lifting **Pass@1 `71.88%` → Pass@4 `89.50%` (`+17.62 pp` headroom**; Physical Science **`+29.58 pp` to `93.33%`**, Mathematics **`+16.25 pp` to `90.00%`**, Engineering Design **`100.00%`**, Numerical Science **`95.00%`**); and (6) **Decentralized Provenance & Post-Quantum Governance (`HIP-0312` / `ZIP-0607`)** via AI Improvement NFTs and Three-Chamber DAO governance backed by the **`ML-DSA-65` precompile (`0x12202`)** with **`123/123` Foundry tests passing** and the Dec 25 ML-DSA-65 sealed ledger (`31` entries, `payload_sha256: 1a176c22a0c9771c…`).

---

## 1. Introduction: Upcycling Zen 7 Without Weight Destruction

Prior ablations established that editing Zen 7's dense `shared_expert.*` or `ple.*` surfaces collapses live generation (`13.3% -> 0.0%`), while Unlimited QSA Sliding Window bounds attention KV to $O(1)$ VRAM (`131.73 MiB`) at the cost of evicting unpromoted long-range tokens. **Zen 8** bridges both findings: instead of mutating frozen Zen 7 slow weights or discarding evicted QSA chunks, Zen 8 attaches **parallel nonlinear Titans TTT-MLP fast-weight memories** that absorb high-epistemic-gain evicted chunks in strictly $O(1)$ memory (`40.23 MiB` F32 across all 10 QSA layers) and preserve bit-exact `0.0` Step-0 identity with Zen 7.

---

## 2. Mathematical Formulation

### 2.1 Causal Next-State Predictive TTT-MLP & Orthogonal Upcycle Initialization

Given layer input hidden states $h_t \in \mathbb{R}^D$, per-head projections $(q_t, k_t, v_t) = (W_Q h_t, W_K h_t, W_V h_t) \in \mathbb{R}^{H \times d}$ parameterize a 2-layer nonlinear fast-weight MLP $f(x; W) = W_2 \phi_\beta(W_1 x + b_1) + b_2$ with sparse non-negative smooth activation and exact analytic derivative ($\beta = 6.0$):

$$\phi_\beta(z) = \frac{1}{\beta}\log\!\left(1 + e^{\beta z}\right), \qquad \phi'_\beta(z) = \sigma(\beta z).$$

For each chunk $c$ of $C$ consecutive pairs $(k_t \to v_{t+1})$ (strictly causal next-state prediction so token $t$ never reads future target $v_{t+1}$ before updating), the exact closed-form inner gradient and Titans momentum + forgetting update are:

$$g_c = \nabla_W \left[ \frac{1}{2C} \sum_{t \in c} \left\| f(k_t; W_{c-1}) - v_{t+1} \right\|_2^2 \right], \qquad \eta_{\text{NLMS}}(k_t) = \frac{\theta_c}{\|k_t\|_2^2 + \varepsilon},$$

$$s_c = \sigma(\|g_c\|_2 - \tau_c), \qquad M_c = \eta_c M_{c-1} - \eta_{\text{NLMS}} s_c g_c, \qquad W_c = (1 - \alpha_c) W_{c-1} + M_c.$$

**Orthogonal Upcycle Identity Initialization.** Setting $W_Q = W_K$ (orthonormal), $W_O = W_V^\top$, and $\gamma_{\text{TTT}} = 0$ guarantees exact `0.0` Step-0 Zen 7 identity while aligning inner-loop keys and readout queries at Step 1.

### 2.2 Query-Conditioned Readout Gate $\gamma_{\text{ttt}}(q)$

Zen 8 v2 (`26eca34`) bounds readout magnitude and gates activation by normalized query $\hat{u}_t$ and readout energy $r_t = \|y_{\text{raw}}(q_t)\|_2$:

$$y_{\text{bounded}}(q_t) = \frac{y_{\text{raw}}(q_t)}{\sqrt{\text{mean}\!\left(y_{\text{raw}}(q_t)^2\right) + 0.25}}, \qquad \gamma_{\text{ttt}}(q_t) = \sigma\!\left(W_g \hat{u}_t + b_g + w_r r_t\right) \cdot \left(\gamma_{\max}\tanh(\gamma_{\text{TTT}})\right),$$

achieving `0.01 / 3.02` (`300×`) routine-vs.-needle selectivity and eliminating streaming perplexity overhead completely.

### 2.3 Unsupervised Kai Cross-Half Epistemic Generalization Gate ($\Delta_{\text{gen}}$)

When an $E$-token chunk evicts from Zone 2 of `QSA-SW`, Kai executes a strictly unsupervised two-stage gate:
1. **Stage 1 (Predictive Surprise Short-Circuit):** Skip low-NLL filler with zero FLOPs and zero decay (`0.00046 ms` Metal / `0.00106 ms` ROCm at `D = 2048`).
2. **Stage 2 (1-Step Cross-Half Epistemic Generalization Probe):** Partition evicted pairs into disjoint halves $\mathcal{H}_1, \mathcal{H}_2$, compute virtual 1-step NLMS update $W' = W - \eta_{\text{NLMS}} \nabla_W \mathcal{L}(\mathcal{H}_1; W)$, and evaluate:

$$\Delta_{\text{gen}} = \frac{\text{MSE}(\mathcal{H}_2; W) - \text{MSE}(\mathcal{H}_2; W')}{\text{MSE}(\mathcal{H}_2; W) + 10^{-6}}.$$

Structured learnable sequences yield $\Delta_{\text{gen}} \gg 0.20$ and update $W_c$; aleatoric random distractors yield $\Delta_{\text{gen}} \le 0.05$ and are rejected with exact `delta_l2 = 0.0`.

---

## 3. Cross-Backend ROCm / Metal / CUDA Parity & Native `hanzoai/engine` M1/M2 Kernels

Commit `hanzoai/ml@3c8a5e937` resolved the ROCm `utanh_*` export typo and parallel `.fatbin` compile race (`7/7` ROCm test suites PASS, `< 1.2e-7` F32 parity). In parallel, three native M1/M2 kernel suites landed in `hanzoai/engine`:
1. **`TttEvictionAbsorber` + `LatentWorkspaceMvcc` (`hanzoai/engine@51aae06b`):** `131/131` tests, `FD err = 6.3e-12`, `0.708–2.125 µs` MVCC rollback, `1M` tokens `0` bytes growth, **`cos = 0.9721`**.
2. **Apple Metal Fused Indexed Sparse MoE (`hanzoai/engine@8ba722e6`):** `indexed_moe.metal`, `0` warnings, `159/159` tests.
3. **AMD ROCm Fused Indexed Sparse MoE (`hanzoai/engine@0e313cf5`):** `moe.hip.cpp` (Wave32 `gfx1151` + Wave64 CDNA), `0` warnings, `187/187` tests.

---

## 4. Reproducible Experiments, Ablations & 35B CUDA Overlay

### 4.1 5-Trial Multi-Horizon OOW Recall & Distractor Rejection (`26eca34`, Metal & ROCm)

| Arm (`W=64`, `5` trials/horizon) | Streaming PPL (`32×/64×/128× W`) | OOW Needle Recall Metal (`32×/64×/128×`) | OOW Needle Recall ROCm (`32×/64×/128×`) | Distractors Rejected (Total `560`) | Routine / Needle Gate |
|---|---:|---:|---:|---:|---:|
| `naive_sliding_no_sink` | `2.178 / 2.116 / 2.140` | `0.0% / 0.0% / 0.0%` | `0.0% / 0.0% / 0.0%` | N/A | `0.00 / 0.00` |
| `zen7_hack_qsa_sink_window` | `1.454 / 1.417 / 1.434` | `0.0% / 8.0% / 0.0%` | `0.0% / 8.0% / 0.0%` | N/A | `0.00 / 0.00` |
| `linear_gdn_only` | `1.291 / 1.269 / 1.277` | `0.0% / 4.0% / 8.0%` | `0.0% / 4.0% / 8.0%` | N/A | `0.00 / 0.00` |
| `zen8_v2_ungated_ablation` | `1.433 / 1.403 / 1.407` | `66.7% / 52.0% / 32.0%` | `66.7% / 48.0% / 36.0%` | `0 / 560` (`0.0%`) | `1.18 / 3.01` |
| **`zen8_v2_query_gated_qsa_ttt`** | **`1.453 / 1.416 / 1.432`** | **`100.0% / 92.0% / 92.0%`** | **`100.0% / 92.0% / 96.0%`** | **`560 / 560` (`100.0%`)** | **`0.01 / 3.02`** |

### 4.2 Exact 35B (`D = 2048`) 3-Way Metal vs. ROCm vs. NVIDIA CUDA `sm_121` Parity (`303bd03`, `17acc68`)

| Metric (`D = 2048`, exact Zen 7 35B scale) | Apple M4 Max (`metal`) | AMD Radeon 8060S (`rocm`) | **NVIDIA GB10 (`cuda sm_121`)** | 3-Way Max Abs Diff |
|---|---:|---:|---:|---:|
| **Step-0 Zen 7 Identity `max_abs_diff`** | **`0.0`** | **`0.0`** | **`0.0`** | **`0.00e+00`** |
| **Post-Step First-16 Output Parity** | verified | verified | verified | **`6.00e-08`** (`< 1e-5`) |
| **Main Loss / Aux Loss / Grad Norm Diff** | `0.50140` / `0.93873` / `0.02731` | identical | identical (`25/25` grads) | **`0.0`** / **`1.00e-07`** / **`5.00e-09`** |
| **RoPE Shift Error ($\Delta = 100\text{M}$, `rot=64`)** | `4.77e-7` | `4.77e-7` | **`4.77e-7`** | **`0.00e+00`** |
| **Forward Latency / Throughput** | `65.06 ms` (`983.7 tok/s`) | `7.47 ms` (`8,564.9 tok/s`) | **`3.40 ms`** (**`18,839.3 tok/s`**) | `19.2×` vs Metal / `2.2×` vs ROCm |
| **Kai Eviction / Backward / Train Step** | `40.61` / `259.10` / `364.76 ms` (`175.5 tok/s`) | `3.31` / `38.81` / `49.60 ms` (`1,290.5 tok/s`) | **`1.07`** / **`12.50`** / **`16.97 ms`** (**`3,771.2 tok/s`**) | `21.5×` vs Metal / `2.9×` vs ROCm |
| **Kai Structured vs. Aleatoric $\Delta_{\text{gen}}$** | `+0.5878` vs `-0.0049` | `+0.5878` vs `-0.0049` | **`+0.5878` vs `-0.0049`** (`0.0` L2) | **`0.00e+00`** |

### 4.3 Real `Zen7-35B-A3B` BF16 Weight-Grounded 10-Layer CUDA Overlay Training (`17acc68`)

On NVIDIA Blackwell GB10 (`sciop_d3357588f7e23d9e47f6874be3970a4d`), training the `107.5M`-param 10-layer QSA overlay (`0` LoRA, `250/250` non-zero grads, `HMEM=OFF`, peak `5,689.2 MiB` alloc / `5,852.0 MiB` reserved `< 5.9 GiB`, `0.0` frozen base drift `5cc72264...`, checkpoint `sha256:f50a0a65...`) lowered held-out 4-domain NLL from **`19.45 → 4.45`** (`PPL 85.83`), including `-10.71` NLL on 100%-unseen `competitive_code`:

| Held-Out Dev Domain (`160` probs / `30,560` tok, `HMEM=OFF`) | Train Split Count | Dev NLL Before | **Dev NLL After** | $\Delta$ NLL | Dev PPL After |
|---|---:|---:|---:|---:|---:|
| `tool_calling` (`40` dev / `7,640` tok) | `600` | `19.8737` | **`1.5208`** | `-18.3529` | **`4.58`** |
| `phd_science` (`40` dev / `7,640` tok) | `285` | `20.0828` | **`3.8465`** | `-16.2362` | **`46.83`** |
| `olympiad_math` (`40` dev / `7,640` tok) | `97` | `19.1334` | **`4.4480`** | `-14.6854` | **`85.46`** |
| `competitive_code` (`40` dev / `7,640` tok, **100% unseen**) | **`0`** | `18.7012` | **`7.9943`** | `-10.7070` | `2,963.90` |
| **Overall Weighted / Macro (`160` dev)** | `982` | **`19.4478`** (`19.45`) | **`4.4524`** (`4.45`) | **`-14.9954`** | **`85.83`** |

*(Honest scope: the 30 intermediate GDN+MoE layers were omitted to stay `< 6 GiB` VRAM, explaining the high Step-0 baseline NLL of `19.45`.)*

---

## 5. Wave Z2 Scaled Family-Disjoint `SEI v1.0` RFT Harvest & `HIP-0312` / `ZIP-0607` Governance

### 5.1 Wave Z2 Family-Disjoint `SEI v1.0` RFT Harvest (`200` Problems / `800` Rollouts)

Sealed in the Dec 25 ML-DSA-65 ledger (`31` entries, `payload_sha256: 1a176c22a0c9771c…`), Wave Z2 executed a scaled pure-Rust RFT harvest across **`200` problems / `800` rollouts** (`k = 4`) spanning **`70/70` disjoint families** with **`0` timeouts** and **`0` blind-panel overlap**:

| Domain / Cohort (`70/70` Disjoint Families) | Verified Pass@1 → Pass@4 / Headroom |
| :--- | :---: |
| **Overall (`200` problems / `800` rollouts)** | **`71.88% → 89.50%` (`+17.62 pp` headroom)** |
| **Physical Science** | **`+29.58 pp` → `93.33%`** |
| **Mathematics** | **`+16.25 pp` → `90.00%`** |
| **Engineering Design** | **`100.00%`** |
| **Numerical Science** | **`95.00%`** |

### 5.2 `HIP-0312` / `ZIP-0607`: Decentralized AI Improvement NFT & Three-Chamber DAO Governance

Adaptive weight improvements, NVMe-`mmap` factual memory banks (`hanzo memory`), and verified RFT bundles are governed on-chain under **`HIP-0312` / `ZIP-0607`**:
- **AI Improvement NFTs:** Cryptographically bind each submitted delta or memory bank to its `hanzo science gate` qualification receipts and ML-DSA-65 ledger payload (`1a176c22a0c9771c…`).
- **Three-Chamber DAO Governance:** Separates ratification across Research Verifiers, Compute Contributors, and Safety Stewards with deterministic challenge and rollback windows.
- **Post-Quantum Precompile Verification:** Invokes the native **`ML-DSA-65` precompile (`0x12202`)**, verified across **`123/123` passing Foundry tests**.

---

## 6. Limitations & Negative Results

1. **Honest Negative Gate — `zen8_horizon` Consolidation Probe (`sha256:3cc30dd4...`):** Across 12 synthetic seeds, naive `replay_loss` preserved `6/6` anchor retention only by degrading `new_of_24` acquisition relative to `new_only`, failing simultaneous plasticity + retention promotion.
2. **10-Layer Weight-Grounded CUDA Scope vs. Full 40-Layer 35B Multi-Epoch Training:** The `30` intermediate GDN + routed MoE layers were intentionally omitted in `17acc68` to stay `< 6 GiB` VRAM (and Layer 3 post-training aleatoric `Δ_gen = 0.2166` slightly exceeded the `0.20` gate). Full 40-layer end-to-end multi-epoch training coupled to all 40 BF16 layers remains pending execution.
3. **Finite Parametric Fast-Weight Capacity vs. Lossless KV:** `40.23 MiB` of F32 TTT-MLP fast weights is a finite-capacity associative compressor—not lossless unbounded KV storage.
4. **Prior Dense-Edit Falsification & Frontier Lab Boundary:** Dense edits to `shared_expert.*` collapsed live accuracy (`13.3% -> 0.0%`), so Zen 8 freezes `100%` of Zen 7's `shared_expert.*`, `ple.*`, and `indexer.*` tensors. Wave Z2 RFT promotion remains gated on blind `SEI v1.0`, and Hanzo cannot claim `#1 frontier AI lab` until full Artificial Analysis v5.1 coverage is verified.

---

## 7. Reproducibility & Cryptographic Evidence Ledger

| Artifact / Commit | Scope | Cryptographic Anchor |
|---|---|---|
| Dec 25 ML-DSA-65 Sealed Release Ledger (`31` entries) | `hanzo science index` | `payload_sha256: 1a176c22a0c9771c…` |
| Wave Z2 Scaled Family-Disjoint `SEI v1.0` RFT Harvest | `200` probs / `800` rollouts (`70/70` families, `0` timeouts, `0` blind overlap) | `71.88% → 89.50%` Pass@4 (`+17.62 pp`); ledger `1a176c22a0c9771c…` |
| `HIP-0312` / `ZIP-0607` AI Improvement NFT & Three-Chamber DAO | `ML-DSA-65` precompile `0x12202` | `123/123` Foundry tests PASS |
| Zen 8 Rust `zen8-rs` & OOW Ablation | `zen` (`26eca34`) | Metal `04898d4b...` (`sciop_e0fca908...`), ROCm `094dc46a...` (`sciop_ace6bbb8...`) |
| ROCm `utanh_*` & Parallel Compile Race Fix | `hanzoai/ml` (`3c8a5e937`) | `7/7` ROCm suites PASS, `< 1.2e-7` |
| Native `hanzoai/engine` M1/M2 Kernel Suite | `hanzoai/engine` | `51aae06b` (`131/131`), `8ba722e6` (`159/159` Metal), `0e313cf5` (`187/187` ROCm) |
| Exact 35B (`D=2048`) 3-Way Parity & 10-Layer CUDA Overlay | `zen` (`303bd03`, `17acc68`) | CUDA `sm_121` `d1067882...` (`sciop_07cc9946...`), 3-way ledger `55e7b736...`, overlay `sha256:f50a0a65...` (`sciop_d3357588...`), frozen base `5cc72264...` (`0.0` drift) |
