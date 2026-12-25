# Zen 8: Architecture-Native Titans TTT-MLP Upcycling with Query-Conditioned Gating and Kai-Gated QSA Eviction Absorption Across Metal, ROCm, and CUDA

**Series:** Zen 1 → Zen 8 Technical Report Series (Paper 08 of 08 · Research Preview)  
> **Authors:** **Antje Worring** (CEO, Hanzo AI), **Zach Kelling** (Founding CTO, Hanzo AI), **Hanzo AI Research**  
> **Entity:** Hanzo AI, Inc. · San Francisco, CA · `research@hanzo.ai`  
> **Date:** December 24, 2026 · **Companion LaTeX:** [`zen8-adaptive-intelligence.tex`](zen8-adaptive-intelligence.tex)

---

## Abstract

Pretraining a frontier architecture from scratch to add nonlinear Test-Time Training (`TTT`) fast weights forfeits billions of dollars of pretrained reasoning capability, while naive LoRA adapters fail to provide fixed-size cross-session episodic consolidation. We present **Zen 8**, an architecture-native **Titans TTT-MLP upcycling** protocol built directly atop frozen **Zen 7 (`35B-A3B`)** slow weights with **zero LoRA tensors** and **bit-exact `0.0` Step-0 Zen 7 identity**.

We derive four interlocking mechanisms: (1) **Causal Next-State Predictive TTT-MLP** ($f(k_t; W) \to v_{t+1}$) with orthogonal upcycle initialization ($W_Q = W_K$, $W_O = W_V^\top$, $\gamma_{\text{TTT}} = 0$); (2) **Query-Conditioned Readout Gating** $\gamma_{\text{ttt}}(q)$ with RMS-bounded readout that eliminates streaming perplexity overhead (`1.453 / 1.416 / 1.432` matching Zen 7 `1.454 / 1.417 / 1.434` at `32× / 64× / 128× W`, routine/needle gate ratio `0.01 / 3.02`); (3) **Unsupervised Kai Cross-Half Epistemic Generalization Gating** ($\Delta_{\text{gen}}$) paired with sparse `softplus(6z)/6` + NLMS updates that rejects **`560/560` (`100%`)** high-entropy random distractors while sustaining **`100% / 92% / 92%` (Metal)** and **`100% / 92% / 96%` (ROCm)** unseen out-of-window needle recall across `32× / 64× / 128× W` (`lab/zen8-rs@26eca34`, `13/13` pytest PASS); and (4) **3-Way Cross-Backend Rust `hanzo-ml` Parity (`Metal`, `ROCm`, `NVIDIA CUDA sm_121`)** after resolving the ROCm `utanh_*` export typo and parallel `.fatbin` compile race (`hanzoai/ml@3c8a5e937`, `7/7` ROCm test suites PASS, `< 1.2e-7` F32 parity). At exact Zen 7 35B dimensions (`D = 2048`, `lab/zen8_satori_35b_integration@303bd03,17acc68`), native `hanzo-ml` reaches **`18,839.3 tok/s`** forward (`3,771.2 tok/s` full train step, `3.40 ms` fwd) on **`dgx` NVIDIA Blackwell GB10 CUDA (`sm_121`, `sciop_07cc9946...`)** vs. `8,564.9 tok/s` on AMD ROCm (`evo`) and `983.7 tok/s` on Apple Metal (`isis`) with **`6.00e-08` 3-way post-step parity** and **`0.0` Step-0 diff**. Grounded directly in real frozen `Zen7-35B-A3B` BF16 weights on `dgx` CUDA (`17acc68`, `sciop_d3357588...`, `HMEM=OFF`, `0` LoRA, `250/250` grad coverage, `0.0` frozen base drift), 10-layer QSA overlay training lowers held-out 4-domain NLL from **`19.45 → 4.45`** (`PPL 85.83`) in **`< 5.9 GiB` VRAM** (`5,689.2 MiB` alloc / `5,852.0 MiB` reserved, trained overlay `sha256:f50a0a65...`), with explicit disclosure that the 30 intermediate GDN+MoE layers were omitted to stay under `6 GiB`.

---

## 1. Introduction: Upcycling Zen 7 Without Weight Destruction

Paper 1 established that editing Zen 7's dense `shared_expert.*` or `ple.*` surfaces collapses live generation (`13.3% -> 0.0%`), while Paper 2 showed that Unlimited QSA Sliding Window bounds attention KV to $O(1)$ VRAM (`131.73 MiB`) at the cost of evicting unpromoted long-range tokens. **Zen 8** bridges both findings: instead of mutating frozen Zen 7 slow weights or discarding evicted QSA chunks, Zen 8 attaches **parallel nonlinear Titans TTT-MLP fast-weight memories** that absorb high-epistemic-gain evicted chunks in strictly $O(1)$ memory (`40.23 MiB` F32 across all 10 QSA layers) and preserve bit-exact `0.0` Step-0 identity with Zen 7.

---

## 2. Mathematical Formulation

### 2.1 Causal Next-State Predictive TTT-MLP & Orthogonal Upcycle Initialization

Given layer input hidden states $h_t \in \mathbb{R}^D$, per-head projections $(q_t, k_t, v_t) = (W_Q h_t, W_K h_t, W_V h_t) \in \mathbb{R}^{H \times d}$ parameterize a 2-layer nonlinear fast-weight MLP $f(x; W) = W_2 \phi_\beta(W_1 x + b_1) + b_2$ with sparse non-negative smooth activation and exact analytic derivative ($\beta = 6.0$):

$$\phi_\beta(z) = \frac{1}{\beta}\log\!\left(1 + e^{\beta z}\right), \qquad \phi'_\beta(z) = \sigma(\beta z).$$

For each chunk $c$ of $C$ consecutive pairs $(k_t \to v_{t+1})$ (strictly causal next-state prediction so token $t$ never reads future target $v_{t+1}$ before updating), the exact closed-form inner gradient and Titans momentum + forgetting update are:

$$g_c = \nabla_W \left[ \frac{1}{2C} \sum_{t \in c} \left\| f(k_t; W_{c-1}) - v_{t+1} \right\|_2^2 \right], \qquad \eta_{\text{NLMS}}(k_t) = \frac{\theta_c}{\|k_t\|_2^2 + \varepsilon},$$

$$s_c = \sigma(\|g_c\|_2 - \tau_c), \qquad M_c = \eta_c M_{c-1} - \eta_{\text{NLMS}} s_c g_c, \qquad W_c = (1 - \alpha_c) W_{c-1} + M_c.$$

Because all inner-loop derivatives are expressed via pure forward/backward matrix multiplications (no nested `autograd.grad`), outer-loop meta-optimization directly differentiates through $(W_1^{(0)}, b_1^{(0)}, W_2^{(0)}, b_2^{(0)}, W_Q, W_K, W_V, W_O)$ across `Metal`, `ROCm`, and `CUDA`.

**Orthogonal Upcycle Identity Initialization.** Setting:

$$W_Q = W_K \text{ (orthonormal)}, \qquad W_O = W_V^\top, \qquad \gamma_{\text{TTT}} = 0$$

ensures two mathematical guarantees simultaneously: (i) at Step 0, the residual contribution $W_O \cdot (\gamma_{\text{ttt}}(q) \odot y_{\text{bounded}}) \equiv \mathbf{0}$ yields **exact `0.0` max absolute difference** relative to frozen Zen 7; and (ii) inner-loop keys $k_t$ and readout queries $q_t$ start in aligned orthogonal subspaces, avoiding cold-start gradient vanishing.

### 2.2 Query-Conditioned Readout Gate $\gamma_{\text{ttt}}(q)$

Early v1 ablation (`lab/zen8-rs@2ddf294`) revealed that an unconditional scalar readout gate injected noise on routine in-window tokens, slightly elevating streaming perplexity. Zen 8 v2 (`26eca34`) solves this via RMS-bounded readout and a query-conditioned gate driven by both the normalized query $\hat{u}_t$ and the readout energy $r_t = \|y_{\text{raw}}(q_t)\|_2$:

$$y_{\text{bounded}}(q_t) = \frac{y_{\text{raw}}(q_t)}{\sqrt{\text{mean}\!\left(y_{\text{raw}}(q_t)^2\right) + 0.25}}, \qquad \gamma_{\text{ttt}}(q_t) = \sigma\!\left(W_g \hat{u}_t + b_g + w_r r_t\right) \cdot \left(\gamma_{\max}\tanh(\gamma_{\text{TTT}})\right),$$

with $\gamma_{\max} = 3.5$. On routine tokens absent from fast weights, $\gamma_{\text{ttt}}(q_t) \approx 0.01$; on stored out-of-window needle queries, $\gamma_{\text{ttt}}(q_t) \approx 3.02$ (`300×` selectivity), eliminating streaming PPL overhead completely.

### 2.3 Unsupervised Kai Cross-Half Epistemic Generalization Gate ($\Delta_{\text{gen}}$)

Naive surprise gating ($\text{NLL} > \tau$) cannot distinguish **epistemic novelty** (learnable structured facts) from **aleatoric noise** (high-entropy random distractors), causing catastrophic memory overwrite under adversarial or noisy streams. When an $E$-token chunk evicts from Zone 2 of `QSA-SW`, Kai executes a strictly unsupervised two-stage gate:
1. **Stage 1 (Predictive Surprise Short-Circuit):** If chunk predictive NLL $< \tau_{\text{NLL}}$ (`1.5–1.8`), immediately skip with zero FLOPs and zero weight decay (`0.00046 ms` Metal / `0.00106 ms` ROCm at `D = 2048`).
2. **Stage 2 (1-Step Cross-Half Epistemic Generalization Probe):** Partition evicted pairs into disjoint halves $\mathcal{H}_1, \mathcal{H}_2$. Compute a virtual 1-step NLMS probe $W' = W - \eta_{\text{NLMS}} \nabla_W \mathcal{L}(\mathcal{H}_1; W)$ and evaluate generalization gain on $\mathcal{H}_2$:

$$\Delta_{\text{gen}} = \frac{\text{MSE}(\mathcal{H}_2; W) - \text{MSE}(\mathcal{H}_2; W')}{\text{MSE}(\mathcal{H}_2; W) + 10^{-6}}.$$

Structured learnable sequences exhibit shared key–value regularity across halves ($\Delta_{\text{gen}} \gg \tau_{\text{gen}} = 0.20$) and commit sparse `softplus(6z)/6` + NLMS updates to $W_c$; unstructured random distractors cannot generalize from $\mathcal{H}_1$ to $\mathcal{H}_2$ ($\Delta_{\text{gen}} \le 0.05$) and are rejected with exact `delta_l2 = 0.0` overwrite.

---

## 3. Cross-Backend ROCm / Metal Parity (`hanzoai/ml@3c8a5e937`) & Native `hanzoai/engine` M1/M2 Kernels (`51aae06b`, `8ba722e6`, `0e313cf5`)

During cross-hardware verification on `evo` (AMD Radeon 8060S, `gfx1151`), `hanzo-ml`'s ROCm backend exposed two upstream defects: `unary.hip` exported `utan_*` while `op::Tanh` dispatched `utanh_*`, and parallel `cargo test` invocations raced on shared `.fatbin` compilation paths. Commit `hanzoai/ml@3c8a5e937` (`fix/rocm-utanh-parity`) fixed both cleanly via explicit `utanh_{f32,f64,f16,bf16}` exports, `UnaryOp::Tanh => "utanh"`, and atomic temp-file + rename compilation caches—passing **`7/7` ROCm test suites** with **`< 1.2e-7` F32 forward/backward CPU parity** across `tanh`, `maximum`/`minimum`, `sigmoid`, and `cross_entropy`.

In parallel, three production M1/M2 kernel suites landed directly in `hanzoai/engine`:
1. **Native `TttEvictionAbsorber` + `LatentWorkspaceMvcc` (`hanzoai/engine@51aae06b`):** Pure-Rust residual TTT-MLP absorber + SHA-256 hash-chained MVCC workspace wired into `UnlimitedQsaCache` (`131/131` tests, `FD err = 6.3e-12`, `0.708–2.125 µs` MVCC rollback, `1M` tokens `0` bytes growth, **`cos = 0.9721`** saturated-landmark recovery).
2. **Native Apple Metal Fused Indexed Sparse MoE (`hanzoai/engine@8ba722e6`):** `indexed_moe.metal` (dense + MLX `Q4_G64` + SwiGLU, `xcrun metal` `0` warnings, `159/159` tests).
3. **Native AMD ROCm Fused Indexed Sparse MoE (`hanzoai/engine@0e313cf5`):** `moe.hip.cpp` (Wave32 `gfx1151` + Wave64 CDNA + warp-safe `cmp`/`max`, `clang++ -Werror` `0` warnings, `187/187` tests).

---

## 4. Reproducible Experiments & Ablations

### 4.1 5-Trial Multi-Horizon OOW Recall & Distractor Rejection (`26eca34`, Metal & ROCm)

Across `5` trials per horizon (`W = 64`, `T ∈ {2048, 4096, 8192}` = `32×, 64×, 128× W`, Metal `sha256:04898d4b...` / `sciop_e0fca908...`, ROCm `sha256:094dc46a...` / `sciop_ace6bbb8...`, `HTTP 200/201`):

| Arm (`W=64`, `5` trials/horizon) | Streaming PPL (`32×/64×/128× W`) | OOW Needle Recall Metal (`32×/64×/128×`) | OOW Needle Recall ROCm (`32×/64×/128×`) | Distractors Rejected (Total `560`) | Routine / Needle Gate |
|---|---:|---:|---:|---:|---:|
| `naive_sliding_no_sink` | `2.178 / 2.116 / 2.140` | `0.0% / 0.0% / 0.0%` | `0.0% / 0.0% / 0.0%` | N/A | `0.00 / 0.00` |
| `zen7_hack_qsa_sink_window` | `1.454 / 1.417 / 1.434` | `0.0% / 8.0% / 0.0%` | `0.0% / 8.0% / 0.0%` | N/A | `0.00 / 0.00` |
| `linear_gdn_only` | `1.291 / 1.269 / 1.277` | `0.0% / 4.0% / 8.0%` | `0.0% / 4.0% / 8.0%` | N/A | `0.00 / 0.00` |
| `zen8_v2_ungated_ablation` | `1.433 / 1.403 / 1.407` *(M)* | `66.7% / 52.0% / 32.0%` | `66.7% / 48.0% / 36.0%` | `0 / 560` (`0.0%`) | `1.18 / 3.01` |
| **`zen8_v2_query_gated_qsa_ttt`** | **`1.453 / 1.416 / 1.432`** | **`100.0% / 92.0% / 92.0%`** | **`100.0% / 92.0% / 96.0%`** | **`560 / 560` (`100.0%`)** | **`0.01 / 3.02`** |

Fixed $O(1)$ state remained bit-identical across all horizons: `37,120 B` KV + `270,848 B` TTT-MLP state (`Step-0 identity diff = 0.0`, `GPU vs CPU parity = 5.25e-6–6.68e-6`, `13/13` PyTorch pytest PASS).

### 4.2 Exact 35B (`D = 2048`) 3-Way Metal vs. ROCm vs. NVIDIA CUDA `sm_121` Parity (`303bd03`, `17acc68`)

Running identical deterministic `D = 2048, S = 64` tensors across all three production GPU backends—`isis` (Apple M4 Max Metal, `sciop_5175496d...`), `evo` (AMD Radeon 8060S ROCm, `sciop_17829a90...`), and `dgx` (**NVIDIA Blackwell GB10 CUDA `sm_121`**, `zen@17acc68`, `sha256:d1067882...`, `sciop_07cc9946fa757697656db75b7524f77d`)—verified exact 3-way mathematical parity (`zen8_satori_35b_dgx_cuda_science_ledger.json`, `sha256:55e7b736...`):

| Metric (`D = 2048`, exact Zen 7 35B scale) | `isis` Apple M4 Max (`metal`) | `evo` AMD Radeon 8060S (`rocm`) | **`dgx` NVIDIA GB10 (`cuda sm_121`)** | 3-Way Max Abs Diff |
|---|---:|---:|---:|---:|
| **Step-0 Zen 7 Identity `max_abs_diff`** | **`0.0`** | **`0.0`** | **`0.0`** | **`0.00e+00`** |
| **Post-Step First-16 Output Parity** | verified | verified | verified | **`6.00e-08`** (`< 1e-5`) |
| **Main Loss / Aux Loss / Grad Norm Diff** | `0.50140` / `0.93873` / `0.02731` | identical | identical (`25/25` grads) | **`0.0`** / **`1.00e-07`** / **`5.00e-09`** |
| **RoPE Shift Error ($\Delta = 100\text{M}$, `rot=64`)** | `4.77e-7` (`0.0` pass) | `4.77e-7` (`0.0` pass) | **`4.77e-7`** (`0.0` pass) | **`0.00e+00`** |
| **Forward Latency / Throughput** | `65.06 ms` (`983.7 tok/s`) | `7.47 ms` (`8,564.9 tok/s`) | **`3.40 ms`** (**`18,839.3 tok/s`**) | `19.2×` vs Metal / `2.2×` vs ROCm |
| **Kai Eviction / Backward / Train Step** | `40.61` / `259.10` / `364.76 ms` (`175.5 tok/s`) | `3.31` / `38.81` / `49.60 ms` (`1,290.5 tok/s`) | **`1.07`** / **`12.50`** / **`16.97 ms`** (**`3,771.2 tok/s`**) | `21.5×` vs Metal / `2.9×` vs ROCm |
| **Kai Structured vs. Aleatoric $\Delta_{\text{gen}}$** | `+0.5878` (`accept`) vs `-0.0049` (`reject`) | `+0.5878` (`accept`) vs `-0.0049` (`reject`) | **`+0.5878`** (`accept`) vs **`-0.0049`** (`reject`, `0.0` L2) | **`0.00e+00`** |
| **Bit-Deterministic Overlay Safetensors (`303bd03`)** | `215,120,168 B` (`215.1 MB`), `270` tensors, `107.5M` params, `0` LoRA | `sha256:6e3fe4c5...` (canonical `97600f99...`) | `schema_exact_match: true` on `dgx` BF16 (`1,466` tensors, `0` LoRA) | Real-trace RLVR `-17.6%` (`29bffe65...`) |

### 4.3 Real `Zen7-35B-A3B` BF16 Weight-Grounded 10-Layer CUDA Overlay Training (`17acc68`)

On `dgx` (**NVIDIA GB10**, PyTorch `2.12.1+cu130`, `zen8_satori_35b_cuda_overlay_training.json`, `sha256:e9905987...`, **`sciop_d3357588f7e23d9e47f6874be3970a4d`**), we lazily loaded **`73` real frozen BF16 tensors** (`1,289,776,128` frozen base parameters across shards `00030–00033` of the canonical `Zen7-35B-A3B` BF16 master: token embeddings + all `10` QSA layers `{3,7,11,15,19,23,27,31,35,39}` + final norm + `lm_head`) and trained the **`107,545,890`-param** (`102,300,450` trainable + `5,245,440` EMA buffers, **`0` LoRA**, **`250/250 = 100.0%` non-zero grad coverage**) 10-layer Zen 8 + Satori overlay (`HMEM=OFF`, `150` optimizer steps, `114,600` train tokens across `982` problems, `0` train/dev ID overlap, `384.6 tok/s`, `297.9 s` train wall). Peak CUDA memory stayed at **`5,689.2 MiB` (`5.56 GiB`) allocated / `5,852.0 MiB` (`5.71 GiB`) reserved (`< 5.9 GiB` VRAM)**, frozen base SHA-256 remained bit-identical before and after (`5cc722643840e90c01cccfff599d98ecf912b32ee2dd63f7b579c31e1f76593f`, **`0.0` drift**; Step-0 identity `0.0`), and the trained overlay saved to `zen8_satori_35b_cuda_trained.safetensors` (`215,120,152 B`, `270` tensors, **`sha256:f50a0a658d65b8dbcb42cae39469abbcbab0f6cc04f95884196f0282da2253fb`**):

| Held-Out Dev Domain (`160` probs / `30,560` tok, `HMEM=OFF`) | Train Split Count | Dev NLL Before | **Dev NLL After** | $\Delta$ NLL | Dev PPL After |
|---|---:|---:|---:|---:|---:|
| `tool_calling` (`40` dev / `7,640` tok) | `600` | `19.8737` | **`1.5208`** | `-18.3529` | **`4.58`** |
| `phd_science` (`40` dev / `7,640` tok) | `285` | `20.0828` | **`3.8465`** | `-16.2362` | **`46.83`** |
| `olympiad_math` (`40` dev / `7,640` tok) | `97` | `19.1334` | **`4.4480`** | `-14.6854` | **`85.46`** |
| `competitive_code` (`40` dev / `7,640` tok, **100% unseen**) | **`0`** | `18.7012` | **`7.9943`** | `-10.7070` | `2,963.90` |
| **Overall Weighted / Macro (`160` dev)** | `982` | **`19.4478`** (`19.45`) | **`4.4524`** (`4.45`) | **`-14.9954`** | **`85.83`** |

*Honest Architectural Scope Note:* To fit strictly inside `< 6 GiB` VRAM (`5.71 GiB` peak reserved) during single-GPU overlay validation, this weight-grounded run loaded the real frozen BF16 embeddings, all `10` QSA blocks, final norm, and `lm_head` (`1.29B` frozen base params) while **omitting the `30` intermediate GDN + routed MoE layers**. Omitting those 30 residual streams explains the high Step-0 baseline NLL (`19.45`), so this result proves real-weight BF16 CUDA overlay convergence, zero frozen base drift, and cross-domain transfer (including `-10.71` NLL on 100%-unseen `competitive_code`) rather than full 40-layer end-to-end 35B perplexity. Post-training Kai epistemic auditing on real Zen 7 hidden states accepted real structured hidden states at both Layer 3 (`Δ_gen = +0.8238`) and Layer 39 (`Δ_gen = +0.7811`) and rejected aleatoric noise at Layer 39 (`Δ_gen = +0.1705 < 0.20`), while honestly revealing Layer 3 aleatoric `Δ_gen = +0.2166` marginally above the `0.20` gate (motivating per-layer threshold calibration in full 40-layer training).

---

## 5. Limitations & Negative Results

1. **Honest Negative Gate — `zen8_horizon` Consolidation Probe (`sha256:3cc30dd4...`):** Across 12 synthetic seeds, naive `replay_loss` preserved `6/6` anchor retention only by degrading `new_of_24` acquisition relative to `new_only`, failing the simultaneous plasticity + retention promotion gate and motivating Base-Anchor Orthogonal Gradient Projection (Paper 5).
2. **10-Layer Weight-Grounded CUDA Scope vs. Full 40-Layer 35B Multi-Epoch Training:** Although `zen8_satori_35b_integration@17acc68` now proves 3-way `Metal/ROCm/CUDA sm_121` parity (`6.00e-08`, `18,839 tok/s` GB10 CUDA, `sciop_07cc9946...`) and real `Zen7-35B-A3B` BF16 weight-grounded 10-QSA CUDA overlay training (`19.45 -> 4.45` NLL in `< 5.9 GiB`, `0.0` frozen base drift, `sha256:f50a0a65...`, `sciop_d3357588...`), the `30` intermediate GDN + routed MoE layers were intentionally omitted to stay `< 6 GiB` VRAM (and Layer 3 post-training aleatoric `Δ_gen = 0.2166` slightly exceeded the `0.20` gate). Full 40-layer end-to-end multi-epoch training coupled to all 40 BF16 `Zen7-35B-A3B` layers on `dgx` (`p1e -> zen8-ttt-upcycle-meta-v2`) remains pending execution.
3. **Finite Parametric Fast-Weight Capacity vs. Lossless KV:** Even with `100%` random-distractor rejection and `92%–96%` OOW recall at `128× W`, `40.23 MiB` of F32 TTT-MLP fast weights is a finite-capacity associative compressor—not lossless unbounded KV storage.
4. **Prior Dense-Edit Falsification & Frontier Lab Boundary:** As documented in Paper 1, dense edits to `shared_expert.*` collapsed live accuracy (`13.3% -> 0.0%`), which is why Zen 8 freezes `100%` of Zen 7's `shared_expert.*`, `ple.*`, and `indexer.*` tensors. Hanzo cannot claim `#1 frontier AI lab` until full Artificial Analysis v5.1 coverage is completed.

---

## 6. Reproducibility & Cryptographic Evidence Ledger

| Artifact / Commit | Repository / Path | Cryptographic Anchor |
|---|---|---|
| Zen 8 PyTorch Upcycle & Rust `zen8-rs` | `zen` | `d2b00b5`, `2fa91cc`, `2ddf294`, `26eca34` (`13/13` pytest PASS); Metal `04898d4b...` (`sciop_e0fca908c35f440e5124331baa5466f6`), ROCm `094dc46a...` (`sciop_ace6bbb8b11fbde3175aeb73ef8d202a`) |
| ROCm `utanh_*` & Parallel Compile Race Fix | `hanzoai/ml` (`fix/rocm-utanh-parity`) | `3c8a5e9376c5ffa4aef0094c7d7c4cd7b7de38c1` (`7/7` ROCm suites PASS, `< 1.2e-7`) |
| Native `hanzoai/engine` M1/M2 Kernel Suite | `hanzoai/engine` | `51aae06b` (`131/131`, `FD err 6.3e-12`, `cos 0.9721`), `8ba722e6` (`159/159` Metal), `0e313cf5` (`187/187` ROCm) |
| Exact 35B (`D=2048`) 3-Way Metal / ROCm / CUDA Parity & Overlay | `lab/zen8_satori_35b_integration` (`zen@303bd03`, `zen@17acc68`) | Init overlay `sha256:6e3fe4c5...`, Metal `855f2979...` (`sciop_5175496d...`), ROCm `9307f4e9...` (`sciop_17829a90...`), **CUDA `sm_121` `d1067882...` (`sciop_07cc9946fa757697656db75b7524f77d`)**, 3-way ledger `55e7b736...`, Python `29bffe65...` |
| Real `Zen7-35B-A3B` BF16 10-Layer CUDA Overlay Training (`< 5.9 GiB`) | `lab/zen8_satori_35b_integration` (`zen@17acc68`) | Receipt `sha256:e99059873251e025ef0b52a1989a72ccc224fb7cc920d912b1727adcc1e9a234` (`sciop_d3357588f7e23d9e47f6874be3970a4d`), trained overlay `sha256:f50a0a658d65b8dbcb42cae39469abbcbab0f6cc04f95884196f0282da2253fb`, frozen base `5cc72264...` (`0.0` drift) |
| `zen8_horizon` Negative Gate Receipt | `/v1/research/artifacts` (`zen8-private-horizon`) | `sha256:3cc30dd472abef92d12d7e5901fef6ecf0409c952616a62301b104c2a61afbb3` |
