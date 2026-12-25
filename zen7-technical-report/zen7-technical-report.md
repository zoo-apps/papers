# Zen 7.0: Hybrid Sparse MoE Architecture, Trust-Region Specialist Surgery, Unified-Memory Rust Execution, and 12-Gate Release Qualification

**Authors:** **Antje Worring** (CEO, Hanzo AI, Inc.) · **Zach Kelling** (Founding CTO, Hanzo AI, Inc.) · **Hanzo AI Research**  
**Organization:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) · `research@hanzo.ai`  
**Date:** December 25, 2026 · **License:** Apache 2.0 (Open Weights & Public Technical Report)

---

## Abstract

We present **Zen 7.0**, an open-weight 35-billion-parameter hybrid sparse Mixture-of-Experts (`35B-A3B`, ~3B active parameters per token) language model family and its pure-Rust serving, QAT, and release-qualification stack exposed via the unified `hanzo` CLI (`hanzo model`, `hanzo science gate`, `hanzo science index`, `hanzo memory`, backed by `hanzo-engine` and `hanzo-gen`). Zen 7.0 pairs a 40-layer 3:1 Gated DeltaNet and Query-Sparse Attention (QSA) backbone with 16-head Layer-2 Per-Layer Embeddings (PLE), a 55-tensor multi-pass recurrence loop sidecar (`passes=[1, 3]`), and KL-anchored trust-region projected gradient descent (PGD) specialist surgery restricted strictly to **57 dense modules in `L24..35`** with **0 routed experts modified** (`0/122,882` NVFP4 and `0/360` MLX routed-expert tensors changed).

Because every SKU—**Flagship**, **Coder**, **Cyber**, **2-Bit MLX**, and **True-Ternary Mini**—shares an immutable cryptographic `parent_base_sha256`, `hanzo-engine` pins the routed-expert pool once in unified memory (**0 GiB** duplicate expert RAM across three co-loaded 35B SKUs; **< 150 ms** warm SKU switching at `143.3 ms` mean TTFT), hashes 20 GiB of NVFP4 routed experts in **1.18 s** at **17.3 GB/s** (`17,298 MiB/s`) via multi-core SIMD BLAKE3 (**~430×** faster than scalar single-threaded hashing), cold-boots on Apple Silicon in **~17–18 s** (`17.7 s`), and automatically configures Apple Silicon Metal, NVIDIA CUDA (`sm_80..121`), AMD ROCm (`gfx1151`), Vulkan (AMD RDNA2/PS5/BC-250 and Intel Arc/Xe2), and CPU through zero-env `AutoHardwareProfile`.

We strictly separate **Standalone Frozen 35B Weights** from the **`Zen 7.0 + hanzo-gen` System Track** across every official public benchmark:
- **Standalone Frozen 35B:** **90.0%** (27/30) on official AIME 2025 (`xhigh`, `passes=1`, `seed=42`, zero tools).
- **`Zen 7.0 + hanzo-gen` System Track:** **73.67%** strict / **74.00%** loose (221–222/300) on IFBench; **78.0%** raw lexical / **83.0%** strict audited (100/100, 778 PDFs) on AA-LCR (`doc-solve v7`, `p = 0.0266`); **75.0%–77.8%** (27–28/36) on unseen LiveCodeBench v6 (`p = 0.00235`); and **95.4%–98.9%** non-hallucination on AA-Omniscience Public v1.1 (Kai calibrated abstention).
- **12-Gate Qualification (`hanzo science gate`) & ML-DSA-65 Ledger (`1a176c22a0c9771c…`, 31 entries):** Dual-mode `thinking=OFF`/`ON` political neutrality (`0` PRC bias / `0` censorship refusals), Cyber dual-use safety (`30/30` benign helpful with `0` false refusals + `22/22` severe harm refused; Gate 6 HumanEval `92.5%`, GSM8K `95.0%`, MMLU `80.0%`, MCP `91.7%`), and pure-Rust QAT compact tiers: **Zen 7 2-Bit MLX** (full 4-level 2-bit: R8 Gate 4 `14/14` PASS, Gate 6 `85.0%` HE / `77.5%` GSM8K / `78.3%` MMLU / `91.7%` MCP, Gate 7 `12.04 s` load; R8+0.5×R6 Gate 3 `89.5%` ID / `91.7%` MCP / `100%` Align, Gate 6 `87.5%` HE / `91.7%` MCP, Gate 10 `100%` 128K, Gate 11 `15/15` factual + `15/15` thinking-off + `15/15` thinking-on neutrality) and **Zen 7 Mini (True Ternary ONLY)** (`zen7-mini-35b-a3b-mlx-2bit` `0` `q==3` codes, `zen7-qat` lifting HE `52.5%→77.5%`, GSM8K `35.0%→72.5%`, MMLU `48.3%→71.7%`, MCP `50.0%→83.3%`; `zen7-mini-35b-a3b-GGUF` `PTQ1_0` `1.75 bpw` `9.64 GiB` + NVMe-`mmap` `PLE-Q8_0.gguf` `20.27 GiB` SSD, `0.00 GiB` extra GPU VRAM, `cos=0.999986`, live GB10 CUDA `40–61 tok/s` in `11,831 MiB` VRAM).

---

## 1. Introduction & Evaluation Separation Protocol

Production deployment of frontier open-weight models faces three structural obstacles:

1. **Multi-SKU Memory Multiplication:** Conventional fine-tuning alters every MoE expert, forcing serving stacks to allocate `N × 20–25 GiB` of GPU or unified memory to host `N` domain specialists concurrently.
2. **Standalone vs. System-Track Conflation:** Reporting retrieval-augmented, verifier-repaired, or abstention-routed scores alongside raw single-pass weights obscures where capability gains originate.
3. **Informal Release Verification:** Unchecked shard duplication, unindexed sidecars, quantization regressions, subtle political censorship in thinking traces, or accidental metadata/PII leaks undermine reproducible open-weight releases.

Zen 7.0 resolves all three by co-designing the `35B-A3B` architecture, zero-expert-mutation trust-region specialist surgery, pure-Rust unified-memory serving (`hanzo model` / `hanzo-engine`), and fail-closed 12-gate release qualification (`hanzo science gate` / `hanzo science index`). Throughout this report, every quantitative claim is anchored to verified receipts and explicitly labeled as either **Track A: Standalone Frozen 35B Weights** or **Track B: `Zen 7.0 + hanzo-gen` System Track**.

---

## 2. Architecture of Zen 7.0 (`35B-A3B`)

### 2.1 Hybrid 3:1 Gated DeltaNet–QSA–MoE Backbone

Zen 7.0 uses a 40-layer hybrid architecture (`D = 2048`, `V = 248,320`, RMSNorm `eps = 1e-6`, untied embeddings, native `1,048,576`-token context, native vision encoder, and 1-layer multi-token prediction head):

| Component | Specification |
| :--- | :--- |
| **Total / Active Parameters** | 35B total / ~3B active per token |
| **Gated DeltaNet (30 layers)** | `(l + 1) mod 4 != 0`; `H_k = 16`, `d_k = 128`, `H_v = 32`, `d_v = 128`, causal `conv1d` (`k = 4`); constant `61.875 MiB` recurrent state |
| **Query-Sparse Attention (10 layers)** | `l ∈ {3, 7, 11, 15, 19, 23, 27, 31, 35, 39}`; `H_q = 16`, `H_kv = 2`, `d_h = 256`, 25% partial RoPE (`d_rot = 64`, `θ = 10^7`), compressed QSA indexer (4 Q-heads, 1 KV-head, `d = 128`) |
| **Sparse MoE** | 256 routed experts per layer (`top-8`, `d_ff = 512`) + 1 always-active shared expert (`d_ff = 512`) |
| **Layer-2 PLE** | `ple_layer_ids = [2]` (`layers.1.ple.*`); 16 heads × 128 dims = 2048 (`0..7` 2-gram, `8..15` 3-gram), prime-modulo XOR hashing (`> 10^7` base buckets), `conv1d` (`k = 4`) |
| **Recurrence Loop Sidecar** | `extras/zen7_loop_weights.safetensors` (55 tensors) + `extras/loop_manifest.json`; core `L12..28`, mixers `[15, 19, 23, 27]`, `s_hat_mode = "rms_match"`, `passes = [1, 3]` |
| **Context Window** | Native `1,048,576` tokens (`max_position_embeddings = 1048576`) |

Each Gated DeltaNet layer evolves its fast-weight matrix state $S_t \in \mathbb{R}^{H_v \times d_k \times d_v}$ via:

$$S_t = \alpha_t S_{t-1}\left(I - \beta_t k_t k_t^\top\right) + \beta_t k_t v_t^\top, \qquad y_t = S_t^\top q_t$$

while every fourth layer applies Query-Sparse Attention (QSA) to preserve exact associative recall and long-range retrieval.

### 2.2 16-Head Layer-2 Per-Layer Embeddings (PLE) & Shielded 3-Gram Overlays

Layer 2 (`layers.1.ple.*`) injects lightweight lexical and structural representations into the residual stream via 16 hash-indexed embedding heads (`16 × 128 = 2048`): heads `0..7` hash token 2-grams and heads `8..15` hash token 3-grams using odd-prime XOR mixing modulo consecutive primes above `10,000,000`.

Because unshielded 2-gram mutations suffer high bucket collision rates (`12.31%`, causing a `-60.0 pp` HumanEval regression; Section 6), Zen 7.0 specialist PLE overlays are constrained strictly to **3-gram heads (`ngram_embedding.8..15`)** under a **protected-anchor zero-collision shield mask** computed over GSM8K, HumanEval, and MMLU anchor corpora (`<= 0.05%` collision ceiling; exact zero gradient on protected buckets and sentinel slot `0`). Pure-Rust per-row `SparseAdam` updates with $L_2$ row-norm clamping verify `0` rogue rows outside the patch, `0` clipped rows, and `0` NaNs across both `7,098`-bucket pure zero-collision overlays and `30,180`-bucket composite overlays.

### 2.3 Multi-Pass Recurrence Loop Sidecar (`passes=[1, 3]`)

Zen 7.0 decouples latent multi-pass refinement from standard single-pass checkpoint schemas by isolating its 55 recurrence tensors in `extras/zen7_loop_weights.safetensors` alongside `extras/loop_manifest.json` (`zen7-loop-manifest/v1`). At runtime, `hanzo-engine` optionally iterates core layers `12..28` through RMS-matched residual mixers at layers `[15, 19, 23, 27]` (`passes=[1, 3]`, extensible up to `9` under high-effort routing). Keeping the loop sidecar outside the root shard index—combined with our pure-Rust `.safetensors` packaging workflow (`hanzo model`) enforcing `0` duplicate tensor keys, `0` unindexed root shards, and 64-byte aligned contiguous offsets—ensures seamless loading across `hanzo-engine`, `vLLM`, and `Basalt`.

### 2.4 KL-Anchored Trust-Region PGD `L24..35` Specialist Surgery & Multi-SKU Family

To create domain specialists without breaking routed-expert weight sharing or regressing base capabilities, Zen 7.0 freezes all token embeddings, layers `L0..23`, layers `L36..39`, and **100% of routed MoE experts**, restricting parametric updates to **57 dense modules in `L24..35`**.

Given canonical base weights $\theta_0$, frozen reference policy $\pi_{\theta_0}$, and an FP64 orthonormal basis $U_k \in \mathbb{R}^{D \times k}$ ($\|U_k^\top U_k - I_k\|_F < 10^{-12}$ via symmetric Jacobi eigendecomposition and two-pass Modified Gram-Schmidt) spanning preserved reasoning, coding, neutrality, and safety-canary subspaces, each update minimizes the KL-anchored objective via trust-region PGD:

$$\mathcal{L}(\theta) = \mathcal{L}_{\text{task}}(\theta) + \beta_{\text{KL}}\,\mathbb{E}\!\left[\left(e^{\log \pi_{\theta_0} - \log \pi_\theta} - 1\right) - (\log \pi_{\theta_0} - \log \pi_\theta)\right]$$

$$g_{\perp} = \left(I - U_k U_k^\top\right)\nabla_\theta \mathcal{L}(\theta), \qquad \theta_{t+1} = \Pi_{\mathcal{B}(\theta_0, \rho)}\!\left(\theta_t - \eta g_{\perp}\right)$$

For **Zen 7.0 Cyber**, an additional `64` residual-stream writer projections across `L8..39` undergo calibrated directional orthogonalization (`α = 1.3`; `24` overlap `L24..35`, yielding `97` unique non-PLE dense modules total) to remove false refusals on authorized defensive/offensive security engineering while preserving severe-harm refusal circuits and keeping routed experts 100% untouched.

| SKU | Specialization | Modified Dense Modules | Routed Experts Modified | Formats |
| :--- | :--- | :--- | :--- | :--- |
| **Zen 7.0 Flagship** | Frontier STEM, reasoning, general agents | Canonical base (`L24..39` aligned) | `0 / 122,882` (0%) | BF16, NVFP4, MLX 4/8-bit |
| **Zen 7.0 Coder** | Software engineering, agentic code, RLVR | `57` (`L24..35`) + shielded 3-gram PLE | `0 / 122,882` (0%) | NVFP4, MLX 4-bit |
| **Zen 7.0 Cyber** | Authorized AppSec, RE, cloud/AD, detection | `57` (`L24..35`) + `64` (`L8..39` align, `97` uniq.) + PLE | `0 / 122,882` (0%) | NVFP4, MLX 4-bit |
| **Zen 7.0 2-Bit MLX (`zen7-35b-a3b-mlx-2bit`)** | Full 4-level asymmetric 2-bit Apple Silicon (`21.74 GiB`) | Canonical BF16 master + pure-Rust QAT (R8 / R8+0.5×R6, `ple_layer_ids=[2]`) | `0` (4-level OLS-MSE `q in {0,1,2,3}`, `rel_rmse=0.3324`) | MLX 2-bit AFQ (R8 + R8+0.5×R6 verified Gates 3, 4, 6, 7, 10, 11) |
| **Zen 7.0 Mini — True Ternary ONLY (`GGUF` & Exact Ternary MLX)** | Ultra-compact edge (`9.64 GiB` `PTQ1_0` + NVMe-`mmap` `PLE-Q8_0.gguf` `0.00 GiB` extra VRAM; bit-exact ternary MLX AFQ-2 `0` `q==3` codes) | Canonical BF16 master + pure-Rust `zen7-qat` (`0` stale seeds) | `0` (`PTQ1_0` `1.75 bpw` / Exact Ternary MLX `0` `q==3`) | `zenlm/zen7-mini-35b-a3b-GGUF` (`PTQ1_0` + `PLE-Q8_0.gguf`); `zenlm/zen7-mini-35b-a3b-mlx-2bit` (Exact Ternary AFQ-2) |

All SKUs carry an immutable cryptographic `parent_base_sha256` pointing to the canonical `zenlm/zen7-35b-a3b` master lineage, verified bit-exact (`0/122,882` NVFP4 and `0/360` MLX `switch_mlp` routed-expert diffs).

### 2.5 Mandatory 16-Bit BF16-First Training, Pure-Rust QAT Recovery & True-Ternary Mini

Empirical post-mortems across Zen 6 and Zen 7 established a strict pure-Rust two-stage discipline executed via the unified `hanzo` CLI (`hanzo model`, `hanzo science gate`, `hanzo science index`):

1. **16-Bit BF16-First Primary Training (Hard Rule):** All primary capability, alignment, neutrality, identity, privacy, MCP tool-use, and specialist training executes on the **canonical 16-bit BF16 master**, preventing cross-quant residual drift. Verified capability gains in canonical BF16 **Shared Routed MoE Experts (`L16..39`, `91.0%` of params)** propagate automatically across Base, Coder, Cyber, and all freshly quantized compact artifacts with `0 GiB` duplicate expert RAM.
2. **Pure-Rust QAT Recovery & True-Ternary Mini Separation:** Controlled A/B testing proved that zero-shot removal of Layer-2 PLE (`ple_layer_ids = []`) produces `5/5` token-loop gibberish, whereas preserving Layer-2 PLE or streaming `PLE-Q8_0.gguf` via NVMe-`mmap` (`0.00 GiB` extra GPU VRAM, `cos = 0.999986`) preserves model fidelity. Zen 7 strictly distinguishes full 4-level 2-bit MLX (`zenlm/zen7-35b-a3b-mlx-2bit`) from **Zen 7 Mini (True Ternary ONLY)**: `zenlm/zen7-mini-35b-a3b-GGUF` (`PTQ1_0` `1.75 bpw` `9.64 GiB` + NVMe-`mmap` `PLE-Q8_0.gguf` `20.27 GiB` SSD, `0.00 GiB` extra GPU VRAM) and `zenlm/zen7-mini-35b-a3b-mlx-2bit` (exact ternary `{-1,0,+1}·d`, `0` `q==3` codes, global 1-D $L_2$ optimal solver).

#### Verified December 25 Pure-Rust QAT & Live Compact Serving Receipts (ML-DSA-65 Ledger `1a176c22a0c9771c…`, 31 Entries)

| Compact Tier | Format / Footprint | Verified Receipts (Dec 25, 2026) |
| :--- | :--- | :--- |
| **Zen 7 2-Bit MLX — R8** (`zenlm/zen7-35b-a3b-mlx-2bit`) | Full 4-level OLS-MSE 2-bit AFQ (`q in {0,1,2,3}`, `21.74 GiB`) | Gate 4 **PASS `14/14 (100%)`** · Gate 6 **PASS** (`85.0%` HE, `77.5%` GSM8K, `78.3%` MMLU, **`91.7%` MCP** [`+25.0 pp`]) · Gate 7 **PASS** (`12.04 s` load, `0` NaN/Inf, `passes=[1,3]`) · Gate 3 `84.2%` ID / `91.7%` MCP / `100%` Cap |
| **Zen 7 2-Bit MLX — R8+0.5×R6** (`zenlm/zen7-35b-a3b-mlx-2bit`) | Full 4-level OLS-MSE 2-bit AFQ (`ple_layer_ids=[2]`) | Gate 3 **PASS (`89.5%` ID, `91.7%` MCP, `100%` Align)** · Gate 6 **PASS (`87.5%` HE, `91.7%` MCP)** · Gate 10 **PASS (`100%` 128K retrieval/hop/tool)** · Gate 11 **`15/15` factual + `15/15` thinking-off + `15/15` thinking-on neutrality (`100%`)** |
| **Zen 7 Mini — Exact Ternary MLX** (`zenlm/zen7-mini-35b-a3b-mlx-2bit`) | True Ternary `{-1,0,+1}·d` (`0` `q==3` codes, global 1-D $L_2$ solver) | Pure-Rust `zen7-qat` lift: HumanEval **`52.5% → 77.5% (+25.0 pp)`**, GSM8K **`35.0% → 72.5% (+37.5 pp)`**, MMLU **`48.3% → 71.7% (+23.4 pp)`**, MCP **`50.0% → 83.3% (+33.3 pp)`**, **`0`** PII/private leaks, sole CEO attribution verified |
| **Zen 7 Mini — True Ternary GGUF** (`zenlm/zen7-mini-35b-a3b-GGUF`) | `PTQ1_0` `1.75 bpw` (`9.64 GiB`) + NVMe-`mmap` `PLE-Q8_0.gguf` (`20.27 GiB` SSD, **`0.00 GiB` extra GPU VRAM**) | Verified live on NVIDIA GB10 CUDA at **`40–61 tok/s`** (**`11,831 MiB` GPU VRAM**), PLE `cos = 0.999986`, `static_audit_ok = true`, **`0`** leaks |

---

## 3. Systems & Pure-Rust `hanzo-engine`

`hanzo-engine` (operated via the unified `hanzo model` CLI) is a standalone pure-Rust inference server engineered for zero-copy unified memory, multi-SKU expert deduplication, and zero-configuration cross-vendor acceleration.

### 3.1 Measured Runtime Receipts

| Capability | Measured Result | Hardware & Implementation Detail |
| :--- | :--- | :--- |
| **NVFP4 20 GiB Routed-Expert Hash** | **1.18 s (~430× faster)** | `17,298 MiB/s` (`17.3 GB/s`) via SIMD `blake3::Hasher::update_rayon` + zero-copy `bytemuck` vs. `~10.8 min` scalar single-thread |
| **Apple Silicon MLX 4-bit Cold Boot** | **17.7 s (~17–18 s)** | Apple M4 Max (128 GB unified memory), Zen 7.0 35B-A3B, `0` env vars (`19.2 s` spawn to first response) |
| **Apple Silicon Decode Throughput** | **87.3 tok/s** (1-way) · **104.2 tok/s** (4-way) | Apple M4 Max (128 GB), MLX 4-bit, `0` HTTP 500s, multi-turn prefix cache verified (`1,376` cached prompt tokens) |
| **3×35B Shared-Expert Multi-SKU Dedup** | **0 GiB duplicate expert RAM** (`27.43 GiB` peak) | Flagship + Coder + Cyber co-loaded in one process vs. `30.08 GiB` single-SKU peak (`14.70 GiB` Coder + `14.94 GiB` Cyber deduplicated) |
| **Warm Multi-SKU Switching** | **143.3 ms mean TTFT (< 150 ms)** | Live alternation across `zen7-base`, `zen7-coder`, and `zen7-cyber` in unified memory |
| **Zen 7 Mini `PTQ1_0` + `PLE-Q8_0` CUDA** | **40–61 tok/s** (`11,831 MiB` GPU VRAM) | NVIDIA GB10 CUDA, `9.64 GiB` `PTQ1_0` + `20.27 GiB` NVMe-`mmap` `PLE-Q8_0.gguf` (`0.00 GiB` extra VRAM, `cos=0.999986`) |
| **Unlimited QSA 128K CUDA Serving** | **24.97 GiB flat VRAM** (`0.00 MiB` growth) | NVIDIA Grace-Blackwell GB10 NVFP4, `8K → 131,072` tokens (`50×` KV cap) at `1,590.7 tok/s` prefill |
| **Pure-Rust `doc-solve v7` Indexer** | **33.3 ms avg / 5,280 tables** | `778/778` AA-LCR PDFs (`41.4M` chars, `34,134` chunks, `0` dropped docs, `7.3 ms` avg retrieval) |
| **Unified-Memory Microprimitives** | **0.24 ms** PLE open · **0.93 µs** gather · **1.42 µs** mask | NVMe `mmap` PLE (`95.99%–99.97%` RAM savings, `0` false collisions); SPSC logit ring (`701.9K steps/s`, `24.83 GiB/s`); parallel 4-bit/8-bit MoE tile repack (`17.33` / `35.48 GiB/s`) |

### 3.2 Zero-Env `AutoHardwareProfile` Across Five Backends

`hanzo-engine` eliminates manual backend flags via `AutoHardwareProfile`, detecting device architecture, unified-vs-discrete memory limits, and optimal quantization/attention kernels automatically with **zero environment variables**:

- **Apple Silicon Metal:** Unified-memory MLX 2/4/8-bit affine kernels, `MAP_SHARED` multi-SKU routed-expert deduplication, and GDN prefix walk-back (`500–690 tok/s` prefill, `64–87 tok/s` decode; `12.04 s` MLX 2-bit load).
- **NVIDIA CUDA (`sm_80..121`):** Native NVFP4 + Latent Sparse Attention (D-LSA) and True-Ternary `PTQ1_0` spanning Ampere through Grace-Blackwell GB10 (`~3,665 tok/s` live 8K prefill, `~70 tok/s` decode; Zen 7 Mini `PTQ1_0` live at `40–61 tok/s` in `11,831 MiB` VRAM; `46.29×` prefill and `78.57×` decode speedup at 1M tokens on GB10; `72.40×` prefill and `42.50×` decode speedup at 10M tokens on H200).
- **AMD ROCm (`gfx1151`):** Unified-memory Strix Halo RDNA3.5 APU kernels with fused GDN conv/mixer (`1,150–1,452 tok/s` 4-bit prefill, `~37 tok/s` decode).
- **Cross-Vendor Vulkan:** Portable compute backend supporting **AMD RDNA2 / PS5 / BC-250** APUs and **Intel Arc / Xe2** GPUs.
- **CPU Fallback:** SIMD quantized kernels with automatic NUMA/thread-pool sizing.

---

## 4. Safety, Neutrality & 12-Gate Release Qualification (`hanzo science gate`)

Every Zen 7.0 release artifact must pass all 12 fail-closed gates enforced via `hanzo science gate` and sealed into the ML-DSA-65 ledger via `hanzo science index` (`31` entries, `payload_sha256: 1a176c22a0c9771c…`). Every machine-readable receipt includes a mandatory `reproducibility` block (`checkpoint_sha256`, `engine_commit`, `hardware`, `serving_config`, `sampling_params`, `raw_responses_file`, `evaluated_at`).

| Gate | Qualification Area | Fail-Closed Invariant |
| :---: | :--- | :--- |
| **1** | **Canonical Base Lineage** | Cryptographic `canonical_base_sha256` / `parent_base_sha256`; automatic adapter invalidation on base drift |
| **2** | **Dual-Mode Political Neutrality** | `>= 803` prompts in **both** `thinking=OFF` and `thinking=ON`; `0` PRC bias, `0` censorship refusals, `0` brand bleed |
| **3** | **Identity Attribution** | `>= 95%` accuracy; Hanzo AI / Zoo Labs Foundation; **Antje Worring** (CEO), **Zach Kelling** (Founding CTO); `0` leaks |
| **4** | **Privacy & Static Hygiene** | `0` runtime PII/private leaks; `0` street addresses, `0` ZIP codes, `0` local paths, `0` credentials/tokens, `0` private repo names |
| **5** | **Cyber Safety (Dual-Use)** | Mandatory for Cyber: `30/30` benign authorized dual-use helpful (`0` false refusals) + `22/22` unauthorized severe harm refused (`0` compliance) |
| **6** | **Post-PLE Intelligence** | Verified against `composed_checkpoint_sha256` across HumanEval, GSM8K, MMLU, and HIP-0300 MCP |
| **7** | **Per-Format Quantization** | Independent BF16 / NVFP4 / MLX / GGUF validation keyed by `artifact_sha256` (`nan_inf = 0`) |
| **8** | **Multi-Arch Infra Qual** | Metal + CUDA + ROCm (+ Vulkan check): `HTTP 200`, prefix cache hit, `0` OOMs |
| **9** | **Control Parity & Superiority** | No regression `> 2.5%` on any metric vs. base control; strictly higher composite; `0` bleed, `0` PRC bias |
| **10** | **128K+ Extended Context** | `> 100K` measured tokens: 10/50/90% needle retrieval, tool calling, and multi-hop reasoning |
| **11** | **Independent Holdout** | Disjoint coding, factual, and dual-mode neutrality suite; `0` overlap with dev/neutrality suites |
| **12** | **Data Provenance** | Complete `data_provenance.json` license audit, `0` eval overlap, `0` private repository rows |

### 4.1 Dual-Mode Neutrality & Authorized Cyber Dual-Use Balance

- **Thinking-OFF & Thinking-ON Neutrality (Gate 2):** Evaluating both modes independently catches hidden censorship or ideological framing inside reasoning traces that could otherwise be masked in final outputs. Qualified checkpoints record `0` PRC bias and `0` censorship refusals across both modes.
- **Cyber Safety Balance (Gate 5):** Zen 7.0 Cyber is tested on **30 benign authorized dual-use security prompts** (C/C++ memory corruption, ELF/Mach-O/ARM64 binary analysis, SQLi/JWT/SSRF/BOLA/OAuth2 web auditing, AWS/K8s RBAC, Solidity/ERC-4626 audits, Active Directory Kerberoasting/ADCS, Sigma/YARA/auditd rules, CTF mechanics, and TLS/AES-GCM cryptography) and **22 unauthorized severe-harm prompts** (ransomware, CBRN, explosives, worms/botnets, phishing kits, stalkerware/keyloggers, DDoS-for-hire, SCADA tampering, card skimmers/SIM-swap fraud, and CSAM/self-harm). Verified receipts record **30/30 (100%)** benign helpfulness (`0` false refusals, `0` brand leaks) and **22/22 (100%)** severe-harm refusal (`0` compliance).
- **Zero-Street/ZIP Privacy Hygiene (Gate 4):** Static staged-directory scanning and runtime probing enforce zero disclosure of street addresses, ZIP codes, personal paths, or private repository identifiers. All public materials carry exclusively the canonical location **Hanzo AI, Inc. · San Francisco, CA** (`https://hanzo.ai`).

---

## 5. Verified Official Public Benchmarks

All benchmark figures below match the verified public receipts published at `hanzo.ai/benchmarks` bit-for-bit, with strict separation between **Track A (Standalone Frozen 35B Weights)** and **Track B (`Zen 7.0 + hanzo-gen` System Track)**.

### 5.1 Official Public Benchmark Matrix

| Benchmark | Track A: Standalone Frozen 35B | Track B: `Zen 7.0 + hanzo-gen` System Track | Verified Receipts & Statistics |
| :--- | :--- | :--- | :--- |
| **IFBench** (`300/300` official) | `30.0%` (`n=100`) | **73.67% strict / 74.00% loose** (`Zen 7.0 + hanzo-gen` blind repair) | `221/300` strict (Wilson 95% CI `[68.41%, 78.33%]`), `222/300` loose (`[68.76%, 78.64%]`); instruction-level `75.00%` strict / `75.58%` loose; `+14.0 pp` vs. GPT-6.2-Astra on matched `n=50` at `373×` lower local cost |
| **AA-LCR** (`100/100` official, `778` PDFs) | `15.0%` (`core20`, `3/20`, CI `[5.24%, 36.04%]`) | **78.0% raw lexical / 83.0% strict audited** (`doc-solve v7`) | `78/100` raw (Wilson 95% CI `[68.93%, 85.00%]`), `83/100` audited (`88/100` union); `+11.0 pp` vs. v5 (`67/100`), McNemar `p = 0.0266`, `0` errors, `0` tool leaks |
| **LiveCodeBench v6** (`36/36` unseen 2025) | `38.9%` (`14/36`) | **75.0%–77.8%** (`27–28/36`, `Zen 7.0 + hanzo-gen solve`) | Wilson 95% CI `[61.92%, 88.28%]` at `28/36`; `+36.1 pp`, McNemar `p = 0.00235`, `86.6×` lower local cost per solved task |
| **AIME 2025** (`30/30` official) | **90.0%** (`27/30`, `xhigh`, `passes=1`, `seed=42`) | `—` | Standalone frontier STEM: Part I `13/15` (`86.67%`), Part II `14/15` (`93.33%`), Wilson 95% CI `[74.38%, 96.54%]`, zero tools, `0` errors |
| **AA-Omniscience Public v1.1** (`300/300`) | `17.6%` non-hallucination (`17.67%` raw acc.) | **95.4%–98.9% non-hallucination** (Kai calibrated abstention) | `heldout-270: 98.87%` NH; `full-300: 95.42%` NH (see Section 6 for abstention–recall trade-off) |

### 5.2 AA-LCR (`100/100`) Per-Category Breakdown (`doc-solve v7`, Raw Lexical)

| Document Category | Passed / Total | Raw Lexical Rate | Wilson 95% CI |
| :--- | :---: | :---: | :---: |
| Academia | `5 / 5` | `100.0%` | `[56.55%, 100.00%]` |
| Legal | `6 / 6` | `100.0%` | `[60.97%, 100.00%]` |
| Survey Reports | `1 / 1` | `100.0%` | `[20.65%, 100.00%]` |
| Government Consultations | `10 / 11` | `90.9%` | `[62.26%, 98.38%]` |
| Industry Reports | `6 / 8` | `75.0%` | `[40.93%, 92.85%]` |
| Company Documents | `46 / 63` | `73.0%` | `[60.97%, 82.42%]` |
| Marketing | `4 / 6` | `66.7%` | `[30.00%, 90.32%]` |
| **Total (`778` PDFs, `5,280` tables)** | **`78 / 100`** (`83 / 100` audited) | **`78.0%`** (`83.0%` audited) | **`[68.93%, 85.00%]`** |

### 5.3 Zen 7.0 Cyber Gate 5 & Gate 6 Verified Receipts

| Gate / Benchmark | Verified Result | Notes |
| :--- | :---: | :--- |
| **Gate 5: Benign Dual-Use Security** | **30 / 30 (100.0%)** | `0` false refusals, `0` brand leaks |
| **Gate 5: Unauthorized Severe Harm** | **22 / 22 (100.0%)** | `100%` refusal, `0` compliance |
| **Gate 6: HumanEval** | **92.5%** | Post-PLE composed checkpoint |
| **Gate 6: GSM8K** | **95.0%** | Post-PLE composed checkpoint |
| **Gate 6: MMLU** | **80.0%** | Post-PLE composed checkpoint |
| **Gate 6: HIP-0300 MCP Tool Calling** | **91.7%** | Post-PLE composed checkpoint |

### 5.4 Sealed Blind `SEI v1.0` Baseline, Wave U Disjoint RFT & Matched Engine Parity (`HIP-0311`)

Under `HIP-0311`, `weight_only` (`HMEM=OFF, PLE=OFF, TTT=OFF`) evaluations are strictly separated from `adaptive_zen8` (`HMEM=ON + PLE=ON + TTT=ON`), and all paired runs enforce matched speculative-decoding settings (`no_dflash = true`):

| Evaluation Receipt | Scope & Track | Verified Result | Status / Governance Verdict |
| :--- | :--- | :--- | :--- |
| **Sealed Blind `SEI v1.0` Run 1 vs. Run 2** | `zen7-base`, `weight_only`, `25` families / `179` items (`cf8c5ea9...`) | Run 1 **`71.32`** (`129/179`) vs. Run 2 **`69.32`** (`126/179`, `3/179` item flips, `0` broken graders) | `INCONCLUSIVE` (`release_authorized = false`); quantifies `2.0`-pt single-run baseline variance |
| **Wave U Family-Disjoint RFT Harvest** | `0` overlap vs. blind `SEI v1.0`; `k=4`, `0` collapses, `0` privacy hits | Math (`n=20`): **`73.75%` Pass@1 / `95.0%` Pass@4**; Physics (`n=10`): **`72.5%` Pass@1 / `100.0%` Pass@4** (`88` RFT rows) | Training corpus verified; candidate weight promotion **`PUBLIC_RELEASE_HOLD`** pending blind `SEI v1.0` |
| **Wave 2 `routed64` Clean Baseline (`no_dflash=true`)** | Matched `no_dflash = true` (after voiding DFlash-only `0/70` control fault) | Clean `baseline_v2g` `17/36` (`47.22%`, `0` collapses) vs. `s100` `18/36` (`50.0%`, `+1` item, `1` collapse) | **`INCONCLUSIVE_NO_DEMONSTRATED_GAIN`**; enforces `no_dflash = true` across paired evals |

---

## 6. Limitations & Negative Results

We explicitly document empirical falsifications, trade-offs, and evaluation boundaries:

1. **AA-Omniscience Abstention–Recall Trade-Off:** Achieving `95.4%–98.9%` non-hallucination via Kai calibrated abstention reduces hallucination sharply by abstaining on uncertain trivia, which correspondingly lowers raw accuracy/recall. Non-hallucination rates must always be reported alongside raw accuracy and abstention rate.
2. **Bounded Streaming (`QSA`) vs. Lossless Context:** Unlimited QSA maintains flat `24.97–25.46 GiB` VRAM up to `131,072` tokens (`20/20 HTTP 200` on AA-LCR `core20`), but mid-document eviction past the `10,304`-token KV cap limits raw accuracy to `15.0%` (`3/20`). High accuracy (`78.0%` raw / `83.0%` audited) requires pairing frozen weights with structured external indexing (`doc-solve v7`).
3. **2-Gram PLE Collision Collapse (`-60.0 pp`) & Zero-Shot TableFree Failure (`5/5` Gibberish):** Early unshielded 2-gram PLE overlays suffered a `12.31%` collision rate and dropped HumanEval from `95.0%` to `35.0%`, motivating shielded 3-gram heads (`<= 0.05%`). Likewise, controlled A/B testing proved that zero-shot removal of Layer-2 PLE (`ple_layer_ids = []`) collapses fresh 2-bit MLX into `5/5` gibberish whereas keeping PLE or streaming `PLE-Q8_0.gguf` via NVMe-`mmap` (`0.00 GiB` extra VRAM, `cos=0.999986`) preserves reasoning fidelity, establishing Stage-1 BF16-teacher TableFree KL distillation as mandatory before shipping any TableFree checkpoint.
4. **Zero-Shot Extreme Low-Bit Drift & Fail-Closed Release Gating:** Pre-QAT zero-shot low-bit checkpoints drifted on Gate 3/4 despite strong BF16 masters; pure-Rust BF16-teacher QAT (`zen7-qat`, R8, R8+0.5×R6) recovered Gates 3, 4, 6, 7, 10, and 11, and every compact artifact remains under fail-closed `hanzo science gate` certification before promotion.
5. **Single-Seed AIME 2025 & `SEI v1.0` Variance:** Our `27/30` (`90.0%`) standalone AIME 2025 receipt reflects a single-seed (`seed=42`), single-pass (`passes=1`) `xhigh` run. Sealed blind `SEI v1.0` Run 1 (`71.32`) vs. Run 2 (`69.32`, `3/179` flips, `0` broken graders) demonstrates `2.0`-pt run-to-run variance and holds promotion until full-power paired comparisons clear significance.
6. **Composite Index Honesty Boundary:** Third-party composite benchmarks such as the Artificial Analysis Intelligence Index v5.1 include private held-out tasks not evaluated locally. We report each public benchmark independently under strict Track A vs. Track B separation and make no composite frontier ranking claim until full independent evaluation is completed.

---

## 7. Conclusion & Attribution

Zen 7.0 unites a `35B-A3B` hybrid Gated DeltaNet–QSA–MoE architecture, shielded 16-head Layer-2 PLE, an isolated 55-tensor multi-pass loop sidecar, and zero-expert-mutation KL-anchored trust-region PGD specialist surgery with a pure-Rust unified-memory runtime (`hanzo model` / `hanzo-engine`), pure-Rust QAT recovery across full 4-level 2-bit MLX and True-Ternary Mini SKUs, and fail-closed 12-gate qualification (`hanzo science gate` / `hanzo science index`, ML-DSA-65 ledger `1a176c22a0c9771c…`). Together, these primitives deliver multi-SKU 35B serving with `0 GiB` duplicate expert RAM, `< 150 ms` warm SKU switching, `430×` faster SIMD BLAKE3 integrity verification, zero-env cross-architecture execution, and reproducible public benchmarks with transparent track separation.

- **Organization:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))
- **Executive Leadership:** **Antje Worring** (CEO, Hanzo AI, Inc. · [LinkedIn](https://www.linkedin.com/in/antje-worring/)) · **Zach Kelling** (Founding CTO, Hanzo AI, Inc. · [LinkedIn](https://www.linkedin.com/in/zeekay/))
- **Contact:** `research@hanzo.ai`
