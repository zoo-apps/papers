# Zen 2: Compact Specialization, MoDE v2 Edge Distillation, Multimodal Guardrails, and Early Alignment Findings

**Authors:** Antje Worring (CEO, Hanzo AI, Inc.), Zach Kelling (Founding CTO, Hanzo AI, Inc.), Hanzo AI Research & Zoo Labs Foundation  
**Affiliation:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))  
**Date:** November 2025  
**Contact:** `research@hanzo.ai`

---

## Abstract

**Zen 2** moves the Zen open-weight lineage onto Apache-2.0 and expands from text-only checkpoints into a specialized multi-capability suite: `Zen2-Nano 0.6B` (distilled edge coding), `Zen2-Omni 7B`, `Zen2-VL 72B` (vision-language), `Zen2-Embedding 7B` (dense retrieval), and `Zen2-Guard 8B` (safety moderation). `Zen2-Nano 0.6B` lifts HumanEval by **+11.5 pp** over `Zen1-Nano` (22.6% → **34.1%**), while specialist towers establish strong baselines across vision (`92.1%` DocVQA, `67.8%` MMMU), retrieval (`70.1` MTEB-56), and moderation (`98.4%` ToxiGen, `91.7%` WildGuard).

---

## 1. Advancements Over Zen 1

1. **Apache-2.0 Open-Weight Spine:** Unified permissive licensing across the entire specialist lineup.
2. **MoDE v2 Edge Distillation:** Improved 0.6B HumanEval by `+11.5 pp` (`22.6% -> 34.1%`) inside `~250 MB` INT4.
3. **Vision & Retrieval Towers:** Added `Zen2-VL 72B`, `Zen2-Omni 7B`, and contrastive `Zen2-Embedding 7B`.
4. **Decoupled Safety Moderation:** Introduced `Zen2-Guard 8B` (`98.4%` ToxiGen, `91.7%` WildGuard).

---

## 2. Standalone Benchmark Results

| Zen 2 Specialist SKU | Benchmark Suite | Zen 2 Score | Delta vs. Zen 1 | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **Zen2-Nano (0.6B)** | HumanEval | **34.1%** | **+11.5 pp** | vs. Zen1-Nano 22.6% (`~250 MB` INT4) |
| **Zen2-Nano (0.6B)** | GSM8K / MMLU / MATH | 44.6% / 43.7% / 15.7% | -17.4 / -8.0 pp | ARC-C 59.3%, MBPP 40.5%, LCB legacy 18.7% |
| **Zen2-VL (72B)** | MMMU / MMBench | **67.8%** / **88.9%** | New modality | Vision-language specialist |
| **Zen2-VL (72B)** | DocVQA / MathVista | **92.1%** / **65.4%** | New modality | Document & visual reasoning |
| **Zen2-Embedding (7B)** | MTEB-56 / BEIR | **70.1** / **54.1** | New modality | Dense semantic retrieval |
| **Zen2-Guard (8B)** | ToxiGen / WildGuard | **98.4%** / **91.7%** | New modality | Safety classifier |

---

## 3. Limitations & Future Work

1. Balanced multi-domain distillation is needed on `0.6B` to lift code, math, and general knowledge together.
2. Modalities operate as separate memory pools without unified audio (ASR/TTS) or temporal video attention.
3. 7B text evaluations show surface SFT alone does not remove deep residual geopolitical bias, motivating subspace-projected alignment research.
