# Zen 3: Unified Multimodal Omni, Speech (ASR/TTS), High-Resolution Vision, and 128K Long-Context Scaling

**Authors:** Antje Worring (CEO, Hanzo AI, Inc.), Zach Kelling (Founding CTO, Hanzo AI, Inc.), Hanzo AI Research & Zoo Labs Foundation  
**Affiliation:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))  
**Date:** January 2026  
**Contact:** `research@hanzo.ai`

---

## Abstract

**Zen 3** unifies 128K-context dense text reasoning (`Zen3 14B`), balanced sub-250 MB edge distillation (`Zen3-Nano 0.6B`, 2,800 tok/s on A16 Bionic), streaming audio-video-text perception (`Zen3-Omni 7B` with Temporal Sparse Attention and streaming CTC), upgraded vision-language perception (`Zen3-VL 72B` + 6B vision encoder), 7680-d DSO dense retrieval (`Zen3-Embedding 7B`), high-throughput moderation (`Zen3-Guard 8B`, 15,200 req/s at 2.1 ms P50), and 11 dedicated speech/image media models (`zen3-asr`, `zen3-tts`, `zen3-image`, `zen3-guard`). Across every matched Zen 2 benchmark, Zen 3 delivers broad empirical gains while exposing a 34 GB KV-cache ceiling at 128K context that defines the central memory-efficiency bottleneck for sub-quadratic long-context attention.

---

## 1. Advancements Over Zen 2

1. **Unified Streaming Omni (`Zen3-Omni 7B`):** Added Temporal Sparse Attention for video + streaming CTC audio (`4,200 tok/s` text / `2,800 tok/s` all modalities, `74.3%` AV-QA).
2. **11 Dedicated Speech & Visual Media Models:** Expanded into ASR (`zen3-asr`, `0.6B`, forced aligner), TTS (`zen3-tts`, `0.6B`, custom-voice, voice-design), Image (`zen3-image`, fast, SSD), and `zen3-guard`.
3. **Balanced Edge Distillation (`Zen3-Nano 0.6B`):** Lifted HumanEval `+8.6 pp` (`34.1% -> 42.7%`), GSM8K `+7.8 pp` (`44.6% -> 52.4%`), and MMLU `+3.6 pp` (`43.7% -> 47.3%`) inside `248 MB` INT4 RAM.
4. **Upgraded Vision & Embeddings:** `Zen3-VL 72B` (+6B vision) gained `+4.3 pp` MMMU (`72.1%`) and `+6.4 pp` MathVista (`71.8%`), reaching `94.8%` DocVQA; `Zen3-Embedding 7B` (7680-d DSO) gained `+4.2` MTEB-56 (`74.3`) and `+3.7` BEIR (`57.8`).
5. **14B 128K Dense Flagship:** `Zen3 14B` reached `80.2%` HumanEval, `88.9%` GSM8K, `79.1%` MMLU, `59.3%` GPQA Diamond, and `76.4%` IFEval at `2,840 tok/s` (A100 FP16).

---

## 2. Standalone Benchmark Results

| Zen 3 SKU | Benchmark Suite | Zen 3 Score | Delta vs. Zen 2 | Latency / Footprint |
| :--- | :--- | :---: | :---: | :--- |
| **Zen3 14B** | HumanEval / GSM8K / MMLU | **80.2% / 88.9% / 79.1%** | New 14B flagship | 2,840 tok/s (A100 FP16); 34 GB KV @ 128K |
| **Zen3 14B** | MATH / GPQA / IFEval / HellaSwag | 74.8% / 59.3% / 76.4% / 85.3% | New 14B flagship | 890 ms TTFT @ 32K; 28.6T FLOPs/tok |
| **Zen3-Nano (0.6B)** | HumanEval / GSM8K / MMLU | **42.7% / 52.4% / 47.3%** | **+8.6 / +7.8 / +3.6 pp** | 248 MB INT4 RAM; 2,800 tok/s (A16) |
| **Zen3-VL (72B + 6B)** | MMMU / MMBench / DocVQA / MathVista | **72.1% / 91.3% / 94.8% / 71.8%** | **+4.3 / +2.4 / +2.7 / +6.4 pp** | ChartQA 89.2% |
| **Zen3-Omni (7B)** | AV-QA | **74.3%** | New benchmark | 4,200 tok/s text / 2,800 tok/s omni |
| **Zen3-Embedding (7B)** | MTEB-56 / BEIR / MIRACL | **74.3 / 57.8 / 81.2** | **+4.2 / +3.7** / New | 7680-d DSO |
| **Zen3-Guard (8B)** | ToxiGen / WildGuard | **99.2% / 94.3%** | **+0.8 / +2.6 pp** | 15,200 req/s (A100, 2.1 ms P50) |

---

## 3. Limitations & Future Work

1. **34 GB KV-Cache Wall at 128K:** Full GQA's `34 GB` KV cache (`890 ms` TTFT @ 32K) motivates sub-quadratic hybrid local-global attention to unlock 1M-token contexts on single GPUs.
2. **Single-Pass Reasoning Ceiling:** Single-pass decoding plateaus at `59.3%` GPQA Diamond, motivating verifiable-reward chain-of-thought reinforcement learning.
