import papersData from './papers-data.json'

export type ResearchPillar =
  | 'zen-models'
  | 'formal-proofs'
  | 'poai-consensus'
  | 'pq-infrastructure'
  | 'semantic-optimization'
  | 'conservation-dao'

export interface PillarMeta {
  id: ResearchPillar
  label: string
  shortLabel: string
  description: string
}

export const PILLARS: PillarMeta[] = [
  {
    id: 'zen-models',
    label: 'ZenLM & Foundation Models',
    shortLabel: 'ZenLM & Models',
    description:
      'Zen 5–8 open-weight language models, Hadamard-rotated 1.58-bit ternary QAT, Neural MoE, Z-JEPA, BitDelta, and HLLM architectures.',
  },
  {
    id: 'formal-proofs',
    label: 'Formal Soundness Proofs',
    shortLabel: 'Formal Proofs',
    description:
      'Theorem-level soundness proofs for Proof-of-Inference, on-chain emission, Thinking Chains, Per-LLM chains, and FHE DAO governance.',
  },
  {
    id: 'poai-consensus',
    label: 'Proof of AI & Consensus',
    shortLabel: 'PoAI & Consensus',
    description:
      'CPU-verifiable useful-work consensus, Freivalds execution verification, Quasar finality, Thinking Chains, and sovereign Per-LLM chains.',
  },
  {
    id: 'pq-infrastructure',
    label: 'Post-Quantum & Infrastructure',
    shortLabel: 'Pure-PQ Infra',
    description:
      'Pure post-quantum ML-KEM-1024 + FIPS 204 ML-DSA-65 transport, Z-Chain STARK rollups, FHE, encrypted replication, and omnichain bridges.',
  },
  {
    id: 'semantic-optimization',
    label: 'DSO, ASO & Semantic Memory',
    shortLabel: 'DSO & Memory',
    description:
      'Decentralized & Active Semantic Optimization, Byzantine-robust prior aggregation, Experience Ledgers, Zen-Reranker, and Zoo Gym.',
  },
  {
    id: 'conservation-dao',
    label: 'Conservation, DeSci & DAO',
    shortLabel: 'Conservation & DeSci',
    description:
      'Conservation AI, wildlife tracking, open data commons, citizen science, research DAOs, Hamiltonian compute markets, and Agent NFTs.',
  },
]

const PILLAR_MAP: Record<ResearchPillar, PillarMeta> = Object.fromEntries(
  PILLARS.map((p) => [p.id, p]),
) as Record<ResearchPillar, PillarMeta>

export function getPillarMeta(id: ResearchPillar): PillarMeta {
  return PILLAR_MAP[id]
}

export const ZIP_SLUGS: Record<string, string> = {
  'ZIP-0000': 'zip-0000-zoo-ecosystem-architecture-framework',
  'ZIP-0002': 'zip-0002-genesis-airdrop-to-original-zoo-token-victims',
  'ZIP-0005': 'zip-0005-post-quantum-security-for-defi-nfts',
  'ZIP-0014': 'zip-0014-zoo-kms-integration-via-lux-kms',
  'ZIP-0015': 'zip-0015-zoo-l2-chain-architecture',
  'ZIP-0016': 'zip-0016-zoo-token-economics',
  'ZIP-0017': 'zip-0017-dao-governance-framework',
  'ZIP-0100': 'zip-0100-zoo-contract-registry',
  'ZIP-0104': 'zip-0104-research-funding-dao-treasury',
  'ZIP-0401': 'zip-0401-persistent-semantic-memory',
  'ZIP-0402': 'zip-0402-ai-augmented-nfts',
  'ZIP-0404': 'zip-0404-content-addressable-semantic-memory',
  'ZIP-0409': 'zip-0409-active-semantic-optimization',
  'ZIP-0410': 'zip-0410-decentralized-semantic-optimization',
  'ZIP-0412': 'zip-0412-mcp-server-architecture',
  'ZIP-0413': 'zip-0413-foundation-language-model-architecture',
  'ZIP-0414': 'zip-0414-mixture-of-distilled-experts',
  'ZIP-0415': 'zip-0415-code-intelligence-at-scale',
  'ZIP-0416': 'zip-0416-vision-language-models',
  'ZIP-0418': 'zip-0418-hamiltonian-large-language-models',
  'ZIP-0419': 'zip-0419-proof-of-ai-consensus',
  'ZIP-0420': 'zip-0420-7680-dimensional-embeddings',
  'ZIP-0421': 'zip-0421-training-free-preference-optimization',
  'ZIP-0423': 'zip-0423-privacy-preserving-ai-training',
  'ZIP-0424': 'zip-0424-federated-wildlife-monitoring',
  'ZIP-0425': 'zip-0425-satellite-ecological-monitoring',
  'ZIP-0426': 'zip-0426-1m-token-context-extension',
  'ZIP-0427': 'zip-0427-bitdelta-model-compression',
  'ZIP-0429': 'zip-0429-multilingual-100-language-coverage',
  'ZIP-0434': 'zip-0434-decentralized-training-infrastructure',
  'ZIP-0500': 'zip-0500-esg-principles-conservation-impact',
  'ZIP-0501': 'zip-0501-conservation-impact-measurement',
  'ZIP-0600': 'zip-0600-desci-protocol-framework',
  'ZIP-0601': 'zip-0601-open-biodiversity-database-standard',
  'ZIP-0602': 'zip-0602-citizen-science-contribution-protocol',
  'ZIP-0603': 'zip-0603-research-dao-governance',
  'ZIP-0700': 'zip-0700-zrc-20-fungible-token-standard',
  'ZIP-0701': 'zip-0701-zrc-721-nft-standard',
  'ZIP-0702': 'zip-0702-zrc-1155-multi-token-standard',
  'ZIP-0703': 'zip-0703-token-bound-accounts-for-wildlife',
  'ZIP-0800': 'zip-0800-zoo-lux-bridge-protocol',
  'ZIP-0801': 'zip-0801-zoo-hanzo-settlement-integration',
  'ZIP-0802': 'zip-0802-omnichain-teleport',
  'ZIP-0803': 'zip-0803-encrypted-streaming-replication',
  'ZIP-0805': 'zip-0805-zoo-dex',
  'ZIP-0810': 'zip-0810-z-chain-pq-identity-rollup',
  'ZIP-0811': 'zip-0811-q-chain-finality-blocks',
  'ZIP-0812': 'zip-0812-pulsar-m-dkg',
  'ZIP-0816': 'zip-0816-session-kem',
  'ZIP-0818': 'zip-0818-bridge-pq-only-profile',
  'ZIP-0822': 'zip-0822-tri-network-co-validation-poai-and-pq-public-goods',
  'ZIP-0823': 'zip-0823-unified-pq-quasar-ha-zapdb-and-production-standard',
  'ZIP-0824': 'zip-0824-post-quantum-native-bitcoin-zbtc-p2qrh',
  'ZIP-0901': 'zip-0901-beluga-l3-thinking-chain-architecture',
  'ZIP-0902': 'zip-0902-proof-of-thought-receipts-on-zoo',
}

export function zipUrl(zip: string): string {
  const key = zip.trim().toUpperCase()
  const slug = ZIP_SLUGS[key]
  return slug ? `https://zips.zoo.ngo/docs/${slug}/` : 'https://zips.zoo.ngo/docs/'
}

export interface PaperConfig {
  id: string
  title: string
  subtitle: string
  abstract: string
  pillar: ResearchPillar
  zips: string[]
  series?: string
  pages?: number
  bibtex?: string
  pdfUrl: string
  latexUrl?: string
  githubUrl: string
  date: string
  revised?: string
  authors: string[]
  tags: string[]
  relatedLinks?: {
    label: string
    url: string
  }[]
}

export function formatBibtex(paper: PaperConfig): string {
  if (paper.bibtex) return paper.bibtex
  const year = paper.date.slice(0, 4)
  const key = `zoo${year}_${paper.id.replace(/[^a-zA-Z0-9]+/g, '_')}`
  const authors = paper.authors.join(' and ')
  const fullTitle = paper.subtitle ? `${paper.title}: ${paper.subtitle}` : paper.title
  const zipNote = paper.zips.length > 0 ? ` (${paper.zips.join(', ')})` : ''
  const month = new Date(`${paper.date}T00:00:00Z`).toLocaleDateString('en-US', {
    month: 'long',
    timeZone: 'UTC',
  })
  return [
    `@techreport{${key},`,
    `  title = {${fullTitle}},`,
    `  author = {${authors}},`,
    `  institution = {Zoo Labs Foundation},`,
    `  year = {${year}},`,
    `  month = {${month}},`,
    `  url = {https://papers.zoo.ngo/${paper.id}/},`,
    `  note = {Zoo Labs Foundation Research Paper${zipNote}}`,
    `}`,
  ].join('\n')
}

export interface SiteConfig {
  name: string
  fullName: string
  description: string
  website: string
  github: string
  primaryColor: string
  secondaryColor: string
  accentColor: string
  logo: string
  papers: PaperConfig[]
}

export const siteConfig: SiteConfig = {
  name: 'Zoo Labs',
  fullName: 'Zoo Labs Foundation (501c3)',
  description:
    'Open-weight AI (ZenLM), formal soundness proofs, decentralized science, and wildlife conservation settled through Pure Post-Quantum (ML-KEM-1024 + FIPS 204 ML-DSA-65) infrastructure.',
  website: 'https://zoo.ngo',
  github: 'https://github.com/zoo-apps/papers',
  primaryColor: '#000000',
  secondaryColor: '#52525B',
  accentColor: '#18181B',
  logo: '/logos/zoo-logo.svg',
  papers: [
    {
      id: 'zen8-adaptive-intelligence',
      title: 'Zen 8: Architecture-Native Titans TTT-MLP Upcycling',
      subtitle: 'Query-Conditioned Gating, Kai-Gated QSA Eviction Absorption, Family-Disjoint SEI RFT, and Post-Quantum DAO Governance (Research Preview)',
      abstract: 'Zero-LoRA Titans TTT-MLP upcycling atop frozen Zen 7 (35B-A3B) slow weights with bit-exact 0.0 Step-0 identity, 6.00e-8 3-way Metal/ROCm/CUDA sm_121 parity, 18,839.3 tok/s forward throughput on NVIDIA GB10, 560/560 (100%) Kai cross-half epistemic distractor rejection, Wave Z2 family-disjoint SEI v1.0 RFT harvest (200 problems / 800 rollouts, 70/70 families, Pass@1 71.88% -> Pass@4 89.50%, +17.62 pp), and HIP-0312 / ZIP-0607 AI Improvement NFT Three-Chamber DAO governance (ML-DSA-65 precompile 0x12202, 123/123 Foundry tests).',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0414', 'ZIP-0607'],
      pdfUrl: '/pdfs/zen8-adaptive-intelligence.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen8-adaptive-intelligence/zen8-adaptive-intelligence.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2026-12-25',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 8', 'Titans TTT-MLP', 'Kai Gate', 'ZIP-0607', 'HIP-0312', 'Research Preview'],
      relatedLinks: [
        { label: 'Zoo AI on Hugging Face', url: 'https://huggingface.co/zooai' },
        { label: 'Zen LM Papers Portal', url: 'https://papers.zenlm.org' },
      ],
    },
    {
      id: 'zen7-technical-report',
      title: 'Zen 7.0: Hybrid Sparse MoE Technical Report',
      subtitle: 'Trust-Region Specialist Surgery, Unified-Memory Rust Execution, Pure-Rust QAT, and 12-Gate Release Qualification',
      abstract: 'Open-weight 35B-A3B 3:1 Gated DeltaNet + Query-Sparse Attention + 256-expert MoE + 16-head Layer-2 PLE + 55-tensor loop sidecar co-developed by Zoo Labs Foundation and Hanzo AI. Achieves 90.0% standalone AIME 2025 (27/30), 0 GiB duplicate expert RAM across 3x35B SKUs, and 73.67% strict IFBench / 83.0% audited AA-LCR / 77.8% LCB v6 on the hanzo-gen system track, plus Dec 25 ML-DSA-65 ledger (1a176c22a0c9771c) pure-Rust QAT receipts for Zen 7 2-Bit MLX and Zen 7 Mini True Ternary ONLY (PTQ1_0 + NVMe-mmap PLE-Q8_0 at 40-61 tok/s GB10; Exact Ternary MLX 0 q==3).',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0414'],
      pdfUrl: '/pdfs/zen7-technical-report.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen7-technical-report/zen7-technical-report.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2026-12-25',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 7', '35B-A3B', 'MoE', 'Rust Engine', 'True Ternary Mini', 'Apache 2.0'],
      relatedLinks: [
        { label: 'Zoo AI Zen 7 Collection', url: 'https://huggingface.co/collections/zooai/zen-7-zoo-ai-6b2d8af73e9dd043ab408709' },
        { label: 'Zen LM Papers Portal', url: 'https://papers.zenlm.org' },
      ],
    },
    {
      id: 'zen6-hybrid-gdn-ternary',
      title: 'Zen 6: Hybrid 3:1 Gated DeltaNet & STE Ternary QAT',
      subtitle: 'Hierarchical Latent Sparse Attention to 10M Context, DFlash2 Drafting, and BF16-Teacher QAT',
      abstract: 'Standardizes 3:1 Gated DeltaNet + Full Attention across 27.3B Flagship (262K native, 91.6% RULER-1M, 10M D-LSA), Zen 6 Flash 26.9B (5.95 GB PTQ1_0 / 7.21 GB PQ2_0, 84.78 14-test avg, 170.04 tok/s GB10 w/ DFlash2), and Zen 6 Nano (0.8B/2B/4B/9B: BF16-aligned MLX-4bit Gate 4 14/14 on 2B/4B/9B, Gate 2 120/120 on 4B & 119/120 on 0.8B/2B/9B, Gate 6 PASS across all 4; pure-Rust CUDA STE PTQ1_0 recovery -80.3%/-67.4%/KL->0.657/-92.6% KL, 9B 6.0 GiB VRAM 24-41 tok/s Gate 4 14/14 PASS).',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0414'],
      pdfUrl: '/pdfs/zen6-hybrid-gdn-ternary.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen6-hybrid-gdn-ternary/zen6-hybrid-gdn-ternary.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2026-11-20',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 6', 'Gated DeltaNet', '10M Context', 'Ternary QAT', 'DFlash2'],
    },
    {
      id: 'zen5-agentic-coding',
      title: 'Zen 5: Ultra-Sparse Agentic Coding & MoE++',
      subtitle: 'Zero-Compute Routing, Asymmetric Single-Node Quantization, and BF16-First Training',
      abstract: 'Consolidates around ultra-sparse MoE routing (35B-A3B Default, 80B-A3B Coder, 230B-A10B Mini, 284B-A37B Pro) with MoE++ zero-compute experts, ReMoE ReLU routing (~3.1T pool), and 81 GB IQ2_XXS-imatrix single-node compression. Zen5-Mini 230B-A10B lifts SWE-bench Verified by +9.0 pp to 80.2% and reaches 76.3% BrowseComp.',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0415'],
      pdfUrl: '/pdfs/zen5-agentic-coding.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen5-agentic-coding/zen5-agentic-coding.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2026-05-15',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 5', 'MoE++', 'Agentic Coding', 'SWE-bench'],
    },
    {
      id: 'zen4-frontier-reasoning',
      title: 'Zen 4: Frontier Reasoning & HHA to 1M Context',
      subtitle: 'Hierarchical Hybrid Attention, RLVR Thinking, and Sparse Trillion-Parameter Scaling',
      abstract: 'Introduces Hierarchical Hybrid Attention (-76% 128K KV cache 34 -> 8.1 GB, +48% throughput, 1M context, 87.3% RULER-128K, 91.7% NIAH-1M), RLVR Zen4-Thinking 72B (84.2% AIME 2025, 84.7% GPQA Diamond), Zen4-Coder-Pro 72B-A18B (71.2% SWE-bench Verified), and Zen4-Ultra 1.02T-A96B (95.2% MMLU).',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0426'],
      pdfUrl: '/pdfs/zen4-frontier-reasoning.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen4-frontier-reasoning/zen4-frontier-reasoning.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2026-02-22',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 4', 'HHA', '1M Context', 'RLVR', '1T MoE'],
    },
    {
      id: 'zen3-multimodal-omni',
      title: 'Zen 3: Unified Multimodal Omni & 128K Scaling',
      subtitle: 'Streaming Omni 7B, Speech (ASR/TTS), High-Resolution Vision, and 7680-d DSO Embeddings',
      abstract: 'Unifies 128K dense reasoning (Zen3 14B: 80.2% HumanEval, 88.9% GSM8K, 79.1% MMLU), balanced sub-250 MB edge distillation (Zen3-Nano 0.6B at 2,800 tok/s on A16), streaming Omni 7B (Temporal Sparse Attention + CTC), 11 speech/image models, 6B vision encoder (94.8% DocVQA, 72.1% MMMU), 7680-d DSO embeddings (74.3 MTEB-56), and Guard 8B (99.2% ToxiGen).',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0416'],
      pdfUrl: '/pdfs/zen3-multimodal-omni.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen3-multimodal-omni/zen3-multimodal-omni.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2026-01-15',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 3', 'Multimodal', 'Omni', 'Vision', 'ASR/TTS'],
    },
    {
      id: 'zen2-specialization',
      title: 'Zen 2: Compact Specialization & MoDE v2 Distillation',
      subtitle: 'Apache-2.0 Open-Weight Spine, Multimodal Guardrails, and Early Alignment Findings',
      abstract: 'Establishes the Apache-2.0 open-weight spine and specialized multi-capability suite: MoDE v2 edge distillation lifting Zen2-Nano 0.6B HumanEval by +11.5 pp (22.6% -> 34.1%), Zen2-VL 72B (92.1% DocVQA, 67.8% MMMU), Zen2-Embedding 7B (70.1 MTEB-56), and Zen2-Guard 8B (98.4% ToxiGen, 91.7% WildGuard).',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0414'],
      pdfUrl: '/pdfs/zen2-specialization.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen2-specialization/zen2-specialization.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2025-11-15',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 2', 'Apache 2.0', 'MoDE v2', 'Distillation', 'Guard'],
    },
    {
      id: 'zen1-foundation',
      title: 'Zen 1: Open-Weight Dense & Sparse MoDE Foundation Models',
      subtitle: 'Six Scaling Tiers from 0.6B Edge to 480B-A48B Sparse MoDE',
      abstract: 'Inaugural generation of the Zen open-weight family standardizing pre-norm RMSNorm, SwiGLU, Full GQA, and extended-base RoPE up to 200K context across 0.6B–480B-A48B. Zen-Base 7.2B reaches 71.2% HumanEval / 78.9% GSM8K / 72.3% MMLU (156 tok/s INT4); Zen-Next 80B-A3B reaches 84.6% HumanEval at 3B active; Zen-Max 480B reaches 92.7% MMLU and 78.2% GPQA Diamond.',
      pillar: 'zen-models',
      zips: ['ZIP-0413', 'ZIP-0414'],
      pdfUrl: '/pdfs/zen1-foundation.pdf',
      latexUrl: 'https://github.com/zooai/papers/blob/main/zen1-foundation/zen1-foundation.tex',
      githubUrl: 'https://github.com/zooai/papers',
      date: '2025-09-18',
      authors: ['Antje Worring (CEO, Hanzo AI)', 'Zach Kelling (Founding CTO, Hanzo AI)', 'Zoo Labs Foundation', 'Hanzo AI Research'],
      tags: ['Zen 1', 'Foundation', 'GQA', 'MoDE', 'Open Weights'],
    },
    ...(papersData as PaperConfig[]),
  ],
}
