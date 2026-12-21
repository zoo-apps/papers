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
  papers: papersData as PaperConfig[],
}
