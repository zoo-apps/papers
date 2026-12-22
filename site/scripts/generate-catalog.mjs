#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const SITE_DIR = path.resolve(__dirname, '..')
const PUBLIC_DIR = path.join(SITE_DIR, 'public')
const DATA_PATH = path.join(SITE_DIR, 'src/config/papers-data.json')

const SITE_ORIGIN = 'https://papers.zoo.ngo'

const PILLARS = [
  { id: 'zen-models', label: 'ZenLM & Foundation Models' },
  { id: 'formal-proofs', label: 'Formal Soundness Proofs' },
  { id: 'poai-consensus', label: 'Proof of AI & Consensus' },
  { id: 'pq-infrastructure', label: 'Post-Quantum & Infrastructure' },
  { id: 'semantic-optimization', label: 'DSO, ASO & Semantic Memory' },
  { id: 'conservation-dao', label: 'Conservation, DeSci & DAO' },
]

const ZIP_SLUGS = {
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

function zipUrl(zip) {
  const slug = ZIP_SLUGS[zip.trim().toUpperCase()]
  return slug ? `https://zips.zoo.ngo/docs/${slug}/` : 'https://zips.zoo.ngo/docs/'
}

function formatBibtex(paper) {
  const year = paper.date.slice(0, 4)
  const key = `zoo${year}_${paper.id.replace(/[^a-zA-Z0-9]+/g, '_')}`
  const authors = paper.authors.join(' and ')
  const fullTitle = paper.subtitle ? `${paper.title}: ${paper.subtitle}` : paper.title
  const zipNote = paper.zips?.length ? ` (${paper.zips.join(', ')})` : ''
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
    `  url = {${SITE_ORIGIN}/${paper.id}/},`,
    `  note = {Zoo Labs Foundation Research Paper${zipNote}}`,
    `}`,
  ].join('\n')
}

const rawData = fs.readFileSync(DATA_PATH, 'utf8')
const forbiddenPatterns = [
  { name: 'orange #FF6B35', re: /#?FF6B35/i },
  { name: 'Satori reference', re: /\bsatori\b/i },
  { name: 'RFC1918 IP', re: /\b(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b/ },
  { name: 'internal hostname', re: /\b(spark-|halo-|mac-studio)\S*|\.local\b/i },
]
for (const { name, re } of forbiddenPatterns) {
  const hit = rawData.match(re)
  if (hit) {
    console.error(`Catalog privacy/branding check FAILED: matched ${name} (${hit[0]})`)
    process.exit(1)
  }
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const papers = JSON.parse(rawData)

// 1. Validate uniqueness, explicit ISO original publication dates (never mtime/git log -1),
//    and verify every PDF exists locally and starts with %PDF-
const seenIds = new Set()
const errors = []
for (const paper of papers) {
  if (seenIds.has(paper.id)) {
    errors.push(`Duplicate paper id: ${paper.id}`)
  }
  seenIds.add(paper.id)

  if (!paper.date || !ISO_DATE_RE.test(paper.date)) {
    errors.push(`${paper.id}: must have explicit ISO YYYY-MM-DD original publication date, got ${paper.date}`)
  }

  if (!paper.pdfUrl || !paper.pdfUrl.startsWith('/pdfs/')) {
    errors.push(`${paper.id}: pdfUrl must be a local /pdfs/... path, got ${paper.pdfUrl}`)
    continue
  }
  const pdfDiskPath = path.join(PUBLIC_DIR, paper.pdfUrl.replace(/^\//, ''))
  if (!fs.existsSync(pdfDiskPath)) {
    errors.push(`${paper.id}: missing local PDF ${pdfDiskPath}`)
    continue
  }
  const stat = fs.statSync(pdfDiskPath)
  if (stat.size < 1024) {
    errors.push(`${paper.id}: PDF too small (${stat.size} bytes): ${pdfDiskPath}`)
    continue
  }
  const fd = fs.openSync(pdfDiskPath, 'r')
  const header = Buffer.alloc(5)
  fs.readSync(fd, header, 0, 5, 0)
  fs.closeSync(fd)
  if (header.toString('ascii') !== '%PDF-') {
    errors.push(`${paper.id}: invalid PDF header in ${pdfDiskPath}`)
  }
}

if (errors.length > 0) {
  console.error('Catalog verification FAILED:')
  for (const err of errors) console.error(`  - ${err}`)
  process.exit(1)
}

// 2. Write canonical public/papers.json
const catalog = {
  schemaVersion: '1.0',
  generatedAt: new Date().toISOString().slice(0, 10),
  site: {
    name: 'Zoo Labs Foundation Research Papers',
    url: SITE_ORIGIN,
    repository: 'https://github.com/zoo-apps/papers',
    organization: 'Zoo Labs Foundation (501c3)',
    website: 'https://zoo.ngo',
  },
  ecosystem: {
    zips: 'https://zips.zoo.ngo',
    proofs: 'https://proofs.zoo.ngo',
    hanzoPapers: 'https://papers.hanzo.ai',
    hanzoHips: 'https://hips.hanzo.ai',
    luxPapers: 'https://papers.lux.network',
    luxLps: 'https://lps.lux.network',
  },
  pillars: PILLARS.map((p) => ({
    ...p,
    count: papers.filter((item) => item.pillar === p.id).length,
  })),
  count: papers.length,
  papers: papers.map((paper) => ({
    ...paper,
    url: `${SITE_ORIGIN}/${paper.id}/`,
    pdfAbsoluteUrl: `${SITE_ORIGIN}${paper.pdfUrl}`,
    zipLinks: (paper.zips || []).map((zip) => ({ zip, url: zipUrl(zip) })),
    bibtex: formatBibtex(paper),
  })),
}

fs.writeFileSync(
  path.join(PUBLIC_DIR, 'papers.json'),
  `${JSON.stringify(catalog, null, 2)}\n`,
  'utf8',
)

// 3. Write public/sitemap.xml
const xmlEscape = (s) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

const urls = [
  { loc: `${SITE_ORIGIN}/`, lastmod: catalog.generatedAt, priority: '1.0' },
  ...papers.map((p) => ({
    loc: `${SITE_ORIGIN}/${p.id}/`,
    lastmod: p.date,
    priority: '0.8',
  })),
  ...papers.map((p) => ({
    loc: `${SITE_ORIGIN}${p.pdfUrl}`,
    lastmod: p.date,
    priority: '0.6',
  })),
]

const sitemap = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  ...urls.map(
    (u) =>
      `  <url><loc>${xmlEscape(u.loc)}</loc><lastmod>${u.lastmod}</lastmod><priority>${u.priority}</priority></url>`,
  ),
  '</urlset>',
  '',
].join('\n')

fs.writeFileSync(path.join(PUBLIC_DIR, 'sitemap.xml'), sitemap, 'utf8')

// 4. Write public/llms.txt
const llmsLines = [
  '# Zoo Labs Foundation — Research Papers',
  '',
  '> Open-weight AI (ZenLM), formal soundness proofs, Proof of AI, Pure Post-Quantum (ML-KEM-1024 + FIPS 204 ML-DSA-65) infrastructure, decentralized science, and conservation research.',
  '',
  `- Site: ${SITE_ORIGIN}`,
  `- Machine-Readable Catalog: ${SITE_ORIGIN}/papers.json`,
  `- Sitemap: ${SITE_ORIGIN}/sitemap.xml`,
  `- Repository: https://github.com/zoo-apps/papers`,
  `- Zoo Improvement Proposals (ZIPs): https://zips.zoo.ngo`,
  `- Formal Proofs Portal: https://proofs.zoo.ngo`,
  `- Hanzo Research Papers: https://papers.hanzo.ai`,
  `- Hanzo HIPs: https://hips.hanzo.ai`,
  `- Lux Research Papers: https://papers.lux.network`,
  `- Lux LPs: https://lps.lux.network`,
  '',
  `Total published papers: ${papers.length}`,
  '',
]

for (const pillar of PILLARS) {
  const items = papers.filter((p) => p.pillar === pillar.id)
  if (!items.length) continue
  llmsLines.push(`## ${pillar.label} (${items.length})`)
  llmsLines.push('')
  for (const p of items) {
    const zipStr = p.zips?.length ? ` [${p.zips.join(', ')}]` : ''
    llmsLines.push(
      `- [${p.title}](${SITE_ORIGIN}/${p.id}/) (${p.date}, ${p.pages || '?'}p)${zipStr} — ${p.subtitle}. PDF: ${SITE_ORIGIN}${p.pdfUrl}`,
    )
  }
  llmsLines.push('')
}

fs.writeFileSync(path.join(PUBLIC_DIR, 'llms.txt'), llmsLines.join('\n'), 'utf8')

console.log(
  `Verified ${papers.length} local PDFs and generated public/papers.json, public/sitemap.xml, and public/llms.txt`,
)
