import { notFound } from 'next/navigation'
import { Download, ArrowLeft, ExternalLink, Code2 } from 'lucide-react'
import { formatBibtex, getPillarMeta, siteConfig } from '@/config/papers'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'
import { CopyBibtexButton } from '@/components/CopyBibtexButton'
import { ZipBadge } from '@/components/ZipBadge'

const basePath = process.env.NEXT_PUBLIC_BASE_PATH || ''

export function generateStaticParams() {
  return siteConfig.papers.map((paper) => ({ slug: paper.id }))
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ slug: string }>
}) {
  const { slug } = await params
  const paper = siteConfig.papers.find((p) => p.id === slug)
  if (!paper) return {}
  return {
    title: paper.title,
    description: paper.abstract,
  }
}

export default async function PaperPage({
  params,
}: {
  params: Promise<{ slug: string }>
}) {
  const { slug } = await params
  const paper = siteConfig.papers.find((p) => p.id === slug)

  if (!paper) {
    notFound()
  }

  const pillar = getPillarMeta(paper.pillar)
  const bibtex = formatBibtex(paper)
  const seriesPeers = paper.series
    ? siteConfig.papers.filter((p) => p.series === paper.series && p.id !== paper.id)
    : []

  const pdfHref = paper.pdfUrl.startsWith('http')
    ? paper.pdfUrl
    : `${basePath}${paper.pdfUrl}`

  return (
    <div className="min-h-svh flex flex-col">
      <Header config={siteConfig} />

      <main className="flex-1">
        <div className="max-w-4xl mx-auto px-6 pt-12 pb-20">
          <a
            href={`${basePath}/`}
            className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors mb-8"
          >
            <ArrowLeft className="h-4 w-4" />
            All papers
          </a>

          <article>
            <header className="mb-8">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-muted-foreground">
                <time>
                  {new Date(`${paper.date}T00:00:00Z`).toLocaleDateString('en-US', {
                    year: 'numeric',
                    month: 'short',
                    timeZone: 'UTC',
                  })}
                </time>
                <span>·</span>
                <span>{pillar.label}</span>
                {paper.pages && (
                  <>
                    <span>·</span>
                    <span>{paper.pages} pages</span>
                  </>
                )}
                {paper.series && (
                  <>
                    <span>·</span>
                    <span>Series: {paper.series}</span>
                  </>
                )}
              </div>

              <h1 className="text-3xl md:text-4xl font-bold tracking-tight mt-2 mb-2">
                {paper.title}
              </h1>
              <p className="text-lg text-muted-foreground">{paper.subtitle}</p>
              <p className="text-sm text-muted-foreground/80 mt-3">
                {paper.authors.join(' · ')}
              </p>

              <div className="flex flex-wrap gap-1.5 mt-4">
                {paper.zips.map((zip) => (
                  <ZipBadge key={zip} zip={zip} />
                ))}
                {paper.tags.map((tag) => (
                  <span
                    key={tag}
                    className="px-2 py-0.5 text-[11px] font-mono bg-accent text-muted-foreground rounded"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            </header>

            <section className="mb-8">
              <h2 className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2">
                Abstract
              </h2>
              <p className="text-base text-foreground/90 leading-relaxed">
                {paper.abstract}
              </p>
            </section>

            <div className="flex flex-wrap items-center gap-2 mb-8">
              <a
                href={pdfHref}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium bg-foreground text-background rounded-md hover:bg-foreground/90 transition-colors"
              >
                <Download className="h-4 w-4" />
                Download PDF
              </a>
              {paper.latexUrl && (
                <a
                  href={paper.latexUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium border border-border rounded-md text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
                >
                  <Code2 className="h-4 w-4" />
                  LaTeX (.tex)
                </a>
              )}
              <a
                href={paper.githubUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium border border-border rounded-md text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
              >
                Repository
              </a>
              <CopyBibtexButton bibtex={bibtex} />
            </div>

            <section className="mb-8 rounded-lg border border-border/70 bg-card p-4">
              <div className="flex items-center justify-between gap-2 mb-2">
                <h2 className="text-xs font-mono uppercase tracking-wider text-muted-foreground">
                  Cite this paper (BibTeX)
                </h2>
                <CopyBibtexButton bibtex={bibtex} compact />
              </div>
              <pre className="text-xs font-mono text-muted-foreground overflow-x-auto leading-relaxed whitespace-pre">
                {bibtex}
              </pre>
            </section>

            {paper.relatedLinks && paper.relatedLinks.length > 0 && (
              <div className="mb-8 flex flex-col gap-1.5">
                <h2 className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-1">
                  Related Artifacts
                </h2>
                {paper.relatedLinks.map((link, i) => (
                  <a
                    key={i}
                    href={link.url}
                    target={link.url.startsWith('http') ? '_blank' : undefined}
                    rel={link.url.startsWith('http') ? 'noopener noreferrer' : undefined}
                    className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    {link.label}
                  </a>
                ))}
              </div>
            )}

            {seriesPeers.length > 0 && (
              <section className="mb-8 rounded-lg border border-border/70 bg-card p-4">
                <h2 className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2">
                  More in {paper.series}
                </h2>
                <ul className="space-y-1.5">
                  {seriesPeers.map((peer) => (
                    <li key={peer.id}>
                      <a
                        href={`${basePath}/${peer.id}/`}
                        className="text-sm text-foreground hover:underline underline-offset-4"
                      >
                        {peer.title}
                      </a>
                      <span className="ml-2 text-xs font-mono text-muted-foreground">
                        ({peer.date.slice(0, 7)})
                      </span>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <div className="rounded-lg border border-border/60 overflow-hidden bg-card">
              <object
                data={`${pdfHref}#toolbar=0&navpanes=0&scrollbar=0&view=FitH`}
                type="application/pdf"
                className="w-full h-[80vh]"
                aria-label={`${paper.title} PDF preview`}
              >
                <div className="p-8 text-center text-sm text-muted-foreground">
                  Preview unavailable in this browser.{' '}
                  <a
                    href={pdfHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="underline hover:text-foreground"
                  >
                    Download the PDF
                  </a>
                  .
                </div>
              </object>
            </div>
          </article>
        </div>
      </main>

      <Footer config={siteConfig} />
    </div>
  )
}
