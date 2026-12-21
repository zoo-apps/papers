'use client'

import { FileText, ExternalLink, Code2 } from 'lucide-react'
import { formatBibtex, getPillarMeta, type PaperConfig } from '@/config/papers'
import { CopyBibtexButton } from '@/components/CopyBibtexButton'
import { ZipBadge } from '@/components/ZipBadge'

const basePath = process.env.NEXT_PUBLIC_BASE_PATH || ''

interface PaperCardProps {
  paper: PaperConfig
}

export function PaperCard({ paper }: PaperCardProps) {
  const pillar = getPillarMeta(paper.pillar)
  const pdfHref = paper.pdfUrl.startsWith('http')
    ? paper.pdfUrl
    : `${basePath}${paper.pdfUrl}`
  const sourceHref = paper.latexUrl || paper.githubUrl
  const bibtex = formatBibtex(paper)

  return (
    <article className="group flex flex-col rounded-lg border border-border/70 bg-card hover:border-foreground/30 transition-colors">
      <div className="p-5 flex-1 flex flex-col">
        <div className="flex items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2 min-w-0">
            <time className="text-xs text-muted-foreground font-mono shrink-0">
              {new Date(`${paper.date}T00:00:00Z`).toLocaleDateString('en-US', {
                year: 'numeric',
                month: 'short',
                timeZone: 'UTC',
              })}
            </time>
            {paper.pages && (
              <span className="text-[11px] font-mono text-muted-foreground/70 shrink-0">
                · {paper.pages}p
              </span>
            )}
          </div>
          <span className="text-[11px] font-mono text-muted-foreground truncate">
            {pillar.shortLabel}
          </span>
        </div>

        <h2 className="text-base font-semibold leading-snug mb-1 text-foreground">
          <a href={`${basePath}/${paper.id}/`} className="hover:underline underline-offset-4">
            {paper.title}
          </a>
        </h2>

        <h3 className="text-sm text-muted-foreground leading-snug mb-3">
          {paper.subtitle}
        </h3>

        <p className="text-sm text-muted-foreground/85 mb-4 line-clamp-3 leading-relaxed">
          {paper.abstract}
        </p>

        <div className="mt-auto">
          <div className="flex items-center justify-between gap-2 mb-3 text-xs text-muted-foreground">
            <span className="truncate">{paper.authors.join(' · ')}</span>
            {paper.series && (
              <span className="text-[11px] font-mono text-muted-foreground/75 shrink-0">
                {paper.series}
              </span>
            )}
          </div>

          <div className="flex flex-wrap gap-1.5 mb-4">
            {paper.zips.slice(0, 3).map((zip) => (
              <ZipBadge key={zip} zip={zip} />
            ))}
            {paper.tags.slice(0, Math.max(1, 4 - Math.min(paper.zips.length, 3))).map((tag) => (
              <span
                key={tag}
                className="px-2 py-0.5 text-[11px] font-mono bg-accent text-muted-foreground rounded"
              >
                {tag}
              </span>
            ))}
          </div>

          <div className="flex items-center gap-2 pt-3 border-t border-border/50">
            <a
              href={pdfHref}
              target="_blank"
              rel="noopener noreferrer"
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-foreground text-background rounded-md hover:bg-foreground/90 transition-colors"
            >
              <FileText className="h-3.5 w-3.5" />
              PDF
            </a>
            <a
              href={sourceHref}
              target="_blank"
              rel="noopener noreferrer"
              title={paper.latexUrl ? 'View LaTeX source on GitHub' : 'View repository on GitHub'}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono border border-border rounded-md text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
            >
              <Code2 className="h-3.5 w-3.5" />
              {paper.latexUrl ? '.tex' : 'Src'}
            </a>
            <CopyBibtexButton bibtex={bibtex} compact />
          </div>

          {paper.relatedLinks && paper.relatedLinks.length > 0 && (
            <div className="mt-3 pt-2.5 border-t border-border/40 flex flex-col gap-1">
              {paper.relatedLinks.slice(0, 2).map((link, i) => (
                <a
                  key={i}
                  href={link.url}
                  target={link.url.startsWith('http') ? '_blank' : undefined}
                  rel={link.url.startsWith('http') ? 'noopener noreferrer' : undefined}
                  className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors truncate"
                >
                  <ExternalLink className="h-3 w-3 shrink-0" />
                  <span className="truncate">{link.label}</span>
                </a>
              ))}
            </div>
          )}
        </div>
      </div>
    </article>
  )
}
