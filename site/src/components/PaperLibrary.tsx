'use client'

import { Code2, FileText, LayoutGrid, List, Search, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import {
  PILLARS,
  formatBibtex,
  getPillarMeta,
  type PaperConfig,
  type ResearchPillar,
} from '@/config/papers'
import { CopyBibtexButton } from '@/components/CopyBibtexButton'
import { ZipBadge } from '@/components/ZipBadge'
import { PaperCard } from '@/components/PaperCard'

const basePath = process.env.NEXT_PUBLIC_BASE_PATH || ''

type ViewMode = 'grid' | 'list'
type SortMode = 'newest' | 'oldest' | 'title'

export function PaperLibrary({ papers }: { papers: PaperConfig[] }) {
  const [query, setQuery] = useState('')
  const [pillar, setPillar] = useState<ResearchPillar | 'all'>('all')
  const [view, setView] = useState<ViewMode>('grid')
  const [sort, setSort] = useState<SortMode>('newest')

  const pillarCounts = useMemo(() => {
    const counts = new Map<ResearchPillar, number>()
    for (const p of PILLARS) counts.set(p.id, 0)
    for (const paper of papers) {
      counts.set(paper.pillar, (counts.get(paper.pillar) ?? 0) + 1)
    }
    return counts
  }, [papers])

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const filtered = papers.filter((paper) => {
      const pillarMatches = pillar === 'all' || paper.pillar === pillar
      if (!pillarMatches) return false
      if (!needle) return true
      const haystack = [
        paper.id,
        paper.title,
        paper.subtitle,
        paper.abstract,
        paper.series ?? '',
        ...paper.authors,
        ...paper.tags,
        ...paper.zips,
      ]
        .join(' ')
        .toLowerCase()
      return haystack.includes(needle)
    })

    return [...filtered].sort((a, b) => {
      if (sort === 'title') return a.title.localeCompare(b.title)
      if (sort === 'oldest') return a.date.localeCompare(b.date)
      return b.date.localeCompare(a.date)
    })
  }, [papers, query, pillar, sort])

  const activePillarMeta = pillar === 'all' ? null : getPillarMeta(pillar)

  return (
    <div>
      {/* Pillar Tabs + All */}
      <div
        role="tablist"
        aria-label="Research pillars"
        className="mb-5 flex flex-wrap gap-1.5"
      >
        <button
          type="button"
          role="tab"
          aria-selected={pillar === 'all'}
          onClick={() => setPillar('all')}
          className={`px-3 py-1.5 text-xs font-mono rounded-md border transition-colors cursor-pointer ${
            pillar === 'all'
              ? 'bg-foreground text-background border-foreground'
              : 'bg-card text-muted-foreground border-border/70 hover:text-foreground hover:border-foreground/40'
          }`}
        >
          All ({papers.length})
        </button>
        {PILLARS.map((item) => {
          const count = pillarCounts.get(item.id) ?? 0
          const active = pillar === item.id
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setPillar(item.id)}
              className={`px-3 py-1.5 text-xs font-mono rounded-md border transition-colors cursor-pointer ${
                active
                  ? 'bg-foreground text-background border-foreground'
                  : 'bg-card text-muted-foreground border-border/70 hover:text-foreground hover:border-foreground/40'
              }`}
            >
              {item.shortLabel} ({count})
            </button>
          )
        })}
      </div>

      {/* Search + Sort + Grid/arXiv Toggle */}
      <div className="mb-6 flex flex-col gap-3 rounded-lg border border-border/70 bg-card p-3 md:flex-row md:items-center">
        <label className="relative block flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <span className="sr-only">Search papers</span>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search titles, abstracts, authors, Zen models, or ZIP numbers (e.g. ZIP-0823, Zen 7, Freivalds)..."
            className="w-full rounded-md border border-border bg-background py-2 pl-9 pr-8 text-sm outline-none transition-colors placeholder:text-muted-foreground focus:border-foreground/60"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery('')}
              aria-label="Clear search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </label>

        <div className="flex items-center gap-2 shrink-0">
          <select
            value={sort}
            onChange={(event) => setSort(event.target.value as SortMode)}
            aria-label="Sort papers"
            className="rounded-md border border-border bg-background px-3 py-2 text-xs font-mono outline-none focus:border-foreground/60"
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
            <option value="title">Title A–Z</option>
          </select>

          <div
            role="group"
            aria-label="View mode"
            className="inline-flex rounded-md border border-border bg-background p-0.5"
          >
            <button
              type="button"
              onClick={() => setView('grid')}
              aria-pressed={view === 'grid'}
              title="Card grid view"
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-mono transition-colors cursor-pointer ${
                view === 'grid'
                  ? 'bg-foreground text-background'
                  : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Grid</span>
            </button>
            <button
              type="button"
              onClick={() => setView('list')}
              aria-pressed={view === 'list'}
              title="arXiv table view"
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-mono transition-colors cursor-pointer ${
                view === 'list'
                  ? 'bg-foreground text-background'
                  : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              <List className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">arXiv</span>
            </button>
          </div>
        </div>
      </div>

      {/* Results summary */}
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
        <p className="text-xs font-mono text-muted-foreground">
          Showing {shown.length} of {papers.length}{' '}
          {shown.length === 1 ? 'paper' : 'papers'}
          {activePillarMeta ? ` · ${activePillarMeta.label}` : ''}
        </p>
        {activePillarMeta && (
          <p className="text-xs text-muted-foreground">{activePillarMeta.description}</p>
        )}
      </div>

      {shown.length === 0 ? (
        <div className="rounded-lg border border-border/70 py-20 text-center text-sm text-muted-foreground">
          No papers match that filter.
        </div>
      ) : view === 'grid' ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {shown.map((paper) => (
            <PaperCard key={paper.id} paper={paper} />
          ))}
        </div>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-border/70 bg-card">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border/70 text-[11px] font-mono uppercase tracking-wider text-muted-foreground">
                <th className="py-3 pl-4 pr-3 whitespace-nowrap">Date</th>
                <th className="py-3 px-3">Title &amp; Authors</th>
                <th className="py-3 px-3 hidden lg:table-cell whitespace-nowrap">Pillar</th>
                <th className="py-3 px-3 hidden md:table-cell whitespace-nowrap">ZIPs</th>
                <th className="py-3 pl-3 pr-4 text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {shown.map((paper) => {
                const pMeta = getPillarMeta(paper.pillar)
                const pdfHref = paper.pdfUrl.startsWith('http')
                  ? paper.pdfUrl
                  : `${basePath}${paper.pdfUrl}`
                const sourceHref = paper.latexUrl || paper.githubUrl
                return (
                  <tr
                    key={paper.id}
                    className="hover:bg-accent/50 transition-colors align-top"
                  >
                    <td className="py-3.5 pl-4 pr-3 whitespace-nowrap font-mono text-xs text-muted-foreground">
                      <div>{paper.date.slice(0, 7)}</div>
                      {paper.pages && (
                        <div className="text-[11px] text-muted-foreground/70">
                          {paper.pages}p
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-3 max-w-xl">
                      <a
                        href={`${basePath}/${paper.id}/`}
                        className="font-semibold text-sm text-foreground hover:underline underline-offset-4 leading-snug block"
                      >
                        {paper.title}
                      </a>
                      <p className="text-xs text-muted-foreground mt-0.5 leading-snug">
                        {paper.subtitle}
                      </p>
                      <p className="text-[11px] text-muted-foreground/75 mt-1">
                        {paper.authors.join(' · ')}
                        {paper.series ? ` · ${paper.series}` : ''}
                      </p>
                      {paper.zips.length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-1.5 md:hidden">
                          {paper.zips.slice(0, 3).map((zip) => (
                            <ZipBadge key={zip} zip={zip} />
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-3 hidden lg:table-cell whitespace-nowrap">
                      <span className="text-xs font-mono text-muted-foreground">
                        {pMeta.shortLabel}
                      </span>
                    </td>
                    <td className="py-3.5 px-3 hidden md:table-cell">
                      <div className="flex flex-wrap gap-1 max-w-[180px]">
                        {paper.zips.length > 0 ? (
                          paper.zips.slice(0, 3).map((zip) => (
                            <ZipBadge key={zip} zip={zip} />
                          ))
                        ) : (
                          <span className="text-xs font-mono text-muted-foreground/50">—</span>
                        )}
                      </div>
                    </td>
                    <td className="py-3.5 pl-3 pr-4 whitespace-nowrap text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <a
                          href={pdfHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium bg-foreground text-background rounded-md hover:bg-foreground/90 transition-colors"
                        >
                          <FileText className="h-3.5 w-3.5" />
                          PDF
                        </a>
                        <a
                          href={sourceHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          title={
                            paper.latexUrl
                              ? 'View LaTeX source on GitHub'
                              : 'View repository on GitHub'
                          }
                          className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-mono border border-border rounded-md text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
                        >
                          <Code2 className="h-3.5 w-3.5" />
                          {paper.latexUrl ? '.tex' : 'Src'}
                        </a>
                        <CopyBibtexButton bibtex={formatBibtex(paper)} compact />
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
