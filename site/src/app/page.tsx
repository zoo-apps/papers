import { PILLARS, siteConfig } from '@/config/papers'
import { Header } from '@/components/Header'
import { PaperLibrary } from '@/components/PaperLibrary'
import { Footer } from '@/components/Footer'

export default function Home() {
  const paperCount = siteConfig.papers.length

  return (
    <div className="min-h-svh flex flex-col">
      <Header config={siteConfig} />

      <main className="flex-1">
        <div className="max-w-7xl mx-auto px-6 pt-14 pb-10">
          <p className="text-xs font-mono text-muted-foreground mb-3 tracking-wide uppercase">
            {paperCount} published papers · {PILLARS.length} research pillars · ZenLM · Formal Proofs · Pure-PQ
          </p>
          <h1 className="text-4xl md:text-5xl font-bold tracking-tight mb-4">
            {siteConfig.name}
            <span className="block text-muted-foreground text-2xl md:text-3xl font-normal mt-1">
              Research Papers
            </span>
          </h1>
          <p className="text-base md:text-lg text-muted-foreground max-w-2xl leading-relaxed mb-6">
            {siteConfig.description}
          </p>
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <a
              href="https://zips.zoo.ngo"
              target="_blank"
              rel="noopener noreferrer"
              className="px-2.5 py-1 rounded border border-border bg-card text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
            >
              zips.zoo.ngo
            </a>
            <a
              href="https://papers.hanzo.ai"
              target="_blank"
              rel="noopener noreferrer"
              className="px-2.5 py-1 rounded border border-border bg-card text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
            >
              papers.hanzo.ai
            </a>
            <a
              href="https://papers.lux.network"
              target="_blank"
              rel="noopener noreferrer"
              className="px-2.5 py-1 rounded border border-border bg-card text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
            >
              papers.lux.network
            </a>
            <a
              href="/papers.json"
              className="px-2.5 py-1 rounded border border-border bg-card text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors"
            >
              papers.json
            </a>
          </div>
        </div>

        <div className="max-w-7xl mx-auto px-6 pb-20">
          <PaperLibrary papers={siteConfig.papers} />
        </div>
      </main>

      <Footer config={siteConfig} />
    </div>
  )
}
