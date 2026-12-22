import type { SiteConfig } from '@/config/papers'

interface FooterProps {
  config: SiteConfig
}

export function Footer({ config }: FooterProps) {
  return (
    <footer className="border-t border-border/50 mt-20">
      <div className="max-w-7xl mx-auto px-6 py-10">
        <div className="grid gap-8 sm:grid-cols-2 lg:grid-cols-4 mb-8 text-sm">
          <div>
            <p className="font-semibold mb-2">{config.name}</p>
            <p className="text-xs text-muted-foreground leading-relaxed">
              {config.fullName}. Open-weight AI, formal verification, and decentralized science
              secured by Pure Post-Quantum standards.
            </p>
          </div>

          <div>
            <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2.5">
              Zoo Research
            </p>
            <ul className="space-y-1.5 text-muted-foreground">
              <li>
                <a href="https://zips.zoo.ngo" target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  ZIP Standards (zips.zoo.ngo)
                </a>
              </li>
              <li>
                <a href="https://proofs.zoo.ngo" target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  Formal Proofs (proofs.zoo.ngo)
                </a>
              </li>
              <li>
                <a href={config.website} target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  Zoo Labs Foundation
                </a>
              </li>
              <li>
                <a href={config.github} target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  GitHub (zoo-apps/papers)
                </a>
              </li>
            </ul>
          </div>

          <div>
            <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2.5">
              Cross-Ecosystem
            </p>
            <ul className="space-y-1.5 text-muted-foreground">
              <li>
                <a href="https://papers.hanzo.ai" target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  Hanzo Papers (papers.hanzo.ai)
                </a>
              </li>
              <li>
                <a href="https://hips.hanzo.ai" target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  Hanzo HIPs (hips.hanzo.ai)
                </a>
              </li>
              <li>
                <a href="https://papers.lux.network" target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  Lux Papers (papers.lux.network)
                </a>
              </li>
              <li>
                <a href="https://lps.lux.network" target="_blank" rel="noopener noreferrer" className="hover:text-foreground transition-colors">
                  Lux LPs (lps.lux.network)
                </a>
              </li>
            </ul>
          </div>

          <div>
            <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2.5">
              Machine Index
            </p>
            <ul className="space-y-1.5 font-mono text-xs text-muted-foreground">
              <li>
                <a href="/papers.json" className="hover:text-foreground transition-colors">
                  /papers.json
                </a>
              </li>
              <li>
                <a href="/llms.txt" className="hover:text-foreground transition-colors">
                  /llms.txt
                </a>
              </li>
              <li>
                <a href="/sitemap.xml" className="hover:text-foreground transition-colors">
                  /sitemap.xml
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="pt-6 border-t border-border/40 flex flex-col md:flex-row items-center justify-between gap-3 text-xs text-muted-foreground">
          <p>&copy; {new Date().getFullYear()} {config.fullName}</p>
          <p className="font-mono">Pure-PQ: ML-KEM-1024 + FIPS 204 ML-DSA-65</p>
        </div>
      </div>
    </footer>
  )
}
