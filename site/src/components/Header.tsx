'use client'

import { Moon, Sun } from 'lucide-react'
import { useTheme } from 'next-themes'
import type { SiteConfig } from '@/config/papers'

const basePath = process.env.NEXT_PUBLIC_BASE_PATH || ''

interface HeaderProps {
  config: SiteConfig
}

export function Header({ config }: HeaderProps) {
  const { theme, setTheme } = useTheme()

  return (
    <header className="border-b border-border/50 bg-background/80 backdrop-blur-sm sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-6 py-4">
        <div className="flex items-center justify-between gap-4">
          <a
            href={`${basePath}/`}
            className="flex items-center gap-3 hover:opacity-90 transition-opacity shrink-0"
          >
            <img src={`${basePath}${config.logo}`} alt={config.fullName} className="w-7 h-7" />
            <div>
              <span className="block text-lg font-semibold tracking-tight leading-tight">
                {config.name}
              </span>
              <span className="block text-xs text-muted-foreground">Research Papers</span>
            </div>
          </a>

          <div className="flex items-center gap-4">
            <nav aria-label="Primary" className="hidden lg:flex items-center gap-5 text-sm">
              <a
                href="https://zips.zoo.ngo"
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                ZIPs
              </a>
              <a
                href="https://proofs.zoo.ngo"
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                Formal Proofs
              </a>
              <a
                href="https://papers.hanzo.ai"
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                Hanzo Papers
              </a>
              <a
                href="https://papers.lux.network"
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                Lux Papers
              </a>
              <a
                href={config.website}
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                Website
              </a>
              <a
                href={config.github}
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                GitHub
              </a>
            </nav>
            <button
              type="button"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              className="p-2 rounded-md text-muted-foreground hover:text-foreground hover:bg-accent transition-colors cursor-pointer"
              aria-label="Toggle theme"
            >
              <Sun className="h-4 w-4 hidden dark:block" />
              <Moon className="h-4 w-4 block dark:hidden" />
            </button>
          </div>
        </div>
      </div>
    </header>
  )
}
