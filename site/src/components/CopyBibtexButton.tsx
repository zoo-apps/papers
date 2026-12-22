'use client'

import { Check, Copy } from 'lucide-react'
import { useState } from 'react'

interface CopyBibtexButtonProps {
  bibtex: string
  compact?: boolean
  className?: string
}

export function CopyBibtexButton({
  bibtex,
  compact = false,
  className = '',
}: CopyBibtexButtonProps) {
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(bibtex)
      } else {
        const textarea = document.createElement('textarea')
        textarea.value = bibtex
        textarea.style.position = 'fixed'
        textarea.style.opacity = '0'
        document.body.appendChild(textarea)
        textarea.select()
        document.execCommand('copy')
        document.body.removeChild(textarea)
      }
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setCopied(false)
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      title="Copy BibTeX citation"
      aria-label={copied ? 'BibTeX copied' : 'Copy BibTeX citation'}
      className={
        compact
          ? `inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono border border-border rounded-md text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors cursor-pointer ${className}`
          : `inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium border border-border rounded-md text-muted-foreground hover:text-foreground hover:border-foreground/40 transition-colors cursor-pointer ${className}`
      }
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-foreground" />
          <span className="text-foreground">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5" />
          <span>BibTeX</span>
        </>
      )}
    </button>
  )
}
