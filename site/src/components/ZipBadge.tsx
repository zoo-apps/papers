import { zipUrl } from '@/config/papers'

interface ZipBadgeProps {
  zip: string
}

export function ZipBadge({ zip }: ZipBadgeProps) {
  return (
    <a
      href={zipUrl(zip)}
      target="_blank"
      rel="noopener noreferrer"
      title={`View ${zip} specification on zips.zoo.ngo`}
      className="inline-flex items-center px-2 py-0.5 text-[11px] font-mono border border-border bg-background text-foreground hover:bg-foreground hover:text-background rounded transition-colors"
    >
      {zip}
    </a>
  )
}
