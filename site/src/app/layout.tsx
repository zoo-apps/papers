import type { Metadata } from 'next'
import { Zen, ZenMono } from '@hanzo/font'
import { ThemeProvider } from 'next-themes'
import { siteConfig } from '@/config/papers'
import './global.css'

const sans = Zen
const mono = ZenMono

export const metadata: Metadata = {
  metadataBase: new URL('https://papers.zoo.ngo'),
  title: {
    default: `${siteConfig.name} Research Papers`,
    template: `%s | ${siteConfig.name} Papers`,
  },
  description: siteConfig.description,
  openGraph: {
    title: `${siteConfig.name} Research Papers`,
    description: siteConfig.description,
    url: 'https://papers.zoo.ngo',
    siteName: `${siteConfig.name} Research Papers`,
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: `${siteConfig.name} Research Papers`,
    description: siteConfig.description,
  },
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html
      lang="en"
      className={`${sans.variable} ${mono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `(function(){try{var d=document.documentElement;var s=localStorage.getItem('zoo-papers-theme');if(s==='dark'||(s!=='light'&&window.matchMedia('(prefers-color-scheme:dark)').matches)){d.classList.add('dark')}else{d.classList.remove('dark')}}catch(e){}})()`,
          }}
        />
      </head>
      <body className="min-h-svh bg-background font-sans antialiased">
        <ThemeProvider
          attribute="class"
          defaultTheme="dark"
          storageKey="zoo-papers-theme"
          enableSystem
        >
          {children}
        </ThemeProvider>
      </body>
    </html>
  )
}
