# Zoo Labs Research Papers

Technical papers covering decentralized AI training (DSO, PoAI), open-weight foundation models (including the complete **Zen 1 → Zen 8 Chronological Technical Report Series** co-developed with **Hanzo AI, Inc.**), conservation technology, DAO governance, tokenomics, and the Zoo Network application layer built on Hanzo and Lux infrastructure.

## Zen 1 → Zen 8 Chronological Technical Report Series

All eight generation-by-generation technical reports (`zen1-foundation` through `zen8-adaptive-intelligence`, `.tex` + `.md` + `.pdf`) are published at [papers.zoo.ngo](https://papers.zoo.ngo) and mirrored at [papers.zenlm.org](https://papers.zenlm.org) and [papers.hanzo.ai](https://papers.hanzo.ai), with open weights at [huggingface.co/zooai](https://huggingface.co/zooai) and [huggingface.co/zenlm](https://huggingface.co/zenlm).

## Structure

Each paper lives in its own subdirectory:
```
papers/
├── shared/             # cover styles, lstlang.tex, paperkit
│   ├── zoocover.sty
│   └── lstlang.tex
├── <paper-slug>/
│   ├── <paper-slug>.tex          # main file (\input's sections)
│   ├── <paper-slug>.pdf          # compiled output
│   └── sections/                 # modular sections
│       ├── 01-intro.tex
│       ├── 02-architecture.tex
│       ├── 03-protocol.tex
│       ├── ...
│       └── 99-bibliography.tex
└── INDEX.md                      # auto-generated catalogue
```

## Building

```bash
cd <paper-slug>
TEXINPUTS=".:..:" latexmk -pdf <paper-slug>.tex
```

Or build all:
```bash
make all
```

## Index

See [INDEX.md](INDEX.md) for full catalogue of papers.

## Conventions

1. **One paper, one directory**. No top-level .tex files.
2. **Modular sections**. Main .tex \input's `sections/NN-name.tex` files for easy editing.
3. **Shared cover**. All papers use `\usepackage{shared/zoocover}` and `\zoocoverpage`.
4. **Shared lstlang**. All papers use `\input{shared/lstlang}` after `\usepackage{listings}`.
5. **No AI slop**. Technical, dense, citation-supported.
6. **One paper per concept**. Updates over time via versioning, not duplication.
