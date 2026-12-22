#!/usr/bin/env python3
"""Build the docs site: copy the published pages into site/src, build with
mdbook into site/book, then fail if any internal link in the output is broken.

The markdown stays where it lives in the repo; site/src is generated (and
gitignored). The repo layout is mirrored under site/src, so relative links
between published pages work unchanged. A relative link to any other repo
file (source, excluded docs) is rewritten to its GitHub URL.

Run from anywhere: python3 site/build.py (needs mdbook on PATH).
"""

import functools
import html.parser
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SITE = Path(__file__).resolve().parent
REPO = SITE.parent
SRC = SITE / "src"
OUT = SITE / "book"
BLOB = "https://github.com/jj-scoll/trueroot/blob/main/"

# The only repo files published, with their sidebar titles. Everything else
# (deploy/, docs/superpowers/, docs/spikes/, docs/plans/, the other
# docs/research files) stays out. README.md is the landing page.
CHAPTERS = {
    "docs/usage.md": "Install and use",
    "docs/policy.md": "Policy",
    "docs/requirements.md": "Kernel requirements",
    "docs/spec.md": "Design spec",
    "docs/limitations.md": "Known limitations",
    "docs/config.md": "Timing configuration",
    "docs/failure-table.md": "Failure table",
    "docs/benchmarks.md": "Benchmarks",
    "docs/development.md": "Development",
    "docs/research/SYNTHESIS.md": "Research synthesis",
}
PAGES = ["README.md", *CHAPTERS]
DESCRIPTION = "Linux EDR that knows when a file access comes from an AI agent or a package install script."

INLINE = re.compile(r"(\]\()(<?)([^)\s>]+)(>?)")
REFDEF = re.compile(r"^( {0,3}\[[^\]]+\]:[ \t]+)(<?)(\S+?)(>?)(?=\s|$)")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def rewrite_target(target, page):
    if target.startswith(("#", "//")) or SCHEME.match(target):
        return target
    path, sep, frag = target.partition("#")
    if path.startswith("/"):
        resolved = os.path.normpath(path.lstrip("/"))
    else:
        resolved = os.path.normpath(os.path.join(os.path.dirname(page), path))
    if resolved.startswith(".."):
        return target  # outside the repo; the link check reports it
    if resolved in PAGES:
        rel = os.path.relpath(resolved, os.path.dirname(page) or ".")
        return rel + sep + frag
    return BLOB + resolved + sep + frag


def rewrite(text, page):
    out, fence = [], None
    for line in text.splitlines(keepends=True):
        m = FENCE.match(line)
        if m:
            mark = m.group(1)
            if fence is None:
                fence = mark
            elif mark[0] == fence[0] and len(mark) >= len(fence):
                fence = None
            out.append(line)
            continue
        if fence is None:
            sub = lambda m: m.group(1) + m.group(2) + rewrite_target(m.group(3), page) + m.group(4)
            line = REFDEF.sub(sub, INLINE.sub(sub, line))
        out.append(line)
    return "".join(out)


def assemble():
    shutil.rmtree(SRC, ignore_errors=True)
    SRC.mkdir()
    toc = "".join(f"- [{title}]({path})\n" for path, title in CHAPTERS.items())
    (SRC / "SUMMARY.md").write_text(f"# Summary\n\n[trueroot](README.md)\n\n{toc}")
    for page in PAGES:
        source = REPO / page
        if source.exists():
            text = source.read_text()
        else:  # no root README yet: a short index page instead
            text = f"# trueroot\n\n{DESCRIPTION}\n\n{toc}"
        dest = SRC / page
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rewrite(text, page))


class Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k == "id" and v:
                self.ids.add(v)
            if k in ("href", "src") and v:
                self.refs.append(v)


@functools.cache
def parse(path):
    p = Links()
    p.feed(path.read_text(errors="replace"))
    return p


def check_links():
    """Every relative href/src in the published pages must name a file in the
    output, and every #fragment an id on the target page."""
    pages = [OUT / (p[:-3] + ".html") for p in PAGES if p != "README.md"]
    pages.append(OUT / "index.html")
    broken, checked = [], 0
    for page in pages:
        if not page.exists():
            broken.append(f"{page.relative_to(OUT)}: page missing from output")
            continue
        for ref in parse(page).refs:
            if SCHEME.match(ref) or ref.startswith("//"):
                continue
            checked += 1
            path, _, frag = ref.partition("#")
            path = path.split("?")[0]
            target = (page.parent / path).resolve() if path else page
            if target.is_dir():
                target = target / "index.html"
            if not target.exists():
                broken.append(f"{page.relative_to(OUT)}: {ref} (no such file)")
            elif frag and target.suffix == ".html" and frag not in parse(target).ids:
                broken.append(f"{page.relative_to(OUT)}: {ref} (no such anchor)")
    print(f"link check: {len(pages)} pages, {checked} internal links, {len(broken)} broken")
    for b in broken:
        print("  BROKEN", b)
    return not broken


def main():
    assemble()
    subprocess.run(["mdbook", "build", str(SITE)], check=True)
    sys.exit(0 if check_links() else 1)


if __name__ == "__main__":
    main()
