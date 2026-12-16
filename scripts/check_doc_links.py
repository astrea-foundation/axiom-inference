#!/usr/bin/env python3
"""Check tracked Markdown links to repository files and Markdown heading anchors."""
import re
from pathlib import Path
import subprocess
import sys
from urllib.parse import unquote, urlsplit

ROOT=Path(__file__).resolve().parents[1]


def headings(path):
    found=set(); counts={}
    for line in path.read_text().splitlines():
        if not re.match(r'^#{1,6} ',line): continue
        title=re.sub(r'\[([^]]+)\]\([^)]+\)',r'\1',line.lstrip('#').strip())
        title=re.sub(r'<[^>]+>','',title).lower()
        slug=''.join(c for c in title if c.isalnum() or c in '_- ' ).replace(' ','-')
        duplicate=counts.get(slug,0); counts[slug]=duplicate+1
        found.add(slug+('-'+str(duplicate) if duplicate else ''))
    return found


def main():
    failures=[]; checked=0
    names=subprocess.check_output(['git','ls-files','*.md'],cwd=ROOT,text=True).splitlines()
    for name in names:
        path=ROOT/name
        if not path.is_file(): continue  # A staged deletion is not a dangling source.
        fence=False
        for line_number,line in enumerate(path.read_text().splitlines(),1):
            if re.match(r'^\s*(```|~~~)',line): fence=not fence; continue
            if fence: continue
            for match in re.finditer(r'!?\[[^\]]*\]\(([^)]+)\)',line):
                target=match[1].strip().split()[0].strip('<>')
                url=urlsplit(target)
                if url.scheme or url.netloc: continue
                checked+=1
                destination=(path.parent/unquote(url.path)).resolve() if url.path else path
                error=None
                if not destination.exists(): error='missing file'
                elif url.fragment and destination.suffix=='.md' and unquote(url.fragment) not in headings(destination):
                    error='missing heading'
                if error: failures.append(f'{name}:{line_number}: {error}: {target}')
    for failure in failures: print(failure)
    print(f'Checked {checked} local Markdown links; {len(failures)} broken.')
    return bool(failures)


if __name__=='__main__': sys.exit(main())
