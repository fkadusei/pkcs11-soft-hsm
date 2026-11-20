#!/usr/bin/env python3
"""Deterministic Markdown-to-HTML documentation with offline search and link checks."""
import argparse
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
from urllib.parse import urlsplit, unquote
import markdown

ROOT=Path(__file__).resolve().parents[1]
class Parser(HTMLParser):
    def __init__(self):super().__init__();self.ids=set();self.links=[];self.text=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if 'id' in a:
            if a['id'] in self.ids:raise ValueError('duplicate anchor: '+a['id'])
            self.ids.add(a['id'])
        for key in ('href','src'):
            if key in a:self.links.append(a[key])
    def handle_data(self,data):self.text.append(data)

def build(out):
    groups=json.loads((ROOT/'docs/navigation.json').read_text());pages=[(g['group'],slug,title) for g in groups for slug,title in g['pages']]
    generated={};search=[]
    for index,(group,slug,title) in enumerate(pages):
        src=(ROOT/f'docs/content/{slug}.md').read_text()
        lines=src.splitlines();blurb=next((x[7:].strip() for x in lines if x.startswith('Blurb: ')),'')
        src='\n'.join(x for x in lines if not x.startswith('Blurb: '))
        md=markdown.Markdown(extensions=['fenced_code','codehilite','tables','toc','admonition','attr_list'],extension_configs={'codehilite':{'guess_lang':False},'toc':{'permalink':True}})
        rendered=md.convert(src);parser=Parser();parser.feed(rendered)
        rendered=rendered.replace('<table>','<div class="table-wrap" role="region" aria-label="Scrollable reference table" tabindex="0"><table>').replace('</table>','</table></div>')
        searchable=' '.join(' '.join(parser.text).split());search.append({'title':title,'group':group,'url':slug+'.html','text':searchable})
        nav=''.join('<section class="nav-group"><h2>'+html.escape(g['group'])+'</h2>'+''.join(f'<a href="{s}.html"'+(' aria-current="page"' if s==slug else '')+'>'+html.escape(t)+'</a>' for s,t in g['pages'])+'</section>' for g in groups)
        pager=''
        if index:prev=pages[index-1];pager+=f'<a href="{prev[1]}.html"><small>Previous</small><b>{html.escape(prev[2])}</b></a>'
        if index+1<len(pages):nxt=pages[index+1];pager+=f'<a class="next" href="{nxt[1]}.html"><small>Next</small><b>{html.escape(nxt[2])}</b></a>'
        generated[slug+'.html']=f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)} · HSM Lab</title><meta name="description" content="{html.escape(blurb,quote=True)}"><link rel="icon" href="assets/favicon.svg"><link rel="stylesheet" href="assets/docs.css"><script src="assets/theme.js"></script><script src="search-index.js" defer></script><script src="assets/docs.js" defer></script></head>
<body><a class="skip" href="#main">Skip to content</a><div class="reading-progress" aria-hidden="true"></div><header class="mobile-header"><button id="menu-toggle" aria-label="Open documentation navigation" aria-expanded="false" aria-controls="sidebar">☰</button><a href="index.html">HSM Lab</a></header><div class="shell"><aside id="sidebar"><a class="brand" href="index.html"><span class="mark">H</span><span>HSM Lab<small>Learn the boundary. Practice the work.</small></span></a><div class="search"><label class="sr-only" for="search">Search documentation</label><input id="search" type="search" placeholder="Search docs, commands, errors…" role="combobox" aria-expanded="false" aria-controls="search-results" aria-autocomplete="list" autocomplete="off"><span class="shortcut" aria-hidden="true">/</span><div id="search-results" role="listbox" hidden></div><span id="search-status" class="sr-only" role="status"></span></div><nav aria-label="Documentation">{nav}</nav><a class="console-link" href="http://localhost:8084/">Open the console ↗</a><p class="sidebar-note">Offline documentation<br>Classical + PQC · software custody</p></aside>
<main id="main"><div class="topbar"><div class="breadcrumbs"><a href="index.html">Docs</a><span>/</span><span>{html.escape(group)}</span></div><button id="theme-toggle" aria-label="Switch color theme">Theme</button></div><div class="reading-layout"><article><header class="page-head"><span class="eyebrow">{html.escape(group)}</span><h1>{html.escape(title)}</h1><p>{html.escape(blurb)}</p></header>{rendered}<nav class="pager" aria-label="Page navigation">{pager}</nav><footer>HSM Lab · An executable learning platform.<br>Generated from version-controlled Markdown. <a href="verification.html">Qualification evidence</a> explains what has been tested.</footer></article><aside class="page-toc"><p>ON THIS PAGE</p>{md.toc}<a href="#main" class="back-top">↑ Back to top</a></aside></div></main></div></body></html>'''
    generated['search-index.js']='window.HSM_DOC_SEARCH='+json.dumps(search,ensure_ascii=False,separators=(',',':')).replace('</','<\\/')+';\n'
    out.mkdir(parents=True,exist_ok=True)
    for name,body in generated.items():(out/name).write_text(body)
    shutil.copytree(ROOT/'docs/assets',out/'assets',dirs_exist_ok=True)
    api=ROOT/'docs/openapi.json'
    if api.exists():shutil.copyfile(api,out/'assets/openapi.json')
    scanner_api=ROOT/'docs/scanner-openapi.json'
    if scanner_api.exists():shutil.copyfile(scanner_api,out/'assets/scanner-openapi.json')
    evidence=ROOT/'docs/evidence/latest.json'
    if evidence.exists():shutil.copyfile(evidence,out/'assets/qualification.json')
    validate(out)
    return len(pages)

def validate(out):
    parsed={}
    for path in out.glob('*.html'):
        p=Parser();p.feed(path.read_text());parsed[path.name]=p
    for name,p in parsed.items():
        for link in p.links:
            u=urlsplit(link)
            if u.scheme or u.netloc:continue
            dest=unquote(u.path) or name
            if not (out/dest).exists():raise ValueError(f'{name}: missing link {link}')
            if u.fragment and dest in parsed and unquote(u.fragment) not in parsed[dest].ids:raise ValueError(f'{name}: missing anchor {link}')

def main():
    args=argparse.ArgumentParser();args.add_argument('--check',action='store_true');a=args.parse_args();out=ROOT/'docs/site'
    if a.check:
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            expected=Path(d);n=build(expected)
            for p in expected.rglob('*'):
                if p.is_file():
                    actual=out/p.relative_to(expected)
                    if not actual.exists() or actual.read_bytes()!=p.read_bytes():raise SystemExit('Stale generated documentation: '+str(actual.relative_to(ROOT)))
            if {p.relative_to(out) for p in out.rglob('*') if p.is_file()} != {p.relative_to(expected) for p in expected.rglob('*') if p.is_file()}:raise SystemExit('Unexpected generated documentation files')
    else:
        if out.exists():shutil.rmtree(out)
        n=build(out)
    print(f'{n} pages: generated output, search index, links and anchors verified')
if __name__=='__main__':main()
