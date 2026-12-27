"""Usage: python3 make_highlight_docx.py NEW.docx SUBMITTED.docx OUT.docx [round2]
With round2, tables are compared cell by cell instead of being marked as a whole.
Highlighted Word version: the clean Word file, with every word that the submitted Word file did not have at that place in yellow."""
import copy, difflib, re, sys
from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
new_path, old_path, out = sys.argv[1:4]; ROUND2 = 'round2' in sys.argv[4:]
old, new = Document(old_path), Document(new_path)
W=lambda s: re.findall(r'\S+|\s+', s)
norm=lambda s: re.sub(r'\s+',' ',s).strip()
def runs(p): return [r for r in p._p.iter(qn('w:r')) if r.find(qn('w:t')) is not None]
def text(p): return ''.join(t.text or '' for r in runs(p) for t in r.findall(qn('w:t')))
OLD=[norm(text(p)) for p in old.paragraphs if norm(text(p))]
if ROUND2: OLD+=sorted({norm(text(p)) for t in old.tables for r in t.rows for c in r.cells for p in c.paragraphs if norm(text(p))})
SAME=set(OLD) if ROUND2 else set()
OLDW=[x.split() for x in OLD]; SETS=[set(w) for w in OLDW]
def best(words):
    if not words: return None
    s=set(words); c=sorted(range(len(OLD)),key=lambda i:-len(s&SETS[i])/(len(s|SETS[i]) or 1))[:4]
    r=max(c,key=lambda i:difflib.SequenceMatcher(None,words,OLDW[i],autojunk=False).ratio())
    return r if difflib.SequenceMatcher(None,words,OLDW[r],autojunk=False).ratio()>0.25 else None
def mark(r):
    pr=r.find(qn('w:rPr'))
    if pr is None: pr=OxmlElement('w:rPr'); r.insert(0,pr)
    if pr.find(qn('w:highlight')) is None:
        h=OxmlElement('w:highlight'); h.set(qn('w:val'),'yellow')
        # schema order: highlight follows sz/szCs and precedes u/effect/vertAlign
        after=[c for c in pr if c.tag.split('}')[1] in ('u','effect','bdr','shd','fitText','vertAlign','rtl','cs','em','lang','eastAsianLayout','specVanish','oMath')]
        (after[0].addprevious(h) if after else pr.append(h))
def highlight(p):
    rs=runs(p); full=text(p)
    if not norm(full) or norm(full) in SAME: return 0
    toks=[(m.group(0),m.start(),m.end()) for m in re.finditer(r'\S+',full)]
    b=best([t[0] for t in toks]); keep=[False]*len(toks)
    if b is not None:
        for i,j,n in difflib.SequenceMatcher(None,[t[0] for t in toks],OLDW[b],autojunk=False).get_matching_blocks():
            for k in range(i,i+n): keep[k]=True
    flag=[False]*len(full); 
    for (w,a,e),k in zip(toks,keep):
        if not k:
            for x in range(a,e): flag[x]=True
    for i in range(1,len(toks)):                                    # the space between two new words
        if not keep[i-1] and not keep[i]:
            for x in range(toks[i-1][2],toks[i][1]): flag[x]=True
    pos=0; count=0
    for r in rs:
        ts=r.findall(qn('w:t')); s=''.join(t.text or '' for t in ts); f=flag[pos:pos+len(s)]; pos+=len(s)
        if not s or not any(f): continue
        if all(f): mark(r); count+=1; continue
        if len(ts)>1 or [c for c in r if c.tag not in (qn('w:rPr'),qn('w:t'))]: mark(r); count+=1; continue
        cuts=[0]+[i for i in range(1,len(s)) if f[i]!=f[i-1]]+[len(s)]; prev=r
        for a,e in zip(cuts,cuts[1:]):
            q=copy.deepcopy(r); t=q.find(qn('w:t')); t.text=s[a:e]; t.set(qn('xml:space'),'preserve')
            if f[a]: mark(q); count+=1
            prev.addnext(q); prev=q
        r.getparent().remove(r)
    return count
n=sum(highlight(p) for p in new.paragraphs)
for t in new.tables[:-1]:                                          # tables were revised as a whole; the last one is the list of abbreviations
    for row in t.rows:
        for c in row.cells:
            for p in c.paragraphs:
                if ROUND2: n+=highlight(p); continue
                for r in runs(p): mark(r); n+=1
oa={norm(c.text) for r in old.tables[-1].rows for c in r.cells}
for row in new.tables[-1].rows:                                    # abbreviation and meaning, in two pairs of columns
    for a in range(0,len(row.cells),2):
        if norm(row.cells[a].text) not in oa:
            for c in row.cells[a:a+2]:
                for p in c.paragraphs:
                    for r in runs(p): mark(r); n+=1
new.save(out); print('highlighted runs',n)
