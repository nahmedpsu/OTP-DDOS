"""Highlighted PDF of the revision for Future Internet. Usage: python3 make_highlight.py WORKDIR [BASE] (writes WORKDIR/highlighted.pdf; needs latexdiff and pymupdf).
BASE is the commit of the earlier version: f138c5b (first submission, the default) or, for the second round, c312889.
Highlighted version: latexdiff against the submitted main.tex, with the deleted text left out and new or changed text in blue on a
light background where the engine allows; '%%REV <tag>' lines in main.tex become margin tags naming the reviewer comment."""
import difflib, re, subprocess, sys, pathlib, shutil, time
T0=time.time()
P=pathlib.Path(__file__).resolve().parents[1]; S=pathlib.Path(sys.argv[1]).resolve(); S.mkdir(parents=True,exist_ok=True)
FIRST='f138c5b'; BASE=sys.argv[2] if len(sys.argv)>2 else FIRST
old=subprocess.run(['git','show',f'{BASE}:paper/main.tex'],cwd=P.parent,capture_output=True,text=True,check=True).stdout
new=(P/'main.tex').read_text()
def expand(s,rev):
    def f(m):
        name=m.group(1)
        if rev: return subprocess.run(['git','show',f'{rev}:paper/{name}'],cwd=P.parent,capture_output=True,text=True,check=True).stdout.rstrip('\n')
        return (P/name).read_text().rstrip('\n')
    return re.sub(r'\\tablerows\{(tables/[^}]*)\}',f,s)
old,new=expand(old,BASE),expand(new,None); old=re.sub(r'(?m)^%%REV .*\n','',old)
new=re.sub(r'(?m)^%%REV (.*)$',lambda m:'\\revtag{'+m.group(1).strip()+'}',new)
HIDDEN=[]                                        # against the first submission, tables are marked as a whole: their text, numbers and notes were all revised
label=lambda x: re.search(r'\\label\{(tab:[^}]*)\}',x).group(1)
OLDTAB={label(x):x for x in re.findall(r'\\begin\{table\}.*?\\end\{table\}',old,flags=re.S)} if BASE!=FIRST else {}
def hide(m):
    HIDDEN.append(m.group(0)); return '\\hiddentable{%d}'%(len(HIDDEN)-1)
new0=new
new=re.sub(r'\\begin\{table\}.*?\\end\{table\}',hide,new,flags=re.S); old=re.sub(r'\\begin\{table\}.*?\\end\{table\}\n*','',old,flags=re.S)
(S/'old.tex').write_text(old); (S/'new.tex').write_text(new)
d=subprocess.run(['latexdiff','--type=CFONT','--math-markup=whole','--graphics-markup=none','--disable-citation-markup','--append-safecmd=revtag,tabnote,hiddentable','--append-textcmd=supplementary,dataavailability,acknowledgments,authorcontributions','old.tex','new.tex'],cwd=S,capture_output=True,text=True)
open(S/'diff.log','w').write(d.stderr)
t=d.stdout
(S/'diff_raw.tex').write_text(t)
print(len(t), t.count('\\DIFadd{'), 'latexdiff', round(time.time()-T0))

def grab(t):
    i=t.index('\\abstract{')+len('\\abstract{'); return t[i:t.index('\n',i)-1]
def diff_abstract():
    doc=lambda x:'\\documentclass{article}\n\\begin{document}\n'+x+'\n\\end{document}\n'
    (S/'oa.tex').write_text(doc(grab(old))); (S/'na.tex').write_text(doc(grab(new)))
    r=subprocess.run(['latexdiff','--type=CFONT','--math-markup=whole','oa.tex','na.tex'],cwd=S,capture_output=True,text=True).stdout
    r=r[r.index('\\begin{document}')+len('\\begin{document}'):r.index('\\end{document}')]
    return ' '.join(r.split())
na=grab(new); assert na in t; t=t.replace(na,diff_abstract(),1)
# ---- keep only the new text, coloured
t=re.sub(r'\\DIFdelbegin(?:FL)? .*?\\DIFdelend(?:FL)? ?','',t,flags=re.S)
t=re.sub(r'(?<=[.:?!])\s*\n\}(?=\\DIFaddend|\\end\{|\n)','}',t)      # no space after the last word: it can force an empty line
i=t.index('%DIF PREAMBLE EXTENSION'); j=t.index('\\begin{document}')
defs=r'''
\definecolor{newtext}{RGB}{0,51,153}
\newcommand{\DIFadd}[1]{{\color{newtext}#1}}
\newcommand{\DIFaddFL}[1]{\leavevmode{\color{newtext}#1}}
\newcommand{\DIFdel}[1]{}\newcommand{\DIFdelFL}[1]{}
\newcommand{\DIFaddbegin}{}\newcommand{\DIFaddend}{}\newcommand{\DIFdelbegin}{}\newcommand{\DIFdelend}{}
\newcommand{\DIFaddbeginFL}{}\newcommand{\DIFaddendFL}{}\newcommand{\DIFdelbeginFL}{}\newcommand{\DIFdelendFL}{}\newcommand{\DIFmodbegin}{}\newcommand{\DIFmodend}{}
\newcommand{\revtag}[1]{\leavevmode\makebox[0pt][r]{\fcolorbox{newtext}{white}{\color{newtext}\normalfont\bfseries\scriptsize #1}\hspace{10pt}}\ignorespaces}
'''
t=t[:i]+defs+t[j:]
# CMID: column rules are layout, not text
t=re.sub(r'\\cmidrule(?:\\DIFadd(?:FL)?\{)?\(([lr]+)\)\}?\{(?:\\DIFadd(?:FL)?\{)?([\d-]+) ?\}?\}',lambda m:'\\cmidrule('+m.group(1)+'){'+m.group(2)+'}',t)
t=re.sub(r'\\cmidrule\(([lr]+)\)\{([\d-]+)\}\}(?=\\cmidrule|\s*\n)',r'\\cmidrule(\1){\2}',t)
def words(a,b):
    """b with the words that a does not have marked; a run that would cut through a group is widened to all changed words."""
    A,B=a.split(' '),b.split(' ')
    runs=[(j,k) for op,_,_,j,k in difflib.SequenceMatcher(None,A,B,autojunk=False).get_opcodes() if op in ('insert','replace') and k>j]
    if any(' '.join(B[j:k]).count('{')!=' '.join(B[j:k]).count('}') for j,k in runs): runs=[(runs[0][0],runs[-1][1])]
    for j,k in reversed(runs):
        s=' '.join(B[j:k]); assert s.count('{')==s.count('}'),s
        B[j:k]=['\\DIFaddFL{'+s+'}']
    return ' '.join(B)
def changed(x,o):
    """A table of a later round: only the changed words of its cells and of its note are marked."""
    X,O=x.split('\n'),o.split('\n'); out=list(X)
    for op,i,i2,j,j2 in difflib.SequenceMatcher(None,O,X,autojunk=False).get_opcodes():
        if op=='equal': continue
        assert i2-i==j2-j,(op,O[i:i2],X[j:j2])
        for a,b,k in zip(O[i:i2],X[j:j2],range(j,j2)):
            if b.startswith('\\tabnote{'): out[k]='\\tabnote{'+words(a[9:-1],b[9:-1])+'}'; continue
            end=' \\\\' if b.endswith(' \\\\') else ''; ca,cb=[(z[:-3] if end else z).split(' & ') for z in (a,b)]
            assert len(ca)==len(cb),b
            out[k]=' & '.join(words(p,q) for p,q in zip(ca,cb))+end
    return '\n'.join(out)
def show(m):
    x=HIDDEN[int(m.group(1))]
    if BASE!=FIRST: return x if OLDTAB[label(x)]==x else changed(x,OLDTAB[label(x)])
    x=re.sub(r'\\caption\{(.*?)\\label\{',lambda k:'\\caption{\\DIFaddFL{'+k.group(1)+'}\\label{',x,count=1,flags=re.S)
    return x.replace('\\footnotesize','\\footnotesize\\color{newtext}',1)
n0=t.count('\\hiddentable{'); t=re.sub(r'\\hiddentable\{(\d+)\}',show,t); print('tables put back',n0,len(HIDDEN))
# the list of abbreviations: mark the entries that the submitted list did not have
def abbr(src): k=src.index('\\abbreviations{'); return re.search(r'(?s)\\begin\{tabular\}\{[^\n]*\n(.*?)\\end\{tabular\}',src[k:]).group(1)
cells=lambda b:[[c.strip() for c in row.split('&')] for row in b.split('\\\\') if row.strip()]
had={c for row in cells(abbr(old)) for c in row}; ab=abbr(new); k=t.index('\\abbreviations{')
assert ab in t[k:]
t=t[:k]+t[k:].replace(ab,'\\\\\n'.join(' & '.join(('\\DIFaddFL{'+c+'}' if c else '') if row[i-i%2] not in had else c for i,c in enumerate(row)) for row in cells(ab))+'\n',1)
b=S/'b'; b.mkdir(exist_ok=True)
for n in ('Definitions','figures'):
    if (b/n).exists(): (shutil.rmtree if not (b/n).is_symlink() else pathlib.Path.unlink)(b/n)
    shutil.copytree(P/n,b/n)
shutil.copy(P/'refs.bib',b/'refs.bib')
for f in b.glob('highlight.*'): f.unlink()
(b/'highlight.tex').write_text(t)
r=subprocess.run(['latexmk','-g','-pdf','-interaction=nonstopmode','highlight.tex'],cwd=b,capture_output=True,text=True)
log=(b/'highlight.log').read_text(errors='ignore')
print('errors:',[l for l in log.split('\n') if l.startswith('!')][:10], 'pages', re.findall(r'Output written on .*?\((\d+) page',log))

# ---- a yellow highlight behind every run of new text (and behind the citations and links inside it)
import pymupdf as fitz
doc=fitz.open(b/'highlight.pdf'); NEW=(0<<16)|(51<<8)|153; n=0
for page in doc:
    rects=[]
    for blk in page.get_text('dict')['blocks']:
        for line in blk.get('lines',[]):
            sp=[x for x in line['spans']]
            flag=[x['color']==NEW for x in sp]
            for k,x in enumerate(sp):
                on=flag[k] or (0<k<len(sp)-1 and x['color'] not in (0,) and any(flag[:k]) and any(flag[k+1:]))
                if on and x['text'].strip():
                    r=fitz.Rect(x['bbox'])
                    rects.append(r)
    merged=[]
    for r in rects:
        if merged and abs(merged[-1].y0-r.y0)<2.5 and r.x0-merged[-1].x1<4 and r.x0>=merged[-1].x0: merged[-1]|=r
        else: merged.append(fitz.Rect(r))
    for r in merged:
        h=r.height; r.y0+=0.10*h; r.y1-=0.06*h
        page.draw_rect(r,color=None,fill=(1,0.95,0.45),overlay=False); n+=1
doc.save(S/'highlighted.pdf',garbage=4,deflate=True)
print('highlighted runs',n)
