#!/usr/bin/env python3
"""Word version of the manuscript (MDPI layout of main.tex: title, authors and affiliations, numbered
references in order of appearance, "Table n." above tables and "Figure n." below figures, sections numbered
1., 1.1., 1.1.1., and the MDPI back matter), built from the same sources as the PDF (main.tex, the generated
tables, the figures, and the label, citation and bibliography data of the last LaTeX run).

    latexmk -pdf main.tex          # writes main.aux and main.bbl, which this script reads
    python3 make_docx.py           # writes main.docx

Section, table, figure, equation and reference numbers are taken from main.aux, so they are the
PDF's. Equations become native Word equations (pandoc's LaTeX reader). Requires pandoc and
python-docx."""
import pathlib
import re
import subprocess
import sys
import tempfile

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = pathlib.Path(__file__).resolve().parent
TEX, AUX, BBL, OUT = HERE / "main.tex", HERE / "main.aux", HERE / "main.bbl", HERE / "main.docx"
FONT = "Palatino Linotype"


def braced(s, i):
    """Return (content, end) of the brace group starting at s[i] == '{'."""
    assert s[i] == "{", s[i:i + 30]
    depth, j = 0, i
    while True:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return s[i + 1:j], j + 1
        j += 1


def labels_and_cites():
    aux = AUX.read_text()
    labels = {}
    for m in re.finditer(r"\\newlabel\{([^}]*)\}\{\{([^}]*)\}", aux):
        labels[m.group(1)] = m.group(2)
    # natbib entries written with Definitions/mdpi.bst: \bibcite{key}{{n}{year}{{short author}}{{full author list}}}
    cites = {}
    for m in re.finditer(r"\\bibcite\{([^}]*)\}", aux):
        body, _ = braced(aux, m.end())
        groups, i = [], 0
        while i < len(body) and body[i] == "{":
            g, i = braced(body, i)
            groups.append(g)
        num, year, short = groups[0], groups[1], groups[2].strip("{}")
        cites[m.group(1)] = (int(num), short.replace("~", " ").replace("{\\\"u}", "\u00fc"), year.replace("{}", ""))
    return labels, cites


def cite_text(keys, cites, textual=False):
    """Numbered citations as the MDPI style prints them: [4,9] in the text, or Huh et al. [4] when the
    authors are part of the sentence."""
    items = sorted((cites[k.strip()] for k in keys.split(",")), key=lambda x: x[0])
    if textual:
        return " and ".join(f"{a} [{n}]" for n, a, _ in items)
    return "[" + ",".join(str(n) for n, _, _ in items) + "]"


def table_rows(path):
    rows = (HERE / path).read_text()
    # Table 8 stacks each interval under its mean (a nested tabular); in Word it follows the mean
    rows = re.sub(r"\\begin\{tabular\}\[t\]\{@\{\}r@\{\}\}(.*?)\\\\\{\\scriptsize (\[.*?\])\}\\end\{tabular\}", r"\1 \2", rows)
    return rows.replace("\\\\[1pt]", "\\\\")


def simplify_colspec(spec):
    spec = re.sub(r">\{[^{}]*(\{[^{}]*\}[^{}]*)*\}", "", spec)       # >{\raggedright\arraybackslash}
    spec = re.sub(r"@\{[^{}]*\}", "", spec)
    spec = re.sub(r"p\{[^{}]*\}", "l", spec)
    return spec


def body_latex():
    full = TEX.read_text()
    labels, cites = labels_and_cites()
    pre = full[:full.index("\\begin{document}")]
    s = full[full.index("\\begin{document}") + len("\\begin{document}"):full.index("\\end{document}")]

    # MDPI front matter (set in the preamble) -> title, authors, affiliations, correspondence, abstract, keywords
    def macro(name, text=pre):
        i = text.index("\\" + name + "{")
        return braced(text, i + len(name) + 1)[0].strip()
    title, authors = macro("Title"), re.sub(r"\s+\\textsuperscript", r"\\textsuperscript", macro("Author"))
    affils = [re.sub(r"\\quad\s*", " ", a.strip()) for a in macro("address").lstrip("%").split("\\\\") if a.strip()]
    front = (f"TITLEMARK {title}\n\nAUTHORMARK {authors}\n\n" + "".join(f"AFFILMARK {a}\n\n" for a in affils)
             + f"CORRMARK * {macro('corres')}\n\n"
             f"ABSTRACTMARK \\textbf{{Abstract:}} {macro('abstract')}\n\nKEYWORDSMARK \\textbf{{Keywords:}} {macro('keyword')}\n\n")
    s = front + s

    # MDPI back matter: each statement is a paragraph that opens with its bold name
    for name, head in (("supplementary", "Supplementary Materials"), ("authorcontributions", "Author Contributions"),
                       ("funding", "Funding"), ("institutionalreview", "Institutional Review Board Statement"),
                       ("informedconsent", "Informed Consent Statement"), ("dataavailability", "Data Availability Statement"),
                       ("acknowledgments", "Acknowledgments"), ("conflictsofinterest", "Conflicts of Interest")):
        i = s.index("\\" + name + "{")
        text, end = braced(s, i + len(name) + 1)
        s = s[:i] + f"\\textbf{{{head}:}} {text.strip()}\n" + s[end:]
    s = s.replace("\\linksupplementary{s1}", "\\url{https://www.mdpi.com/article/10.3390/fi1010000/s1}")
    i = s.index("\\abbreviations{")
    head, j = braced(s, i + len("\\abbreviations"))
    text, end = braced(s, j)
    text = text.lstrip("%").replace("\\\\\n\n\\noindent", "\n\n").replace("@{}ll", "ll")
    s = s[:i] + f"\\section*{{{head}}}\n\n{text.strip()}\n" + s[end:]
    s = re.sub(r"\\begin\{adjustwidth\}\{[^}]*\}\{[^}]*\}", "", s).replace("\\end{adjustwidth}", "")
    s = s.replace("\\reftitle{References}", "").replace("\\PublishersNote{}", "")
    # section numbers as the class prints them: 1. Section, 1.1. Subsection, 1.1.1. Sub-subsection
    counters = [0, 0, 0]
    def number_heading(m):
        level, name = m.group(1), m.group(2)
        if level == "section":
            counters[0] += 1; counters[1] = counters[2] = 0
            return f"\\section*{{{counters[0]}. {name}}}"
        if level == "subsection":
            counters[1] += 1; counters[2] = 0
            return f"\\subsection*{{{counters[0]}.{counters[1]}. {name}}}"
        counters[2] += 1
        return f"\\subsubsection*{{{counters[0]}.{counters[1]}.{counters[2]}. {name}}}"
    s = re.sub(r"\\(section|subsection|subsubsection)\{([^}]*)\}", number_heading, s)

    # the note under a table becomes a paragraph after it
    def move_note(m):
        inner = m.group(0)
        i = inner.find("\\tabnote{")
        if i < 0:
            return inner
        text, end = braced(inner, i + len("\\tabnote"))
        return inner[:i] + inner[end:] + f"\n\nTABNOTEMARK {text}\n\n"
    s = re.sub(r"\\begin\{table\}.*?\\end\{table\}", move_note, s, flags=re.S)

    # generated tables, figures, layout-only commands
    s = re.sub(r"\\tablerows\{([^}]*)\}", lambda m: table_rows(m.group(1)), s)
    # tabular* filled to the column or text width -> a plain tabular (Word tables are fitted below)
    s = re.sub(r"\\begin\{tabular\*\}\{\\(?:textwidth|columnwidth|fulllength)\}\{@\{\\extracolsep\{\\fill\}\}", lambda m: "\\begin{tabular}{", s)
    s = s.replace("\\end{tabular*}", "\\end{tabular}")
    s = re.sub(r"\\begin\{tabular\}\{(.*?)\}\n", lambda m: "\\begin{tabular}{" + simplify_colspec(m.group(1)) + "}\n", s)
    s = re.sub(r"\\includegraphics\[[^\]]*\]\{([^}]*)\}", lambda m: "\\includegraphics[width=16cm]{figures/" + m.group(1).removesuffix(".png") + ".png}", s)
    for cmd in ("\\linenumbers", "\\FloatBarrier", "\\centering", "\\footnotesize", "\\scriptsize", "\\small",
                "\\raggedright", "\\allowbreak", "\\bottomrule", "\\toprule", "\\midrule"):
        s = s.replace(cmd + " ", " ").replace(cmd, "\\hline" if cmd in ("\\toprule", "\\midrule", "\\bottomrule") else "")
    s = re.sub(r"\\setlength\{[^}]*\}\{[^}]*\}", "", s)
    s = re.sub(r"\\multicolumn\{(\d+)\}\{@\{\}([lcr])\}", r"\\multicolumn{\1}{\2}", s)
    s = re.sub(r"\\cmidrule(\([a-z]*\))?\{[^}]*\}", "", s)
    s = re.sub(r"\\begin\{(table|figure)\*?\}\[[^\]]*\]", r"\\begin{\1}", s)
    s = re.sub(r"\\end\{(table|figure)\*\}", r"\\end{\1}", s)
    s = re.sub(r"%[^\n]*", lambda m: "" if not m.string[m.start() - 1:m.start()] == "\\" else m.group(0), s)

    # captions get their numbers; labels are dropped
    def number_caption(m):
        env, inner = m.group(1), m.group(2)
        lab = re.search(r"\\label\{([^}]*)\}", inner)
        num = labels.get(lab.group(1), "?") if lab else "?"
        i = inner.index("\\caption{")
        cap, end = braced(inner, i + 8)
        # MDPI captions: "Table 1." run in above the table; "Figure 1." run in below the figure
        head = f"\\textbf{{Table {num}.}} " if env == "table" else f"\\textbf{{Figure {num}.}} "
        inner = inner[:i] + "\\caption{" + head + cap + "}" + inner[end:]
        return f"\\begin{{{env}}}{inner}\\end{{{env}}}"
    s = re.sub(r"\\begin\{(table|figure)\}(.*?)\\end\{\1\}", number_caption, s, flags=re.S)

    # algorithms: the standalone rendering (figures/alg1_v1.png) with the PDF's number and caption
    def algorithm_block(m):
        inner = m.group(1)
        lab = re.search(r"\\label\{([^}]*)\}", inner)
        num = labels.get(lab.group(1), "?") if lab else "?"
        i = inner.index("\\caption{")
        cap, _ = braced(inner, i + 8)
        src = re.search(r"\\input\{figures/([^}]*)_body\}", inner).group(1)
        width = 16 if "*" in m.group(0)[:20] else 12
        return (f"\\begin{{figure}}\n\\includegraphics[width={width}cm]{{figures/{src}.png}}\n"
                f"\\caption{{\\textbf{{Algorithm {num}.}} {cap}}}\n\\end{{figure}}")
    s = re.sub(r"\\begin\{algorithm\*?\}(.*?)\\end\{algorithm\*?\}", algorithm_block, s, flags=re.S)

    # equations: native Word equations with the PDF's number
    def equation(m):
        inner = m.group(1)
        lab = re.search(r"\\label\{([^}]*)\}", inner)
        num = labels.get(lab.group(1), "?") if lab else ""
        inner = re.sub(r"\\label\{[^}]*\}", "", inner).strip().rstrip(",").rstrip(".")
        inner = re.sub(r"\\(begin|end)\{split\}", "", inner)              # one-line equations in Word
        inner = re.sub(r"\\\\\s*", " ", inner).replace("&", "")
        inner = inner.strip().rstrip(",").rstrip(".")
        for a, b in (("\\Bigl(", "\\left("), ("\\Bigr)", "\\right)"), ("\\bigl(", "\\left("), ("\\bigr)", "\\right)"),
                     ("\\textstyle", ""), ("b\\ \\mathrm{open}", "b \\text{ open}"), ("\\;", " "), ("\\,", " ")):
            inner = inner.replace(a, b)
        tail = m.group(2) or ""
        return f"\n\n\\[ {inner}{tail} \\qquad ({num}) \\]\n\n"
    s = re.sub(r"\\begin\{equation\}(.*?)([,.]?)\s*\\end\{equation\}", lambda m: equation(m), s, flags=re.S)

    # setting names such as $T300$, $c0$ as italic text, so they take the size of the text around them
    s = re.sub(r"\$([Tc])(\d+(?:\.\d+)?|\\infty)\$", lambda m: f"\\textit{{{m.group(1)}}}{m.group(2)}", s)

    # a lone minus sign as a text minus (a one-character equation widens table cells)
    s = s.replace("$-$", "\u2212")

    # superscript + and * as text, which every Word equation renderer accepts (LibreOffice drops "^+")
    s = re.sub(r"\^\{?\+\}?", r"^{\\text{+}}", s)
    s = re.sub(r"\^\{?\*\}?", r"^{\\text{*}}", s)

    # cross-references and citations
    s = re.sub(r"\\eqref\{([^}]*)\}", lambda m: f"({labels.get(m.group(1), '?')})", s)
    s = re.sub(r"\\ref\{([^}]*)\}", lambda m: labels.get(m.group(1), "?"), s)
    s = re.sub(r"\\citet\{([^}]*)\}", lambda m: cite_text(m.group(1), cites, textual=True), s)
    s = re.sub(r"~?\\citep?\{([^}]*)\}", lambda m: " " + cite_text(m.group(1), cites), s)
    s = re.sub(r"\\label\{[^}]*\}", "", s)

    # run-in paragraph headings, as in the PDF
    s = re.sub(r"\\paragraph\{([^}]*)\}\s*", lambda m: f"\\textit{{{m.group(1)}.}} ", s)

    # references from the bibliography of the LaTeX run
    bbl = BBL.read_text()
    bbl = re.sub(r"%[^\n]*\n", "", bbl)
    items = re.split(r"\\bibitem(?:\[(?:[^\[\]]|\[[^\]]*\])*\])?\{([^}]*)\}", bbl)
    refs = []
    for k in range(1, len(items), 2):
        key, text = items[k], items[k + 1]
        text = text.split("\\end{thebibliography}")[0].replace("\\newblock", " ")
        text = re.sub(r"\\bibinfo\{[^}]*\}", "", text)
        text = re.sub(r"\\href\s*\{([^}]*)\}\s*\{\\path\{([^}]*)\}\}", r"\\url{\1}", text)
        text = re.sub(r"\\DOIprefix\\doi\{([^}]*)\}", r"https://doi.org/\1", text)
        text = re.sub(r"\\doi\{([^}]*)\}", r"https://doi.org/\1", text)
        text = re.sub(r"\\BIBdoi\{([^}]*)\}", r"\1", text)
        text = re.sub(r"\\hskip [^\\]*\\relax", " ", text)
        text = text.replace("\\emph{", "\\textit{")
        text = re.sub(r"\{\\em ([^{}]*)\}", r"\\textit{\1}", text)       # mdpi.bst: {\em Journal} {\bf year}, {\em volume}
        text = re.sub(r"\{\\bf ([^{}]*)\}", r"\\textbf{\1}", text)
        text = re.sub(r"\{(\\url\{[^{}]*\})\}", r"\1", text)
        text = text.replace("\\URLprefix", "URL: ").replace("\\ArXivprefix", "arXiv:")
        text = re.sub(r"\s+", " ", text).strip()
        refs.append(f"REFMARK {len(refs) + 1}. {text}")
    s = re.sub(r"\\bibliography\{[^}]*\}",
               lambda m: "\\section*{References}\n\n" + "\n\n".join(refs) + "\n", s)
    s = re.sub(r"\\vspace\{[^}]*\}", "", s)
    s = re.sub(r"\\begin\{IEEEbiography(?:nophoto)?\}(?:\[[^\]]*\])?\{([^}]*)\}(.*?)\\end\{IEEEbiography(?:nophoto)?\}",
               lambda m: "\n\n\\textbf{" + m.group(1).strip() + "} " + m.group(2).strip() + "\n", s, flags=re.S)
    return "\\documentclass{article}\n\\begin{document}\n" + s + "\n\\end{document}\n"


def set_cell_border(cell, **kw):
    tcPr = cell._tc.get_or_add_tcPr()
    borders = tcPr.find(qn("w:tcBorders"))
    if borders is None:
        borders = OxmlElement("w:tcBorders")
        tcPr.append(borders)
    for edge, val in kw.items():
        el = borders.find(qn(f"w:{edge}"))
        if el is None:
            el = OxmlElement(f"w:{edge}")
            borders.append(el)
        el.set(qn("w:val"), val["val"])
        el.set(qn("w:sz"), str(val.get("sz", 4)))
        el.set(qn("w:color"), val.get("color", "000000"))


def ems(w):
    """Approximate width of a word in Palatino bold, in em."""
    return 1.06 * sum(0.75 if c.isupper() else 0.88 if c in "mw" else 0.33 if c in "iljtfr.,:;'()[]-|" else 0.56 for c in w)


def fit_table(tbl, total_dxa=9638):
    """Column widths in proportion to their longest cell (merged cells excluded), on a fixed layout."""
    t = tbl._tbl
    rows = t.findall(qn("w:tr"))
    ncols = len(t.find(qn("w:tblGrid")).findall(qn("w:gridCol")))
    longest, word = [3] * ncols, [1.6] * ncols
    for tr in rows:
        col = 0
        for tc in tr.findall(qn("w:tc")):
            pr = tc.find(qn("w:tcPr"))
            span = pr.find(qn("w:gridSpan")) if pr is not None else None
            n = int(span.get(qn("w:val"))) if span is not None else 1
            text = "".join(x.text or "" for x in tc.iter(qn("w:t")))
            if n == 1 and col < ncols:
                longest[col] = max(longest[col], min(len(text) + (2 if "[" in text else 0), 40))
                word[col] = max([word[col]] + [min(ems(w), 9) for w in text.split()])
            col += n
    # every column first gets room for its longest word, then the rest is shared in proportion to the longest cells
    need = [170 * w + 130 for w in word]                              # 170 twentieths of a point: one em at 8.5 pt
    if sum(need) >= total_dxa:
        widths = [int(total_dxa * x / sum(need)) for x in need]
    else:
        extra = [max(l - w / 0.55, 0) for l, w in zip(longest, word)]
        rest = total_dxa - sum(need)
        widths = [int(x + rest * e / sum(extra)) if sum(extra) else int(x + rest / ncols) for x, e in zip(need, extra)]
    grid = t.find(qn("w:tblGrid"))
    for gc, w in zip(grid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(w))
    tblPr = t.find(qn("w:tblPr"))
    for tag in ("w:tblW", "w:tblLayout"):
        el = tblPr.find(qn(tag))
        if el is not None:
            tblPr.remove(el)
    tw = OxmlElement("w:tblW"); tw.set(qn("w:w"), str(sum(widths))); tw.set(qn("w:type"), "dxa"); tblPr.append(tw)
    lay = OxmlElement("w:tblLayout"); lay.set(qn("w:type"), "fixed"); tblPr.append(lay)
    mar = tblPr.find(qn("w:tblCellMar"))
    if mar is not None:
        tblPr.remove(mar)
    mar = OxmlElement("w:tblCellMar")
    for side in ("left", "right"):
        el = OxmlElement(f"w:{side}"); el.set(qn("w:w"), "57"); el.set(qn("w:type"), "dxa"); mar.append(el)
    tblPr.append(mar)
    order = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize", "tblStyleColBandSize", "tblW", "jc",
             "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook", "tblCaption", "tblDescription"]
    kids = list(tblPr)
    for k in kids:
        tblPr.remove(k)
    for k in sorted(kids, key=lambda e: order.index(e.tag.split("}")[1]) if e.tag.split("}")[1] in order else 99):
        tblPr.append(k)
    for tr in rows:
        col = 0
        for tc in tr.findall(qn("w:tc")):
            pr = tc.find(qn("w:tcPr"))
            if pr is None:
                pr = OxmlElement("w:tcPr"); tc.insert(0, pr)
            span = pr.find(qn("w:gridSpan"))
            n = int(span.get(qn("w:val"))) if span is not None else 1
            w = sum(widths[col:col + n])
            el = pr.find(qn("w:tcW"))
            if el is None:
                el = OxmlElement("w:tcW"); pr.insert(0, el)
            el.set(qn("w:w"), str(w)); el.set(qn("w:type"), "dxa")
            col += n


def style_document(path):
    doc = Document(path)
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(sec, side, Cm(2.0))
    pgmar = sec._sectPr.find(qn("w:pgMar"))
    for a, v in (("w:header", "708"), ("w:footer", "708"), ("w:gutter", "0")):
        if pgmar.get(qn(a)) is None:
            pgmar.set(qn(a), v)
    # type size and spacing of the MDPI Word template (Palatino Linotype, 10 pt, single spacing), so that the length is close to the PDF's
    sizes = {"Normal": 10, "BodyText": 10, "FirstParagraph": 10, "Compact": 10, "Heading1": 12, "Heading2": 10,
             "Heading3": 10, "Heading4": 10, "TableCaption": 9, "ImageCaption": 9, "CaptionedFigure": 10,
             "Title": 16, "Abstract": 10}
    for st in doc.styles.element.findall(qn("w:style")):
        sid = st.get(qn("w:styleId"))
        if st.get(qn("w:type")) not in ("paragraph", "character"):
            continue
        rpr = st.find(qn("w:rPr"))
        if rpr is None:
            rpr = OxmlElement("w:rPr")
            after = [c for c in st if c.tag.split("}")[1] in ("tblPr", "trPr", "tcPr", "tblStylePr")]
            if after:
                after[0].addprevious(rpr)
            else:
                st.append(rpr)
        rf = rpr.find(qn("w:rFonts"))
        if rf is None:
            rf = OxmlElement("w:rFonts"); rpr.insert(0, rf)
        for a in list(rf.attrib):
            if a.endswith("Theme") or a.endswith("theme"):
                del rf.attrib[a]
        if sid not in ("SourceCode", "VerbatimChar"):
            for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
                rf.set(qn(a), FONT)
        col = rpr.find(qn("w:color"))
        if col is not None:
            rpr.remove(col)
        if sid in sizes:
            for tag in ("w:sz", "w:szCs"):
                el = rpr.find(qn(tag))
                if el is None:
                    el = OxmlElement(tag); rpr.append(el)
                el.set(qn("w:val"), str(2 * sizes[sid]))
        if sid and sid.startswith("Heading"):
            if rpr.find(qn("w:b")) is None:
                rpr.append(OxmlElement("w:b"))
            if sid == "Heading2" and rpr.find(qn("w:i")) is None:
                rpr.append(OxmlElement("w:i"))
            ppr = st.find(qn("w:pPr"))
            sp = ppr.find(qn("w:spacing")) if ppr is not None else None
            if sp is not None:
                sp.set(qn("w:before"), "200"); sp.set(qn("w:after"), "80")
    for name in ("Body Text", "First Paragraph", "Normal"):
        for st in doc.styles:
            if st.name == name:
                st.paragraph_format.line_spacing = 1.05
                st.paragraph_format.space_after = Pt(5)
    for name in ("Table Caption", "Image Caption"):
        for st in doc.styles:
            if st.name == name:
                st.font.italic = False
                st.paragraph_format.space_after = Pt(4)
                st.paragraph_format.line_spacing = 1.0

    marks = {"TITLEMARK ": ("title", 16), "AUTHORMARK ": ("author", 11), "AFFILMARK ": ("affil", 9),
             "CORRMARK ": ("corr", 9), "NOTEMARK ": ("note", 9), "ABSTRACTMARK ": ("abstract", 10),
             "KEYWORDSMARK ": ("keywords", 10), "REFMARK ": ("ref", 9), "TABNOTEMARK ": ("tabnote", 8.5)}
    for p in doc.paragraphs:
        for mark, (kind, size) in marks.items():
            if p.text.startswith(mark):
                for r in p.runs:                                       # remove the marker text
                    if mark.strip() in r.text:
                        r.text = r.text.replace(mark, "").replace(mark.strip(), "")
                        break
                for r in p.runs:                                       # and any space it left behind
                    if r.text:
                        r.text = r.text.lstrip()
                        break
                for r in p._p.iter(qn("w:r")):                           # runs inside hyperlinks too
                    rpr = r.find(qn("w:rPr"))
                    if rpr is None:
                        rpr = OxmlElement("w:rPr"); r.insert(0, rpr)
                    for tag in ("w:sz", "w:szCs"):
                        el = rpr.find(qn(tag))
                        if el is None:
                            el = OxmlElement(tag); rpr.append(el)
                        el.set(qn("w:val"), str(int(2 * size)))
                for r in p.runs:
                    if kind == "title":
                        r.bold = True
                pf = p.paragraph_format
                if kind in ("title", "author", "affil", "corr", "note"):
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    pf.space_after = Pt(6)
                if kind == "ref":
                    pf.left_indent, pf.first_line_indent = Cm(0.8), Cm(-0.8)
                    pf.line_spacing, pf.space_after = 1.0, Pt(3)
                if kind == "tabnote":
                    pf.line_spacing, pf.space_before, pf.space_after = 1.0, Pt(3), Pt(10)
                if kind == "abstract":
                    pf.line_spacing = 1.05
                break
    for p in doc.paragraphs:                       # "Table n" on its own line above its caption text
        for r in p.runs:
            if "TBLBRK" in r.text:
                before, after = r.text.split("TBLBRK", 1)
                r.text = before.rstrip()
                br = OxmlElement("w:br")
                r._r.append(br)
                t = OxmlElement("w:t"); t.text = after.lstrip(); t.set(qn("xml:space"), "preserve")
                r._r.append(t)
                break
    for tbl in doc.tables:
        fit_table(tbl)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        n = len(tbl.rows)
        trs = tbl._tbl.findall(qn("w:tr"))
        first_cells = ["".join(x.text or "" for x in tr.find(qn("w:tc")).iter(qn("w:t"))).strip() for tr in trs]
        texts = ["".join(x.text or "" for x in tr.iter(qn("w:t"))) for tr in trs]
        marked = [i for i, tr in enumerate(trs) if tr.find(qn("w:trPr")) is not None and tr.find(qn("w:trPr")).find(qn("w:tblHeader")) is not None]
        if marked:
            head_end = max(marked)
        else:                                  # multi-row headers: up to the row naming the first column
            head_end, seen = 0, False
            for i, fc in enumerate(first_cells):
                if not seen and fc:
                    seen, head_end = True, i
                elif seen and not fc and not re.search(r"\d", texts[i]):
                    head_end = i
                elif seen:
                    break
        for i, row in enumerate(tbl.rows):
            for cell in row.cells:
                for p in cell.paragraphs:
                    p.paragraph_format.line_spacing = 1.0
                    p.paragraph_format.space_after = Pt(0)
                    for r in p.runs:
                        r.font.size = Pt(8.5)
                edges = {}
                if i == 0:
                    edges["top"] = {"val": "single", "sz": 8}
                if i == head_end and i != n - 1:
                    edges["bottom"] = {"val": "single", "sz": 4}
                if i == n - 1:
                    edges["bottom"] = {"val": "single", "sz": 8}
                if edges:
                    set_cell_border(cell, **edges)
    root = doc.settings.element                                     # pandoc writes some settings out of the schema's order
    order = ["zoom", "embedSystemFonts", "proofState", "stylePaneFormatFilter", "doNotTrackMoves", "defaultTabStop", "drawingGridHorizontalSpacing",
             "drawingGridVerticalSpacing", "displayHorizontalDrawingGridEvery", "displayVerticalDrawingGridEvery", "characterSpacingControl",
             "savePreviewPicture", "footnotePr", "endnotePr", "compat", "rsids", "mathPr", "themeFontLang", "clrSchemeMapping", "decimalSymbol", "listSeparator"]
    kids = list(root)
    if all(e.tag.split("}")[1] in order for e in kids):
        for e in kids:
            root.remove(e)
        for e in sorted(kids, key=lambda e: order.index(e.tag.split("}")[1])):
            root.append(e)
    doc.save(path)


def main():
    if not AUX.exists() or not BBL.exists():
        sys.exit("run latexmk -pdf main.tex first (main.aux and main.bbl are needed)")
    tex = body_latex()
    with tempfile.TemporaryDirectory() as d:
        src = pathlib.Path(d) / "word.tex"
        src.write_text(tex)
        (HERE / "build_word.tex").write_text(tex)                    # kept for inspection; not committed
        subprocess.run(["pandoc", str(src), "-f", "latex", "-t", "docx",
                        "--resource-path", str(HERE), "-o", str(OUT)], check=True)
    style_document(OUT)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
