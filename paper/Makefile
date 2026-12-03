# Build the manuscript. Needs a TeX Live with latexmk. The article is in the MDPI template (Definitions/); the
# supplement is on elsarticle.cls, vendored here (the IEEE OJ-COMS template files of an earlier version are kept too).
all: main.pdf supplement.pdf
main.pdf: main.tex refs.bib figures/*.pdf Definitions/mdpi.cls Definitions/mdpi.bst
	latexmk -pdf -interaction=nonstopmode main.tex
supplement.pdf: supplement.tex refs.bib figures/*.pdf Definitions/mdpi.bst
	latexmk -pdf -interaction=nonstopmode supplement.tex
DRAWN = figures/alg1_v1.pdf figures/alg2_v2.pdf figures/alg3_sim.pdf
figures: ../results/evaluation.json $(DRAWN)
	python3 figures.py
figures/alg1_v1.pdf: figures/alg1_v1_body.tex
figures/alg2_v2.pdf: figures/alg2_v2_body.tex
figures/alg3_sim.pdf: figures/alg3_sim_body.tex
$(DRAWN): %.pdf: %.tex
	cd figures && pdflatex -interaction=nonstopmode $(notdir $<) && rm -f $(notdir $*).aux $(notdir $*).log \
	  && pdftoppm -r 300 -png -singlefile $(notdir $*).pdf $(notdir $*)
rebuttal: rebuttal_round8.docx
rebuttal_round8.docx: rebuttal_round8.js
	node rebuttal_round8.js
word: main.pdf
	python3 make_docx.py && rm -f build_word.tex
clean:
	latexmk -C; rm -f *.bbl *.spl
.PHONY: all figures rebuttal word clean
