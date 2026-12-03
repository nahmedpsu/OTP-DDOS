# Manuscript

`main.tex` is the manuscript in the MDPI template (`Definitions/mdpi.cls`, journal option `futureinternet`; the
template files of `MDPI_template_ACS` are in `Definitions/`): one column, 22 pages in submission layout, 10 tables,
4 figures, references in the MDPI style (`Definitions/mdpi.bst`, numbered in order of appearance). Its text is that of
the 14-page two-column version with the author's language corrections; the conversion changed the front and back
matter (five authors; Author Contributions, Funding, Institutional Review Board and Informed Consent statements, Data
Availability, Acknowledgments with the AI-use statement, Conflicts of Interest, Abbreviations), the headings (title
case), the names "Figure" and "Equation", and added two references from *Future Internet*. `supplement.tex` is its
supplementary material (10 pages, two columns on `elsarticle.cls`, the article's reference style; Sections S1-S8,
Tables S1-S9, Figures S1-S2, Algorithms S1-S3): the baseline and its gaps, the pipeline as implemented, the counter's
warm-start bound, the simulator and the 25 attacker profiles, the source-side results, further destination results,
the tables of the assumption studies, and the exploratory block-quarantine runs. The article points to it by those
numbers, written out by hand, so renumbering the supplement means updating the article's pointers, and the supplement
points to the article's sections, tables, figures and equations in the same way. Tables are filled by
`scripts/paper_tables.py` from `results/`; Table 8 of the article (`tables/review_summary.tex`) is generated too, so
none of its numbers is typed. Not reported in the article or its supplement, but still in `results/`: the two
token-bucket policies and the break-even revenue shares. Earlier formats are in the history: the IEEE OJ-COMS version
(commit 2988f8d), the full 24-page Elsevier version (de6a700) and the 14-page Elsevier version with the language
corrections (4712b01); the IEEE and Elsevier template files (`IEEEoj.cls`, `ojcoms.png`, `IEEEtran-doi.bst`,
`elsarticle.cls`, `elsarticle-num-names.bst`) are kept here, and `highlights.txt` holds the highlights written for the
Elsevier submission. `refs.bib` holds the references, each checked against its publisher's record or the publication's
own page; web pages are `www` entries with `url` and `urldate`, the form the MDPI style prints. `make` builds
`main.pdf` and `supplement.pdf`; the MDPI class needs `soul`, `bbm`, `verse` and, for its EPS logo, `epstopdf` with
Ghostscript (`Definitions/logo-mdpi-eps-converted-to.pdf` is kept so that a build without them still finds the logo).
`make word` builds `main.docx` (`make_docx.py`, from the last LaTeX run). Earlier response letters are kept as
`rebuttal*.js` / `.docx`.

Figures in the article: Figure 1 `fig8_defense_path.png`, Figure 2 `fig10_steps.png`, Figure 3 `fig7a_service`,
Figure 4 `fig7c_security60`. In the supplement: Figure S1 `fig12_architecture.png`, Figure S2 `fig7b_security20`,
Algorithms S1-S3 `alg1_v1_body.tex`, `alg2_v2_body.tex`, `alg3_sim_body.tex`. The threat-model and method-overview
drawings (`fig9_threat_model.png`, `fig11_method.png`) are no longer used. The table below keeps the numbering of
revision 8.

## Figures

`figures.py` draws every figure of the manuscript from the recorded results, nothing else. File names keep the
numbering of revision 4; the first column gives the figure's number in the current manuscript. Figures 1 to 5 are
the author's own drawings (PNG, a word or two per element); the paragraph before each figure explains what it
shows, so the figures carry no detail of their own.

| Figure in revision 8 | Input | Output |
|---|---|---|
| 1. The path of an OTP request, and where the money goes (Section 2) | none (the author's drawing) | `paper/figures/fig8_defense_path.png` |
| 2. The two attackers on the path of a request (Section 3.2) | none (the author's drawing) | `paper/figures/fig9_threat_model.png` |
| 3. How the implementation fits together (Section 3.3) | none (the author's drawing, after `src/otp_guard`) | `paper/figures/fig12_architecture.png` |
| 4. The twelve steps and the feedback loop (Section 3.3; the figure's stages are numbered 1 to 12 in reading order, the text's Steps 0 to 11) | none (the author's drawing) | `paper/figures/fig10_steps.png` |
| Algorithm 1. The v1 baseline (Section 3.1; compact Require/Ensure pseudocode, the gap each line opens given in the text) | none | `paper/figures/alg1_v1_body.tex`, included by `main.tex`; `alg1_v1.tex` renders it for the Word version |
| Algorithm 2. The v2 pipeline and its feedback loop (Section 3.3; one procedure per direction, set in one column, the symbols and constants explained in Sections 3.3 and 3.4) | none | `paper/figures/alg2_v2_body.tex`, included by `main.tex`; `alg2_v2.tex` renders it for the Word version |
| 5. How we evaluated the design (Section 4) | none (the author's drawing) | `paper/figures/fig11_method.png` |
| Algorithm 3. One simulation run (Section 4.2; the streams, the drawn request, the events and the run record explained in the text) | none | `paper/figures/alg3_sim_body.tex`, included by `main.tex`; `alg3_sim.tex` renders it for the Word version |
| artifact only. Leakage by attacker, v1 against v2, caps lifted and caps on, with legitimate completion | `results/evaluation.json` → `multi_seed` | `paper/figures/fig1_leakage.{png,svg,pdf}` |
| artifact only. Ablation: leaked SMS relative to the full design, one layer removed at a time (paired, same seeds) | `multi_seed`, `ablation` | `paper/figures/fig2_ablation.{png,svg,pdf}` |
| artifact only. Dilution: leaked share and legitimate harm against the attack-to-legitimate ratio | `dilution` | `paper/figures/fig3_dilution.{png,svg,pdf}` |
| artifact only. Leakage against legitimate refusal and challenge, every sweep point, with completion | `cap_sweep`, `weight_sweep` | `paper/figures/fig4_tradeoff.{png,svg,pdf}` |
| artifact only. Pumper spread: measured leakage, model, and residuals | `spread` | `paper/figures/fig5_spread.{png,svg,pdf}` |
| artifact only. Matched comparison at 200 blocks, evaluation seeds: benign completion against leakage summed over four attack-profile means, and each selected setting's leakage minus the default's, paired per seed (Table 5 carries the comparison in the manuscript; `results/figure1_key.md` lists every setting) | `matched` | `paper/figures/fig6_matched_a`, `fig6_matched_b` `.{png,svg,pdf}` |
| 6, 7, 8. The destination counter's operating boundary, three plain column-width line charts with the legend inside the axes: loss among hot-block users against the legitimate rate on those blocks, attack-free and under a pumper (6); leakage in 20 minutes against the pumper's spread, at full rate and paced to the quota (7); leakage in 60 minutes at full rate against the counter's bounds (Equations 3 and 4) and the tests' first-verdict estimate (Equation 2), evaluated per run from offered requests, offered rate and the configured timeouts, nothing fitted (8). The conditions the series share (five seeds, 95 % intervals, 70 % of users on WhatsApp, the quota, the logarithmic axes) are stated in the text that cites each figure | `results/counter_study.json` → `E4`; `results/counter_study_runs.jsonl.gz`; `results/condition_check.json` | `paper/figures/fig7a_service`, `fig7b_security20`, `fig7c_security60` `.{png,svg,pdf}` |
| artifact only. The same three panels as one figure | as above | `paper/figures/fig7_counter_boundary.{png,svg,pdf}` |

`scripts/paper_tables.py` writes the table rows in `tables/`: `headline.tex` (Table 3), `matched.tex` (Table 4),
`claims.tex` (Table 5) and `attacked_a.tex` (Table 6) are included by `main.tex`; `pumping.tex`, `attacked_b.tex` and
`designs.tex` (revision 8's Tables 4, 8 and 9, dropped from the manuscript) are kept as supplementary rows, and
`results/design_table.md` is supplementary Table S1.

The ablation figure's numbers are also written to `paper/figures/fig2_ablation_matrix.csv`, and its large effects (interval excluding zero, at least 10 SMS) to `paper/figures/fig2_key_effects.md`. The figures carry no embedded titles; captions belong in the manuscript, which includes the vector PDFs.

Regenerate with `python3 paper/figures.py` (after `make evaluation`); `--results` and `--out`
override the directories. Every number printed in the manuscript's tables comes from
`results/evaluation.json`, `results/counter_study.json`, `results/round5_analyses.json`, `results/performance.json`
and `results/performance_holdout.json`; `scripts/headline_numbers.py`
writes `results/headline_numbers.md`, which maps each headline figure of the README to its
study, configuration, seed count, metric and JSON path.
