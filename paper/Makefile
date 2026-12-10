# Build the USENIX Security submission (usenix.pdf) and the IMC/ACM version (main.pdf).  Needs TeX Live with acmart (texlive-publishers) and latexmk.
# Refresh numbers and figures first:  python measure/figures.py analysis/features.csv -o paper/generated
all: main.pdf usenix.pdf asiaccs.pdf

usenix.pdf: usenix.tex usenix-2020-09.sty refs.bib $(wildcard sections/*.tex) $(wildcard generated/*)
	latexmk -pdf -interaction=nonstopmode -halt-on-error usenix.tex

main.pdf: main.tex refs.bib $(wildcard sections/*.tex) $(wildcard generated/*)
	latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex

clean:
	latexmk -C

asiaccs.pdf: asiaccs.tex refs.bib $(wildcard sections/*.tex) $(wildcard generated/*)
	latexmk -pdf -interaction=nonstopmode -halt-on-error asiaccs.tex
