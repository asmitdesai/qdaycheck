# Build the IMC submission PDF.  Needs TeX Live with acmart (texlive-publishers) and latexmk.
# Refresh numbers and figures first:  python measure/figures.py analysis/features.csv -o paper/generated
main.pdf: main.tex refs.bib $(wildcard sections/*.tex) $(wildcard generated/*)
	latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex

clean:
	latexmk -C
