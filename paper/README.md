# Paper: IMC 2027 (Cycle 2) submission draft

- Venue: ACM IMC 2027, Cycle 2. Register title and abstract by **31 Mar 2027**, submit by **7 Apr 2027** at https://imc2027-cycle2.hotcrp.com. Full paper: 13 pages plus references and appendix. Double-blind.
- Build: `make` (needs TeX Live with `acmart`, and `latexmk`).
- Numbers and figures are generated, never typed: `python measure/figures.py analysis/features.csv -o paper/generated`. Every number in the text is a `\n...` macro from `generated/numbers.tex`.
- `\anontrue` in `main.tex` hides the tool's name and repository for review. Switch to `\anonfalse` for the arXiv and camera-ready versions.
- `\todo{}` marks open work and prints in red.
