# Raw results

SARIF, stdout, stderr, and run sheets that were on the measurement machine are under this directory, except the files named in `WITHHELD.txt`.

CodeQL database directories were not copied. They are tool caches. Two query logs inside those databases are larger than 50 MB and were left on the measurement machine.

`WITHHELD.txt` names seven measurement files that contained private-key text. Five are included here with that text removed. Two SARIF files contained a PEM header line and no key body, and those two were copied unchanged. The public AWS example in the gate fixture is a separate file.
