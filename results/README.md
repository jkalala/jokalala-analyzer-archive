# Raw results

SARIF, stdout, stderr, and run sheets that were on the measurement machine are under this directory, except the files named in `WITHHELD.txt`.

CodeQL database directories were not copied. They are tool caches. Two query logs inside those databases are larger than 50 MB and were left on the measurement machine.

A file was withheld when it contained `-----BEGIN PRIVATE KEY-----` or `-----BEGIN RSA PRIVATE KEY-----` as key material from a scanned project. The public AWS example in the gate fixture is not in that list.
