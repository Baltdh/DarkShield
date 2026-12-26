#!/usr/bin/env python3
"""Gera a base local de aplicativos espiões do DarkShield.

Fonte: https://github.com/AssoEchap/stalkerware-indicators (CC-BY 4.0).
Uso: python3 tools/update_threats.py ioc.yaml watchware.yaml samples.csv   (requer PyYAML)
"""
import csv
import re
import sys
from datetime import date
from pathlib import Path

import yaml

OUTPUT = Path(__file__).parents[1] / "DarkShield/app/src/main/assets/stalkerware.tsv"
PACKAGE = re.compile(r"[A-Za-z]\w*(\.\w+)+")
SHA1 = re.compile(r"[0-9A-F]{40}")
# Chave de teste pública do Android: assina apps de qualquer origem.
SHARED_CERTIFICATES = {"61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81"}


def main(sources, samples):
    rows = set()
    entries = [entry for source in sources
               for entry in yaml.safe_load(Path(source).read_text(encoding="utf-8"))]
    for entry in entries:
        kind = "S" if entry["type"] == "stalkerware" else "W"
        name = " ".join(entry["name"].split())
        for package in entry.get("packages") or []:
            if not PACKAGE.fullmatch(package):
                sys.exit(f"Pacote inválido em {name}: {package}")
            rows.add(("P", package, kind, name))
        # Fabricantes de controle parental (Microsoft, Kaspersky) assinam também
        # apps comuns com o mesmo certificado; para eles só vale o pacote.
        if kind == "W":
            continue
        for certificate in entry.get("certificates") or []:
            certificate = str(certificate).upper()
            if not SHA1.fullmatch(certificate):
                sys.exit(f"Certificado inválido em {name}: {certificate}")
            if certificate not in SHARED_CERTIFICATES:
                rows.add(("C", certificate, kind, name))
    known = {value for _, value, _, _ in rows}
    with open(samples, encoding="utf-8", newline="") as file:
        for sample in csv.DictReader(file):
            digest = sample["SHA256"].strip().upper()
            covered = (sample["Package Name"].strip() in known
                       or sample["Certificate"].strip().upper() in known)
            if not covered:
                if not re.fullmatch(r"[0-9A-F]{64}", digest):
                    sys.exit(f"SHA-256 inválido: {digest}")
                rows.add(("H", digest, "S", sample["App"].strip()))
    header = [
        "# Fonte: https://github.com/AssoEchap/stalkerware-indicators",
        "# Licença: CC-BY 4.0. Convertido por tools/update_threats.py em "
        + date.today().isoformat(),
    ]
    lines = header + ["\t".join(row) for row in sorted(rows)]
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(rows)} indicadores gravados em {OUTPUT}")


if __name__ == "__main__":
    main(sys.argv[1:-1], sys.argv[-1])
