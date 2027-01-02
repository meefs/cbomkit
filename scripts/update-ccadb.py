# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0
"""Build an offline issuer index from the Common CA Database's public reports."""

import argparse
import base64
import csv
import datetime
import gzip
import hashlib
import io
import json
import re
import ssl
import urllib.request
from pathlib import Path


def report(name):
    with urllib.request.urlopen("https://ccadb.my.salesforce-sites.com/ccadb/" + name,
                                timeout=120) as response:
        yield from csv.DictReader(io.TextIOWrapper(response, encoding="utf-8-sig", newline=""))


def programs(record, status):
    return [program for program in ("Apple", "Chrome", "Microsoft", "Mozilla")
            if record[program + " Status"] == status]


def fingerprint(value):
    if not re.fullmatch("[0-9a-fA-F]{64}", value):
        raise ValueError("Invalid CCADB certificate fingerprint")
    return value.lower()


def collect(read_report=report):
    # Several records can describe the same DER with different parents and program roles.
    records = {}
    decades = set()
    for row in read_report("AllCertificateRecordsCSVFormatV5"):
        sha256 = fingerprint(row["SHA-256 Fingerprint"])
        decades.add(int(row["Valid From (GMT)"][:3]) * 10)
        entry = records.setdefault(sha256, {
            "sha256": sha256, "parents": set(), "roots": set(), "intermediates": set()
        })
        parent = row["Parent SHA-256 Fingerprint"]
        if parent:
            entry["parents"].add(fingerprint(parent))

        # A disclosed parent does not imply membership in a root program.
        if row["Certificate Record Type"] == "Root Certificate":
            entry["roots"].update(programs(row, "Included"))
        elif row["Revocation Status"] == "Not Revoked":
            entry["intermediates"].update(programs(row, "Trusted"))

    # Keep the signed certificate so the offline scanner can verify its issuer.
    for decade in sorted(decades):
        for row in read_report(f"AllCertificatePEMsCSVFormat?NotBeforeDecade={decade}"):
            der = ssl.PEM_cert_to_DER_cert(row["X.509 Certificate (PEM)"].strip())
            sha256 = hashlib.sha256(der).hexdigest()
            if sha256 != fingerprint(row["SHA-256 Fingerprint"]):
                raise ValueError(f"CCADB fingerprint mismatch: {sha256}")

            # Join the PEM to the program memberships by certificate fingerprint.
            if sha256 in records:
                records[sha256]["der"] = base64.b64encode(der).decode("ascii")

    # Keep references to revoked parents even when CCADB no longer publishes their PEM.
    certificates = []
    for sha256 in sorted(records):
        entry = records[sha256]
        if "der" in entry:
            for field in ("parents", "roots", "intermediates"):
                entry[field] = sorted(entry[field])
            certificates.append(entry)
        elif entry["roots"] or entry["intermediates"]:
            raise ValueError("Missing public CA certificate: " + entry["sha256"])
    return certificates


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    # Require both sets of program memberships before replacing the snapshot.
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    entries = collect()
    if not entries or not any(e["roots"] for e in entries) or not any(e["intermediates"] for e in entries):
        raise ValueError("Incomplete CCADB reports")

    # Keep the snapshot date in the data and omit the build time from the gzip header.
    data = json.dumps({"date": today, "certificates": entries}, separators=(",", ":"))
    args.output.write_bytes(gzip.compress(data.encode("ascii"), mtime=0))
    print(f"{today}: {len(entries)} CCADB certificates written to {args.output}")
