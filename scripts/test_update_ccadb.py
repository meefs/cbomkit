# Copyright (C) 2027 PQCA
# SPDX-License-Identifier: Apache-2.0
"""Exercise the CCADB export join without contacting the service."""

import base64
import hashlib
import runpy
import ssl
import unittest
from pathlib import Path

collect = runpy.run_path(str(Path(__file__).with_name("update-ccadb.py")))["collect"]


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        # The generator copies the signed bytes verbatim. Java decodes the X.509 fields.
        self.der = b"certificate bytes"
        self.sha256 = hashlib.sha256(self.der).hexdigest()
        self.pem = {
            "SHA-256 Fingerprint": self.sha256.upper(),
            "X.509 Certificate (PEM)": ssl.DER_cert_to_PEM_cert(self.der),
        }

        # A certificate can appear under different parents and program roles.
        self.row = {
            "SHA-256 Fingerprint": self.sha256,
            "Parent SHA-256 Fingerprint": "",
            "Valid From (GMT)": "2021-01-01",
            "Certificate Record Type": "Intermediate Certificate",
            "Revocation Status": "Not Revoked",
            "Apple Status": "", "Chrome Status": "Trusted",
            "Microsoft Status": "", "Mozilla Status": "",
        }

    def snapshot(self, records, pems):
        reports = {
            "AllCertificateRecordsCSVFormatV5": records,
            "AllCertificatePEMsCSVFormat?NotBeforeDecade=2020": pems,
        }
        return collect(reports.__getitem__)

    def test_combines_distinct_parents_and_keeps_unpublished_parent_fingerprints(self):
        # One parent is revoked and has no corresponding PEM.
        first = {**self.row, "Parent SHA-256 Fingerprint": "BB" * 32}
        second = {**self.row, "Parent SHA-256 Fingerprint": "aa" * 32, "Apple Status": "Trusted"}
        revoked = {**self.row, "SHA-256 Fingerprint": "bb" * 32, "Revocation Status": "Revoked"}
        root = {**self.row, "Certificate Record Type": "Root Certificate", "Mozilla Status": "Included"}

        # The output must be stable across repeated rows and different export orders.
        records = [first, second, first, revoked, root]
        entries = self.snapshot(records, [self.pem])
        self.assertEqual(entries, self.snapshot(reversed(records), [self.pem]))
        self.assertEqual(entries, [{
            "sha256": self.sha256,
            "parents": ["aa" * 32, "bb" * 32],
            "roots": ["Mozilla"],
            "intermediates": ["Apple", "Chrome"],
            "der": base64.b64encode(self.der).decode("ascii"),
        }])

    def test_rejects_invalid_parent_fingerprint(self):
        with self.assertRaisesRegex(ValueError, "Invalid CCADB certificate fingerprint"):
            self.snapshot([{**self.row, "Parent SHA-256 Fingerprint": "bad"}], [self.pem])

    def test_rejects_mismatched_pem(self):
        with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
            self.snapshot([self.row], [{**self.pem, "SHA-256 Fingerprint": "ab" * 32}])

    def test_rejects_missing_program_certificate(self):
        with self.assertRaisesRegex(ValueError, "Missing public CA certificate"):
            self.snapshot([self.row], [])


if __name__ == "__main__":
    unittest.main()
