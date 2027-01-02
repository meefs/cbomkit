/*
 * CBOMkit CLI
 * Copyright (C) 2027 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.file.detect.postprocess;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.IssuerCertificates.*;

import jakarta.annotation.Nonnull;
import java.math.BigInteger;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.file.detect.ScanPostProcessor;

class CertificateAuthorityIndexTest {
    @Nonnull @TempDir Path temp;

    @Test
    void preservesSignedBytesAndEachDistinctParentEvenWhenOneIsMissing() throws Exception {
        // Two records for the same issuer can list different parents, including an unpublished CA.
        var root = identity("root", "secp384r1");
        var anchor = issueCa(root, root, 1);
        var intermediate = issueCa(identity("intermediate", "secp256r1"), root, 2);
        String parent = fingerprint(anchor);
        String missing = "ab".repeat(32);
        var child =
                entry(
                        intermediate,
                        List.of(),
                        List.of("Chrome"),
                        parent.toUpperCase(Locale.ROOT),
                        missing,
                        parent);
        var index =
                CertificateAuthorityIndex.load(
                        snapshot(
                                temp.resolve("certs.gz"),
                                List.of(child, entry(anchor, List.of("Mozilla"), List.of()))));

        // The direct issuer lookup and the fingerprint lookup resolve to the same certificate.
        var ski = SubjectKeyIdentifier.fromExtensions(intermediate.getExtensions());
        String keyId = HexFormat.of().withUpperCase().formatHex(ski.getKeyIdentifier());
        var issuer = index.byFingerprint(fingerprint(intermediate));
        assertNotNull(issuer);
        assertEquals(List.of(issuer), index.candidates(keyId));
        assertArrayEquals(intermediate.getEncoded(), issuer.der());
        assertEquals(intermediate, issuer.certificate());
        assertEquals(List.of("Chrome"), issuer.intermediates());

        // A missing parent has no entry and leaves the other parent usable.
        assertEquals(List.of(parent, missing), issuer.parents());
        assertNull(index.byFingerprint(missing));
        var found = index.byFingerprint(parent);
        assertNotNull(found);
        assertArrayEquals(anchor.getEncoded(), found.der());
        assertEquals(List.of("Mozilla"), found.roots());
        assertTrue(found.parents().isEmpty());
    }

    @Test
    void aCertificateWithoutExtensionsIsStillIndexedByFingerprint() throws Exception {
        // Older roots can have no subject key identifier.
        var root = identity("root", "secp384r1");
        var builder =
                new JcaX509v1CertificateBuilder(
                        root.name(),
                        BigInteger.ONE,
                        new Date(0),
                        new Date(86_400_000L),
                        root.name(),
                        root.key().getPublic());
        var cert =
                builder.build(
                        new JcaContentSignerBuilder("SHA256withECDSA")
                                .build(root.key().getPrivate()));
        var cross = issueCa(root, identity("issuer", "secp256r1"), 2);
        var other = issueCa(identity("root", "secp384r1"), root, 3);
        var file =
                snapshot(
                        temp.resolve("root.gz"),
                        List.of(
                                entry(cert, List.of("Apple"), List.of()),
                                entry(cross, List.of(), List.of()),
                                entry(other, List.of(), List.of())));

        // Membership is independent of the direct issuer lookup.
        var index = CertificateAuthorityIndex.load(file);
        var found = index.byFingerprint(fingerprint(cert));
        assertNotNull(found);
        assertEquals(List.of("Apple"), found.roots());
        assertTrue(index.candidates(null).isEmpty());

        // Parent expansion uses the same subject and key even when only one copy has an SKI.
        var expected = List.of(found, index.byFingerprint(fingerprint(cross)));
        assertEquals(expected, index.parentCandidates(fingerprint(cert)));
        assertEquals(expected, index.parentCandidates(fingerprint(cross)));
    }

    @Test
    void anOverrideWithoutSignedCertificatesExplainsHowToRefresh() throws Exception {
        // Older snapshots included only the subject and key for direct issuer lookup.
        var ca = identity("legacy", "secp384r1");
        var cert = issueCa(ca, ca, 1);
        var legacy = new HashMap<>(entry(cert, List.of("Apple"), List.of()));
        legacy.remove("der");
        legacy.remove("parents");
        legacy.put("subject", cert.getSubject().getEncoded());
        legacy.put("spki", cert.getSubjectPublicKeyInfo().getEncoded());
        var file = snapshot(temp.resolve("legacy.gz"), List.of(legacy));

        // Require the caller to choose whether to refresh or use the bundled data.
        var error =
                assertThrows(
                        ScanPostProcessor.InputException.class,
                        () -> CertificateAuthorityIndex.load(file));
        assertTrue(error.getMessage().contains("scripts/update-ccadb.py"));
        assertTrue(error.getMessage().contains("omit --ccadb"));
    }

    @Test
    void rejectsInvalidReferencesMismatchedFingerprintsAndMalformedCertificates() throws Exception {
        // Reject a damaged record even when a scan never looks up its key.
        var ca = identity("issuer", "secp256r1");
        var cert = issueCa(ca, ca, 1);
        var record = new HashMap<>(entry(cert, List.of("Chrome"), List.of()));
        record.remove("parents");
        assertInvalid(record);
        record.put("parents", List.of("not a fingerprint"));
        assertInvalid(record);

        // A valid certificate cannot inherit a different certificate's memberships.
        record.put("parents", List.of());
        record.put("sha256", "00".repeat(32));
        assertInvalid(record);

        // A matching SHA-256 alone cannot establish that these bytes encode a certificate.
        byte[] malformed = {0x30, 0x00};
        record.put("der", malformed);
        record.put(
                "sha256",
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(malformed)));
        assertInvalid(record);
    }

    private void assertInvalid(Map<String, Object> record) throws Exception {
        var file = snapshot(temp.resolve("invalid.gz"), List.of(record));
        assertThrows(
                ScanPostProcessor.InputException.class, () -> CertificateAuthorityIndex.load(file));
    }
}
