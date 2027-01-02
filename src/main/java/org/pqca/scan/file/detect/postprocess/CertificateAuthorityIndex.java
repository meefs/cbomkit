/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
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

import com.ibm.mapper.model.Sha256Fingerprint;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.zip.GZIPInputStream;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.ScanPostProcessor;
import tools.jackson.databind.json.JsonMapper;

/**
 * Indexes an offline Common CA Database (CCADB) snapshot by certificate fingerprint and subject key
 * identifier. Disclosure alone implies no program membership.
 */
final class CertificateAuthorityIndex {
    @Nonnull private final LocalDate date;
    @Nonnull private final Map<String, Entry> byFingerprint = new HashMap<>();
    @Nonnull private final Map<String, List<Entry>> byKeyId = new HashMap<>();
    @Nonnull private final Map<String, List<Entry>> copiesByFingerprint = new HashMap<>();

    private record Report(@Nonnull LocalDate date, @Nonnull List<Entry> certificates) {}

    private record SubjectKey(@Nonnull X500Principal subject, @Nonnull Sha256Fingerprint spki) {}

    record Entry(
            @Nonnull String sha256,
            @Nonnull byte[] der,
            @Nonnull List<String> parents,
            @Nonnull List<String> roots,
            @Nonnull List<String> intermediates) {
        Entry {
            // Membership applies to the exact certificate identified by the export.
            sha256 = new Sha256Fingerprint(sha256).hex();
            if (!sha256.equals(Sha256Fingerprint.of(der).hex())) {
                throw new IllegalArgumentException("CCADB fingerprint mismatch: " + sha256);
            }
            roots = List.copyOf(roots);
            intermediates = List.copyOf(intermediates);

            // Keep each parent fingerprint even if CCADB no longer publishes its certificate.
            parents =
                    parents.stream()
                            .map(value -> new Sha256Fingerprint(value).hex())
                            .distinct()
                            .toList();
        }

        /**
         * Keep only the DER in the index so decoded certificates can be released after indexing.
         */
        @Nonnull
        X509CertificateHolder certificate() throws IOException {
            return new X509CertificateHolder(der);
        }
    }

    private CertificateAuthorityIndex(@Nonnull Report report) throws IOException {
        // Reject an incomplete snapshot before building the indexes.
        date = Objects.requireNonNull(report.date());
        if (report.certificates().isEmpty()) {
            throw new IllegalArgumentException("Empty CCADB snapshot");
        }

        // Group cross-signs while decoding each certificate once. Only the lists survive indexing.
        Map<SubjectKey, List<Entry>> copies = new HashMap<>();
        for (var entry : report.certificates()) {
            if (byFingerprint.put(entry.sha256(), entry) != null) {
                throw new IllegalArgumentException("Duplicate CCADB fingerprint");
            }

            // Parent fingerprints can identify older certificates without a key identifier.
            var certificate = entry.certificate();
            var key =
                    new SubjectKey(
                            new X500Principal(certificate.getSubject().getEncoded()),
                            Sha256Fingerprint.of(
                                    certificate.getSubjectPublicKeyInfo().getEncoded()));
            var group = copies.computeIfAbsent(key, ignored -> new ArrayList<>());
            group.add(entry);
            copiesByFingerprint.put(entry.sha256(), group);

            // A scanned leaf can identify its issuer by authority key identifier.
            var id = SubjectKeyIdentifier.fromExtensions(certificate.getExtensions());
            if (id != null) {
                var ski = HexFormat.of().withUpperCase().formatHex(id.getKeyIdentifier());
                byKeyId.computeIfAbsent(ski, ignored -> new ArrayList<>()).add(entry);
            }
        }
    }

    @Nonnull
    static CertificateAuthorityIndex load(@Nullable Path file) throws IOException {
        try (InputStream input =
                        file == null
                                ? CertificateAuthorityIndex.class.getResourceAsStream(
                                        "/ccadb.json.gz")
                                : Files.newInputStream(file);
                var gzip = new GZIPInputStream(Objects.requireNonNull(input))) {
            return new CertificateAuthorityIndex(JsonMapper.shared().readValue(gzip, Report.class));
        } catch (IOException | RuntimeException invalid) {
            // Never silently replace an explicit snapshot with different reference data.
            String message =
                    "Cannot read CCADB snapshot: " + (file == null ? "ccadb.json.gz" : file);
            if (file != null) {
                message +=
                        ". Regenerate it with scripts/update-ccadb.py from this CLI release"
                                + " or omit --ccadb to use the bundled snapshot.";
            }
            throw new ScanPostProcessor.InputException(message, invalid);
        }
    }

    @Nonnull
    LocalDate date() {
        return date;
    }

    @Nullable Entry byFingerprint(@Nonnull String sha256) {
        return byFingerprint.get(sha256);
    }

    @Nonnull
    List<Entry> parentCandidates(@Nonnull String sha256) {
        return copiesByFingerprint.getOrDefault(sha256, List.of());
    }

    @Nonnull
    List<Entry> candidates(@Nullable String authorityKeyId) {
        return byKeyId.getOrDefault(authorityKeyId, List.of());
    }
}
