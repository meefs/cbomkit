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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKey;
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

    private record Report(@Nonnull LocalDate date, @Nonnull List<Entry> certificates) {}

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

        /** Keep reference data on the child; the issuer certificate was not found in the scan. */
        void describeIssuer(@Nonnull Certificate child, @Nonnull PublicKey key) {
            // Only a participating issuer contributes public program information.
            if (roots.isEmpty() && intermediates.isEmpty()) {
                return;
            }

            // Preserve each role alongside the combined list used by existing policies.
            child.addProperty("cbomkit:publicIssuerSha256", sha256);
            for (var program : roots) {
                child.addProperty("cbomkit:publicIssuerPrograms", program);
                child.addProperty("cbomkit:publicIssuerRootPrograms", program);
            }
            for (var program : intermediates) {
                child.addProperty("cbomkit:publicIssuerPrograms", program);
                child.addProperty("cbomkit:publicIssuerIntermediatePrograms", program);
            }

            // Include the issuer's key length when describing its algorithm.
            for (var node : key.getChildren().values()) {
                if (node instanceof Algorithm algorithm) {
                    key.hasChildOfType(KeyLength.class).ifPresent(algorithm::put);
                    child.addProperty("cbomkit:publicIssuerKeyAlgorithm", algorithm.asString());
                }
            }
        }
    }

    private CertificateAuthorityIndex(@Nonnull Report report) throws IOException {
        // Reject an incomplete snapshot before building the indexes.
        date = Objects.requireNonNull(report.date());
        if (report.certificates().isEmpty()) {
            throw new IllegalArgumentException("Empty CCADB snapshot");
        }

        // Every certificate has a unique fingerprint, including older roots without an SKI.
        for (var entry : report.certificates()) {
            if (byFingerprint.put(entry.sha256(), entry) != null) {
                throw new IllegalArgumentException("Duplicate CCADB fingerprint");
            }

            // Cross-signed copies can share the same subject key identifier.
            var id = SubjectKeyIdentifier.fromExtensions(entry.certificate().getExtensions());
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

    /** Match the whole certificate, whichever trust settings distinguish its component. */
    void markMembership(@Nonnull Certificate certificate, @Nonnull X509CertificateHolder holder)
            throws IOException {
        Entry entry = byFingerprint(Sha256Fingerprint.of(holder.getEncoded()).hex());
        if (entry != null) {
            entry.roots()
                    .forEach(program -> certificate.addProperty("cbomkit:rootPrograms", program));
            entry.intermediates()
                    .forEach(program ->
                            certificate.addProperty("cbomkit:intermediatePrograms", program));
        }
    }

    @Nonnull
    List<Entry> candidates(@Nullable String authorityKeyId) {
        return byKeyId.getOrDefault(authorityKeyId, List.of());
    }
}
