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
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.ScanPostProcessor;
import org.pqca.scan.file.detect.ScanPostProcessor.PublicIssuerContext;
import org.pqca.scan.file.detect.postprocess.CertificateAuthorityIndex.Entry;
import org.pqca.scan.file.material.ObservedCertificate;

public record PublicCertificateAuthorityResolver(@Nullable Path ccadb)
        implements ScanPostProcessor<PublicIssuerContext> {
    @Override
    public void process(@Nonnull PublicIssuerContext context) throws IOException {
        // Skip the bundled index for empty scans. Always validate an explicit file.
        var certificates = context.certificates();
        if (certificates.isEmpty() && ccadb == null) {
            return;
        }

        // Register every scanned trust variant before a public path can reach it.
        var index = CertificateAuthorityIndex.load(ccadb);
        var graph = new IssuerGraph(index);
        for (var certificate : certificates) {
            graph.register(certificate, context.signingKeyKnown(certificate));
        }
        graph.resolve();

        // Apply snapshot facts to the exact certificate, including all its trust variants.
        graph.copiesByEntry().forEach(PublicCertificateAuthorityResolver::markMembership);
        for (var missing : graph.missingIssuers()) {
            missing.child().node().addProperty("cbomkit:missingIssuerSha256", missing.sha256());
        }

        // Register every reference and its shared key before applying the verified links.
        graph.references().forEach(context::addReferenceCertificate);
        for (var link : graph.links()) {
            context.recordVerifiedIssuer(link.child(), link.issuer());
        }

        // Report the snapshot date even when an explicit snapshot was only validated.
        context.addProperty("cbomkit:ccadbDate", index.date().toString());
    }

    private static void markMembership(
            @Nonnull Entry entry, @Nonnull List<ObservedCertificate> copies) {
        for (var copy : copies) {
            var node = copy.node();
            entry.roots().forEach(program -> node.addProperty("cbomkit:rootPrograms", program));
            entry.intermediates()
                    .forEach(program -> node.addProperty("cbomkit:intermediatePrograms", program));
        }
    }

    static final class IssuerGraph {
        private record Pending(
                @Nonnull ObservedCertificate child,
                @Nullable Entry entry,
                boolean signingKeyKnown) {}

        record Link(@Nonnull ObservedCertificate child, @Nonnull ObservedCertificate issuer) {}

        record MissingIssuer(@Nonnull ObservedCertificate child, @Nonnull String sha256) {}

        @Nonnull private final CertificateAuthorityIndex index;
        @Nonnull private final ArrayDeque<Pending> pending = new ArrayDeque<>();

        @Nonnull
        private final Map<Entry, List<ObservedCertificate>> copiesByEntry = new LinkedHashMap<>();

        @Nonnull private final List<ObservedCertificate> references = new ArrayList<>();
        @Nonnull private final List<Link> links = new ArrayList<>();
        @Nonnull private final List<MissingIssuer> missingIssuers = new ArrayList<>();

        IssuerGraph(@Nonnull CertificateAuthorityIndex index) {
            this.index = index;
        }

        void register(@Nonnull ObservedCertificate certificate, boolean signingKeyKnown)
                throws IOException {
            // The index has one entry per whole-DER fingerprint, shared by all trust variants.
            var sha256 = Sha256Fingerprint.of(certificate.holder().getEncoded()).hex();
            var entry = index.byFingerprint(sha256);
            if (entry != null) {
                copiesByEntry.computeIfAbsent(entry, ignored -> new ArrayList<>()).add(certificate);
            }

            // Local links suffice outside the snapshot. A CCADB record can add other cross-signs.
            if (entry != null || !signingKeyKnown) {
                pending.add(new Pending(certificate, entry, signingKeyKnown));
            }
        }

        void resolve() throws IOException {
            while (!pending.isEmpty()) {
                follow(pending.remove());
            }
        }

        @Nonnull
        Map<Entry, List<ObservedCertificate>> copiesByEntry() {
            return Collections.unmodifiableMap(copiesByEntry);
        }

        @Nonnull
        List<ObservedCertificate> references() {
            return Collections.unmodifiableList(references);
        }

        @Nonnull
        List<Link> links() {
            return Collections.unmodifiableList(links);
        }

        @Nonnull
        List<MissingIssuer> missingIssuers() {
            return Collections.unmodifiableList(missingIssuers);
        }

        private void follow(@Nonnull Pending next) throws IOException {
            // Stop at self-issued records. Only a verified self-signature establishes a root.
            var child = next.child();
            var issuer = new X500Principal(child.holder().getIssuer().getEncoded());
            if (next.entry() != null
                    && issuer.equals(new X500Principal(child.holder().getSubject().getEncoded()))) {
                if (!next.signingKeyKnown()
                        && child.verifiesWith(child.holder().getSubjectPublicKeyInfo())) {
                    links.add(new Link(child, child));
                }
                return;
            }

            // Check both the issuer name and the signature before accepting a new issuer.
            for (var entry : candidates(next)) {
                var holder = entry.certificate();
                if (!issuer.equals(new X500Principal(holder.getSubject().getEncoded()))
                        || !child.verifiesWith(holder.getSubjectPublicKeyInfo())) {
                    continue;
                }
                for (var copy : issuers(entry, holder)) {
                    links.add(new Link(child, copy));
                }
            }
        }

        @Nonnull
        private List<Entry> candidates(@Nonnull Pending next) {
            // Only the initial lookup from outside the snapshot uses the authority key identifier.
            if (next.entry() == null) {
                return index.candidates(
                        next.child().node().getExtensions().authorityKeyIdentifier());
            }

            // Several parent records can lead to the same group of cross-signed certificates.
            var candidates = new LinkedHashSet<Entry>();
            for (var parent : next.entry().parents()) {
                var copies = index.parentCandidates(parent);
                if (copies.isEmpty()) {
                    missingIssuers.add(new MissingIssuer(next.child(), parent));
                }
                candidates.addAll(copies);
            }
            return List.copyOf(candidates);
        }

        @Nonnull
        private List<ObservedCertificate> issuers(
                @Nonnull Entry entry, @Nonnull X509CertificateHolder holder) throws IOException {
            // Reuse scanned copies and issuers reached through another branch.
            var existing = copiesByEntry.get(entry);
            if (existing != null) {
                return existing;
            }

            // Remember the new issuer before following its parents so cycles stop here.
            var certificate = ObservedCertificate.fromCcadb(holder);
            var copies = List.of(certificate);
            copiesByEntry.put(entry, copies);
            references.add(certificate);
            pending.add(new Pending(certificate, entry, false));
            return copies;
        }
    }
}
