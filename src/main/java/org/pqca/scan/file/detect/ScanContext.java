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
package org.pqca.scan.file.detect;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.ScanCoverage.Counts;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedOpenPgpKey;
import org.pqca.scan.file.material.ObservedOpenPgpSignature;

final class ScanContext implements ScanPostProcessor.Findings {
    @Nonnull private final Consumer<List<INode>> output;

    // Group certificate occurrences by identity. Cross-signed certificates can share a key.
    @Nonnull
    private final Map<String, List<ObservedCertificate>> certificatesByIdentity =
            new LinkedHashMap<>();

    @Nonnull
    private final Map<Sha256Fingerprint, PublicKey> publicKeysByFingerprint = new HashMap<>();

    @Nonnull private final Set<String> certificatesWithSigningKey = new HashSet<>();
    @Nonnull private final Set<String> trustAnchors = new HashSet<>();
    @Nonnull private final List<INode> certifiedKeys = new ArrayList<>();

    // Keep signer claims and their candidate keys until the walk has finished.
    @Nonnull private final List<ObservedCmsSignature> cmsSignatures = new ArrayList<>();
    @Nonnull private final List<ObservedOpenPgpKey> openPgpKeys = new ArrayList<>();
    @Nonnull private final List<ObservedOpenPgpSignature> openPgpSignatures = new ArrayList<>();

    @Nonnull
    private final Map<String, List<DigestMaterial>> jarManifestDigests = new LinkedHashMap<>();

    // Preserve the order in which post-processors contribute report metadata.
    @Nonnull private final Map<String, String> properties = new LinkedHashMap<>();
    @Nonnull private final List<CBOMOptions.Tool> tools = new ArrayList<>();

    // Scan lifecycle

    ScanContext(@Nonnull Consumer<List<INode>> output) {
        this.output = output;
    }

    void accept(@Nonnull FileContext file) {
        // Share the first signed object while keeping each copy's location and keystore trust.
        file.trustAnchors().forEach(anchor -> trustAnchors.add(anchor.path()));
        for (var certificate : file.certificates()) {
            var copies =
                    certificatesByIdentity.computeIfAbsent(
                            certificate.identity(), ignored -> new ArrayList<>(1));
            if (copies.isEmpty()) {
                certificate.node().getSubjectPublicKey().ifPresent(this::indexPublicKey);
                copies.add(certificate);
            } else {
                var holder = copies.getFirst().holder();
                copies.add(
                        new ObservedCertificate(
                                certificate.node(), holder, certificate.trustedEntry()));
            }
        }

        // Link each certified key to the occurrence that publishing will merge.
        for (var certified : file.certifiedKeys()) {
            indexPublicKey(certified.key());
            certified.key().put(certified.certificate().node());
            certifiedKeys.add(certified.key());
        }

        // Signers and manifest digests can come from different files.
        cmsSignatures.addAll(file.cmsSignatures());
        openPgpKeys.addAll(file.openPgpKeys());
        openPgpSignatures.addAll(file.openPgpSignatures());
        if (!file.jarManifestDigests().isEmpty()) {
            jarManifestDigests.put(file.file().path(), List.copyOf(file.jarManifestDigests()));
        }

        // Stream independent findings before the next file is read.
        List<INode> nodes = file.evaluate();
        if (!nodes.isEmpty()) {
            nodes.forEach(this::indexPublicKey);
            output.accept(nodes);
        }
    }

    private void indexPublicKey(@Nonnull INode node) {
        if (node instanceof PublicKey key) {
            key.getFingerprint().ifPresent(id -> publicKeysByFingerprint.putIfAbsent(id, key));
        }
    }

    @Nonnull
    ScanMetadata publish(@Nonnull Counts coverage) {
        // Publish all certificate occurrences once post-processing is complete.
        if (!certificatesByIdentity.isEmpty()) {
            var nodes = new ArrayList<INode>();
            for (var copies : certificatesByIdentity.values()) {
                copies.forEach(copy -> nodes.add(copy.node()));
            }
            output.accept(nodes);
        }

        // Certified keys follow every certificate they can depend on.
        if (!certifiedKeys.isEmpty()) {
            output.accept(List.copyOf(certifiedKeys));
        }

        // Publish each reference target explicitly. TSA signatures are in cmsSignatures too.
        if (!cmsSignatures.isEmpty() || !openPgpSignatures.isEmpty()) {
            var nodes = new ArrayList<INode>();
            cmsSignatures.forEach(s -> addSignature(nodes, s.signature()));
            openPgpSignatures.forEach(s -> addSignature(nodes, s.signature()));
            output.accept(nodes);
        }

        // Return the scan metadata even when there were no findings to publish.
        return new ScanMetadata(properties, tools, coverage);
    }

    private static void addSignature(
            @Nonnull List<INode> nodes, @Nonnull SignatureMaterial signature) {
        // The writer resolves references without traversing their targets.
        nodes.addAll(signature.getDigests());
        for (var timestamp : signature.getTimestamps()) {
            nodes.addAll(timestamp.getMessageImprints());
            nodes.add(timestamp);
        }
        nodes.add(signature);
    }

    // Certificates and trust

    @Override
    @Nonnull
    public List<ObservedCertificate> certificates() {
        return certificatesByIdentity.values().stream().map(List::getFirst).toList();
    }

    @Override
    @Nonnull
    public List<ObservedCertificate> occurrencesOf(@Nonnull ObservedCertificate certificate) {
        return Collections.unmodifiableList(
                certificatesByIdentity.getOrDefault(certificate.identity(), List.of()));
    }

    @Override
    public boolean signingKeyKnown(@Nonnull ObservedCertificate certificate) {
        return certificatesWithSigningKey.contains(certificate.identity());
    }

    @Override
    public void addReferenceCertificate(@Nonnull ObservedCertificate certificate) {
        // Reuse a scanned key or keep this one for subsequent cross-signed issuers.
        var key = certificate.node().getSubjectPublicKey().orElseThrow();
        var shared = publicKeysByFingerprint.putIfAbsent(key.getFingerprint().orElseThrow(), key);
        if (shared != null) {
            certificate.node().put(shared);
        }

        // A reference supplies a single target and never adds to scanned occurrences.
        certificatesByIdentity.putIfAbsent(certificate.identity(), List.of(certificate));
    }

    @Override
    public void recordVerifiedIssuer(
            @Nonnull ObservedCertificate child, @Nonnull ObservedCertificate issuer) {
        // Different trust settings can give the same self-signed certificate several components.
        if (child.holder().equals(issuer.holder())) {
            child.node().addProperty("cbomkit:selfSigned", "true");
        } else {
            child.node().addIssuer(issuer.node());
        }

        // Every occurrence needs the signing key, including a verified self-signature.
        var key = issuer.node().getSubjectPublicKey().orElseThrow();
        certificatesWithSigningKey.add(child.identity());
        for (var copy : occurrencesOf(child)) {
            copy.useSigningKey(key);
        }
    }

    @Override
    public boolean isTrustAnchor(@Nonnull String path) {
        return trustAnchors.contains(path);
    }

    // Signatures

    @Override
    @Nonnull
    public List<ObservedCmsSignature> cmsSignatures() {
        return Collections.unmodifiableList(cmsSignatures);
    }

    @Override
    @Nonnull
    public List<ObservedOpenPgpKey> openPgpKeys() {
        return Collections.unmodifiableList(openPgpKeys);
    }

    @Override
    @Nonnull
    public List<ObservedOpenPgpSignature> openPgpSignatures() {
        return Collections.unmodifiableList(openPgpSignatures);
    }

    @Override
    @Nonnull
    public Map<String, List<DigestMaterial>> jarManifestDigests() {
        return Collections.unmodifiableMap(jarManifestDigests);
    }

    // Report metadata

    @Override
    public void addProperty(@Nonnull String name, @Nonnull String value) {
        properties.put(name, value);
    }

    @Override
    public void addTool(@Nonnull CBOMOptions.Tool tool) {
        tools.add(tool);
    }
}
