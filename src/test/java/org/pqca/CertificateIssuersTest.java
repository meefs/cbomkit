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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.ScanReports.*;
import static org.pqca.fixture.IssuerCertificates.*;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.fixture.TrustedCertificates;

class CertificateIssuersTest {
    @Nonnull @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void chainResolvesAcrossFilesAndInLeafFirstBundle(Version version) throws Exception {
        // Issue a three-level chain with different curves for the two signers.
        var root = identity("root", "secp384r1");
        var intermediate = identity("intermediate", "secp256r1");
        var leaf = identity("leaf", "secp384r1");
        var anchor = issue(root, root, 1);
        var ca = issueCa(intermediate, root, 2);
        var service = issue(leaf, intermediate, 3);

        // Put the leaf first so resolving its issuer requires looking ahead.
        Path files = Files.createDirectory(temp.resolve("chain"));
        Path bundle = files.resolve("chain.pem");
        Files.writeString(bundle, pem(service) + pem(ca) + pem(anchor));

        // Repeat with separate files and two copies of the leaf.
        for (boolean separate : List.of(false, true)) {
            if (separate) {
                Files.delete(bundle);
                Files.writeString(files.resolve("service.pem"), pem(service) + pem(service));
                Files.write(files.resolve("ca.crt"), ca.getEncoded());
                Files.write(files.resolve("root.crt"), anchor.getEncoded());
            }

            var report = directory(files, version);
            assertEquals(3, report.findValues("certificateProperties").size());
            var rootNode = certificate(report, anchor);
            var caNode = certificate(report, ca);
            var leafNode = certificate(report, service);

            // Repeated evidence must leave the chain and the signing curves unchanged.
            assertEquals(separate ? 2 : 1, leafNode.at("/evidence/occurrences").size());
            assertIssuers(report, rootNode);
            assertIssuers(report, caNode, rootNode);
            assertIssuers(report, leafNode, caNode);
            assertEquals("ECDSA-secp384r1-SHA-256", signature(report, caNode));
            assertEquals("ECDSA-secp256r1-SHA-256", signature(report, leafNode));
            assertEquals(List.of("true"), properties(rootNode, "selfSigned"));
            assertTrue(properties(caNode, "selfSigned").isEmpty());
            assertTrue(properties(leafNode, "selfSigned").isEmpty());
            String ccadbDate = properties(report.get("metadata"), "ccadbDate").getFirst();
            assertDoesNotThrow(() -> LocalDate.parse(ccadbDate));
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void onlyVerifiedSelfSignaturesAreMarked(Version version) throws Exception {
        // Keep the name and key identifiers the same even when the subject key changes.
        var ca = identity("ca", "secp256r1");
        var original = issue(ca, ca, 1);
        var rollover = issue(identity("ca", "secp384r1"), ca, 2, ca);
        var damaged = Pkcs7Bundles.certificate("damaged").getEncoded();
        damaged[damaged.length - 1] ^= 1;

        // Place only the rollover certificate in a trust location.
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "original.der", original.getEncoded(),
                                "etc/pki/ca-trust/source/anchors/rollover.der",
                                        rollover.getEncoded(),
                                "damaged.der", damaged));

        // The original certificate verifies its own signature without gaining trust.
        var root = certificate(report, original);
        assertEquals(List.of("true"), properties(root, "selfSigned"));
        assertTrue(properties(root, "trustAnchor").isEmpty());
        assertIssuers(report, root);

        // The trusted replacement was signed with the original key.
        var replacement = certificate(report, rollover);
        assertEquals(List.of("true"), properties(replacement, "trustAnchor"));
        assertTrue(properties(replacement, "selfSigned").isEmpty());
        assertIssuers(report, replacement, root);

        // Equal names and a matching public key cannot rescue a damaged signature.
        var invalid = certificate(report, new X509CertificateHolder(damaged));
        assertTrue(properties(invalid, "selfSigned").isEmpty());
        assertIssuers(report, invalid);
    }

    @Test
    void keepsAllVerifiedCrossSignsAndRejectsWrongNamesKeysAndIdentifiers() throws Exception {
        // Cross-sign a single issuer key under two parents.
        var ca = identity("issuer", "secp256r1");
        var a = issue(ca, identity("first", "secp384r1"), 1);
        var b = issue(ca, identity("second", "secp384r1"), 2);
        var leaf = issue(identity("service", "secp384r1"), ca, 3);

        // Give each additional candidate a different reason to fail issuer matching.
        var other = identity("issuer", "secp256r1");
        var wrongKey = issue(other, other, 4, ca);
        var wrongIdentifier = issue(ca, ca, 5, other);
        var wrongName = issue(new Identity(new X500Name("CN=other"), ca.key()), ca, 6);

        // Include duplicate occurrences to exercise merging alongside issuer resolution.
        Path files = Files.createDirectory(temp.resolve("cross"));
        Files.writeString(
                files.resolve("chain.pem"),
                pem(leaf)
                        + pem(wrongKey)
                        + pem(wrongIdentifier)
                        + pem(wrongName)
                        + pem(a)
                        + pem(b));
        Files.write(files.resolve("leaf.der"), leaf.getEncoded());
        Files.write(files.resolve("issuer.der"), b.getEncoded());

        // Only the verified cross-signatures should produce links.
        var report = directory(files);
        var service = certificate(report, leaf);
        assertEquals(2, service.at("/evidence/occurrences").size());
        assertEquals(2, certificate(report, b).at("/evidence/occurrences").size());
        assertIssuers(report, service, certificate(report, a), certificate(report, b));
        assertEquals("ECDSA-secp256r1-SHA-256", signature(report, service));
        assertEquals("ECDSA-SHA-256", signature(report, certificate(report, a)));
        assertFalse(report.toString().contains("cbomkit:publicIssuer"));
    }

    @Test
    void trustSourcesAreRootedAndMergeWithOrdinaryCopies() throws Exception {
        // Cover the default trust locations and the explicitly selected stores.
        Path files = Files.createDirectory(temp.resolve("os"));
        var anchors =
                List.of(
                        "etc/ssl/certs/ca-certificates.crt",
                        "etc/ssl/cert.pem",
                        "etc/ssl/ca-bundle.pem",
                        "etc/pki/tls/certs/ca-bundle.crt",
                        "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                        "etc/pki/ca-trust/source/anchors/local.pem",
                        "usr/share/pki/ca-trust-source/anchors/local.pem",
                        "etc/pki/trust/anchors/local.pem",
                        "usr/share/pki/trust/anchors/local.pem",
                        "etc/ca-certificates/trust-source/anchors/local.pem",
                        "usr/share/ca-certificates/trust-source/anchors/local.pem",
                        "etc/ca-certificates/extracted/tls-ca-bundle.pem",
                        "usr/share/ca-certificates/mozilla/selected.crt",
                        "usr/local/share/ca-certificates/team/local.crt",
                        "system/etc/security/cacerts/abcdef01.0",
                        "opt/app/root.pem",
                        "custom/roots/team/root.pem");

        // Include similar paths outside the trust locations.
        var others =
                List.of(
                        "etc/ssl/certs/server.crt",
                        "etc/ssl/certs/ca-certificates.crt.bak",
                        "other/etc/ssl/certs/ca-certificates.crt",
                        "etc/ca-certificates/trust-source/blocklist/rejected.pem",
                        "usr/share/ca-certificates/trust-source/blocklist/rejected.crt",
                        "etc/ca-certificates/trust-source/neutral.pem",
                        "etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt",
                        "etc/pki/ca-trust/source/anchors-old/local.pem",
                        "usr/share/ca-certificates/mozilla/disabled.crt",
                        "usr/share/ca-certificates/mozilla/commented.crt",
                        "usr/share/ca-certificates/mozilla/unlisted.crt",
                        "usr/local/share/ca-certificates/local.pem",
                        "opt/app/root.pem.bak",
                        "custom/roots-copy/team/root.pem",
                        "other/custom/roots/root.pem");

        // Give each certificate a second occurrence outside its original location.
        var certificates = new LinkedHashMap<String, X509CertificateHolder>();
        for (var group : List.of(anchors, others)) {
            for (String path : group) {
                var cert = Pkcs7Bundles.certificate("source-" + certificates.size());
                certificates.put(path, cert);
                var file = files.resolve(path);
                Files.createDirectories(file.getParent());
                Files.writeString(file, pem(cert));
                Files.write(
                        files.resolve("copy-" + certificates.size() + ".der"), cert.getEncoded());
            }
        }

        // Enable just one of the distribution's selectable certificates.
        Files.writeString(
                files.resolve("etc/ca-certificates.conf"),
                """
                mozilla/selected.crt
                !mozilla/disabled.crt
                #mozilla/commented.crt
                """);

        // Combine the distribution's selection with explicit file and directory options.
        var report =
                CommandResult.scan(
                        "dir",
                        files,
                        temp.resolve("os.json"),
                        "--trust-store",
                        "/opt/app/root.pem",
                        "--trust-store",
                        "./custom/roots/");

        // Check trust on the merged component while retaining both occurrences.
        assertEquals(certificates.size(), report.findValues("certificateProperties").size());
        for (var entry : certificates.entrySet()) {
            var node = certificate(report, entry.getValue());
            assertEquals(2, node.at("/evidence/occurrences").size(), entry.getKey());
            var expected = anchors.contains(entry.getKey()) ? List.of("true") : List.of();
            assertEquals(expected, properties(node, "trustAnchor"), entry.getKey());
            assertTrue(properties(node, "rootPrograms").isEmpty());
        }

        // Exclude trust sources and check that ordinary copies lose the anchor designation.
        var filtered =
                CommandResult.scan(
                        "dir",
                        files,
                        temp.resolve("filtered.json"),
                        "--ignore",
                        "etc/ca-certificates.conf",
                        "--trust-store",
                        "custom/roots",
                        "--ignore",
                        "custom/roots/");

        for (String path :
                List.of(
                        "usr/share/ca-certificates/mozilla/selected.crt",
                        "opt/app/root.pem",
                        "custom/roots/team/root.pem")) {
            assertTrue(
                    properties(certificate(filtered, certificates.get(path)), "trustAnchor")
                            .isEmpty(),
                    path);
        }
    }

    @Test
    void unreadableOverrideDoesNotFallBackOrOverwriteTheReport() throws Exception {
        // Emit a finding before validating the explicit snapshot, even without certificates.
        var files = Files.createDirectory(temp.resolve("files"));
        Files.writeString(files.resolve("openssl.cnf"), "MinProtocol = TLSv1.2\n");
        var snapshot = Files.writeString(temp.resolve("invalid.gz"), "not a snapshot");
        var output = Files.writeString(temp.resolve("existing.json"), "previous report");

        // A late scan failure must leave the previous report intact.
        var result =
                CommandResult.run(
                        1,
                        "scan",
                        "dir",
                        files.toString(),
                        "--ccadb",
                        snapshot.toString(),
                        "-o",
                        output.toString());

        assertTrue(result.err().contains("Cannot read CCADB snapshot"), result::err);
        assertEquals("previous report", Files.readString(output));
    }

    @Test
    void localSnapshotDistinguishesMembershipFromVerifiedMissingIssuers() throws Exception {
        // Reissue the root with the same key so membership has to use the fingerprint.
        var root = identity("root", "secp384r1");
        var issuer = identity("issuer", "secp256r1");
        var anchor = issue(root, root, 1);
        var reissued = issue(root, root, 2);
        var intermediate = issue(issuer, root, 3);
        var service = issue(identity("service", "secp384r1"), issuer, 4);

        // Include a damaged signature and a valid chain outside the public programs.
        var forged = service.getEncoded();
        forged[forged.length - 1] ^= 1;
        var disclosed = identity("disclosed", "secp384r1");
        var privateCa = issue(disclosed, disclosed, 5);
        var privateLeaf = issue(identity("private", "secp256r1"), disclosed, 6);

        // A copied SKI and a reused key under a different name are both insufficient.
        var collision = issue(identity("issuer", "secp256r1"), root, 7, issuer);
        var renamed = issue(new Identity(new X500Name("CN=renamed"), issuer.key()), root, 8);

        // Record the candidate issuers and their program memberships in an offline snapshot.
        Path snapshot =
                snapshot(
                        temp.resolve("custom.json.gz"),
                        List.of(
                                entry(anchor, List.of("Mozilla", "Apple"), List.of()),
                                entry(collision, List.of(), List.of("Microsoft")),
                                entry(renamed, List.of(), List.of("Apple")),
                                entry(
                                        intermediate,
                                        List.of(),
                                        List.of("Chrome"),
                                        fingerprint(anchor)),
                                entry(privateCa, List.of(), List.of())));

        // Leave the intermediate out of the scan so the snapshot supplies the issuer details.
        Path files = Files.createDirectory(temp.resolve("certificates"));
        Files.writeString(
                files.resolve("bundle.pem"),
                pem(service) + pem(anchor) + pem(reissued) + pem(privateLeaf));
        Files.write(files.resolve("forged.crt"), forged);

        var report =
                CommandResult.scan(
                        "dir", files, temp.resolve("offline.json"), "--ccadb", snapshot.toString());
        assertEquals(7, report.findValues("certificateProperties").size());
        assertEquals(List.of("2025-01-02"), properties(report.get("metadata"), "ccadbDate"));

        // Only the exact root in the snapshot should inherit its program memberships.
        var rootNode = certificate(report, anchor);
        assertEquals(List.of("Mozilla", "Apple"), properties(rootNode, "rootPrograms"));
        assertTrue(properties(rootNode, "trustAnchor").isEmpty());
        assertTrue(properties(certificate(report, reissued), "rootPrograms").isEmpty());

        // The external issuer links back to the exact scanned root, retaining its evidence.
        var child = certificate(report, service);
        var external = certificate(report, intermediate);
        assertIssuers(report, child, external);
        assertIssuers(report, external, rootNode);
        assertEquals(List.of("Chrome"), properties(external, "intermediatePrograms"));
        assertEquals(List.of("ccadb"), properties(external, "source"));
        assertTrue(properties(rootNode, "source").isEmpty());
        assertEquals("bundle.pem", location(rootNode));
        assertEquals("ECDSA-secp256r1-SHA-256", signature(report, child));
        assertEquals("ECDSA-secp384r1-SHA-256", signature(report, external));
        assertFalse(report.toString().contains("cbomkit:publicIssuer"));

        // A disclosed CA can sign a certificate without belonging to a public program.
        var invalid = certificate(report, new X509CertificateHolder(forged));
        assertIssuers(report, invalid);
        assertEquals("ECDSA-SHA-256", signature(report, invalid));
        var disclosedNode = certificate(report, privateCa);
        assertIssuers(report, certificate(report, privateLeaf), disclosedNode);
        assertTrue(properties(disclosedNode, "rootPrograms").isEmpty());
        assertTrue(properties(disclosedNode, "intermediatePrograms").isEmpty());
        assertEquals(List.of("true"), properties(disclosedNode, "selfSigned"));

        // A scanned copy of the issuer should become a link to a local component.
        Files.write(files.resolve("issuer.der"), intermediate.getEncoded());
        var local =
                CommandResult.scan(
                        "dir", files, temp.resolve("local.json"), "--ccadb", snapshot.toString());

        var ca = certificate(local, intermediate);
        assertEquals(7, local.findValues("certificateProperties").size());
        assertEquals("issuer.der", location(ca));
        assertTrue(properties(ca, "source").isEmpty());
        assertEquals(List.of("Chrome"), properties(ca, "intermediatePrograms"));
        assertTrue(properties(ca, "rootPrograms").isEmpty());
        assertFalse(local.toString().contains("cbomkit:publicIssuer"));
        assertIssuers(local, certificate(local, service), ca);
        assertIssuers(local, certificate(local, new X509CertificateHolder(forged)));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void publicIssuersShareAKeyButKeepTheirOwnProgramsAndEvidence(Version version)
            throws Exception {
        // One program lists the issuer as both a root and a cross-signed intermediate.
        var issuer = identity("issuer", "secp384r1");
        var other = identity("other", "secp256r1");
        var root = issue(issuer, issuer, 1);
        var cross = issue(issuer, other, 2);
        var leaf = issue(identity("leaf", "secp256r1"), issuer, 3);

        // The cross-sign lists no parent, even though the snapshot contains a matching key.
        Path snapshot =
                snapshot(
                        temp.resolve("custom.json.gz"),
                        List.of(
                                entry(root, List.of("Apple", "Mozilla"), List.of()),
                                entry(cross, List.of(), List.of("Chrome", "Mozilla")),
                                entry(issueCa(other, other, 4), List.of("Apple"), List.of())));

        // Scan the leaf alone with the same offline snapshot in both modes.
        Path files = Files.createDirectory(temp.resolve("files"));
        Files.write(files.resolve("leaf.der"), leaf.getEncoded());
        Path layout = temp.resolve("layout");
        OciImages.write(layout, Map.of("leaf.der", leaf.getEncoded()));
        String[] options = {
            "--ccadb", snapshot.toString(), "--spec-version", version.getVersionString()
        };
        Path directory = temp.resolve("dir.json");
        Path image = temp.resolve("image.json");
        CommandResult.scan("dir", files, directory, options);
        CommandResult.scan("image", layout, image, options);
        var report = PackagedCli.readReport(directory, version);
        assertEquals(graph(report), graph(PackagedCli.readReport(image, version)));

        // Keep programs on the exact issuer, even when the same program lists both.
        var child = certificate(report, leaf);
        var anchor = certificate(report, root);
        var intermediate = certificate(report, cross);
        assertEquals(3, report.findValues("certificateProperties").size());
        assertIssuers(report, child, anchor, intermediate);
        assertIssuers(report, anchor);
        assertIssuers(report, intermediate);
        assertEquals(List.of("Apple", "Mozilla"), properties(anchor, "rootPrograms"));
        assertTrue(properties(anchor, "intermediatePrograms").isEmpty());
        assertEquals(
                List.of("Chrome", "Mozilla"), properties(intermediate, "intermediatePrograms"));
        assertTrue(properties(intermediate, "rootPrograms").isEmpty());
        assertEquals(List.of("true"), properties(anchor, "selfSigned"));
        assertTrue(properties(intermediate, "selfSigned").isEmpty());

        // The issuer key, its algorithm and the cross-signature occur only in the snapshot.
        var components = byReference(report);
        var key = linkedMaterial(report, anchor, "public-key");
        assertEquals(key, linkedMaterial(report, intermediate, "public-key"));
        var algorithm = algorithm(components, key);
        assertEquals("EC-secp384r1", algorithm.get("name").asText());
        var crossSignature =
                intermediate.at("/cryptoProperties/certificateProperties/signatureAlgorithmRef");
        var references =
                List.of(
                        anchor,
                        intermediate,
                        key,
                        algorithm,
                        components.get(crossSignature.asText()));
        for (var component : components.values()) {
            if (references.contains(component)) {
                assertEquals(List.of("ccadb"), properties(component, "source"));
                assertTrue(component.at("/evidence/occurrences").isMissingNode());
            } else {
                // The leaf shares its signature algorithm and hash with the root.
                assertTrue(properties(component, "source").isEmpty());
                assertEquals("leaf.der", location(component));
                assertEquals(1, component.at("/evidence/occurrences").size());
            }
        }

        // A standalone copy of the key supplies real evidence for both issuers.
        Files.write(files.resolve("issuer.pub"), issuer.key().getPublic().getEncoded());
        var shared = CommandResult.scan("dir", files, temp.resolve("shared.json"), options);
        var scannedKey = linkedMaterial(shared, certificate(shared, root), "public-key");
        assertEquals(2, materials(shared, "public-key").size());
        assertEquals(scannedKey, linkedMaterial(shared, certificate(shared, cross), "public-key"));
        for (var component : List.of(scannedKey, algorithm(byReference(shared), scannedKey))) {
            assertTrue(properties(component, "source").isEmpty());
            assertEquals("issuer.pub", location(component));
            assertEquals(1, component.at("/evidence/occurrences").size());
        }
    }

    @Test
    void selfIssuedSnapshotRecordStopsEvenWhenItsOldSigningKeyIsAvailable() throws Exception {
        // The rollover and original share a name, but the original key signed both certificates.
        var old = identity("root", "secp384r1");
        var replacement = identity("root", "secp256r1");
        var original = issueCa(old, old, 1);
        var rollover = issueCa(replacement, old, 2);
        var leaf = issue(identity("leaf", "secp384r1"), replacement, 3);
        var ccadb =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(rollover, List.of(), List.of(), fingerprint(original)),
                                entry(original, List.of("Apple"), List.of())));

        // The rollover verifies the leaf but cannot verify itself.
        var files = Files.createDirectory(temp.resolve("files"));
        Files.write(files.resolve("leaf.der"), leaf.getEncoded());
        var report =
                CommandResult.scan(
                        "dir", files, temp.resolve("report.json"), "--ccadb", ccadb.toString());
        var issuer = certificate(report, rollover);
        assertEquals(2, report.findValues("certificateProperties").size());
        assertIssuers(report, certificate(report, leaf), issuer);
        assertIssuers(report, issuer);
        assertTrue(properties(issuer, "selfSigned").isEmpty());
    }

    @Test
    void snapshotParentUsesScannedTrustVariantsWithoutAddingAPlainCopy() throws Exception {
        // The only local copies of the root carry distinct OpenSSL trust settings.
        var root = identity("root", "secp384r1");
        var issuer = identity("issuer", "secp256r1");
        var anchor = issueCa(root, root, 1);
        var ca = issueCa(issuer, root, 2);
        var leaf = issue(identity("leaf", "secp384r1"), issuer, 3);
        var files = Files.createDirectory(temp.resolve("files"));
        Files.write(files.resolve("leaf.der"), leaf.getEncoded());
        Files.writeString(
                files.resolve("trusted.pem"),
                TrustedCertificates.pem(anchor, List.of("1.3.6.1.5.5.7.3.1"), null, null)
                        + TrustedCertificates.pem(
                                anchor, null, List.of("1.3.6.1.5.5.7.3.1"), null));

        // Match by whole DER even though the component identities include the trust settings.
        var ccadb =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(ca, List.of(), List.of("Apple"), fingerprint(anchor)),
                                entry(anchor, List.of("Apple"), List.of())));
        var report =
                CommandResult.scan(
                        "dir", files, temp.resolve("report.json"), "--ccadb", ccadb.toString());
        String sha256 = fingerprint(anchor);
        var variants =
                byReference(report).values().stream()
                        .filter(c -> properties(c, "certificateSha256").contains(sha256))
                        .toList();
        assertEquals(4, report.findValues("certificateProperties").size());
        assertEquals(2, variants.size());
        assertIssuers(report, certificate(report, ca), variants.toArray(JsonNode[]::new));
        for (var variant : variants) {
            assertEquals("trusted.pem", location(variant));
            assertTrue(properties(variant, "source").isEmpty());
            assertEquals(List.of("Apple"), properties(variant, "rootPrograms"));
        }
    }

    private static void assertIssuers(JsonNode report, JsonNode child, JsonNode... issuers) {
        // Compare issuer references independently of component order.
        Set<String> expected = new HashSet<>();
        for (var issuer : issuers) {
            expected.add(issuer.get("bom-ref").asText());
        }

        // Collect only the child's dependencies that point to certificates.
        var components = byReference(report);
        List<String> dependencies = new ArrayList<>();
        for (var edge : report.get("dependencies")) {
            if (edge.get("ref").equals(child.get("bom-ref"))) {
                for (var ref : edge.get("dependsOn")) {
                    if (components
                            .get(ref.asText())
                            .at("/cryptoProperties/assetType")
                            .asText()
                            .equals("certificate")) {
                        dependencies.add(ref.asText());
                    }
                }
            }
        }

        assertEquals(expected, Set.copyOf(dependencies));
        assertEquals(expected.size(), dependencies.size());

        // CycloneDX 1.7 also represents the relationship on the certificate itself.
        var links = child.at("/cryptoProperties/certificateProperties/relatedCryptographicAssets");
        if (report.get("specVersion").asText().equals("1.6")) {
            assertTrue(links.isMissingNode());
        } else {
            List<String> related = new ArrayList<>();
            for (var link : links) {
                if (link.get("type").asText().equals("issuer")) {
                    related.add(link.get("ref").asText());
                }
            }
            assertEquals(expected, Set.copyOf(related));
            assertEquals(expected.size(), related.size());
        }
    }

    private static List<String> properties(JsonNode node, String name) {
        List<String> values = new ArrayList<>();
        for (var property : node.path("properties")) {
            if (property.get("name").asText().equals("cbomkit:" + name)) {
                values.add(property.get("value").asText());
            }
        }

        return values;
    }

    private static String signature(JsonNode report, JsonNode certificate) {
        var ref = certificate.at("/cryptoProperties/certificateProperties/signatureAlgorithmRef");
        return byReference(report).get(ref.asText()).get("name").asText();
    }

    private static JsonNode certificate(JsonNode report, X509CertificateHolder holder)
            throws Exception {
        String name = "certificate@id:" + fingerprint(holder);
        return byReference(report).values().stream()
                .filter(c -> c.get("name").asText().equals(name))
                .findFirst()
                .orElseThrow();
    }

    private static String pem(X509CertificateHolder holder) throws Exception {
        return Pkcs7Bundles.pem("CERTIFICATE", holder.getEncoded());
    }
}
