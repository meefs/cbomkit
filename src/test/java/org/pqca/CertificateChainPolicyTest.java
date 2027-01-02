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
import static org.pqca.fixture.IssuerCertificates.*;

import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.eval.Finding;
import org.pqca.eval.PolicyCompiler;

class CertificateChainPolicyTest {
    @Nonnull @TempDir Path temp;

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void p256PolicyChecksEveryIssuerAndExcludesTheSubject(boolean p256Root) throws Exception {
        // Move P-256 between the root and leaf while keeping the intermediate on P-384.
        var root = identity("root", p256Root ? "secp256r1" : "secp384r1");
        var ca = identity("intermediate", "secp384r1");
        var leaf = identity("leaf.example", p256Root ? "secp384r1" : "secp256r1");
        var files =
                Map.of(
                        "root.der", issueCa(root, root, 1).getEncoded(),
                        "intermediate.der", issueCa(ca, root, 2).getEncoded(),
                        "leaf.der", issue(leaf, ca, 3).getEncoded());

        // Run the documented policy against both saved reports, including the CLI exit code.
        var policy =
                Files.writeString(
                        temp.resolve("p256.yaml"),
                        """
                        name: chain-p256@0
                        rule:
                          aggregate:
                            - condition: >-
                                chains.exists(c, c.issuers.exists(i, i.ca && i.?algorithm.orValue('') == 'EC-secp256r1'))
                              output: "{'rule': 'chain-p256', 'message': 'A CA in a chain uses P-256.'}"
                        """);
        for (var report : reports(Version.VERSION_17, files)) {
            var result =
                    CommandResult.run(
                            p256Root ? 3 : 0,
                            "eval",
                            report.toString(),
                            "--policy",
                            policy.toString());
            var findings = ScanReports.JSON.readTree(result.out()).required("findings");
            var locations =
                    findings.valueStream()
                            .map(f -> f.at("/occurrences/0/location").asText())
                            .sorted()
                            .toList();
            assertEquals(p256Root ? List.of("intermediate.der", "leaf.der") : List.of(), locations);
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void crossSignsKeepIndependentPathsBeyondATrustAnchor(Version version) throws Exception {
        // Both certificates for the same intermediate key verify the leaf.
        var first = identity("first", "secp256r1");
        var second = identity("second", "secp384r1");
        var ca = identity("intermediate", "secp384r1");
        var root = issueCa(first, first, 1);
        var other = issueCa(second, second, 2);
        var files =
                Map.of(
                        "a.der", root.getEncoded(),
                        "b.der", other.getEncoded(),
                        "via-a.der", issueCa(ca, first, 3).getEncoded(),
                        "via-b.der", issueCa(ca, second, 4).getEncoded(),
                        "leaf.der", issue(identity("leaf", "secp256r1"), ca, 5).getEncoded());

        // Only the P-384 path ends at a Chrome root.
        var ccadb =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(root, List.of("Mozilla"), List.of()),
                                entry(other, List.of("Chrome"), List.of())));

        // Check both branches without relying on the order of generated references.
        String condition =
                """
                size(chains) == 2 && chains.all(c,
                  c.end == 'root' && size(c.issuers) == 2
                  && c.issuers[0].name == 'CN=intermediate'
                  && c.issuers[0].algorithm == 'EC-secp384r1'
                  && c.issuers.all(i, i.source == 'scan' && i['bom-ref'] in byRef
                    && i.caKnown == (bom.specVersion == '1.7') && i.ca == i.caKnown
                    && has(i.notValidBefore) && has(i.notValidAfter)))
                && chains.exists(c, c.issuers[0].trustAnchor
                  && c.issuers[1].name == 'CN=first' && c.issuers[1].sha256 == '%s'
                  && c.issuers[1].rootPrograms == ['Mozilla']
                  && c.issuers[1].curve == 'secp256r1'
                  && (bom.specVersion == '1.6' ? !has(c.issuers[1].ellipticCurve)
                    : c.issuers[1].ellipticCurve == 'nist/P-256'))
                && chains.exists(c, !c.issuers[0].trustAnchor
                  && c.issuers[1].name == 'CN=second'
                  && c.issuers[1].rootPrograms == ['Chrome']
                  && c.issuers.all(i, i.algorithm == 'EC-secp384r1'))
                """
                        .formatted(fingerprint(root));
        assertOnlyLeafMatches(
                condition,
                reports(version, files, "--trust-store", "via-a.der", "--ccadb", ccadb.toString()));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void leafAloneReachesBothTheListedRootAndItsCrossSign(Version version) throws Exception {
        // Only the cross-signed copy of the P-384 root leads to the P-256 CA.
        var p256 = identity("P-256", "secp256r1");
        var p384 = identity("P-384", "secp384r1");
        var ca = identity("intermediate", "secp384r1");
        var root = issueCa(p384, p384, 1);
        var other = issueCa(p256, p256, 2);
        var cross = issueCa(p384, p256, 3);
        var intermediate = issueCa(ca, p384, 4);
        var leaf = issue(identity("leaf", "secp384r1"), ca, 5);

        // CCADB lists only the self-signed copy as the intermediate's parent.
        var ccadb =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(
                                        intermediate,
                                        List.of(),
                                        List.of("Chrome"),
                                        fingerprint(root)),
                                entry(root, List.of("Chrome"), List.of()),
                                entry(cross, List.of(), List.of("Apple"), fingerprint(other)),
                                entry(other, List.of("Apple"), List.of())));

        // The paths retain the exact certificates, their program roles and the issuer keys.
        String condition =
                """
                size(chains) == 2 && chains.all(c, c.end == 'root'
                  && c.issuers[0].name == 'CN=intermediate'
                  && c.issuers[0].intermediatePrograms == ['Chrome']
                  && c.issuers[1].algorithm == 'EC-secp384r1'
                  && c.issuers.all(i, i.source == 'ccadb' && !i.trustAnchor
                    && i.caKnown == (bom.specVersion == '1.7') && i.ca == i.caKnown
                    && has(i.notValidBefore) && has(i.notValidAfter)
                    && !has(byRef[i['bom-ref']].evidence)))
                && chains.exists(c, size(c.issuers) == 2 && c.issuers[1].sha256 == '%s'
                  && c.issuers[1].rootPrograms == ['Chrome'])
                && chains.exists(c, size(c.issuers) == 3 && c.issuers[1].sha256 == '%s'
                  && c.issuers[1].intermediatePrograms == ['Apple']
                  && c.issuers[2].rootPrograms == ['Apple']
                  && c.issuers[2].algorithm == 'EC-secp256r1')
                """
                        .formatted(fingerprint(root), fingerprint(cross));
        assertOnlyLeafMatches(
                condition,
                reports(
                        version,
                        Map.of("leaf.der", leaf.getEncoded()),
                        "--ccadb",
                        ccadb.toString()));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void unpublishedParentLeavesAMissingPathEvenWithProgramMembership(Version version)
            throws Exception {
        // A certificate with the correct key is available, but the listed parent is absent.
        var root = identity("root", "secp256r1");
        var ca = identity("intermediate", "secp384r1");
        var intermediate = issueCa(ca, root, 1);
        var leaf = issue(identity("leaf", "secp384r1"), ca, 2);
        var ccadb =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(intermediate, List.of(), List.of("Apple"), "ab".repeat(32)),
                                entry(issueCa(root, root, 3), List.of("Apple"), List.of())));

        // Neither program membership nor an unrelated record can complete the path.
        String condition =
                """
                size(chains) == 1 && chains[0].end == 'missing' && size(chains[0].issuers) == 1
                && chains[0].issuers[0].intermediatePrograms == ['Apple']
                && chains[0].issuers[0].source == 'ccadb'
                """;
        assertOnlyLeafMatches(
                condition,
                reports(
                        version,
                        Map.of("leaf.der", leaf.getEncoded()),
                        "--ccadb",
                        ccadb.toString()));
    }

    @Test
    void missingAndCyclicBranchesDoNotHideACompletePublicPath() throws Exception {
        // A and B cross-sign each other. The same B key also has a self-signed root.
        var a = identity("A", "secp384r1");
        var b = identity("B", "secp256r1");
        var leaf = issue(identity("leaf", "secp384r1"), a, 1);
        var first = issueCa(a, b, 2);
        var second = issueCa(b, a, 3);
        var root = issueCa(b, b, 4);

        // Reject listed parents with the wrong signing key or the wrong subject name.
        var wrongKey = issue(identity("B", "secp256r1"), b, 5, b);
        var wrongName = issue(new Identity(a.name(), b.key()), b, 6);
        var ccadb =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(
                                        first,
                                        List.of(),
                                        List.of("Apple"),
                                        fingerprint(wrongKey),
                                        fingerprint(wrongName),
                                        "ab".repeat(32),
                                        fingerprint(second),
                                        fingerprint(root)),
                                entry(second, List.of(), List.of(), fingerprint(first)),
                                entry(root, List.of("Apple"), List.of()),
                                entry(wrongKey, List.of(), List.of()),
                                entry(wrongName, List.of(), List.of())));

        // The two listed B parents share a key. Each path must appear only once.
        String condition =
                """
                size(chains) == 3
                && chains.exists(c, c.end == 'missing' && size(c.issuers) == 1)
                && chains.exists(c, c.end == 'cycle' && size(c.issuers) == 2)
                && chains.exists(c, c.end == 'root' && size(c.issuers) == 2
                  && c.issuers[1].rootPrograms == ['Apple'])
                """;
        assertOnlyLeafMatches(
                condition,
                reports(
                        Version.VERSION_17,
                        Map.of("leaf.der", leaf.getEncoded()),
                        "--ccadb",
                        ccadb.toString()));
    }

    private void assertOnlyLeafMatches(String condition, List<Path> reports) throws Exception {
        // Evaluate the same compiled expression against the directory and image reports.
        var policy =
                PolicyCompiler.compile(
                        Files.writeString(
                                temp.resolve("chains.yaml"),
                                """
                                name: inspect
                                rule:
                                  match:
                                    - condition: >-
                                %s
                                      output: "{'rule': 'matched', 'message': component.cryptoProperties.certificateProperties.subjectName}"
                                """
                                        .formatted(condition.indent(8))));
        for (var report : reports) {
            var findings = policy.evaluate(report).findings();
            assertEquals(List.of("CN=leaf"), findings.stream().map(Finding::message).toList());
        }
    }

    private List<Path> reports(Version version, Map<String, byte[]> files, String... options)
            throws Exception {
        // Keep the same target paths and scan options for both commands.
        Path root = Files.createDirectory(temp.resolve("files"));
        for (var file : files.entrySet()) {
            Files.write(root.resolve(file.getKey()), file.getValue());
        }
        Path layout = temp.resolve("layout");
        OciImages.write(layout, files);

        // Compare the saved graphs independently of the policy's assertions.
        var args = new ArrayList<>(List.of("--spec-version", version.getVersionString()));
        args.addAll(List.of(options));
        Path directory = temp.resolve("dir.json");
        Path image = temp.resolve("image.json");
        var dirReport = CommandResult.scan("dir", root, directory, args.toArray(String[]::new));
        var imageReport = CommandResult.scan("image", layout, image, args.toArray(String[]::new));
        assertEquals(ScanReports.graph(dirReport), ScanReports.graph(imageReport));
        return List.of(directory, image);
    }
}
