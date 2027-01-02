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

import com.ibm.mapper.utils.DetectionLocation;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.file.detect.postprocess.PublicCertificateAuthorityResolver.IssuerGraph;
import org.pqca.scan.file.material.ObservedCertificate;

class IssuerGraphTest {
    @TempDir Path temp;

    @Test
    void discoversCrossSignsWithoutChangingTheScannedCertificates() throws Exception {
        // The local issuer is known, but its cross-sign and one unpublished parent are not.
        var root = identity("root", "secp384r1");
        var anchor = issueCa(root, root, 1);
        var cross = issueCa(root, identity("other", "secp256r1"), 2);
        var issuer = identity("ca", "secp384r1");
        var ca = issueCa(issuer, root, 3);
        var leaf = issue(identity("leaf", "secp256r1"), issuer, 4);
        var missing = "ab".repeat(32);
        var snapshot =
                snapshot(
                        temp.resolve("ccadb.gz"),
                        List.of(
                                entry(
                                        ca,
                                        List.of(),
                                        List.of("Chrome"),
                                        fingerprint(anchor),
                                        missing),
                                entry(anchor, List.of("Apple"), List.of()),
                                entry(cross, List.of(), List.of("Mozilla"))));

        // The leaf is resolved locally and has no CCADB record. Only the CA needs more links.
        var service = ObservedCertificate.from(leaf, "DER", new DetectionLocation("leaf.der"));
        var child = ObservedCertificate.from(ca, "DER", new DetectionLocation("ca.der"));
        var local = ObservedCertificate.from(anchor, "DER", new DetectionLocation("root.der"));
        var graph = new IssuerGraph(CertificateAuthorityIndex.load(snapshot));
        graph.register(service, true);
        graph.register(child, true);
        graph.register(local, true);
        graph.resolve();

        // Reuse the scanned root and leave its already verified self-signature alone.
        assertEquals(1, graph.references().size());
        var reference = graph.references().getFirst();
        assertEquals(cross, reference.holder());
        assertEquals(
                List.of(new IssuerGraph.Link(child, local), new IssuerGraph.Link(child, reference)),
                graph.links());
        assertEquals(
                List.of(new IssuerGraph.MissingIssuer(child, missing)), graph.missingIssuers());

        // Applying the verified links and program memberships is the resolver's job.
        for (var certificate : List.of(service, child, local, reference)) {
            assertTrue(certificate.node().getIssuers().isEmpty());
            assertTrue(certificate.node().getProperties().isEmpty());
        }
    }
}
