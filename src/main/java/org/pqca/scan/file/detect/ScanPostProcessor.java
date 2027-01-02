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

import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedOpenPgpKey;
import org.pqca.scan.file.material.ObservedOpenPgpSignature;

@FunctionalInterface
public interface ScanPostProcessor<C> {
    void process(@Nonnull C context) throws IOException;

    // FileAnalyzer supplies one set of findings to all processors in registration order.
    interface Findings
            extends PublicIssuerContext,
                    CertificateTrustContext,
                    CmsSignerContext,
                    JarSignatureContext,
                    OpenPgpSignerContext,
                    MetadataContext {}

    interface Certificates {
        @Nonnull
        List<ObservedCertificate> certificates();
    }

    interface CertificateIssuerContext extends Certificates {
        void recordVerifiedIssuer(
                @Nonnull ObservedCertificate child, @Nonnull ObservedCertificate issuer);
    }

    interface PublicIssuerContext extends CertificateIssuerContext, ReportProperties {
        boolean signingKeyKnown(@Nonnull ObservedCertificate certificate);

        void addReferenceCertificate(@Nonnull ObservedCertificate certificate);
    }

    interface CertificateTrustContext extends Certificates {
        @Nonnull
        List<ObservedCertificate> occurrencesOf(@Nonnull ObservedCertificate certificate);

        boolean isTrustAnchor(@Nonnull String path);
    }

    interface CmsSignatures {
        @Nonnull
        List<ObservedCmsSignature> cmsSignatures();
    }

    interface CmsSignerContext extends CmsSignatures, Certificates {}

    interface JarSignatureContext extends CmsSignatures {
        @Nonnull
        Map<String, List<DigestMaterial>> jarManifestDigests();
    }

    interface OpenPgpSignerContext {
        @Nonnull
        List<ObservedOpenPgpKey> openPgpKeys();

        @Nonnull
        List<ObservedOpenPgpSignature> openPgpSignatures();
    }

    interface ReportProperties {
        void addProperty(@Nonnull String name, @Nonnull String value);
    }

    interface MetadataContext extends ReportProperties {
        void addTool(@Nonnull CBOMOptions.Tool tool);
    }

    final class InputException extends IOException {
        public InputException(@Nonnull String message, @Nonnull Throwable cause) {
            super(message, cause);
        }
    }
}
