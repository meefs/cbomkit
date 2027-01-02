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
package org.pqca.eval;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import org.apache.commons.io.function.IOSupplier;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;

final class CbomReader {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    // Jackson closes files it opens, but callers retain their input streams.
                    .disable(StreamReadFeature.AUTO_CLOSE_SOURCE)
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .enable(DeserializationFeature.USE_LONG_FOR_INTS)
                    .build();

    private CbomReader() {}

    @Nonnull
    static CbomInventory read(@Nonnull Path file) throws IOException {
        return read(file.toString(), () -> JSON.readTree(file.toFile()));
    }

    @Nonnull
    static CbomInventory read(@Nonnull InputStream stdin) throws IOException {
        return read("from stdin", () -> JSON.readTree(stdin));
    }

    @Nonnull
    private static CbomInventory read(@Nonnull String source, @Nonnull IOSupplier<JsonNode> input)
            throws IOException {
        try {
            // An upstream failure can leave an empty pipe. Never evaluate it as an empty inventory.
            JsonNode root = input.get();
            if (root.isMissingNode()) {
                throw new IllegalArgumentException("Expected a JSON document, got empty input");
            }

            // Choose the schema from the report's declared CycloneDX version.
            Version version =
                    switch (root.path("specVersion").asText()) {
                        case "1.6" -> Version.VERSION_16;
                        case "1.7" -> Version.VERSION_17;
                        default ->
                                throw new IllegalArgumentException(
                                        "Expected CycloneDX specVersion 1.6 or 1.7");
                    };

            // Validate field shapes before building the component and dependency indexes.
            var errors = new JsonParser().validate(root, version);
            if (!errors.isEmpty()) {
                throw new IllegalArgumentException(errors.getFirst().getMessage());
            }

            return new CbomInventory(JSON.convertValue(root, new TypeReference<>() {}));
        } catch (IOException | IllegalArgumentException error) {
            throw new IOException("Invalid CBOM " + source + ": " + error.getMessage(), error);
        }
    }
}
