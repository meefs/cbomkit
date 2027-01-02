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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.CommandResult.run;

import com.ibm.output.Constants;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class VersionCommandTest {
    @ParameterizedTest
    @ValueSource(strings = {"-V", "--version", "scan -V", "scan code --version", "eval -V"})
    void standardVersionOptionsBypassRequiredArguments(String args) {
        var result = run(0, args.split(" "));
        assertEquals(
                "cbomkit " + BuildInfo.CBOMKIT.version() + System.lineSeparator(), result.out());
        assertTrue(result.err().isEmpty(), result::err);
    }

    @Test
    void helpShowsTheStandardOptionsAndTheDetailedCommand() {
        // Both the short flag and the detailed command should be discoverable.
        var help = run(0, "--help").out();
        assertTrue(help.contains("-V, --version"), help);
        assertTrue(help.contains("  version  "), help);

        // Lowercase -v is not a version alias.
        assertTrue(run(2, "-v").out().isEmpty());
    }

    @Test
    void versionDescribesTheRunningBuild() {
        // Ignore column padding when comparing the runtime and bundled analyzers.
        var result = run(0, "version");
        assertTrue(result.err().isEmpty(), result::err);
        var lines = result.out().lines().map(line -> line.replaceAll(": +", ": ")).toList();

        // Custom builds can bundle a different set of languages.
        assertEquals(
                List.of(
                        "CBOMkit: " + BuildInfo.CBOMKIT.version(),
                        "Sonar Cryptography: " + Constants.SCANNER_VERSION,
                        "Java: " + System.getProperty("java.version"),
                        "Platform: "
                                + System.getProperty("os.name")
                                + " "
                                + System.getProperty("os.arch"),
                        "Languages: " + String.join(", ", Checkout.bundledLanguages()),
                        "CycloneDX: 1.6, 1.7"),
                lines);
    }
}
