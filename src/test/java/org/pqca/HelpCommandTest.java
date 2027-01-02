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

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HelpCommandTest {
    @Test
    void bareGroupsPrintHelpToStdout() {
        // The default entry point and the explicit help command share one overview.
        var root = run(0);
        assertTrue(root.err().isEmpty(), root::err);
        assertEquals(run(0, "--help"), root);
        assertEquals(run(0, "help"), root);
        assertTrue(root.out().contains("cbomkit help scan code"));
        assertTrue(root.out().contains("https://github.com/cbomkit/cbomkit"));

        // Both overviews show a complete invocation for each built-in scanner.
        var scan = run(0, "scan");
        assertTrue(scan.err().isEmpty(), scan::err);
        assertEquals(run(0, "scan", "-h"), scan);
        for (String example :
                List.of(
                        "cbomkit scan code . -o code.json",
                        "cbomkit scan dir ./rootfs -o dir.json",
                        "cbomkit scan image docker.io/library/nginx:alpine -o image.json")) {
            assertTrue(scan.out().contains(example), scan::out);
            assertTrue(root.out().contains(example), root::out);
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {"scan", "scan code", "scan dir", "scan image", "eval", "version", "help"})
    void helpResolvesTheSamePageAsTheFlag(String path) {
        var help = run(0, ("help " + path).split(" "));
        assertTrue(help.err().isEmpty(), help::err);
        assertEquals(run(0, (path + " --help").split(" ")), help);
        assertTrue(help.out().contains("Examples:"), help::out);
        assertTrue(help.out().contains("Options:"), help::out);
    }

    @Test
    void nestedTyposSuggestACompleteCommand() {
        var result = run(2, "help", "scan", "ddir");
        assertEquals(run(2, "scan", "ddir"), result);
        assertTrue(result.out().isEmpty(), result::out);
        assertEquals(
                List.of(
                        "[ERROR] Unknown command: 'ddir'",
                        "Did you mean 'cbomkit scan dir'?",
                        "Run 'cbomkit scan --help' for usage."),
                result.err().lines().toList());
    }

    @Test
    void aMisspelledRequiredOptionGetsASuggestion() {
        var result = run(2, "eval", "report.json", "--polciy", "policy.yaml");
        assertTrue(result.out().isEmpty(), result::out);
        assertEquals(
                List.of(
                        "[ERROR] Unknown option: '--polciy'",
                        "Did you mean '--policy'?",
                        "Run 'cbomkit eval --help' for usage."),
                result.err().lines().toList());
    }

    @Test
    void ambiguousOptionsKeepAllMatchesAndUnrelatedOptionsGetNoSuggestion() {
        // Both options start with the same prefix.
        var ambiguous = run(2, "scan", "dir", ".", "--s", "-o", "dir.json");
        assertTrue(
                ambiguous.err().contains("Did you mean '--spec-version' or '--show-skipped'?"),
                ambiguous::err);

        // With no match, only the diagnostic and help hint remain.
        var unknown = run(2, "scan", "dir", ".", "--unrelated", "-o", "dir.json");
        assertEquals(
                List.of(
                        "[ERROR] Unknown option: '--unrelated'",
                        "Run 'cbomkit scan dir --help' for usage."),
                unknown.err().lines().toList());
    }

    @Test
    void invalidArgumentsPointToTheRelevantHelpWithoutPrintingIt() {
        // Missing scan inputs still fail, even though bare command groups show help.
        var missing = run(2, "scan", "dir");
        assertTrue(missing.out().isEmpty(), missing::out);
        assertTrue(missing.err().contains("--output") && missing.err().contains("DIRECTORY"));
        assertEquals(2, missing.err().lines().count());

        // Escape the invalid value without splitting the error across lines.
        var invalid = run(2, "scan", "dir", ".", "-o", "report.json", "--confidence", "bad\nvalue");
        assertTrue(invalid.out().isEmpty(), invalid::out);
        assertTrue(invalid.err().contains("low, medium or high"), invalid::err);
        assertTrue(invalid.err().contains("bad\\u{000A}value"), invalid::err);
        assertEquals(
                "Run 'cbomkit scan dir --help' for usage.",
                invalid.err().lines().toList().getLast());
        assertEquals(2, invalid.err().lines().count());
    }
}
