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
package org.pqca.command;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.concurrent.Callable;
import org.pqca.BuildInfo;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.code.CodeScanner;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;

public final class VersionCommand implements Callable<Integer> {
    @Nonnull private final CommandLine command;

    @Nonnull
    public static CommandLine create() {
        return new VersionCommand().command;
    }

    private VersionCommand() {
        var spec = CommandSpec.wrapWithoutInspection(this).name("version");
        spec.usageMessage()
                .description("Show build information, runtime and supported languages.")
                .footerHeading("%nExamples:%n")
                .footer("  cbomkit version", "  cbomkit --version");
        command = new CommandLine(spec);
    }

    @Override
    public Integer call() throws IOException {
        // Include the actual runtime and analyzers, which can vary in custom builds.
        var out = command.getOut();
        out.println("CBOMkit:            " + BuildInfo.CBOMKIT.version());
        out.println("Sonar Cryptography: " + BuildInfo.SONAR.version());
        out.println("Java:               " + System.getProperty("java.version"));
        out.printf(
                "Platform:           %s %s%n",
                System.getProperty("os.name"), System.getProperty("os.arch"));
        out.println("Languages:          " + String.join(", ", CodeScanner.languageNames()));
        out.println("CycloneDX:          " + String.join(", ", ScanOptions.SPEC_VERSIONS));

        // PrintWriter reports write failures through checkError().
        if (out.checkError()) {
            throw new IOException("Could not write version information");
        }
        return CommandLine.ExitCode.OK;
    }
}
