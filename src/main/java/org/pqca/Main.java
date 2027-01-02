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

import jakarta.annotation.Nonnull;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.ServiceConfigurationError;
import org.pqca.command.EvalCommand;
import org.pqca.command.HelpCommand;
import org.pqca.command.ScanCommand;
import org.pqca.command.VersionCommand;
import picocli.CommandLine;
import picocli.CommandLine.MissingParameterException;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.ScopeType;
import picocli.CommandLine.UnmatchedArgumentException;

public final class Main {
    private Main() {}

    public static void main(@Nonnull String[] args) {
        // Load the command providers before handing any arguments to picocli.
        CommandLine cli;
        try {
            cli = commandLine();
        } catch (ServiceConfigurationError | CommandLine.InitializationException error) {
            // Startup failed before a configured picocli error writer was available.
            System.err.println(CliLogger.errorMessage(error));
            System.exit(CommandLine.ExitCode.SOFTWARE);
            return;
        }

        // Keep JSON in UTF-8 and let PrintWriter.checkError() detect a broken stdout pipe.
        cli.setOut(new PrintWriter(System.out, true, StandardCharsets.UTF_8));
        System.exit(cli.execute(args));
    }

    @Nonnull
    static CommandLine commandLine() {
        // Share Picocli's standard help and version options with every subcommand.
        var spec =
                HelpCommand.group("cbomkit")
                        .version("cbomkit " + BuildInfo.CBOMKIT.version())
                        .scopeType(ScopeType.INHERIT)
                        .mixinStandardHelpOptions(true);
        spec.usageMessage()
                .description(
                        "Create or evaluate a CycloneDX JSON cryptography bill of materials (CBOM).")
                .commandListHeading("%nCommands:%n")
                .parameterListHeading("%nArguments:%n")
                .optionListHeading("%nOptions:%n");

        // Add the overview after registration so subcommands inherit only the shared headings.
        var cli =
                new CommandLine(spec)
                        .addSubcommand(ScanCommand.create())
                        .addSubcommand(EvalCommand.create())
                        .addSubcommand(VersionCommand.create())
                        .addSubcommand(HelpCommand.create());
        spec.usageMessage()
                .footerHeading("%nExamples:%n")
                .footer(
                        "  cbomkit scan code . -o code.json",
                        "  cbomkit scan dir ./rootfs -o dir.json",
                        "  cbomkit scan image docker.io/library/nginx:alpine -o image.json",
                        "  cbomkit eval code.json --policy policies/no-md5.yaml",
                        "",
                        "Run 'cbomkit help <command>' for details, e.g. 'cbomkit help scan code'.",
                        "Documentation: https://github.com/cbomkit/cbomkit#readme");

        // Route both usage and execution errors through the failing command's writer.
        return cli.setParameterExceptionHandler((error, args) -> usageError(error))
                .setExecutionExceptionHandler((error, command, parsed) -> {
                    command.getErr().println(CliLogger.errorMessage(error));
                    return CommandLine.ExitCode.SOFTWARE;
                });
    }

    private static int usageError(@Nonnull ParameterException error) {
        // Picocli checks required options before reporting a misspelling such as --ouput.
        var command = error.getCommandLine();
        var unmatched = command.getUnmatchedArguments();
        if (error instanceof MissingParameterException
                && !unmatched.isEmpty()
                && unmatched.getFirst().startsWith("-")) {
            error = new UnmatchedArgumentException(command, List.of(unmatched.getFirst()));
        }

        // Describe the first unexpected argument without exposing Picocli's parser index.
        var err = command.getErr();
        if (error instanceof UnmatchedArgumentException unknown) {
            reportUnmatched(unknown);
        } else {
            err.println(CliLogger.errorMessage(error));
        }

        // Keep diagnostics short and point to the full help for this command.
        var spec = command.getCommandSpec();
        err.println("Run '" + spec.qualifiedName() + " --help' for usage.");
        return spec.exitCodeOnInvalidInput();
    }

    private static void reportUnmatched(@Nonnull UnmatchedArgumentException error) {
        // Distinguish unknown names from extra arguments on leaf commands.
        var command = error.getCommandLine();
        var err = command.getErr();
        String value = error.getUnmatched().getFirst();
        if (error.isUnknownOption()) {
            err.println(CliLogger.errorMessage("Unknown option: '" + value + "'"));
        } else if (command.getSubcommands().isEmpty()) {
            err.println(CliLogger.errorMessage("Unexpected argument: '" + value + "'"));
            return;
        } else {
            err.println(CliLogger.errorMessage("Unknown command: '" + value + "'"));
        }

        // Keep all matching options and show the full path for the closest command.
        var suggestions = error.getSuggestions();
        if (!suggestions.isEmpty()) {
            String hint =
                    error.isUnknownOption()
                            ? String.join("' or '", suggestions)
                            : command.getCommandSpec().qualifiedName()
                                    + " "
                                    + suggestions.getFirst();
            err.println("Did you mean '" + hint + "'?");
        }
    }
}
