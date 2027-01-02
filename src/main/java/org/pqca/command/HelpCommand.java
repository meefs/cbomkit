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
import java.util.List;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.PositionalParamSpec;
import picocli.CommandLine.UnmatchedArgumentException;

public final class HelpCommand implements Runnable {
    @Nonnull private final CommandSpec spec = CommandSpec.wrapWithoutInspection(this);

    private HelpCommand() {}

    @Nonnull
    public static CommandSpec group(@Nonnull String name) {
        return new HelpCommand().spec.name(name);
    }

    @Nonnull
    public static CommandLine create() {
        // Picocli's built-in help command accepts only one subcommand name.
        var spec = group("help");
        spec.addPositional(
                PositionalParamSpec.builder()
                        .index("0..*")
                        .arity("0..*")
                        .type(String[].class)
                        .paramLabel("COMMAND")
                        .description("Command to describe, for example 'scan image'.")
                        .build());

        // With no command path, show the same overview as cbomkit --help.
        spec.usageMessage()
                .description("Show help for a command.")
                .footerHeading("%nExamples:%n")
                .footer("  cbomkit help scan code", "  cbomkit help eval");
        return new CommandLine(spec);
    }

    @Override
    public void run() {
        // A bare command group shows its own usage.
        var command = spec.commandLine();
        if (spec.positionalParameters().isEmpty()) {
            command.usage(command.getOut());
            return;
        }

        // Resolve the path against registered commands without parsing or executing a scan.
        var target = command.getParent();
        for (String name : command.getParseResult().matchedPositionalValue(0, new String[0])) {
            var child = target.getSubcommands().get(name);
            if (child == null) {
                throw new UnmatchedArgumentException(target, List.of(name));
            }
            target = child;
        }
        target.usage(command.getOut());
    }
}
