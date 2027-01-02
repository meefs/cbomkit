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
package org.pqca.files;

import jakarta.annotation.Nonnull;
import java.util.function.Predicate;

public record PathFilter(@Nonnull Predicate<String> directories, @Nonnull Predicate<String> files) {
    @Nonnull public static final PathFilter ALL = new PathFilter(path -> true, path -> true);

    @Nonnull
    public PathFilter withoutFile(@Nonnull String path) {
        return new PathFilter(directories, files.and(file -> !file.equals(path)));
    }

    @Nonnull
    public PathFilter withoutDirectoriesNamed(@Nonnull String name) {
        return new PathFilter(
                directories.and(dir -> !dir.equals(name) && !dir.endsWith("/" + name)), files);
    }
}
