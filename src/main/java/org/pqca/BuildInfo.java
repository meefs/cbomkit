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

import com.ibm.output.Constants;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.util.Locale;
import java.util.ResourceBundle;

public final class BuildInfo {
    @Nonnull
    public static final CBOMOptions.Tool CBOMKIT =
            new CBOMOptions.Tool(
                    "CBOMkit",
                    "PQCA",
                    ResourceBundle.getBundle("org.pqca.cbomkit", Locale.ROOT).getString("version"));

    @Nonnull
    public static final CBOMOptions.Tool SONAR =
            new CBOMOptions.Tool(
                    Constants.SCANNER_NAME, Constants.SCANNER_VENDOR, Constants.SCANNER_VERSION);

    private BuildInfo() {}
}
