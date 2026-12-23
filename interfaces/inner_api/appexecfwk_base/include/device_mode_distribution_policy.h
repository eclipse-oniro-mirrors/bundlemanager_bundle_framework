/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef FOUNDATION_APPEXECFWK_INTERFACES_INNERKITS_APPEXECFWK_BASE_INCLUDE_DEVICE_MODE_DISTRIBUTION_POLICY_H
#define FOUNDATION_APPEXECFWK_INTERFACES_INNERKITS_APPEXECFWK_BASE_INCLUDE_DEVICE_MODE_DISTRIBUTION_POLICY_H

#include <cstdint>

namespace OHOS::AppExecFwk {
// Device mode distribution policy for dual-mode (2IN1/TABLET) scenarios.
// Values are consecutive integers (mutually exclusive, no bitwise-or combination).
enum class DeviceModeDistributionPolicy : int32_t {
    UNSPECIFIED = 0,                              // Unspecified policy (default)
    MAIN_ONLY = 1,                                // Primary-mode only
    SUB_ONLY = 2,                                 // Secondary-mode only
    UNIVERSAL_IDENTICAL_PACKAGE = 3,              // Universal, identical package body
    UNIVERSAL_DIFFERENT_PACKAGE = 4,              // Universal, different package body
    PARTIAL_COMPATIBLE_IDENTICAL_PACKAGE = 5,     // Partial-compatible, identical package body
    PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE = 6,     // Partial-compatible, different package body
    FULL_COMPATIBLE_IDENTICAL_PACKAGE = 7,        // Full-compatible, identical package body
    FULL_COMPATIBLE_DIFFERENT_PACKAGE = 8,        // Full-compatible, different package body
};
} // namespace OHOS::AppExecFwk

#endif // FOUNDATION_APPEXECFWK_INTERFACES_INNERKITS_APPEXECFWK_BASE_INCLUDE_DEVICE_MODE_DISTRIBUTION_POLICY_H
