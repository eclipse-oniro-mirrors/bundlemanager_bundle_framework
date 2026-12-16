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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INCLUDE_BMS_EXTENSION_TEST_ENV_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INCLUDE_BMS_EXTENSION_TEST_ENV_H

#include <unistd.h>

namespace OHOS {
namespace AppExecFwk {
// Path of the configuration that describes the BMS extension on the device image.
constexpr const char* BMS_EXTENSION_CONFIG_PATH = "/system/etc/app/bms-extensions.json";

/**
 * @brief Checks whether the device image provides the BMS extension configuration.
 *
 * The BMS extension is an optional component: whether it exists is decided by the image rather
 * than by the CPU architecture, so unit tests select their expectations with this function at
 * run time. The configuration file is on the read-only system partition, so it is neither
 * created nor removed while the tests are running.
 * The result is probed once per process and cached in a function-local const static: it is
 * initialised once (C++11 magic statics) and never modified afterwards, so the function can be
 * called from any thread. Any failure of access() is treated as "configuration not available".
 */
[[nodiscard]] inline bool HasBmsExtensionConfig() noexcept
{
    static const bool available = access(BMS_EXTENSION_CONFIG_PATH, F_OK) == 0;
    return available;
}
}  // namespace AppExecFwk
}  // namespace OHOS

#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INCLUDE_BMS_EXTENSION_TEST_ENV_H
