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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INCLUDE_MOCK_PRINT_DRIVER_CHECK_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INCLUDE_MOCK_PRINT_DRIVER_CHECK_H

#include <cstdint>
#include <string>
#include <vector>

namespace OHOS {
namespace AppExecFwk {
namespace PrintDriverCheckMock {
enum class DlMode {
    REAL,
    FAIL,
    MOCK_LIB,
    MISSING_SYMBOL,
};

struct MockDriverInfo {
    std::string bundleName;
    std::string appIdentifier;
    std::string versionName;
    uint32_t versionCode = 0;
    std::vector<std::string> permissions;
};

/**
 * @brief Set what the mocked IsInstallAllowedByPrint returns. Values follow the print-side
 *        contract: >= 0 means allowed (0: allow by acl, 1: allow by policy), < 0 means denied.
 */
void SetMockResult(int32_t result);

/**
 * @brief Set how the check library loads, see DlMode.
 * @note In DlMode::MOCK_LIB the check resolves to this test binary's own exported
 *       IsInstallAllowedByPrint entry: the dlopen hook returns a real global-scope
 *       handle (dlopen(nullptr)) and the real dlsym finds the exported entry through
 *       the global search scope. Only the dlopen wrap is load-bearing; the interception
 *       works whether or not the dlsym reference is rebound to __wrap_dlsym at link
 *       time (device test builds do not rebind dlsym, which is why the mock cannot
 *       rely on a fake handle resolved through __wrap_dlsym).
 */
void SetDlMode(DlMode mode);

/**
 * @brief Get the input captured by the most recent mocked IsInstallAllowedByPrint call.
 *        Field values are empty (and permissions empty) when the check has not been called
 *        since the last Reset, or when the check entry received a null pointer.
 */
MockDriverInfo GetLastDriverInfo();

/**
 * @brief Get how many times the mocked IsInstallAllowedByPrint has been called since the
 *        last Reset. Use it to prove that an install result actually went through the print
 *        check instead of a same-error-code producer on the permission stage.
 */
int32_t GetCheckCallCount();

/**
 * @brief Get how many times the check library has been dlopened since the last Reset,
 *        including the attempts that fail in DlMode::FAIL. Use it to prove that the check
 *        was actually attempted on the install path.
 */
int32_t GetDlopenCount();

/**
 * @brief Restore the defaults: MOCK_LIB mode with an allow result.
 * @note Mode switches only affect later dlopen calls: a DriverInstaller that already
 *       holds a check-library handle skips dlopen and keeps resolving the exported mock
 *       entry, so switch modes only while no long-lived DriverInstaller instance is
 *       expected to call the check again.
 */
void Reset();
}  // namespace PrintDriverCheckMock
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INCLUDE_MOCK_PRINT_DRIVER_CHECK_H
