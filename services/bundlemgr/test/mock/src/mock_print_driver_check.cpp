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

#include "mock_print_driver_check.h"

#include <dlfcn.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>

extern "C" {
void *RealDlopen(const char *file, int mode) __asm__("__real_dlopen");
void *RealDlsym(void *handle, const char *symbolName) __asm__("__real_dlsym");
int RealDlclose(void *handle) __asm__("__real_dlclose");
char *RealDlerror() __asm__("__real_dlerror");
}

extern "C" {
struct PrintDriverInfo {
    const char *bundleName;
    const char *appIdentifier;
    const char *versionName;
    uint32_t versionCode;
    const char *const *permissions;
    uint32_t permissionCount;
};
}

#if defined(__LP64__)
static_assert(sizeof(PrintDriverInfo) == 48, "PrintDriverInfo layout drifted from driver_installer.cpp");
static_assert(offsetof(PrintDriverInfo, bundleName) == 0, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, appIdentifier) == 8, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, versionName) == 16, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, versionCode) == 24, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, permissions) == 32, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, permissionCount) == 40, "PrintDriverInfo layout drifted");
#else
static_assert(sizeof(PrintDriverInfo) == 24, "PrintDriverInfo layout drifted from driver_installer.cpp");
static_assert(offsetof(PrintDriverInfo, bundleName) == 0, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, appIdentifier) == 4, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, versionName) == 8, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, versionCode) == 12, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, permissions) == 16, "PrintDriverInfo layout drifted");
static_assert(offsetof(PrintDriverInfo, permissionCount) == 20, "PrintDriverInfo layout drifted");
#endif

namespace OHOS {
namespace AppExecFwk {
namespace PrintDriverCheckMock {
namespace {
constexpr const char* PRINT_DRIVER_CHECK_SO_PATH = "/system/lib64/platformsdk/libprint_driver_install_check.z.so";
constexpr const char* SYMBOL_PRINT_DRIVER_CHECK = "IsInstallAllowedByPrint";
constexpr const char* MOCK_DLOPEN_ERROR = "mock dlopen failed";
constexpr const char* MOCK_DLSYM_ERROR = "mock dlsym failed";
constexpr size_t ERROR_BUFFER_LEN = 128;

std::mutex g_mutex;
DlMode g_dlMode = DlMode::MOCK_LIB;
int32_t g_mockResult = 0;
int32_t g_checkCallCount = 0;
int32_t g_dlopenCount = 0;
MockDriverInfo g_lastDriverInfo;
std::string g_pendingError;

void *CheckLibSentinel()
{
    static const char sentinel = 0;
    return const_cast<char *>(&sentinel);
}

int32_t MockIsInstallAllowedByPrint(const PrintDriverInfo *info)
{
    std::lock_guard<std::mutex> lock(g_mutex);
    ++g_checkCallCount;
    if (info != nullptr) {
        g_lastDriverInfo.bundleName = (info->bundleName != nullptr) ? info->bundleName : "";
        g_lastDriverInfo.appIdentifier = (info->appIdentifier != nullptr) ? info->appIdentifier : "";
        g_lastDriverInfo.versionName = (info->versionName != nullptr) ? info->versionName : "";
        g_lastDriverInfo.versionCode = info->versionCode;
        g_lastDriverInfo.permissions.clear();
        for (uint32_t i = 0; (i < info->permissionCount) && (info->permissions != nullptr); ++i) {
            if (info->permissions[i] != nullptr) {
                g_lastDriverInfo.permissions.emplace_back(info->permissions[i]);
            }
        }
    }
    return g_mockResult;
}
}  // namespace

void SetMockResult(int32_t result)
{
    std::lock_guard<std::mutex> lock(g_mutex);
    g_mockResult = result;
}

void SetDlMode(DlMode mode)
{
    std::lock_guard<std::mutex> lock(g_mutex);
    g_dlMode = mode;
}

MockDriverInfo GetLastDriverInfo()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_lastDriverInfo;
}

int32_t GetCheckCallCount()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_checkCallCount;
}

int32_t GetDlopenCount()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_dlopenCount;
}

void Reset()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    g_dlMode = DlMode::MOCK_LIB;
    g_mockResult = 0;
    g_checkCallCount = 0;
    g_dlopenCount = 0;
    g_lastDriverInfo = MockDriverInfo();
    g_pendingError.clear();
}

void *HookDlopen(const char *file, int mode) __asm__("__wrap_dlopen");
void *HookDlsym(void *handle, const char *symbolName) __asm__("__wrap_dlsym");
int HookDlclose(void *handle) __asm__("__wrap_dlclose");
char *HookDlerror() __asm__("__wrap_dlerror");

void *HookDlopen(const char *file, int mode)
{
    DlMode dlMode = DlMode::REAL;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_pendingError.clear();
        dlMode = g_dlMode;
    }
    if ((file == nullptr) || (strcmp(file, PRINT_DRIVER_CHECK_SO_PATH) != 0)) {
        return RealDlopen(file, mode);
    }
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        ++g_dlopenCount;
    }
    if (dlMode == DlMode::REAL) {
        return RealDlopen(file, mode);
    }
    if (dlMode == DlMode::FAIL) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_pendingError = MOCK_DLOPEN_ERROR;
        return nullptr;
    }
    return CheckLibSentinel();
}

void *HookDlsym(void *handle, const char *symbolName)
{
    DlMode dlMode = DlMode::REAL;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_pendingError.clear();
        dlMode = g_dlMode;
    }
    if ((handle == nullptr) || (symbolName == nullptr) || (handle != CheckLibSentinel())) {
        return RealDlsym(handle, symbolName);
    }
    if ((dlMode == DlMode::MOCK_LIB) && (strcmp(symbolName, SYMBOL_PRINT_DRIVER_CHECK) == 0)) {
        return reinterpret_cast<void *>(&MockIsInstallAllowedByPrint);
    }
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_pendingError = MOCK_DLSYM_ERROR;
    }
    return nullptr;
}

int HookDlclose(void *handle)
{
    if (handle == CheckLibSentinel()) {
        return 0;
    }
    return RealDlclose(handle);
}

char *HookDlerror()
{
    static thread_local char errorBuffer[ERROR_BUFFER_LEN];
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_pendingError.empty()) {
            size_t len = g_pendingError.size() < (ERROR_BUFFER_LEN - 1) ? g_pendingError.size()
                : (ERROR_BUFFER_LEN - 1);
            g_pendingError.copy(errorBuffer, len);
            errorBuffer[len] = '\0';
            g_pendingError.clear();
            return errorBuffer;
        }
    }
    return RealDlerror();
}
}  // namespace PrintDriverCheckMock
}  // namespace AppExecFwk
}  // namespace OHOS
