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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_BINARY_SECURITY_WRAPPER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_BINARY_SECURITY_WRAPPER_H

#include <shared_mutex>
#include <string>
#include <vector>

#include "appexecfwk_errors.h"
#include "interfaces/hap_verify.h"
#include "permission_bitmap_helper.h"
#include "single_delayed_task_mgr.h"

namespace OHOS {
namespace AppExecFwk {

struct BinFileInfo {
    std::string path;
    int32_t permissionControlMode = 0;
};

// Layout-compatible mirror of HapBinInstallParam defined in
// libsps_binary_security_sdk (the library is loaded via dlopen/dlsym, so the
// SDK header is not visible at compile time; keep field order and types in
// sync with the SDK definition). The SDK declares some members const, which
// are mirrored without const so the caller can assemble the struct field by
// field without changing the memory layout.
struct HapBinInstallParam {
    std::string bundleName;
    std::string appIdentifier;
    int32_t userId = 0;
    int32_t appIndex = 0;
    int32_t sessionId = 0;
    std::vector<BinFileInfo> binFileInfos;
    // opcode bitmap of the bundle's requested permissions (all-zero = none)
    uint32_t permMap[BMS_PERMISSION_BITMAP_WORD_NUM] = {0};
};

class BinarySecurityWrapper {
public:
    static BinarySecurityWrapper& GetInstance();

    ErrCode ProcessHapBinInstall(const HapBinInstallParam &hapBinInstallParam);

    ErrCode ProcessHapBinUninstall(const std::string &bundleName,
        const std::string &appIdentifier, int32_t userId, int32_t appIndex);

    ErrCode RequestIndependentBinarySwitchAsync(int32_t &outSwitchStatus);

    ErrCode CheckHspPluginCertValidity(Security::Verify::HspPlugin &hspPlugin);

    bool CheckAppSideLoadingAsync(int32_t userId);

private:
    BinarySecurityWrapper();
    ~BinarySecurityWrapper() = default;

    BinarySecurityWrapper(const BinarySecurityWrapper&) = delete;
    BinarySecurityWrapper& operator=(const BinarySecurityWrapper&) = delete;
    BinarySecurityWrapper(BinarySecurityWrapper&&) = delete;
    BinarySecurityWrapper& operator=(BinarySecurityWrapper&&) = delete;

    bool LoadLibraryNoLock();
    bool HasNoResolvedSymbolsNoLock() const;
    bool ResolveSymbolNoLock(const char* symbolName, void **func);
    bool ResolveProcessHapBinInstallNoLock();
    bool ResolveProcessHapBinUninstallNoLock();
    bool ResolveRequestIndependentBinarySwitchAsyncNoLock();
    bool ResolveCheckHspPluginCertValidityNoLock();
    bool ResolveCheckAppSideLoadingAsyncNoLock();
    void UnloadLibraryNoLock();
    void UnloadLibrary();
    void ScheduleUnload();

    using ProcessHapBinInstallFunc = int32_t(*)(const HapBinInstallParam &);
    using ProcessHapBinUninstallFunc = int32_t(*)(const std::string&, const std::string&,
        int32_t, int32_t);
    using RequestIndependentBinarySwitchAsyncFunc = int32_t(*)(int32_t &);
    using CheckHspPluginCertValidityFunc = int32_t(*)(Security::Verify::HspPlugin &);
    using CheckAppSideLoadingAsyncFunc = bool(*)(int32_t);

    mutable std::shared_mutex mutex_;
    void* handle_ = nullptr;
    ProcessHapBinInstallFunc processHapBinInstallFunc_ = nullptr;
    ProcessHapBinUninstallFunc processHapBinUninstallFunc_ = nullptr;
    RequestIndependentBinarySwitchAsyncFunc requestIndependentBinarySwitchAsyncFunc_ = nullptr;
    CheckHspPluginCertValidityFunc checkHspPluginCertValidityFunc_ = nullptr;
    CheckAppSideLoadingAsyncFunc checkAppSideLoadingAsyncFunc_ = nullptr;
    std::shared_ptr<SingleDelayedTaskMgr> delayedTaskMgr_ = nullptr;
};

}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_BINARY_SECURITY_WRAPPER_H
