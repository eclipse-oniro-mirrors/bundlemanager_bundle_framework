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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_ASSET_DL_WRAPPER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_ASSET_DL_WRAPPER_H

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace OHOS {
namespace AppExecFwk {

// Wrapper-local failure codes; they do not collide with the so's own codes.
enum AssetDlErrorCode : int32_t {
    // The operator so is absent on this product (the asset component is not shipped).
    ERR_ASSET_SO_LOAD_FAILED = -100,
    // The so was loaded but the entry symbol is missing.
    ERR_ASSET_SYMBOL_NOT_FOUND = -101,
};

// C ABI exported by the asset dlopen operator (base/security/asset,
// interfaces/inner_kits/dl_operator/asset/inc/asset_dl_operator.h). Declared
// locally on purpose: the asset component already depends on bundle_framework,
// so a reverse header dependency would close a component cycle. Keep these
// declarations in sync with the asset-side header.
// Migrate the data keyed by the candidate old appIds to the new appId; a
// candidate without data is a no-op on the asset side. Returns 0 on success.
// oldAppIds is nullptr when there are no candidates; otherwise oldAppIdList
// holds oldAppIdCount entries and the entries and their strings stay valid
// for the duration of the call. The struct and the alias are at namespace
// scope because the test seam below uses them as parameter types.
struct AssetOldAppIdList {
    const char *const *oldAppIdList;
    uint32_t oldAppIdCount;
};

using AssetUpdateAppIdFunc = int32_t (*)(const char *newAppId, const AssetOldAppIdList *oldAppIds,
    int32_t userId, const char *bundleName, int32_t appIndex);

// Loads the asset dl operator per call and closes the handle right after:
// an appId change is rare, so the reload cost is irrelevant. The load uses
// RTLD_NODELETE, so the code stays mapped after dlclose: the operator so is
// still expected to stay dlclose-safe (no self-owned threads, no registered
// callbacks, no state surviving the call), but a contract violation now
// leaks pages instead of executing unmapped code in this process.
class AssetDlWrapper {
public:
    static AssetDlWrapper &GetInstance();

    // Notify the asset service that the appId of an installed bundle changed:
    // data keyed by the candidate old appIds is migrated to the new appId.
    // Best-effort: returns 0 on success and a non-zero code otherwise; the
    // caller must only log the failure and never fail the install flow.
    int32_t UpdateAppId(const std::string &newAppId, const std::vector<std::string> &oldAppIds,
        int32_t userId, const std::string &bundleName, int32_t appIndex);

private:
    AssetDlWrapper() = default;
    ~AssetDlWrapper() = default;

    AssetDlWrapper(const AssetDlWrapper &) = delete;
    AssetDlWrapper &operator=(const AssetDlWrapper &) = delete;
    AssetDlWrapper(AssetDlWrapper &&) = delete;
    AssetDlWrapper &operator=(AssetDlWrapper &&) = delete;

    // Test seam: override the production resolution; nullptr restores it.
    // Private on purpose: production code must not hijack this CFI-exempt
    // call target; tests use the private-public idiom.
    void SetUpdateAppIdFuncForTest(AssetUpdateAppIdFunc func);

    std::mutex mutex_;
    // The test injection slot; production calls never store anything here.
    AssetUpdateAppIdFunc updateAppIdFunc_ = nullptr;
};

}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_ASSET_DL_WRAPPER_H
