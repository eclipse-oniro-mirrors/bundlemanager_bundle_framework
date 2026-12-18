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

#include "asset_dl_wrapper.h"

#include <dlfcn.h>

#include "app_log_tag_wrapper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* ASSET_DL_OPERATOR_SO_PATH64 = "/system/lib64/libasset_dl_operator.dylib.so";
constexpr const char* ASSET_DL_OPERATOR_SO_PATH = "/system/lib/libasset_dl_operator.dylib.so";
constexpr const char* ASSET_UPDATE_APP_ID_SYMBOL = "AssetUpdateAppId";
// RTLD_NODELETE keeps the mapping after dlclose: the operator so is trusted
// to be dlclose-safe, but a future revision violating that contract (a
// leftover thread or callback) must not run unmapped code in this process.
constexpr int ASSET_DLOPEN_FLAGS = RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE;
}  // namespace

AssetDlWrapper &AssetDlWrapper::GetInstance()
{
    static AssetDlWrapper instance;
    return instance;
}

void AssetDlWrapper::SetUpdateAppIdFuncForTest(AssetUpdateAppIdFunc func)
{
    std::lock_guard<std::mutex> lock(mutex_);
    updateAppIdFunc_ = func;
}

// This wrapper calls a function pointer resolved via dlsym at runtime, so CFI
// cannot validate the indirect call target here.
int32_t __attribute__((no_sanitize("cfi"))) AssetDlWrapper::UpdateAppId(
    const std::string &newAppId, const std::vector<std::string> &oldAppIds,
    int32_t userId, const std::string &bundleName, int32_t appIndex)
{
    std::vector<const char *> oldAppIdPtrs;
    oldAppIdPtrs.reserve(oldAppIds.size());
    for (const auto &appId : oldAppIds) {
        oldAppIdPtrs.push_back(appId.c_str());
    }
    AssetOldAppIdList oldAppIdList { oldAppIdPtrs.data(), static_cast<uint32_t>(oldAppIdPtrs.size()) };
    // No candidates: pass nullptr, the asset side reads the list as empty.
    const AssetOldAppIdList *oldAppIdsArg = oldAppIds.empty() ? nullptr : &oldAppIdList;

    AssetUpdateAppIdFunc injected = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        injected = updateAppIdFunc_;
    }
    if (injected != nullptr) {
        LOG_I(BMS_TAG_INSTALLER, "injected call, bundle:%{public}s, "
            "userId:%{public}d, appIndex:%{public}d, oldAppIds Count:%{public}zu, newAppId:%{private}s",
            bundleName.c_str(), userId, appIndex, oldAppIds.size(), newAppId.c_str());
        return injected(newAppId.c_str(), oldAppIdsArg, userId, bundleName.c_str(), appIndex);
    }
    // Production resolution. The whole load-call-close cycle runs under the
    // mutex: notifications are rare and the operator gives no thread-safety
    // promise, so they are serialized. The so comes with the asset component,
    // which not every product ships. Consume dlerror() at each failure: musl
    // frees the buffer once the next error is set, so do not keep the pointer
    // across dlopen calls.
    std::lock_guard<std::mutex> lock(mutex_);
    void *handle = dlopen(ASSET_DL_OPERATOR_SO_PATH64, ASSET_DLOPEN_FLAGS);
    if (handle == nullptr) {
        LOG_W(BMS_TAG_INSTALLER, "dlopen %{public}s failed: %{public}s",
            ASSET_DL_OPERATOR_SO_PATH64, dlerror());
        handle = dlopen(ASSET_DL_OPERATOR_SO_PATH, ASSET_DLOPEN_FLAGS);
    }
    if (handle == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dlopen %{public}s failed: %{public}s",
            ASSET_DL_OPERATOR_SO_PATH, dlerror());
        return ERR_ASSET_SO_LOAD_FAILED;
    }
    void *symbol = dlsym(handle, ASSET_UPDATE_APP_ID_SYMBOL);
    if (symbol == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dlsym %{public}s failed: %{public}s",
            ASSET_UPDATE_APP_ID_SYMBOL, dlerror());
        dlclose(handle);
        return ERR_ASSET_SYMBOL_NOT_FOUND;
    }
    AssetUpdateAppIdFunc func = reinterpret_cast<AssetUpdateAppIdFunc>(symbol);
    int32_t ret = func(newAppId.c_str(), oldAppIdsArg, userId, bundleName.c_str(), appIndex);
    LOG_I(BMS_TAG_INSTALLER,
        "asset dl operator call finished, ret:%{public}d, bundle:%{public}s, "
        "userId:%{public}d, appIndex:%{public}d, oldAppIds Count:%{public}zu, newAppId:%{private}s",
        ret, bundleName.c_str(), userId, appIndex, oldAppIds.size(), newAppId.c_str());
    dlclose(handle);
    return ret;
}
}  // namespace AppExecFwk
}  // namespace OHOS
