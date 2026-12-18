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

#include "reconcile_cache_helper.h"

#include "app_log_tag_wrapper.h"
#include "dual_mode_helper.h"
#include "installd_client.h"

#include <algorithm>

namespace OHOS {
namespace AppExecFwk {

bool ReconcileCacheHelper::BuildParam(const InnerBundleInfo &info, ReconcileCacheParam &param)
{
    if (info.GetBundleName().empty()) {
        LOG_E(BMS_TAG_INSTALLER, "invalid bundle info, empty bundleName");
        return false;
    }
    // Effective bundle name from the persisted clone-app flag: same derivation
    // as BaseBundleInstaller::GetEffectiveBundleName(info) when no installer
    // context exists (OTA); install/uninstall callers resolve the same value
    // through the installer context before the first write of the flow.
    param.bundleName = info.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(info.GetBundleName())
        : info.GetBundleName();
    param.versionCode = info.GetVersionCode();

    AbilityInfo abilityInfo;
    info.GetMainAbilityInfo(abilityInfo);
    param.entryModuleName = abilityInfo.moduleName;
    param.entryAbilityName = abilityInfo.name;
    param.entryVisible = abilityInfo.visible;
    param.isSystemApp = info.IsSystemApp();
    param.bundleType = static_cast<int32_t>(info.GetApplicationBundleType());

    param.modules.clear();
    for (const auto &item : info.GetInnerModuleInfos()) {
        ReconcileCacheModule module;
        module.moduleName = item.first;
        module.hapPath = item.second.hapPath;
        param.modules.push_back(module);
    }
    // v13 (R-1/R-17; v14 revised): the user set — derived from the persisted
    // per-user bundle info map (the authoritative install-user state the DB
    // keeps), sorted unique ascending for a deterministic observable record.
    // Both no-user-concept types derive the empty array: inter-app HSPs
    // (BundleType::SHARED) and system-level HSPs (BundleType::APP_SERVICE_FWK)
    // are device-scoped bundles with no user dimension. The APP_SERVICE_FWK
    // type keeps no per-user DB records — anchoring a base-user id would be
    // an invented fact (v13 briefly did, v14 aligned it with SHARED).
    param.userIds.clear();
    if (info.GetApplicationBundleType() == BundleType::SHARED
        || info.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
        // No user concept — the empty array is the contract.
    } else {
        for (const auto &item : info.GetInnerBundleUserInfos()) {
            param.userIds.push_back(item.second.bundleUserInfo.userId);
        }
        std::sort(param.userIds.begin(), param.userIds.end());
        param.userIds.erase(std::unique(param.userIds.begin(), param.userIds.end()),
            param.userIds.end());
    }
    return true;
}

void ReconcileCacheHelper::CreateCache(const InnerBundleInfo &info)
{
    ReconcileCacheParam param;
    if (!BuildParam(info, param)) {
        LOG_E(BMS_TAG_INSTALLER, "build reconcile cache param failed, bundleName: %{public}s",
            info.GetBundleName().c_str());
        return;
    }
    // v11: single shared copy per bundle under the public directory — the
    // write carries no user-dimension addressing (record content is
    // bundle-level and identical for every user).
    ErrCode ret = InstalldClient::GetInstance()->CreateReconcileCache(param);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER,
            "create reconcile cache failed, errCode=%{public}d, bundleName: %{public}s",
            ret, param.bundleName.c_str());
    }
}

void ReconcileCacheHelper::RemoveCache(const InnerBundleInfo &info)
{
    // Same effective-name derivation as BuildParam (the persisted clone-app
    // flag wins), so a removal always addresses the file the write created.
    RemoveCache(info.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(info.GetBundleName())
        : info.GetBundleName());
}

void ReconcileCacheHelper::RemoveCache(const std::string &bundleName)
{
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "remove reconcile cache with empty bundleName");
        return;
    }
    // v11: single shared copy per bundle under the public directory — the
    // removal carries no user-dimension addressing. Best-effort (INV-3):
    // failures are only logged.
    ErrCode ret = InstalldClient::GetInstance()->RemoveReconcileCache(bundleName);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER,
            "remove reconcile cache failed, errCode=%{public}d, bundleName: %{public}s",
            ret, bundleName.c_str());
    }
}

void ReconcileCacheHelper::RestoreCache(const InnerBundleInfo &oldInfo)
{
    // v12 (R-15): rebuild the pre-update record so the file matches the DB
    // state the rollback restores. The write is the same atomic same-name
    // replace the pre-commit write uses, so a restore cannot leave a torn
    // file behind.
    ReconcileCacheParam param;
    if (BuildParam(oldInfo, param) &&
        InstalldClient::GetInstance()->CreateReconcileCache(param) == ERR_OK) {
        return;
    }
    // Restore failed (invalid info or IPC failure): fall back to the v10
    // delete semantics so the terminal state stays reconcile-repairable
    // (DB-old + cache-missing) — a stale record of the failed update must
    // not survive the rollback.
    RemoveCache(oldInfo);
}

void ReconcileCacheHelper::UpdateCacheOnUserRemoval(const InnerBundleInfo &info, int32_t removedUserId)
{
    // v13 (R-17): per-user collapse — the record's user set loses the removed
    // user, the bundle-level fields are untouched. The info must still carry
    // the removed user (call BEFORE the per-user DB removal, INV-8: cache
    // before DB); a caller passing post-removal state is also safe — the
    // rewrite then just refreshes the derived set. Best-effort (INV-3):
    // failures are only logged.
    if (info.GetBundleName().empty()) {
        LOG_E(BMS_TAG_INSTALLER, "update cache on user removal with empty bundleName");
        return;
    }
    // No-user-concept types — inter-app HSPs (BundleType::SHARED) and
    // system-level HSPs (BundleType::APP_SERVICE_FWK) — carry no user
    // dimension: the record already holds the empty set, nothing to
    // collapse. v14 extended the guard to APP_SERVICE_FWK so an empty
    // derived set can never reach the "last user gone -> remove" branch;
    // the type is unreachable here today through the per-user-existence
    // precondition (HasInnerBundleUserInfo), this is a total-contract
    // defense.
    if (info.GetApplicationBundleType() == BundleType::SHARED
        || info.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
        return;
    }
    ReconcileCacheParam param;
    if (!BuildParam(info, param)) {
        LOG_W(BMS_TAG_INSTALLER, "build param failed on user removal, bundleName: %{public}s",
            info.GetBundleName().c_str());
        return;
    }
    auto it = std::find(param.userIds.begin(), param.userIds.end(), removedUserId);
    if (it != param.userIds.end()) {
        param.userIds.erase(it);
    }
    if (param.userIds.empty()) {
        // Last user gone — a record of a bundle no user has installed must
        // not survive (same terminal state as the full uninstall path).
        RemoveCache(info);
        return;
    }
    // Other users remain — same-name atomic replace with the collapsed set
    // (the same write the install path uses, cannot leave a torn file).
    ErrCode ret = InstalldClient::GetInstance()->CreateReconcileCache(param);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER,
            "update reconcile cache on user removal failed, errCode=%{public}d, bundleName: %{public}s",
            ret, param.bundleName.c_str());
    }
}
}  // namespace AppExecFwk
}  // namespace OHOS
