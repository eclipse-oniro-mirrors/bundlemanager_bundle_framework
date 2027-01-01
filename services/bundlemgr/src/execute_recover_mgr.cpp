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

#include "execute_recover_mgr.h"

#include "ffrt.h"

#include "app_log_tag_wrapper.h"
#include "bundle_constants.h"
#include "bundle_data_mgr.h"
#include "bundle_installer.h"
#include "bundle_mgr_service.h"
#include "bundle_service_constants.h"
#include "datetime_ex.h"
#include "hitrace_meter.h"
#include "installd_client.h"
#include "scope_guard.h"

namespace OHOS {
namespace AppExecFwk {

ExecuteRecoverMgr::ExecuteRecoverMgr() = default;
ExecuteRecoverMgr::~ExecuteRecoverMgr() = default;

void ExecuteRecoverMgr::Init()
{
    LOG_I(BMS_TAG_DEFAULT, "[EXEC_FIX] ExecuteRecoverMgr Init success");
}

ErrCode ExecuteRecoverMgr::DoResolveVnodePath(uint64_t vnode, std::string& path)
{
    return InstalldClient::GetInstance()->ResolveVnodePath(vnode, path);
}

ErrCode ExecuteRecoverMgr::ResolveVnodeToBundle(uint64_t vnode, std::string& bundleName,
    std::set<int32_t>& userIds)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // Resolve vnode→absolute path via installd. Unit tests inject a mock IInstalld
    // proxy into InstalldClient::installdProxy_ (boundary mock) instead of a test
    // hook on this class.
    std::string path;
    ErrCode ret = DoResolveVnodePath(vnode, path);
    if (ret != ERR_OK || path.empty()) {
        LOG_E(BMS_TAG_DEFAULT, "[EXEC_FIX] ResolveVnodePath failed, vnode=%{public}llu, ret=%{public}d",
            static_cast<unsigned long long>(vnode), ret);
        return ret;
    }
    // Locate bundleName from path using BundleDataMgr
    auto bms = DelayedSingleton<BundleMgrService>::GetInstance();
    if (bms == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "[EXEC_FIX] ResolveVnodeToBundle: BundleMgrService is null");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    auto dataMgr = bms->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "[EXEC_FIX] ResolveVnodeToBundle: BundleDataMgr is null");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    const auto allInfos = dataMgr->GetAllInnerBundleInfos();
    for (const auto& item : allInfos) {
        // DoResolveVnodePath returns the full path of a corrupted executable file
        // (so under codePath/libs/<abi>/ or abc under codePath's ark cache). These
        // files live under the bundle's code directory, not under the hapPath
        // (the hap file itself). Match by codePath prefix to locate the bundle.
        std::string codePath = item.second.GetAppCodePath();
        if (codePath.empty() || path.compare(0, codePath.size() + 1, codePath + "/") != 0) {
            continue;
        }
        bundleName = item.first;
        break;
    }
    if (bundleName.empty()) {
        // path is an absolute bundle code path containing userId/bundleName (user content)
        // → must be {private} per OH-9 (HARD).
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] ResolveVnodeToBundle: no bundle found for path=%{private}s",
            path.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    // Get all userIds for this bundle
    if (!dataMgr->GetInnerBundleInfoUsers(bundleName, userIds)) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] ResolveVnodeToBundle: GetInnerBundleInfoUsers failed for %{public}s",
            bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    LOG_I(BMS_TAG_DEFAULT, "[EXEC_FIX] ResolveVnodeToBundle: bundleName=%{public}s, userIds.size=%{public}zu",
        bundleName.c_str(), userIds.size());
    return ERR_OK;
}

void ExecuteRecoverMgr::OnExecuteRecover(uint64_t vnode)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (vnode == 0) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnExecuteRecover: vnode is 0");
        return;
    }
    if (!EnqueueReinstall(vnode, "", -1)) {
        LOG_D(BMS_TAG_DEFAULT,
            "[EXEC_FIX] OnExecuteRecover: vnode=%{public}llu already inflight, skip",
            static_cast<unsigned long long>(vnode));
        return;
    }
    // Resolve vnode→bundleName+userIds. Unit tests inject a mock IInstalld proxy +
    // mock BundleDataMgr at the dependency boundary instead of a test hook here.
    std::string bundleName;
    std::set<int32_t> userIds;
    ErrCode ret = ResolveVnodeToBundle(vnode, bundleName, userIds);
    if (ret != ERR_OK || bundleName.empty() || userIds.empty()) {
        // Resolve failed or no bundle/users: drop the placeholder so a later
        // event for the same vnode can retry (the file may have been reinstalled
        // by another path, changing the mapping).
        std::lock_guard<std::mutex> lock(mutex_);
        inflightSet_.erase(InflightKey{vnode, "", -1});
        return;
    }
    // Phase 2: upgrade the placeholder to one fully-resolved entry per userId
    // (multi-user fan-out). The placeholder (vnode,"",-1) is replaced by
    // (vnode,bundleName,userId) entries; each spawns its own ExecuteReinstall.
    // This block holds mutex_ across erase-placeholder + insert-all-userIds so a
    // concurrent event for the same vnode cannot sneak into the gap between the
    // placeholder being dropped and the resolved entries being inserted (the
    // vnode dedup in OnExecuteRecover/EnqueueReinstall would otherwise let a
    // duplicate through). It therefore cannot call EnqueueReinstall (which takes
    // its own lock).
    {
        std::lock_guard<std::mutex> lock(mutex_);
        inflightSet_.erase(InflightKey{vnode, "", -1});
        for (int32_t userId : userIds) {
            inflightSet_.insert(InflightKey{vnode, bundleName, userId});
        }
    }
    LOG_I(BMS_TAG_DEFAULT,
        "[EXEC_FIX] OnExecuteRecover: vnode=%{public}llu, bundle=%{public}s, users=%{public}zu, "
        "inflight=%{public}zu",
        static_cast<unsigned long long>(vnode), bundleName.c_str(), userIds.size(), InflightCount());

    for (int32_t userId : userIds) {
        auto reinstallTask = [self = shared_from_this(), vnode, bundleName, userId]() {
            self->ExecuteReinstall(vnode, bundleName, userId);
        };
        ffrt::submit(reinstallTask);
    }
}

bool ExecuteRecoverMgr::EnqueueReinstall(uint64_t vnode, const std::string& bundleName, int32_t userId)
{
    auto key = InflightKey{vnode, bundleName, userId};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& e : inflightSet_) {
            if (e.vnode == vnode) {
                LOG_D(BMS_TAG_DEFAULT, "[EXEC_FIX] EnqueueReinstall: vnode=%{public}llu already inflight, skip",
                    static_cast<unsigned long long>(vnode));
                return false;
            }
        }
        inflightSet_.insert(key);
        LOG_I(BMS_TAG_DEFAULT,
            "[EXEC_FIX] EnqueueReinstall: added vnode=%{public}llu, bundle=%{public}s, userId=%{public}d, "
            "inflight=%{public}zu",
            static_cast<unsigned long long>(vnode),
            bundleName.empty() ? "(pending)" : bundleName.c_str(), userId, inflightSet_.size());
    }
    return true;
}

ErrCode ExecuteRecoverMgr::ExecuteReinstall(uint64_t vnode, const std::string& bundleName, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    auto ret = ExecuteReinstallCore(vnode, bundleName, userId);
    if (ret == ERR_OK) {
        LOG_I(BMS_TAG_INSTALLER, "[EXEC_FIX] ExecuteReinstall: success, "
            "bundle=%{public}s, userId=%{public}d, inflight=%{public}zu",
            bundleName.c_str(), userId, InflightCount());
    } else {
        LOG_W(BMS_TAG_INSTALLER, "[EXEC_FIX] ExecuteReinstall: failed, "
            "bundle=%{public}s, userId=%{public}d, inflight=%{public}zu, ret=%{public}d",
            bundleName.c_str(), userId, InflightCount(), ret);
    }
    return ret;
}

ErrCode ExecuteRecoverMgr::ExecuteReinstallCore(uint64_t vnode, const std::string& bundleName,
    int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bundleName.empty()) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] ExecuteReinstallCore: bundleName is empty, skip");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }
    auto key = InflightKey{vnode, bundleName, userId};
    std::unique_lock<std::mutex> lock(mutex_);
    // The entry must already be in inflightSet_, reserved by EnqueueReinstall
    // phase 2 (or OnExecuteRecover phase 2). ExecuteReinstallCore only removes
    // on completion. An absent entry means the caller did not reserve the
    // vnode, so refuse to run an untracked reinstall (would bypass vnode dedup).
    if (inflightSet_.count(key) == 0) {
        LOG_W(BMS_TAG_DEFAULT,
            "[EXEC_FIX] ExecuteReinstallCore: entry not inflight, skip, "
            "vnode=%{public}llu, bundle=%{public}s, userId=%{public}d",
            static_cast<unsigned long long>(vnode), bundleName.c_str(), userId);
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    // Release lock during reinstall execution to avoid deadlock.
    // ScopeGuard removes the inflight entry on completion (all exit paths, RAII).
    lock.unlock();
    ScopeGuard inflightGuard([this, key, &lock]() {
        lock.lock();
        inflightSet_.erase(key);
    });
    // DoExecuteReinstall is virtual (protected); production calls the real
    // BundleInstaller path, unit tests override it via MockExecuteRecoverMgr.
    ErrCode ret = DoExecuteReinstall(bundleName, userId);
    // No persistence: on a service-exception failure the entry is simply
    // dropped (removed from inflightSet_ by the ScopeGuard above). A fresh
    // FS_VERITY_ERROR event re-triggers the reinstall when the .so is next
    // accessed. Only log the failure; do not persist a restart-retry queue.
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "[EXEC_FIX] ExecuteReinstallCore: reinstall failed, "
            "bundle=%{public}s, userId=%{public}d, ret=%{public}d (entry dropped, "
            "will retry on next FS_VERITY_ERROR event)",
            bundleName.c_str(), userId, ret);
    }
    return ret;
}

ErrCode ExecuteRecoverMgr::DoExecuteReinstall(const std::string& bundleName, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // Production default: create an in-process BundleInstaller and call
    // InstallExistedBundleByBundleName (REPLACE_EXISTING + withCopyHaps).
    // This mirrors BundleInstallerHost::InstallExistedBundleByBundleName but
    // skips IPC permission checks because BMS is the caller itself.
    // DualModeSwitchGuard is applied inside the existing chain.
    // CC-19: std::make_shared throws std::bad_alloc on allocation failure
    // (C++ standard — it never returns nullptr), so the previous
    // `if (installer == nullptr)` guard was dead code. Removed.
    auto installer = std::make_shared<BundleInstaller>(GetMicroTickCount(), nullptr);
    // BMS process internal call: calling uid is FOUNDATION_UID
    installer->SetCallingUid(Constants::FOUNDATION_UID);
    ErrCode ret = installer->InstallExistedBundleByBundleName(bundleName, userId);
    return ret;
}

bool ExecuteRecoverMgr::IsInflight(uint64_t vnode, const std::string& bundleName, int32_t userId) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return inflightSet_.count(InflightKey{vnode, bundleName, userId}) > 0;
}

bool ExecuteRecoverMgr::IsInflightByBundle(const std::string& bundleName, int32_t userId) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& e : inflightSet_) {
        if (e.bundleName == bundleName && e.userId == userId) {
            return true;
        }
    }
    return false;
}

size_t ExecuteRecoverMgr::InflightCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return inflightSet_.size();
}

} // namespace AppExecFwk
} // namespace OHOS
