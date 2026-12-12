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

#include "bundle_boot_reconcile.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <tuple>
#include <vector>

#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "bundle_data_mgr.h"
#include "bundle_spm_manager.h"
#include "dual_mode_helper.h"
#include "ffrt.h"
#include "installd_client.h"
#include "ipc/create_dir_param.h"

namespace OHOS::AppExecFwk {
namespace {
namespace AT = Security::AccessToken;
constexpr size_t MAX_PATH_BATCH = 50;
constexpr int PATH_ATTEMPTS = 2;
constexpr auto PATH_RETRY_DELAY = std::chrono::milliseconds(100);

struct BootScope {
    BundleDataMgr &db;
    std::weak_ptr<void> lifetime;

    bool IsRunning() const
    {
        return !lifetime.expired();
    }

    bool CanSubmit(const std::string &name) const
    {
        return IsRunning() && db.IsBootReconcileEligible(name);
    }
};

bool ReconcileBundleCache(const BootScope &)
{
    // The DB is the input to ATM reconciliation until the cache provider is available.
    return true;
}

AT::BundlePolicy GetPolicy(const InnerBundleInfo &info)
{
    bool debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    return BundleSpmManager::CreateBundlePolicy(info, 0, debug);
}

void NormalizeReconcileIdentity(AT::Identity &identity)
{
    // Use appUid as the reconcile UID until ATM supplies the runtime UID in its list.
    identity.uid = identity.appUid;
}

bool IsValidIdentity(const AT::Identity &identity)
{
    AT::AccessTokenIDEx token {};
    token.tokenIDEx = identity.tokenId;
    return token.tokenIdExStruct.tokenID != AT::INVALID_TOKENID && identity.uid >= 0 && identity.appUid >= 0;
}

CreateDirParam BuildOwnerMigrationParam(const InnerBundleInfo &info, int32_t userId, int32_t uid)
{
    CreateDirParam param;
    param.bundleName = info.GetBundleName();
    param.userId = userId;
    param.uid = uid;
    param.gid = uid;
    param.appIndex = info.IsDualModeCloneApp() ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX :
        Constants::INITIAL_APP_INDEX;
    param.apl = info.GetAppPrivilegeLevel();
    param.isPreInstallApp = info.IsPreInstallApp();
    param.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    param.hasDriverExtension = info.HasDriverExtension();
    param.extensionDirs = info.GetAllExtensionDirs();
    param.isContainsEl5Dir = info.NeedCreateEl5Dir();
    return param;
}

bool ReconcileDirectoryOwner(const BootScope &scope, const InnerBundleInfo &info,
    const InnerBundleUserInfo &user, int32_t uid)
{
    const auto name = info.GetBundleName();
    const bool dualMode = info.IsDualModeCloneApp();
    const int32_t userId = user.bundleUserInfo.userId;
    const auto dirName = dualMode ? DualModeHelper::GetDualModeBundleName(name) : name;
    const auto path = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[0] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE + dirName;
    auto installd = InstalldClient::GetInstance();
    FileStat stat;
    ErrCode ret = installd->GetFileStat(path, BundleDirScene::GET_USER_DATA_FILE_STAT, stat);
    if (ret != ERR_OK || !stat.isDir) {
        APP_LOGD("boot reconcile cannot inspect data dir for %{private}s user %{public}d, ret %{public}d",
            name.c_str(), userId, ret);
        // A token-only repair can proceed with the same runtime UID.
        return user.uid == uid;
    }
    if (stat.uid == uid && user.uid == uid) {
        return true;
    }

    // The EL1 root may already match after a partial migration. Replay the
    // directory migration while the DB still records the previous UID.
    // Serialize the owner change with install/uninstall for this bundle.
    std::unique_lock packageLock(scope.db.GetBundleMutex(name), std::try_to_lock);
    if (!packageLock.owns_lock() || !scope.CanSubmit(name)) {
        return false;
    }
    ret = installd->MigrateBundleDirsOwner(BuildOwnerMigrationParam(info, userId, uid));
    if (ret != ERR_OK) {
        APP_LOGW("boot reconcile directory owner migration failed for %{private}s user %{public}d, ret %{public}d",
            name.c_str(), userId, ret);
        return false;
    }
    return installd->GetFileStat(path, BundleDirScene::GET_USER_DATA_FILE_STAT, stat) == ERR_OK &&
        stat.isDir && stat.uid == uid;
}

bool RestoreIdentity(const BootScope &scope, const InnerBundleInfo &info, const AT::HapBaseInfo &base,
    const InnerBundleUserInfo &user, AT::Identity &identity)
{
    if (!scope.CanSubmit(base.bundleName)) {
        return false;
    }
    identity.tokenId = user.accessTokenIdEx;
    identity.uid = user.uid;
    identity.appUid = user.appUid;
    int32_t session = 0;
    int32_t ret = AT::AccessTokenKit::PrepareHapIdentity(session, base, GetPolicy(info), identity);
    if (ret != ERR_OK || session == 0) {
        if (session != 0) {
            BundleSpmManager::FinishHapInstall(session, false, {});
        }
        APP_LOGW("boot reconcile prepare %{public}s failed: %{public}d", base.bundleName.c_str(), ret);
        return false;
    }
    NormalizeReconcileIdentity(identity);
    std::map<std::string, std::string> paths;
    for (const auto &path : info.GetAllHapPaths()) {
        paths.emplace(path, path);
    }
    bool commit = !paths.empty() && IsValidIdentity(identity) && scope.CanSubmit(base.bundleName);
    ret = BundleSpmManager::FinishHapInstall(session, commit, paths);
    return commit && ret == ERR_OK;
}

using InstanceKey = std::tuple<std::string, int32_t, int32_t>;
using IdentityMap = std::map<InstanceKey, AT::Identity>;

void ReconcileIdentity(const BootScope &scope, const InnerBundleInfo &info, const InnerBundleUserInfo &user,
    const IdentityMap &identities)
{
    const auto name = info.GetBundleName();
    AT::HapBaseInfo base;
    base.bundleName = name;
    base.userID = user.bundleUserInfo.userId;
    base.instIndex = info.IsDualModeCloneApp() ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : 0;
    auto it = identities.find({name, base.userID, base.instIndex});
    AT::Identity identity {};
    if (it == identities.end()) {
        if (!RestoreIdentity(scope, info, base, user, identity)) {
            APP_LOGW("boot reconcile identity recovery deferred for %{public}s user %{public}d",
                name.c_str(), base.userID);
            return;
        }
    } else {
        identity = it->second;
        NormalizeReconcileIdentity(identity);
        if (identity.tokenId == 0) {
            APP_LOGW("boot reconcile ambiguous or invalid identity for %{public}s user %{public}d",
                name.c_str(), base.userID);
            return;
        }
    }
    AT::AccessTokenIDEx token {};
    token.tokenIDEx = identity.tokenId;
    if (!IsValidIdentity(identity) || !scope.CanSubmit(name) ||
        !ReconcileDirectoryOwner(scope, info, user, identity.uid)) {
        APP_LOGW("boot reconcile identity write deferred for %{public}s user %{public}d", name.c_str(), base.userID);
        return;
    }
    if (user.uid == identity.uid && user.appUid == identity.appUid && user.accessTokenIdEx == token.tokenIDEx &&
        user.accessTokenId == token.tokenIdExStruct.tokenID) {
        APP_LOGD("boot reconcile identity matches for %{public}s user %{public}d", name.c_str(), base.userID);
        return;
    }
    if (!scope.CanSubmit(name) ||
        !scope.db.SaveBootReconcileIdentity(name, base.userID, user, identity.uid, identity.appUid, token)) {
        APP_LOGW("boot reconcile identity write deferred for %{public}s user %{public}d", name.c_str(), base.userID);
        return;
    }
    APP_LOGI("boot reconcile repaired identity for %{public}s user %{public}d", name.c_str(), base.userID);
}

void SubmitPaths(const BootScope &scope, std::vector<AT::HapReconcileInfo> &batch)
{
    for (int attempt = 0; attempt < PATH_ATTEMPTS && scope.IsRunning(); ++attempt) {
        batch.erase(std::remove_if(batch.begin(), batch.end(), [&scope](const auto &entry) {
            return !scope.db.IsBootReconcileEligible(entry.bundleName);
        }), batch.end());
        if (batch.empty()) {
            break;
        }
        int32_t ret = AT::AccessTokenKit::ReconcileHapPathInfoList(batch);
        if (ret == ERR_OK) {
            APP_LOGD("boot reconcile submitted %{public}zu path entries, attempt %{public}d", batch.size(), attempt + 1);
            break;
        }
        APP_LOGW("boot reconcile paths failed: %{public}d attempt %{public}d", ret, attempt + 1);
        if (ret != AT::AccessTokenError::ERROR_IPC_REQUEST_FAIL && ret != AT::AccessTokenError::ERR_REMOTE_CONNECTION &&
            ret != AT::AccessTokenError::ERR_SERVICE_ABNORMAL && ret != AT::AccessTokenError::ERR_READ_PARCEL_FAILED &&
            ret != AT::AccessTokenError::ERR_WRITE_PARCEL_FAILED) {
            break;
        }
        if (attempt + 1 < PATH_ATTEMPTS) {
            ffrt::this_task::sleep_for(PATH_RETRY_DELAY);
        }
    }
    batch.clear();
}

void ReconcilePaths(const BootScope &scope, const std::vector<std::string> &names)
{
    std::vector<AT::HapReconcileInfo> batch;
    batch.reserve(MAX_PATH_BATCH);
    for (const auto &name : names) {
        InnerBundleInfo info;
        if (!scope.IsRunning()) {
            return;
        }
        if (!scope.db.ReadBootReconcileInfo(name, info)) {
            continue;
        }
        AT::HapReconcileInfo entry;
        entry.bundleName = name;
        entry.mode = info.IsDualModeCloneApp() ? AT::MultipleMode::SUB_MODE : AT::MultipleMode::DEFAULT_OR_MAIN_MODE;
        entry.hapPaths = info.GetAllHapPaths();
        if (entry.hapPaths.empty() || std::find(entry.hapPaths.begin(), entry.hapPaths.end(), "") != entry.hapPaths.end()) {
            APP_LOGW("boot reconcile missing hap path for %{public}s", name.c_str());
            continue;
        }
        entry.preAuthorizationInfo = GetPolicy(info).preAuthorizationInfo;
        entry.isPreinstalled = info.IsPreInstallApp();
        batch.push_back(std::move(entry));
        if (batch.size() == MAX_PATH_BATCH) {
            SubmitPaths(scope, batch);
        }
    }
    SubmitPaths(scope, batch);
}

void ReconcileWithAtm(const BootScope &scope)
{
    std::vector<std::string> names;
    auto round = scope.db.BeginBootReconcile(names);
    if (!round || names.empty() || !scope.IsRunning()) {
        return;
    }
    std::vector<AT::HapTokenIdentity> list;
    int32_t ret = AT::AccessTokenKit::GetHapTokenIdentityList(list);
    if (ret != ERR_OK) {
        APP_LOGW("boot reconcile identity list failed: %{public}d", ret);
        return;
    }
    IdentityMap identities;
    for (const auto &item : list) {
        const auto &base = item.baseInfo;
        auto [it, inserted] = identities.emplace(
            InstanceKey {base.bundleName, base.userID, base.instIndex}, item.identity);
        if (!inserted) {
            it->second.tokenId = 0;
        }
    }
    for (const auto &name : names) {
        if (!scope.IsRunning()) {
            return;
        }
        InnerBundleInfo info;
        if (!scope.db.ReadBootReconcileInfo(name, info)) {
            continue;
        }
        for (const auto &entry : info.GetInnerBundleUserInfos()) {
            if (!scope.CanSubmit(name)) {
                break;
            }
            const auto &user = entry.second;
            if (user.bundleUserInfo.userId >= 0) {
                ReconcileIdentity(scope, info, user, identities);
            }
        }
    }
    ReconcilePaths(scope, names);
    APP_LOGI("boot reconcile finished");
}

} // namespace

void ReconcileBundlesOnBoot(BundleDataMgr &db, const std::weak_ptr<void> &lifetime)
{
    if (lifetime.expired()) {
        return;
    }
    BootScope scope {db, lifetime};
    if (ReconcileBundleCache(scope) && BundleSpmManager::IsEnabled()) {
        ReconcileWithAtm(scope);
    }
}

void ScheduleBundleBootReconcile(const std::shared_ptr<BundleDataMgr> &dataMgr, std::weak_ptr<void> lifetime)
{
    if (dataMgr && !dataMgr->IsCleanupModeEnabled()) {
        ffrt::submit([dataMgr, lifetime]() {
            ReconcileBundlesOnBoot(*dataMgr, lifetime);
        }, {}, {},
            ffrt::task_attr().name("BundleBootReconcile").qos(ffrt::qos_background));
    }
}
}
