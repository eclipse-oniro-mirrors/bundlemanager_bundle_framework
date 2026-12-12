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
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <tuple>
#include <unordered_map>
#include <vector>

#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "app_service_fwk_installer.h"
#include "appexecfwk_errors.h"
#include "bundle_data_mgr.h"
#include "bundle_install_checker.h"
#include "bundle_mgr_service_event_handler.h"
#include "bundle_spm_manager.h"
#include "bundle_util.h"
#include "directory_ex.h"
#include "dual_mode_helper.h"
#include "ffrt.h"
#include "installd_client.h"
#include "ipc/create_dir_param.h"
#include "reconcile_cache_helper.h"
#include "system_bundle_installer.h"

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

bool RestoreIdentity(const InnerBundleInfo &info, const AT::HapBaseInfo &base,
    const InnerBundleUserInfo &user, AT::Identity &identity, const std::function<bool()> &canCommit)
{
    identity.tokenId = user.accessTokenIdEx;
    identity.uid = std::max(0, user.uid);
    identity.appUid = std::max(0, user.appUid);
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
    bool commit = !paths.empty() && IsValidIdentity(identity) && canCommit();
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
        if (!scope.CanSubmit(name) ||
            !RestoreIdentity(info, base, user, identity, [&scope, &name] { return scope.CanSubmit(name); })) {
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
            APP_LOGD("boot reconcile submitted %{public}zu path entries, attempt %{public}d",
                batch.size(), attempt + 1);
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
        if (entry.hapPaths.empty() ||
            std::find(entry.hapPaths.begin(), entry.hapPaths.end(), "") != entry.hapPaths.end()) {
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

enum class CacheRepairAction { REBUILD_CACHE, REFRESH_BUNDLE, RESTORE_BUNDLE, RESTORE_PREINSTALLED };

struct CacheRepair {
    CacheRepairAction action;
    BundleDataMgr::BootReconcilePriority priority;
    std::string name;
    std::string cacheName;
    const PreInstallBundleInfo *preinstall = nullptr;
};

using CacheFileRecords = std::map<std::string, const ReconcileCacheParam *>;

constexpr char HSP_VERSION_DIRECTORY_PREFIX = 'v';

bool CacheNeedsRebuild(const std::string &name)
{
    ReconcileCacheParam current;
    const auto ret = ExtractInstalldBusinessErrCode(
        InstalldClient::GetInstance()->ParseReconcileCache(name, current));
    if (ret == ERR_OK) {
        APP_LOGI("bundle_cache already present for %{public}s", name.c_str());
    } else if (ret != ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST &&
        ret != ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED) {
        APP_LOGW("bundle_cache recheck failed for %{public}s, ret=%{public}d", name.c_str(), ret);
    }
    return ret == ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST ||
        ret == ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED;
}

std::string GetBootCacheName(const InnerBundleInfo &info)
{
    const auto name = info.GetBundleName();
    return info.IsDualModeCloneApp() ? DualModeHelper::GetDualModeBundleName(name) : name;
}

bool HasSameCacheFileRecord(const ReconcileCacheParam &lhs, const ReconcileCacheParam &rhs)
{
    if (std::tie(lhs.bundleName, lhs.versionCode, lhs.entryModuleName, lhs.entryAbilityName, lhs.entryVisible,
        lhs.isSystemApp, lhs.bundleType) != std::tie(rhs.bundleName, rhs.versionCode, rhs.entryModuleName,
        rhs.entryAbilityName, rhs.entryVisible, rhs.isSystemApp, rhs.bundleType)) {
        return false;
    }
    return std::is_permutation(lhs.userIds.begin(), lhs.userIds.end(), rhs.userIds.begin(), rhs.userIds.end()) &&
        std::is_permutation(lhs.modules.begin(), lhs.modules.end(), rhs.modules.begin(), rhs.modules.end(),
            [](const auto &left, const auto &right) {
                return left.moduleName == right.moduleName && left.hapPath == right.hapPath;
            });
}

bool ScanDir(const std::string &dir, ScanMode mode, ResultMode result, std::vector<std::string> &paths)
{
    return InstalldClient::GetInstance()->ScanDir(dir, mode, result, paths) == ERR_OK;
}

bool IsPathInBundle(const std::string &path, const std::string &root)
{
    return path == root || path.find(root + ServiceConstants::PATH_SEPARATOR) == 0;
}

bool IsBootReconcilePackagePath(const std::string &path, const std::string &codeDir,
    const std::vector<std::string> &preinstallPaths)
{
    if (IsPathInBundle(path, codeDir)) {
        return true;
    }
    return std::any_of(preinstallPaths.begin(), preinstallPaths.end(), [&path](const auto &source) {
        std::string realSource;
        return PathToRealPath(source, realSource) && IsPathInBundle(path, realSource);
    });
}

bool MergeBootReconcileModules(std::unordered_map<std::string, InnerBundleInfo> &parsed, const std::string &name,
    const std::string &codeDir, InnerBundleInfo &info)
{
    auto base = parsed.begin();
    for (auto it = parsed.begin(); it != parsed.end(); ++it) {
        auto &module = it->second;
        if (module.GetBundleName() != name) {
            return false;
        }
        const auto type = module.GetApplicationBundleType();
        const bool shared = type == BundleType::SHARED || type == BundleType::APP_SERVICE_FWK;
        const auto moduleDir = shared ? codeDir + ServiceConstants::PATH_SEPARATOR + HSP_VERSION_DIRECTORY_PREFIX +
            std::to_string(module.GetVersionCode()) + ServiceConstants::PATH_SEPARATOR + module.GetCurModuleName() :
            codeDir + ServiceConstants::PATH_SEPARATOR + module.GetCurrentModulePackage();
        module.AddModuleSrcDir(moduleDir);
        module.AddModuleResPath(moduleDir);
        if (type == BundleType::SHARED) {
            module.UpdateSharedModuleInfo();
        }
        if (module.HasEntry() || (!base->second.HasEntry() && it->first < base->first)) {
            base = it;
        }
    }
    info = base->second;
    for (const auto &entry : parsed) {
        if (entry.first == base->first) {
            continue;
        }
        if (!info.AddModuleInfo(entry.second)) {
            return false;
        }
        for (const auto &[moduleName, modules] : entry.second.GetInnerSharedModuleInfos()) {
            for (const auto &module : modules) {
                info.InsertInnerSharedModuleInfo(moduleName, module);
            }
        }
    }
    return true;
}

bool BuildBootReconcileBundle(const std::vector<std::string> &paths, const std::string &cacheName,
    const PreInstallBundleInfo *preinstall, InnerBundleInfo &info)
{
    const auto name = DualModeHelper::GetOriginalBundleName(cacheName);
    const std::string codeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + cacheName;
    const auto preinstallPaths = preinstall ? preinstall->GetBundlePaths() : std::vector<std::string> {};
    std::vector<std::string> realPaths;
    for (const auto &path : paths) {
        std::string realPath;
        if (BundleUtil::CheckFilePath(path, realPath, preinstall ? PackageCheckMode::PREINSTALL :
            PackageCheckMode::INSTALL) != ERR_OK || !IsBootReconcilePackagePath(realPath, codeDir, preinstallPaths)) {
            return false;
        }
        realPaths.push_back(std::move(realPath));
    }

    BundleInstallChecker checker;
    std::unordered_map<std::string, InnerBundleInfo> parsed;
    if (realPaths.empty() || !checker.CheckAndParseInstalledHaps(realPaths, preinstall != nullptr, parsed) ||
        parsed.empty() || !MergeBootReconcileModules(parsed, name, codeDir, info)) {
        return false;
    }
    info.SetAppCodePath(codeDir);
    info.SetAppDataBaseDir(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::DATABASE + cacheName);
    if (preinstall) {
        info.SetRemovable(preinstall->IsRemovable());
        info.SetDeviceModeDistributionPolicy(preinstall->GetDeviceModeDistributionPolicy());
    }
    return true;
}

bool RestoreBootSharedModules(const std::string &cacheName, const PreInstallBundleInfo *preinstall,
    InnerBundleInfo &info)
{
    // The cache lists current module paths. Older shared-HSP versions are stored under v*/<module>/.
    const auto codeDir = info.GetAppCodePath();
    std::vector<std::string> versions;
    if (!ScanDir(codeDir, ScanMode::SUB_FILE_DIR, ResultMode::RELATIVE_PATH, versions)) {
        return false;
    }
    std::vector<std::string> paths;
    for (const auto &version : versions) {
        if (version.size() <= 1 || version.front() != HSP_VERSION_DIRECTORY_PREFIX ||
            !std::all_of(version.begin() + 1, version.end(), [](char digit) { return digit >= '0' && digit <= '9'; })) {
            continue;
        }
        const auto versionDir = codeDir + ServiceConstants::PATH_SEPARATOR + version;
        std::vector<std::string> moduleDirs;
        if (!ScanDir(versionDir, ScanMode::SUB_FILE_DIR, ResultMode::ABSOLUTE_PATH, moduleDirs)) {
            return false;
        }
        for (const auto &dir : moduleDirs) {
            std::vector<std::string> files;
            if (!IsPathInBundle(dir, versionDir) ||
                !ScanDir(dir, ScanMode::SUB_FILE_FILE, ResultMode::ABSOLUTE_PATH, files)) {
                return false;
            }
            paths.insert(paths.end(), files.begin(), files.end());
        }
    }
    const auto cachedPaths = info.GetAllHapPaths();
    for (const auto &path : paths) {
        if (!BundleUtil::CheckFileType(path, ServiceConstants::HSP_FILE_SUFFIX) ||
            std::find(cachedPaths.begin(), cachedPaths.end(), path) != cachedPaths.end()) {
            continue;
        }
        InnerBundleInfo version;
        if (!BuildBootReconcileBundle({path}, cacheName, preinstall, version) ||
            version.GetApplicationBundleType() != BundleType::SHARED ||
            version.GetAppIdentifier() != info.GetAppIdentifier()) {
            return false;
        }
        for (const auto &[moduleName, modules] : version.GetInnerSharedModuleInfos()) {
            for (const auto &module : modules) {
                info.InsertInnerSharedModuleInfo(moduleName, module);
            }
        }
    }
    return true;
}

enum class UserRestoreResult { RESTORED, NOT_INSTALLED, DEFERRED };

void ApplyRestoredUserIdentity(const AT::Identity &identity, InnerBundleUserInfo &user)
{
    AT::AccessTokenIDEx token {};
    token.tokenIDEx = identity.tokenId;
    user.uid = identity.uid;
    user.appUid = identity.appUid;
    user.accessTokenId = token.tokenIdExStruct.tokenID;
    user.accessTokenIdEx = token.tokenIDEx;
    user.gids = {identity.uid};
    user.updateTime = user.installTime;
    user.firstInstallTime = user.installTime;
}

UserRestoreResult RestoreBootReconcileUser(const BootScope &scope, const InnerBundleInfo &info,
    InnerBundleUserInfo &user, bool hasBundleRecord)
{
    const auto &name = info.GetBundleName();
    const int32_t userId = user.bundleUserInfo.userId;
    AT::HapBaseInfo base;
    base.bundleName = name;
    base.userID = userId;
    base.instIndex = info.IsDualModeCloneApp() ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX :
        Constants::INITIAL_APP_INDEX;

    auto installd = InstalldClient::GetInstance();
    const auto path = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[0] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE +
        (info.IsDualModeCloneApp() ? DualModeHelper::GetDualModeBundleName(name) : name);
    FileStat stat;
    if (installd->GetFileStat(path, BundleDirScene::GET_USER_DATA_FILE_STAT, stat) == ERR_OK && stat.isDir) {
        user.installTime = stat.lastModifyTime;
        if (stat.uid > 0 && BundleUtil::GetUserIdByUid(stat.uid) == userId) {
            user.uid = stat.uid;
            user.appUid = stat.uid;
        }
    }

    AT::Identity identity {};
    int32_t ret = AT::AccessTokenKit::GetHapIdentity(base, identity);
    NormalizeReconcileIdentity(identity);
    const bool missingIdentity = ret == ERR_OK && (!IsValidIdentity(identity) || identity.uid <= 0);
    if (ret == AT::AccessTokenError::ERR_TOKENID_NOT_EXIST || missingIdentity) {
        // For a partially missing record, verify the file-only user's installation before allocating an identity.
        if (hasBundleRecord && user.uid <= 0) {
            return UserRestoreResult::NOT_INSTALLED;
        }
        if (!scope.IsRunning() || !RestoreIdentity(info, base, user, identity, [&scope, &identity, userId] {
            return scope.IsRunning() && identity.uid > 0 && BundleUtil::GetUserIdByUid(identity.uid) == userId;
        })) {
            return UserRestoreResult::DEFERRED;
        }
    } else if (ret != ERR_OK) {
        APP_LOGW("bundle_cache GetHapIdentity failed for %{public}s user %{public}d, ret=%{public}d",
            name.c_str(), userId, ret);
        return UserRestoreResult::DEFERRED;
    }

    if (!scope.IsRunning() || identity.uid <= 0 || BundleUtil::GetUserIdByUid(identity.uid) != userId ||
        installd->MigrateBundleDirsOwner(BuildOwnerMigrationParam(info, userId, identity.uid)) != ERR_OK) {
        APP_LOGW("bundle_cache identity or owner restore deferred for %{public}s user %{public}d",
            name.c_str(), userId);
        return UserRestoreResult::DEFERRED;
    }
    ApplyRestoredUserIdentity(identity, user);
    return UserRestoreResult::RESTORED;
}

bool SaveBootReconcileBundle(const BootScope &scope, InnerBundleInfo &info,
    const std::vector<int32_t> &users)
{
    const auto type = info.GetApplicationBundleType();
    if (type != BundleType::SHARED && type != BundleType::APP_SERVICE_FWK) {
        for (int32_t userId : users) {
            if (!scope.db.HasUserId(userId) || info.HasInnerBundleUserInfo(userId)) {
                continue;
            }
            InnerBundleUserInfo user;
            user.bundleName = info.GetBundleName();
            user.bundleUserInfo.userId = userId;
            user.isRemovable = info.IsRemovable();
            if (!scope.IsRunning() ||
                RestoreBootReconcileUser(scope, info, user, false) != UserRestoreResult::RESTORED) {
                return false;
            }
            info.AddInnerBundleUserInfo(user);
        }
        if (info.GetInnerBundleUserInfos().empty()) {
            return false;
        }
        info.SetBundleCheckBySpm(BundleSpmManager::IsEnabled());
    }
    return scope.IsRunning() && scope.db.SaveBootReconcileBundle(info);
}

bool RestoreBundleFromCache(const BootScope &scope, const std::string &name,
    const PreInstallBundleInfo *preinstall)
{
    auto &dataMgr = scope.db;
    std::unique_lock packageLock(dataMgr.GetBundleMutex(name), std::try_to_lock);
    InnerBundleInfo info;
    if (!packageLock.owns_lock() || dataMgr.FetchInnerBundleInfo(name, info)) {
        return false;
    }

    ReconcileCacheParam cache;
    const auto ret = InstalldClient::GetInstance()->ParseReconcileCache(name, cache);
    if (ret != ERR_OK || cache.bundleName != name) {
        APP_LOGW("bundle_cache read or name check failed for %{public}s, ret=%{public}d", name.c_str(), ret);
        return false;
    }
    std::vector<std::string> paths;
    paths.reserve(cache.modules.size());
    for (const auto &module : cache.modules) {
        paths.push_back(module.hapPath);
    }
    if (!BuildBootReconcileBundle(paths, name, preinstall, info) ||
        static_cast<int32_t>(info.GetApplicationBundleType()) != cache.bundleType ||
        info.GetVersionCode() != cache.versionCode) {
        return false;
    }
    if (info.GetApplicationBundleType() == BundleType::SHARED &&
        !RestoreBootSharedModules(name, preinstall, info)) {
        return false;
    }
    return SaveBootReconcileBundle(scope, info, cache.userIds);
}

bool InstallMissingPreinstalledBundle(const BootScope &scope, const PreInstallBundleInfo &preinstall,
    const std::vector<int32_t> &users)
{
    const auto paths = preinstall.GetBundlePaths();
    if (paths.empty() || !scope.IsRunning()) {
        return false;
    }
    InstallParam param;
    param.isPreInstallApp = true;
    param.isOTA = true;
    param.removable = false;
    param.needSavePreInstallInfo = true;
    param.needSendEvent = false;
    param.SetKillProcess(false);
    param.preinstallSourceFlag = ApplicationInfoFlag::FLAG_OTA_INSTALLED;
    if (preinstall.GetBundleType() == BundleType::APP_SERVICE_FWK) {
        param.copyHapToInstallPath = false;
        AppServiceFwkInstaller installer;
        return installer.Install(paths, param) == ERR_OK;
    }
    SystemBundleInstaller installer;
    if (preinstall.GetBundleType() == BundleType::SHARED) {
        param.sharedBundleDirPaths = paths;
        return installer.InstallSystemSharedBundle(param, true, preinstall.GetAppType());
    }
    param.deviceModeDistributionPolicy = preinstall.GetDeviceModeDistributionPolicy();
    param.compressedPreload = preinstall.IsCompressed() ||
        std::any_of(paths.begin(), paths.end(), BMSEventHandler::IsPreInstallCompressed);
    param.copyHapToInstallPath = param.compressedPreload;
    const auto ret = installer.OTAInstallSystemBundleTargetUser(paths, param, preinstall.GetBundleName(),
        preinstall.GetAppType(), users);
    return ret == ERR_OK || ret == ERR_APPEXECFWK_INSTALL_ZERO_USER_WITH_NO_SINGLETON;
}

bool RestoreMissingPreinstalledBundle(const BootScope &scope, const PreInstallBundleInfo &preinstall)
{
    auto &dataMgr = scope.db;
    const auto name = preinstall.GetBundleName();
    const auto codeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + name;
    const auto userSet = dataMgr.GetAllUser();
    const std::vector<int32_t> users(userSet.begin(), userSet.end());
    std::vector<std::string> paths;
    if (!ScanDir(codeDir, ScanMode::SUB_FILE_FILE, ResultMode::ABSOLUTE_PATH, paths)) {
        return false;
    }
    paths.erase(std::remove_if(paths.begin(), paths.end(), [](const auto &path) {
        return !BundleUtil::CheckFileType(path, ServiceConstants::INSTALL_FILE_SUFFIX) &&
            !BundleUtil::CheckFileType(path, ServiceConstants::HSP_FILE_SUFFIX);
    }), paths.end());

    std::unique_lock packageLock(dataMgr.GetBundleMutex(name), std::try_to_lock);
    InnerBundleInfo info;
    if (!packageLock.owns_lock() || !scope.IsRunning() || dataMgr.FetchInnerBundleInfo(name, info) ||
        !CacheNeedsRebuild(name)) {
        return false;
    }
    if (paths.empty()) {
        // The normal installer acquires the package lock and writes the cache on commit.
        packageLock.unlock();
        return InstallMissingPreinstalledBundle(scope, preinstall, users);
    }
    if (!BuildBootReconcileBundle(paths, name, &preinstall, info) ||
        !SaveBootReconcileBundle(scope, info, users)) {
        return false;
    }
    ReconcileCacheHelper::CreateCache(info);
    return true;
}

std::vector<PreInstallBundleInfo> GetBootReconcilePreinstalls(const BootScope &scope)
{
    auto preinstalls = scope.db.GetAllPreInstallBundleInfos();
    if (!preinstalls.empty() || !scope.IsRunning()) {
        return preinstalls;
    }
    // Only consult the system profile when storage supplies no preinstall records.
    for (const auto &source : BMSEventHandler::GetBootReconcilePreinstalledSources()) {
        if (!scope.IsRunning()) {
            break;
        }
        std::vector<std::string> realPaths;
        std::unordered_map<std::string, InnerBundleInfo> parsed;
        BundleInstallChecker checker;
        if (BundleUtil::CheckFilePath({source.bundleDir}, realPaths, false, PackageCheckMode::PREINSTALL) != ERR_OK ||
            !checker.CheckAndParseInstalledHaps(realPaths, true, parsed) || parsed.empty()) {
            continue;
        }
        const auto &info = parsed.begin()->second;
        PreInstallBundleInfo preinstall;
        preinstall.SetBundleName(info.GetBundleName());
        preinstall.SetAppType(info.GetAppType());
        preinstall.SetVersionCode(info.GetVersionCode());
        preinstall.SetRemovable(false);
        preinstall.SetCompressed(source.compressed);
        preinstall.SetBundleType(info.GetApplicationBundleType());
        for (const auto &path : realPaths) {
            preinstall.AddBundlePath(path);
        }
        preinstalls.push_back(std::move(preinstall));
    }
    return preinstalls;
}

bool ReadCurrentBundleForCacheRepair(const BootScope &scope, const CacheRepair &repair,
    InnerBundleInfo &current)
{
    // The installed record may have changed since the repair was queued.
    return scope.IsRunning() && scope.db.FetchInnerBundleInfo(repair.name, current) &&
        GetBootCacheName(current) == repair.cacheName;
}

void RebuildMissingBundleCache(const InnerBundleInfo &installed)
{
    auto paths = installed.GetAllHapPaths();
    if (paths.empty() || std::any_of(paths.begin(), paths.end(), [](const auto &path) {
        return !BundleUtil::IsExistFileNoLog(path);
    })) {
        APP_LOGW("boot reconcile missing HAP for %{public}s", installed.GetBundleName().c_str());
        return;
    }
    // The installed record already holds the parsed HAP metadata and the full user list.
    ReconcileCacheHelper::CreateCache(installed);
    APP_LOGI("bundle_cache rebuild finished for %{public}s", installed.GetBundleName().c_str());
}

void ReconcileMissingCache(const BootScope &scope, const CacheRepair &repair)
{
    auto modeLock = scope.db.TryLockForBundleOperation();
    if (!modeLock) {
        APP_LOGW("bundle_cache mode lock busy for %{public}s", repair.name.c_str());
        return;
    }
    std::unique_lock packageLock(scope.db.GetBundleMutex(repair.name), std::try_to_lock);
    InnerBundleInfo current;
    if (!packageLock.owns_lock() || !ReadCurrentBundleForCacheRepair(scope, repair, current)) {
        APP_LOGW("bundle_cache bundle busy or changed for %{public}s", repair.name.c_str());
        return;
    }
    if (CacheNeedsRebuild(repair.cacheName) && scope.IsRunning()) {
        RebuildMissingBundleCache(current);
    }
}

bool ScanProfileForReconcile(const InnerBundleInfo &installed, const ReconcileCacheParam &fileRecord,
    const PreInstallBundleInfo *preinstall, InnerBundleInfo &profile)
{
    const auto &key = fileRecord.bundleName;
    const auto codeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + key;
    std::vector<std::string> entries;
    if (!ScanDir(codeDir, ScanMode::SUB_FILE_FILE, ResultMode::ABSOLUTE_PATH, entries)) {
        return false;
    }
    const auto preinstallPaths = preinstall ? preinstall->GetBundlePaths() : std::vector<std::string> {};
    std::set<std::string> paths;
    auto collectPath = [&](const std::string &path) {
        if (!BundleUtil::CheckFileType(path, ServiceConstants::INSTALL_FILE_SUFFIX) &&
            !BundleUtil::CheckFileType(path, ServiceConstants::HSP_FILE_SUFFIX)) {
            return false;
        }
        std::string realPath;
        if (!PathToRealPath(path, realPath) || !IsBootReconcilePackagePath(realPath, codeDir, preinstallPaths) ||
            !BundleUtil::IsExistFileNoLog(realPath)) {
            return false;
        }
        paths.insert(std::move(realPath));
        return true;
    };
    for (const auto &path : entries) {
        collectPath(path);
    }
    std::set<std::string> availableModules;
    for (const auto &[package, module] : installed.GetInnerModuleInfos()) {
        if (collectPath(module.hapPath)) {
            availableModules.insert(package);
        }
    }
    for (const auto &module : fileRecord.modules) {
        if (availableModules.count(module.moduleName) == 0) {
            collectPath(module.hapPath);
        }
    }

    const std::vector<std::string> installedPaths(paths.begin(), paths.end());
    if (!BuildBootReconcileBundle(installedPaths, key, preinstall, profile)) {
        return false;
    }
    const auto installedIdentifier = installed.GetAppIdentifier();
    if (!installedIdentifier.empty() && installedIdentifier != profile.GetAppIdentifier()) {
        return false;
    }
    return profile.GetApplicationBundleType() != BundleType::SHARED || RestoreBootSharedModules(key, preinstall,
        profile);
}

bool CollectRecoveredUsers(const BootScope &scope, const InnerBundleInfo &installed,
    const InnerBundleInfo &profile, const ReconcileCacheParam &fileRecord, std::vector<InnerBundleUserInfo> &users)
{
    const auto type = profile.GetApplicationBundleType();
    if (type == BundleType::SHARED || type == BundleType::APP_SERVICE_FWK) {
        return true;
    }
    const int32_t index = installed.IsDualModeCloneApp() ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX :
        Constants::INITIAL_APP_INDEX;
    const std::set<int32_t> fileUsers(fileRecord.userIds.begin(), fileRecord.userIds.end());
    for (int32_t userId : fileUsers) {
        if (!scope.IsRunning()) {
            return false;
        }
        if (installed.HasInnerBundleUserInfo(userId) || !scope.db.HasUserId(userId) ||
            scope.db.GetUninstallBundleInfoWithUserAndAppIndex(installed.GetBundleName(), userId, index)) {
            continue;
        }

        InnerBundleUserInfo user;
        user.bundleName = installed.GetBundleName();
        user.bundleUserInfo.userId = userId;
        user.isRemovable = installed.IsRemovable();
        const auto result = RestoreBootReconcileUser(scope, profile, user, true);
        if (result == UserRestoreResult::DEFERRED) {
            return false;
        }
        if (result == UserRestoreResult::RESTORED) {
            users.push_back(std::move(user));
        }
    }
    return true;
}

bool RefreshMismatchedCacheFile(const BootScope &scope, const InnerBundleInfo &installed,
    const ReconcileCacheParam &fileRecord)
{
    PreInstallBundleInfo preinstall;
    const bool isPreinstalled = installed.IsPreInstallApp();
    if (isPreinstalled && !scope.db.GetPreInstallBundleInfo(fileRecord.bundleName, preinstall)) {
        preinstall.SetRemovable(installed.IsRemovable());
        preinstall.SetDeviceModeDistributionPolicy(installed.GetDeviceModeDistributionPolicy());
    }
    InnerBundleInfo profile;
    if (!ScanProfileForReconcile(installed, fileRecord, isPreinstalled ? &preinstall : nullptr, profile)) {
        return false;
    }
    profile.SetDualModeCloneApp(installed.IsDualModeCloneApp());
    std::vector<InnerBundleUserInfo> recoveredUsers;
    if (!CollectRecoveredUsers(scope, installed, profile, fileRecord, recoveredUsers) || !scope.IsRunning() ||
        !scope.db.UpdateBootReconcileBundle(profile, recoveredUsers)) {
        return false;
    }

    ReconcileCacheParam rebuilt;
    return ReconcileCacheHelper::BuildParam(profile, rebuilt) &&
        InstalldClient::GetInstance()->CreateReconcileCache(rebuilt) == ERR_OK;
}

void ReconcileMismatchedCache(const BootScope &scope, const CacheRepair &repair)
{
    auto modeLock = scope.db.TryLockForBundleOperation();
    if (!modeLock) {
        APP_LOGW("bundle_cache mode lock busy for %{public}s", repair.name.c_str());
        return;
    }
    std::unique_lock packageLock(scope.db.GetBundleMutex(repair.name), std::try_to_lock);
    InnerBundleInfo current;
    if (!packageLock.owns_lock() || !ReadCurrentBundleForCacheRepair(scope, repair, current)) {
        APP_LOGW("bundle_cache bundle busy or changed for %{public}s", repair.name.c_str());
        return;
    }

    // Re-read only this file under the package lock. An install may have repaired it since the batch read.
    ReconcileCacheParam fileRecord;
    ReconcileCacheParam memoryRecord;
    if (InstalldClient::GetInstance()->ParseReconcileCache(repair.cacheName, fileRecord) != ERR_OK ||
        fileRecord.bundleName != repair.cacheName || !ReconcileCacheHelper::BuildParam(current, memoryRecord) ||
        HasSameCacheFileRecord(memoryRecord, fileRecord)) {
        APP_LOGI("bundle_cache refresh skipped after recheck for %{public}s", repair.name.c_str());
        return;
    }
    if (!RefreshMismatchedCacheFile(scope, current, fileRecord)) {
        APP_LOGW("boot reconcile mismatched cache file repair deferred for %{public}s", repair.name.c_str());
    } else {
        APP_LOGI("bundle_cache refreshed for %{public}s", repair.name.c_str());
    }
}

void CollectMissingBundleRepairs(const CacheFileRecords &files, const std::set<std::string> &installedNames,
    const std::vector<PreInstallBundleInfo> &preinstalls, std::vector<CacheRepair> &repairs)
{
    std::map<std::string, const PreInstallBundleInfo *> preinstallByName;
    for (const auto &preinstall : preinstalls) {
        const auto name = preinstall.GetBundleName();
        if (!name.empty() && !preinstall.IsDualModeCloneApp()) {
            preinstallByName.emplace(name, &preinstall);
        }
    }
    for (const auto &entry : files) {
        const auto &name = entry.first;
        if (installedNames.count(name) != 0 || DualModeHelper::IsDualModeCloneKey(name)) {
            continue;
        }
        const auto it = preinstallByName.find(name);
        const auto *preinstall = it == preinstallByName.end() ? nullptr : it->second;
        const auto priority = BundleDataMgr::GetBootReconcilePriority(name, preinstall != nullptr);
        repairs.push_back({CacheRepairAction::RESTORE_BUNDLE, priority, name, {}, preinstall});
    }
    for (const auto &[name, preinstall] : preinstallByName) {
        if (preinstall->IsRemovable() || preinstall->IsUninstalled() || installedNames.count(name) != 0 ||
            files.count(name) != 0) {
            continue;
        }
        repairs.push_back({CacheRepairAction::RESTORE_PREINSTALLED,
            BundleDataMgr::GetBootReconcilePriority(name, true), name, {}, preinstall});
    }
}

void ApplyCacheRepair(const BootScope &scope, const CacheRepair &repair)
{
    APP_LOGI("bundle_cache repair %{public}s, action=%{public}d", repair.name.c_str(),
        static_cast<int32_t>(repair.action));
    switch (repair.action) {
        case CacheRepairAction::REBUILD_CACHE:
            ReconcileMissingCache(scope, repair);
            return;
        case CacheRepairAction::REFRESH_BUNDLE:
            ReconcileMismatchedCache(scope, repair);
            return;
        case CacheRepairAction::RESTORE_BUNDLE:
            if (!RestoreBundleFromCache(scope, repair.name, repair.preinstall)) {
                APP_LOGW("boot reconcile cache recovery deferred for %{public}s", repair.name.c_str());
            } else {
                APP_LOGI("bundle_cache restored DB for %{public}s", repair.name.c_str());
            }
            return;
        case CacheRepairAction::RESTORE_PREINSTALLED:
            if (!RestoreMissingPreinstalledBundle(scope, *repair.preinstall)) {
                APP_LOGW("boot reconcile preinstall recovery deferred for %{public}s", repair.name.c_str());
            } else {
                APP_LOGI("bundle_cache restored preinstall for %{public}s", repair.name.c_str());
            }
            return;
    }
}

bool ReconcileBundleCache(const BootScope &scope)
{
    std::vector<ReconcileCacheParam> caches;
    const auto ret = InstalldClient::GetInstance()->QueryAllReconcileCache(caches);
    if (ret != ERR_OK) {
        APP_LOGW("boot reconcile cache query failed: %{public}d", ret);
        return false;
    }
    CacheFileRecords files;
    for (const auto &cache : caches) {
        files.emplace(cache.bundleName, &cache);
    }

    std::vector<CacheRepair> repairs;
    std::set<std::string> installedNames;
    for (const auto &[name, snapshot] : scope.db.GetAllInnerBundleInfos()) {
        const std::string key = GetBootCacheName(snapshot);
        installedNames.insert(key);
        const auto priority = BundleDataMgr::GetBootReconcilePriority(name, snapshot.IsPreInstallApp());
        const auto file = files.find(key);
        if (file == files.end()) {
            repairs.push_back({CacheRepairAction::REBUILD_CACHE, priority, name, key});
        } else {
            ReconcileCacheParam memoryRecord;
            if (ReconcileCacheHelper::BuildParam(snapshot, memoryRecord) &&
                !HasSameCacheFileRecord(memoryRecord, *file->second)) {
                repairs.push_back({CacheRepairAction::REFRESH_BUNDLE, priority, name, key});
            }
        }
    }

    std::vector<PreInstallBundleInfo> preinstalls;
    if (scope.IsRunning()) {
        preinstalls = GetBootReconcilePreinstalls(scope);
        CollectMissingBundleRepairs(files, installedNames, preinstalls, repairs);
    }
    std::stable_sort(repairs.begin(), repairs.end(), [](const auto &lhs, const auto &rhs) {
        return lhs.priority < rhs.priority;
    });
    for (const auto &repair : repairs) {
        if (!scope.IsRunning()) {
            return false;
        }
        ApplyCacheRepair(scope, repair);
    }
    if (scope.IsRunning()) {
        APP_LOGI("bundle_cache reconcile finished, candidates=%{public}zu", repairs.size());
    }
    return scope.IsRunning();
}

} // namespace

void ReconcileBundlesOnBoot(BundleDataMgr &db, const std::weak_ptr<void> &lifetime)
{
    if (lifetime.expired()) {
        return;
    }
    BootScope scope {db, lifetime};
    // Cache repairs hold the mode lock. Skip them on dual-mode devices so switching can proceed.
    if (!DualModeHelper::IsDualModeDevice() && !ReconcileBundleCache(scope)) {
        return;
    }
    if (BundleSpmManager::IsEnabled()) {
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
