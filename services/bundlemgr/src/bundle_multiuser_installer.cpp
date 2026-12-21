/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#include "bundle_multiuser_installer.h"

#include <algorithm>

#include "ability_manager_helper.h"
#include "account_helper.h"
#include "base_bundle_installer.h"
#include "bms_extension_data_mgr.h"
#include "bundle_constants.h"
#include "bundle_install_checker.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "bundle_resource_helper.h"
#include "bundle_util.h"
#include "datetime_ex.h"
#include "dual_mode_helper.h"
#include "hitrace_meter.h"
#include "installd_client.h"
#include "ipc_skeleton.h"
#include "perf_profile.h"
#include "reconcile_cache_helper.h"
#include "share_file_helper.h"
#include "scope_guard.h"


namespace OHOS {
namespace AppExecFwk {
using namespace OHOS::Security;
namespace {
void CollectAppSkillChangedItems(const InnerBundleInfo &info, std::vector<std::string> &skillItems)
{
    for (const auto &moduleInfo : info.GetInnerModuleInfos()) {
        for (const auto &skillProfile : moduleInfo.second.skillProfiles) {
            if (skillProfile.name.empty()) {
                continue;
            }
            std::string skillItem = moduleInfo.second.moduleName + ServiceConstants::PATH_SEPARATOR +
                skillProfile.name;
            if (std::find(skillItems.begin(), skillItems.end(), skillItem) == skillItems.end()) {
                skillItems.emplace_back(skillItem);
            }
        }
    }
}
} // namespace

BundleMultiUserInstaller::BundleMultiUserInstaller()
{
    APP_LOGD("created");
}

BundleMultiUserInstaller::~BundleMultiUserInstaller()
{
    APP_LOGD("~");
}

ErrCode BundleMultiUserInstaller::InstallExistedApp(const std::string &bundleName, const int32_t userId,
    bool isEdmCalling, bool hasInstallBundle)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGI("-n %{public}s -u %{public}d begin", bundleName.c_str(), userId);

    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode result = bmsExtensionDataMgr.CheckAppBlackList(bundleName, userId);
    if (result != ERR_OK) {
        APP_LOGE("app %{public}s is in blocklist", bundleName.c_str());
        return result;
    }

    if (GetDataMgr() != ERR_OK) {
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }

    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());
    startTime_ = BundleUtil::GetCurrentTimeMs();
    result = ProcessBundleInstall(bundleName, userId, isEdmCalling, hasInstallBundle);
    NotifyBundleEvents installRes = {
        .type = NotifyType::INSTALL,
        .resultCode = result,
        .accessTokenId = accessTokenId_,
        .uid = uid_,
        .appIndex = 0,
        .bundleName = bundleName,
        .modulePackage = moduleName_,
        .appDistributionType = appDistributionType_,
        .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr_);
    if (result == ERR_OK && needNotifyAppSkill_) {
        InnerBundleInfo info;
        std::vector<std::string> addedSkills;
        std::vector<std::string> emptySkills;
        if (dataMgr_->FetchInnerBundleInfo(bundleName, info)) {
            CollectAppSkillChangedItems(info, addedSkills);
            commonEventMgr->NotifySkillEvents(bundleName, userId, addedSkills, emptySkills, emptySkills);
        }
    }

    if (result == ERR_OK && needNotifyExtensionAppStatus_) {
        BaseBundleInstaller::NotifyHapInstalledToExtension(dataMgr_, bundleName, bundleType_, userId);
    }

    SendBundleSystemEvent(bundleName, BundleEventType::INSTALL, userId, result);

    ResetInstallProperties();
    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());
    APP_LOGI("-n %{public}s -u %{public}d, ret:%{public}d finished",
        bundleName.c_str(), userId, result);
    return result;
}

ErrCode BundleMultiUserInstaller::CheckInstallExistedEdmPolicy(
    const InnerBundleInfo &info, int32_t userId, bool isEnterpriseType, bool isEdmCalling, bool hasInstallBundle)
{
    if (isEnterpriseType) {
        if (isEdmCalling) {
            return BaseBundleInstaller::InstallNormalAppControl(info.GetAppId(), info.GetAppIdentifier(), userId);
        } else {
            APP_LOGE("the origin application is enterprise, not allow to install here");
            return ERR_APPEXECFWK_INSTALL_EXISTED_ENTERPRISE_BUNDLE_NOT_ALLOWED;
        }
    } else {
        if (isEdmCalling && !hasInstallBundle) {
            APP_LOGE("edm calling only allow enterprise distribution type, bundle: %{public}s type: %{public}s",
                info.GetBundleName().c_str(), info.GetAppDistributionType().c_str());
            return ERR_APPEXECFWK_PERMISSION_DENIED;
        } else {
            return ERR_OK;
        }
    }
}

ErrCode BundleMultiUserInstaller::ProcessBundleInstall(const std::string &bundleName, const int32_t userId,
    bool isEdmCalling, bool hasInstallBundle)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName empty");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    if (userId <= Constants::DEFAULT_USERID) {
        APP_LOGE("userId(%{public}d) invalid", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (GetDataMgr() != ERR_OK) {
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }

    auto &mtx = dataMgr_->GetBundleMutex(bundleName);
    std::lock_guard<std::mutex> lock(mtx);

    // 1. check whether original application installed or not
    ScopeGuard bundleEnabledGuard([&] { dataMgr_->EnableBundle(bundleName); });
    InnerBundleInfo info;
    bool isExist = dataMgr_->FetchInnerBundleInfo(bundleName, info);
    if (!isExist) {
        APP_LOGE("the bundle is not installed");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    // BOPD mode blocks install-existed (multi-user) for third-party apps; system/pre-install apps are allowed.
    // Gate on the fetched app type (not caller-supplied) before any per-user uid/data/token creation.
    if (info.GetAppType() == Constants::AppType::THIRD_PARTY_APP && dataMgr_->IsBopdModeEnabled()) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle %{public}s is not allowed in bopd mode",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_BOPD_MODE_DISABLED;
    }
    dataMgr_->DisableBundle(bundleName);
    isBundleCrossAppSharedConfig_ = info.IsBundleCrossAppSharedConfig();
    moduleName_ = info.GetEventModuleName();
    versionCode_ = info.GetVersionCode();

    // DUAL_MODE: different-package apps need clone-prefix isolation that BundleMultiUserInstaller lacks.
    if (DualModeHelper::IsDualModeDevice() &&
        DualModeHelper::IsDiffPackageCategory(info.GetDeviceModeDistributionPolicy())) {
        APP_LOGE("installPreexistingApp does not support different-package-category app %{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT;
    }

    // 2. obtain userId
    if (!dataMgr_->HasUserId(userId)) {
        APP_LOGE("install app user %{public}d not exist", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    // 3. check whether original application installed at current userId or not
    InnerBundleUserInfo userInfo;
    if (info.GetInnerBundleUserInfo(userId, userInfo)) {
        APP_LOGE("the origin application had installed at current user");
        return ERR_OK;
    }

    if (info.IsSingleton()) {
        APP_LOGE("singleton app cannot be installed in other user");
        return ERR_OK;
    }

    // 4. check whether the account constraint is enabled
    if (AccountHelper::CheckOsAccountConstraintEnabled(userId, ServiceConstants::CONSTRAINT_APPS_INSTALL)) {
        APP_LOGE("user %{public}d is not allowed to install app", userId);
        return ERR_APPEXECFWK_INSTALL_FAILED_ACCOUNT_CONSTRAINT;
    }

    appDistributionType_ = info.GetAppDistributionType();
    bundleType_ = info.GetApplicationBundleType();
    if (appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_INTERNALTESTING) {
        APP_LOGE("the origin application is inrternaltesting, not allow to install here");
        return ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
    }
    const bool isEnterpriseType = appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE ||
                                  appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_NORMAL ||
                                  appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_MDM;
    const ErrCode policyResult =
        CheckInstallExistedEdmPolicy(info, userId, isEnterpriseType, isEdmCalling, hasInstallBundle);
    if (policyResult != ERR_OK) {
        return policyResult;
    }

    if (!BundleInstallChecker::CheckSpaceIsolation(userId, info)) {
        APP_LOGE("check space isolation failed");
        return ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
    }
    if (info.GetApplicationBundleType() == BundleType::SKILL) {
        APP_LOGE("skill is not allow to install by BundleMultiUserInstaller");
        return ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
    }

    // uid
    InnerBundleUserInfo newUserInfo;
    newUserInfo.bundleName = bundleName;
    newUserInfo.bundleUserInfo.userId = userId;
    ErrCode ret = ERR_OK;
    if (!BundleSpmManager::IsEnabled()) {
        ret = dataMgr_->GenerateUidAndGid(newUserInfo);
        if (ret != ERR_OK) {
            return ret;
        }
    }
    // SPM ON: no local allocation — the uid comes from the AT identity via
    // InitToken's identityUid output below (keep-data re-installs recover the
    // reserved identity through PrepareHapIdentity, which returns the SAME uid).
    BundleUtil::MakeFsConfig(info.GetBundleName(), ServiceConstants::HMDFS_CONFIG_PATH, info.GetAppProvisionType(),
        Constants::APP_PROVISION_TYPE_FILE_NAME);
    int32_t uid = newUserInfo.uid;
    int32_t identityUid = 0;

    // 4. generate the accesstoken id and inherit original permissions
    Security::AccessToken::AccessTokenIDEx newTokenIdEx;
    Security::AccessToken::HapInfoCheckResult checkResult;
    bool tokenRecovered = RecoverHapToken(bundleName, userId, newTokenIdEx, info);
    if (!tokenRecovered) {
        newTokenIdEx.tokenIDEx = 0;  // discard partial writes from the failed recovery
    }
    if (!tokenRecovered) {
        AppProvisionInfo appProvisionInfo;
        if (dataMgr_->GetAppProvisionInfo(bundleName, userId, appProvisionInfo) != ERR_OK) {
            APP_LOGE("GetAppProvisionInfo failed bundleName:%{public}s", bundleName.c_str());
        }
        if (spmSession_.InitToken(info, userId, 0, newTokenIdEx, checkResult,
            appProvisionInfo.appServiceCapabilities, nullptr, false, &identityUid) != ERR_OK) {
            auto result = BundlePermissionMgr::GetCheckResultMsg(checkResult);
            APP_LOGE("bundleName:%{public}s InitHapToken failed, %{public}s", bundleName.c_str(), result.c_str());
            return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
        }
        if (BundleSpmManager::IsEnabled() && identityUid != 0) {
            // fresh install under SPM ON: the AT-allocated identity uid is the uid
            uid = identityUid;
        }
    }

    // SPM ON: a BMS uninstall record for this (userId, appIndex) means the AT
    // side kept the identity reserved (RESERVED_DATA) — PrepareHapIdentity
    // returns that SAME token, so the failure rollback below must NOT delete
    // it (mirrors the clone installer and the -n flow keep-data guards).
    bool keepDataReinstall = false;
    if (BundleSpmManager::IsEnabled()) {
        keepDataReinstall = dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(bundleName, userId,
            Constants::INITIAL_APP_INDEX);
    }
    ScopeGuard applyAccessTokenGuard([&] {
        if (keepDataReinstall) {
            // The token from PrepareHapIdentity IS the reserved identity —
            // deleting it would break the keep-data reservation.
            return;
        }
        // SPM ON: the freshly created identity lives in the active install
        // session. While the session is not committed the token is never
        // persisted — the session rollback discards it, so no DeleteIdentity is
        // needed. A committed session (post-commit DB failure) keeps the
        // explicit undo at the AddInnerBundleUserInfo failure site.
        if (BundleSpmManager::IsEnabled() && !spmSession_.IsCommitted()) {
            APP_LOGI("skip delete accessToken on uncommitted spm session, bundleName:%{public}s",
                bundleName.c_str());
            return;
        }
        BundleSpmManager::DeleteToken(newTokenIdEx.tokenIdExStruct.tokenID, bundleName,
            BundleSpmManager::TokenDeleteType::NONE);
    });
    if (BundleSpmManager::IsEnabled() && uid == Constants::INVALID_UID) {
        // Fail fast: neither the AT identity nor the uninstall record provided
        // a uid — letting INVALID_UID flow into the dir creation and the
        // persisted user info would break the install downstream anyway. The
        // armed guard above undoes the freshly prepared AT identity on return.
        APP_LOGE("no uid from AT identity or uninstall record, bundleName:%{public}s userId:%{public}d",
            bundleName.c_str(), userId);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }
    if (BundleSpmManager::IsEnabled()) {
        newUserInfo.uid = uid;
        newUserInfo.appUid = uid;
        newUserInfo.gids.clear();
        newUserInfo.gids.emplace_back(uid);
    }
    newUserInfo.accessTokenId = newTokenIdEx.tokenIdExStruct.tokenID;
    newUserInfo.accessTokenIdEx = newTokenIdEx.tokenIDEx;
    uid_ = uid;
    accessTokenId_ = newTokenIdEx.tokenIdExStruct.tokenID;
    int64_t now = BundleUtil::GetCurrentTimeMs();
    newUserInfo.installTime = now;
    newUserInfo.updateTime = now;
    FirstInstallBundleInfo firstInstallBundleInfo;
    if (dataMgr_->GetFirstInstallBundleInfo(bundleName, userId, firstInstallBundleInfo)) {
        newUserInfo.firstInstallTime = firstInstallBundleInfo.firstInstallTime;
    } else {
        newUserInfo.firstInstallTime = info.IsPreInstallApp() ? ServiceConstants::PREINSTALL_FIRST_INSTALL_TIME : now;
    }

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    ret = ProcessBundleShareFiles(info, userId, newTokenIdEx.tokenIdExStruct.tokenID);
    if (ret != ERR_OK) {
        APP_LOGW("InstallExisted process shareFiles failed, bundle=%{public}s, ret=%{public}d",
            bundleName.c_str(), ret);
        return ret;
    }
#endif

    ScopeGuard createUserDataDirGuard([&] { RemoveDataDir(bundleName, userId); });
    ErrCode result = CreateDataDir(info, userId, uid);
    if (result != ERR_OK) {
        APP_LOGE("InstallExisted create dir failed");
        return result;
    }

    ScopeGuard addBundleUserGuard([&] { dataMgr_->RemoveInnerBundleUserInfo(bundleName, userId); });

    // SPM ON: InitToken builds a REAL session (PrepareHapIdentity with
    // sessionId=0 makes the AT side allocate one and write it back), so this
    // Commit is a real FinishInstall. The session carries no bundleInfos, so the
    // empty modulePathMap skips the package-info write. Commit BEFORE the
    // bundle user info is persisted (agreed ordering: AT first, BMS follows) —
    // on a commit failure the still-armed guards roll the token/data dirs back,
    // the session destructor rolls the AT side back, and the user info is not
    // in the DB yet.
    int32_t spmCommitRet = spmSession_.Commit({});
    if (spmCommitRet != ERR_OK) {
        APP_LOGE("spm session commit failed, bundleName:%{public}s errCode:%{public}d",
            bundleName.c_str(), spmCommitRet);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }
    // Reconcile cache (v10, ADR-13/INV-8): refresh the single shared cache
    // record BEFORE the user record lands in the DB below. Adding a user
    // leaves the bundle-level record content unchanged, so this is a
    // same-name atomic replace of the one shared copy (v11). Best-effort
    // (INV-3): a write failure only logs, never changes the install result.
    // v13 (R-1): stage the new user into the in-flight info first — the
    // record's user set is derived from this map, so the write must see the
    // post-add state (the record mirrors the final DB state, the same
    // contract as MarkInstallFinish's in-flight info).
    info.AddInnerBundleUserInfo(newUserInfo);
    ReconcileCacheHelper::CreateCache(info);
    result = dataMgr_->AddInnerBundleUserInfo(bundleName, newUserInfo);
    if (result != ERR_OK) {
        // Reconcile cache (v10, R-15): drop the pre-written cache BEFORE the
        // armed user-record rollback removes the new user's record at scope
        // exit (delete-then-rollback, no rebuild; the record is a single
        // shared copy, v11). Best-effort (INV-3).
        ReconcileCacheHelper::RemoveCache(info);
        // The session is already committed but the DB write failed: the explicit
        // undo below owns the deletion — dismiss the guard so it does not issue
        // a second DeleteIdentity for the same (already deleted) identity.
        applyAccessTokenGuard.Dismiss();
        // Undo the freshly committed AT identity (keep-data reserved identities
        // are exempt) so both sides stay clean.
        if (!keepDataReinstall) {
            int32_t delRet = BundleSpmManager::DeleteToken(newTokenIdEx.tokenIdExStruct.tokenID,
                bundleName, BundleSpmManager::TokenDeleteType::NONE);
            if (delRet != ERR_OK) {
                APP_LOGE("undo spm identity failed, bundleName:%{public}s errCode:%{public}d",
                    bundleName.c_str(), delRet);
            }
        }
        return result;
    }

    // add new user bundle info
    BundleResourceHelper::AddResourceInfoByBundleName(bundleName, userId, ADD_RESOURCE_TYPE::CREATE_USER);
    CreateEl5Dir(info, userId, uid);
    CreateDataGroupDir(bundleName, userId);
    UninstallBundleInfo uninstallBundleInfo;
    if (dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        DeleteUninstallBundleInfo(bundleName, userId);
    }
    auto pendingMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetOobePreloadUninstallMgr();
    if (pendingMgr != nullptr) {
        pendingMgr->RemovePendingBundle(bundleName, userId);
    }

    // total to commit, avoid rollback
    applyAccessTokenGuard.Dismiss();
    createUserDataDirGuard.Dismiss();
    addBundleUserGuard.Dismiss();
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    DefaultAppMgr::GetInstance().HandleInstallBundle(userId, bundleName);
#endif
    needNotifyAppSkill_ = true;
    // Allow the NotifyHapInstalled extension notification in InstallExistedApp.
    needNotifyExtensionAppStatus_ = true;
    APP_LOGI("InstallExisted %{public}s succesfully", bundleName.c_str());
    return ERR_OK;
}

ErrCode BundleMultiUserInstaller::CreateDataDir(InnerBundleInfo &info,
    const int32_t userId, const int32_t &uid) const
{
    APP_LOGD("CreateDataDir %{public}s begin", info.GetBundleName().c_str());
    std::string innerDataDir = info.GetBundleName();
    CreateDirParam createDirParam;
    createDirParam.bundleName = innerDataDir;
    createDirParam.userId = userId;
    createDirParam.uid = uid;
    createDirParam.gid = uid;
    createDirParam.apl = info.GetAppPrivilegeLevel();
    // SPM ON: propagate the session id so the installd APL cross-check
    // (GetResolvedApl) covers the derived installers as well, not just the
    // base main path (a zero session id silently skips the check).
    spmSession_.FillCreateDirParam(createDirParam);
    createDirParam.isPreInstallApp = info.IsPreInstallApp();
    createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.extensionDirs = info.GetAllExtensionDirs();
    createDirParam.hasDriverExtension = info.HasDriverExtension();
    auto result = InstalldClient::GetInstance()->CreateBundleDataDir(createDirParam);
    if (result != ERR_OK) {
        // if user is not activated, access el2-el4 may return ok but dir cannot be created
        if (AccountHelper::IsOsAccountVerified(userId)) {
            APP_LOGE("create dir fail, error is %{public}d", result);
            return result;
        } else {
            APP_LOGW("user %{public}d is not activated", userId);
        }
    }
    APP_LOGI("CreateDataDir successfully");
    return result;
}

void BundleMultiUserInstaller::CreateDataGroupDir(const std::string &bundleName, const int32_t userId)
{
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("get dataMgr failed");
        return;
    }
    // Dual-mode: a dual-variant app has entries in both maps (visible + hidden clone variant);
    // expand the new user's data group infos on both sides. A missing entry is a no-op.
    dataMgr_->GenerateNewUserDataGroupInfos(bundleName, userId, false);
    dataMgr_->GenerateNewUserDataGroupInfos(bundleName, userId, true);
    dataMgr_->GenerateNewUserIpcGroupInfos(bundleName, userId, false);
    dataMgr_->GenerateNewUserIpcGroupInfos(bundleName, userId, true);
}

void BundleMultiUserInstaller::CreateEl5Dir(InnerBundleInfo &info, const int32_t userId, const int32_t &uid)
{
    std::vector<RequestPermission> reqPermissions = info.GetAllRequestPermissions();
    auto it = std::find_if(reqPermissions.begin(), reqPermissions.end(), [](const RequestPermission& permission) {
        return permission.name == ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    });
    if (it == reqPermissions.end()) {
        APP_LOGI("no el5 permission %{public}s", info.GetBundleName().c_str());
        return;
    }
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("get dataMgr failed");
        return;
    }
    CreateDirParam el5Param;
    el5Param.bundleName = info.GetBundleName();
    el5Param.userId = userId;
    el5Param.uid = uid;
    el5Param.apl = info.GetAppPrivilegeLevel();
    el5Param.isPreInstallApp = info.IsPreInstallApp();
    el5Param.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    dataMgr_->CreateEl5Dir(std::vector<CreateDirParam> {el5Param}, true);
    return;
}

ErrCode BundleMultiUserInstaller::RemoveDataDir(const std::string bundleName, int32_t userId)
{
    if (GetDataMgr() != ERR_OK) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(bundleName, userId, Constants::INITIAL_APP_INDEX)) {
        return ERR_OK;
    }
    std::string key = bundleName;
    ErrCode ret = InstalldClient::GetInstance()->RemoveBundleDataDir(key, userId);
    if (ret != ERR_OK) {
        APP_LOGW("App cannot remove the data dir");
        return ret;
    }
    return ERR_OK;
}

ErrCode BundleMultiUserInstaller::GetDataMgr()
{
    if (dataMgr_ == nullptr) {
        dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
        if (dataMgr_ == nullptr) {
            APP_LOGE("Get dataMgr shared_ptr nullptr");
            return ERR_APPEXECFWK_NULL_PTR;
        }
    }
    return ERR_OK;
}

void BundleMultiUserInstaller::ResetInstallProperties()
{
    uid_ = 0;
    accessTokenId_ = 0;
    isBundleCrossAppSharedConfig_ = false;
    needNotifyAppSkill_ = false;
    needNotifyExtensionAppStatus_ = false;
    appDistributionType_ = Constants::APP_DISTRIBUTION_TYPE_NONE;
    bundleType_ = BundleType::APP;
    moduleName_.clear();
    startTime_ = 0;
    versionCode_ = 0;
}

bool BundleMultiUserInstaller::RecoverHapToken(const std::string &bundleName, const int32_t userId,
    Security::AccessToken::AccessTokenIDEx& accessTokenIdEx, const InnerBundleInfo &innerBundleInfo)
{
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the session is still deferred here, so UpdateToken would call
        // UpdateHapPolicy(sessionId=0) and fail with ERR_SESSION_NOT_EXIST.
        // Keep-data recovery runs through PrepareHapIdentity instead: the AT side
        // kept the reserved identity (and its uid), so let the flow fall to
        // InitToken and take the uid from the identityUid output.
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        return false;
    }
    APP_LOGI("bundleName:%{public}s getUninstallBundleInfo success", bundleName.c_str());
    if (uninstallBundleInfo.userInfos.empty()) {
        APP_LOGW("bundleName:%{public}s empty userInfos", bundleName.c_str());
        return false;
    }
    if (uninstallBundleInfo.userInfos.find(std::to_string(userId)) != uninstallBundleInfo.userInfos.end()) {
        accessTokenIdEx.tokenIdExStruct.tokenID =
            uninstallBundleInfo.userInfos.at(std::to_string(userId)).accessTokenId;
        accessTokenIdEx.tokenIDEx = uninstallBundleInfo.userInfos.at(std::to_string(userId)).accessTokenIdEx;
        Security::AccessToken::HapInfoCheckResult checkResult;
        AppProvisionInfo appProvisionInfo;
        if (dataMgr_->GetAppProvisionInfo(bundleName, userId, appProvisionInfo) != ERR_OK) {
            APP_LOGE("GetAppProvisionInfo failed bundleName:%{public}s", bundleName.c_str());
        }
        if (spmSession_.UpdateToken(accessTokenIdEx, innerBundleInfo, userId, checkResult,
            appProvisionInfo.appServiceCapabilities) == ERR_OK) {
            return true;
        } else {
            auto result = BundlePermissionMgr::GetCheckResultMsg(checkResult);
            APP_LOGW("bundleName:%{public}s UpdateHapToken failed, %{public}s", bundleName.c_str(), result.c_str());
        }
    }
    return false;
}

void BundleMultiUserInstaller::DeleteUninstallBundleInfo(const std::string &bundleName, int32_t userId)
{
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("get dataMgr failed");
        return;
    }
    if (!dataMgr_->DeleteUninstallBundleInfo(bundleName, userId)) {
        LOG_E(BMS_TAG_INSTALLER, "delete failed");
    }
    BundleResourceHelper::DeleteUninstallBundleResource(bundleName, userId, 0);
}

ErrCode BundleMultiUserInstaller::ProcessBundleShareFiles(const InnerBundleInfo &info,
    const int32_t userId, uint32_t tokenId)
{
    const std::string &bundleName = info.GetBundleName();
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleShareFiles begin, bundleName=%{public}s, userId=%{public}d",
        bundleName.c_str(), userId);
    if (GetDataMgr() != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "get dataMgr failed");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    auto moduleInfos = info.GetInnerModuleInfos();
    for (const auto &modulePair : moduleInfos) {
        const InnerModuleInfo &moduleInfo = modulePair.second;
        // Only process entry modules
        if (!moduleInfo.isEntry) {
            continue;
        }
        // If shareFiles is not configured, skip it
        if (moduleInfo.shareFiles.empty()) {
            break;
        }
        // Get shareFiles JSON from hap
        std::string shareFilesJson;
        ErrCode ret = dataMgr_->GetShareFilesJsonFromHap(moduleInfo.hapPath, moduleInfo, shareFilesJson);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER,
                "Failed to get shareFiles json for bundle=%{public}s, module=%{public}s, ret=%{public}d",
                bundleName.c_str(), moduleInfo.moduleName.c_str(), ret);
            return ret;
        }
        int32_t setResult = ShareFileHelper::SetShareFileInfo(shareFilesJson, bundleName, userId, tokenId);
        if (setResult != 0) {
            LOG_W(BMS_TAG_INSTALLER,
                "SetShareFileInfo failed but continuing install, bundle=%{public}s, ret=%{public}d",
                bundleName.c_str(), setResult);
        }
        return ERR_OK;
    }
    LOG_D(BMS_TAG_INSTALLER, "No shareFiles configuration found for bundle=%{public}s", bundleName.c_str());
    return ERR_OK;
}

void BundleMultiUserInstaller::SendBundleSystemEvent(const std::string &bundleName,
    BundleEventType bundleEventType, int32_t userId, ErrCode errCode)
{
    if (std::find(ServiceConstants::EXPECTED_ERROR.begin(), ServiceConstants::EXPECTED_ERROR.end(),
        errCode) != ServiceConstants::EXPECTED_ERROR.end()) {
        APP_LOGD("No need report for -e:%{public}d", errCode);
        return;
    }
    EventInfo sysEventInfo;
    sysEventInfo.bundleName = bundleName;
    sysEventInfo.errCode = errCode;
    sysEventInfo.userId = userId;
    sysEventInfo.callingUid = IPCSkeleton::GetCallingUid();
    sysEventInfo.versionCode = versionCode_;
    sysEventInfo.startTime = startTime_;
    sysEventInfo.endTime = BundleUtil::GetCurrentTimeMs();
    GetCallingEventInfo(sysEventInfo);
    if (dataMgr_ != nullptr) {
        dataMgr_->GetOdidByBundleName(bundleName, sysEventInfo.odid);
    }
    EventReport::SendBundleSystemEvent(bundleEventType, sysEventInfo);
}

void BundleMultiUserInstaller::GetCallingEventInfo(EventInfo &eventInfo)
{
    if (dataMgr_ == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return;
    }
    if (!dataMgr_->GetBundleNameForUid(eventInfo.callingUid, eventInfo.callingBundleName)) {
        APP_LOGD("CallingUid %{public}d is not hap, no bundleName", eventInfo.callingUid);
        eventInfo.callingBundleName = Constants::EMPTY_STRING;
        return;
    }
    BundleInfo bundleInfo;
    if (!dataMgr_->GetBundleInfo(eventInfo.callingBundleName, BundleFlag::GET_BUNDLE_DEFAULT, bundleInfo,
        eventInfo.callingUid / Constants::BASE_USER_RANGE)) {
        APP_LOGE("GetBundleInfo failed, bundleName: %{public}s", eventInfo.callingBundleName.c_str());
        return;
    }
    eventInfo.callingAppId = bundleInfo.appId;
}
} // AppExecFwk
} // OHOS
