/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#include "bundle_clone_installer.h"

#include <sstream>

#include "ability_manager_helper.h"
#include "account_helper.h"
#include "app_clone_preference_data_mgr.h"
#include "bms_extension_data_mgr.h"
#include "bms_update_selinux_mgr.h"
#include "bundle_file_util.h"
#include "bundle_mgr_service.h"
#include "install_param.h"
#include "bundle_permission_mgr.h"
#include "bundle_resource_helper.h"
#include "bundle_service_constants.h"
#include "code_protect_bundle_info.h"
#include "dual_mode_helper.h"
#include "datetime_ex.h"
#include "hitrace_meter.h"
#include "installd_client.h"
#include "inner_bundle_clone_common.h"
#include "parameters.h"
#include "perf_profile.h"
#include "share_file_helper.h"
#include "scope_guard.h"
#include "ipc_skeleton.h"

namespace OHOS {
namespace AppExecFwk {
using namespace OHOS::Security;

std::mutex gCloneInstallerMutex;

BundleCloneInstaller::BundleCloneInstaller()
{
    APP_LOGD("bundle clone installer instance is created");
}

BundleCloneInstaller::~BundleCloneInstaller()
{
    APP_LOGD("bundle clone installer instance is destroyed");
}

ErrCode BundleCloneInstaller::InstallCloneApp(const std::string &bundleName,
    const int32_t userId, int32_t &appIndex, const std::map<std::string, std::string> &parameters)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("InstallCloneApp %{public}s begin", bundleName.c_str());

    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());
    startTime_ = BundleUtil::GetCurrentTimeMs();

    ErrCode result = ProcessCloneBundleInstall(bundleName, userId, appIndex);

    std::shared_ptr<BundleDataMgr> dataMgr =
        DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();

    bool bundleEnableState = true;
    bool hasEnableState = InstallParam::GetBundleEnableState(parameters, bundleEnableState);
    if (hasEnableState && result == ERR_OK && dataMgr != nullptr) {
        bool stateChanged = false;
        auto ret = dataMgr->SetApplicationEnabled(
            bundleName, appIndex, bundleEnableState, "cloneInstaller", userId, stateChanged);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "SetApplicationEnabled for clone failed, ret=%{public}d", ret);
            auto queryRet = dataMgr->IsApplicationEnabled(bundleName, appIndex, bundleEnableState, userId);
            if (queryRet != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLER, "IsApplicationEnabled fallback for clone failed, ret=%{public}d", queryRet);
                bundleEnableState = true;
            }
        }
    }

    bool disableEventReport = InstallParam::IsDisableInstallEventReport(parameters);
    if (!disableEventReport) {
        if (!hasEnableState && result == ERR_OK && dataMgr != nullptr) {
            auto queryRet = dataMgr->IsApplicationEnabled(bundleName, appIndex, bundleEnableState, userId);
            if (queryRet != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLER, "IsApplicationEnabled for clone failed, ret=%{public}d", queryRet);
                bundleEnableState = true;
            }
        }
        NotifyBundleEvents installRes = {
            .type = NotifyType::INSTALL,
            .resultCode = result,
            .accessTokenId = accessTokenId_,
            .uid = uid_,
            .appIndex = appIndex,
            .bundleName = bundleName,
            .appId = appId_,
            .appIdentifier = appIdentifier_,
            .appDistributionType = appDistributionType_,
            .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
            .installBundleEnabled = bundleEnableState,
            .includeEnabledInEvent = true,
        };
        std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
        commonEventMgr->NotifyBundleStatus(installRes, dataMgr);
    }
    SendBundleSystemEvent(bundleName, BundleEventType::INSTALL, userId, appIndex,
        false, false, InstallScene::NORMAL, result);

    ResetInstallProperties();
    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());
    return result;
}

ErrCode BundleCloneInstaller::UninstallCloneApp(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, bool sync, const DestroyAppCloneParam &destroyAppCloneParam)
{
    if (GetDataMgr() != ERR_OK) {
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR;
    }
    std::lock_guard<std::mutex> bundleLock(dataMgr_->GetBundleMutex(bundleName));
    return UninstallCloneAppInternal(bundleName, userId, appIndex, sync, destroyAppCloneParam);
}

ErrCode BundleCloneInstaller::UninstallCloneAppInternal(const std::string &bundleName,
    int32_t userId, int32_t appIndex, bool sync, const DestroyAppCloneParam &destroyAppCloneParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("UninstallCloneApp %{public}s _ %{public}d begin", bundleName.c_str(), appIndex);

    PerfProfile::GetInstance().SetBundleUninstallStartTime(GetTickCount());
    startTime_ = BundleUtil::GetCurrentTimeMs();

    ErrCode result = ProcessCloneBundleUninstall(bundleName, userId, appIndex, sync, destroyAppCloneParam);
    auto iter = destroyAppCloneParam.parameters.find(ServiceConstants::BMS_PARA_CLONE_IS_KEEP_DATA);
    bool isKeepData_ = (iter != destroyAppCloneParam.parameters.end() &&
        iter->second == ServiceConstants::BMS_TRUE);
    if (!isKeepData_ && (result == ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_EXISTED ||
        result == ERR_APPEXECFWK_CLONE_UNINSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID ||
        result == ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_CLONED) &&
        DeleteUninstalledCloneData(bundleName, userId, appIndex)) {
        HandleAppClonePreferenceOnUninstall(bundleName, userId, appIndex);
        DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->DeleteBundle(bundleName, userId, appIndex);
        SendBundleSystemEvent(bundleName, BundleEventType::UNINSTALL, userId, appIndex,
            false, false, InstallScene::NORMAL, ERR_OK);
        return ERR_OK;
    }

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    if (result == ERR_OK) {
        if (!sync) {
            DefaultAppMgr::GetInstance().HandleUninstallBundle(userId, bundleName, appIndex);
        }
    }
#endif
    if (result == ERR_OK) {
        HandleAppClonePreferenceOnUninstall(bundleName, userId, appIndex);
    }
    NotifyBundleEvents installRes = {
        .type = NotifyType::UNINSTALL_BUNDLE,
        .resultCode = result,
        .accessTokenId = accessTokenId_,
        .uid = uid_,
        .appIndex = appIndex,
        .bundleName = bundleName,
        .appId = appId_,
        .appIdentifier = appIdentifier_,
        .oldAppIds = oldAppIds_,
        .appDistributionType = appDistributionType_,
        .developerId = GetDeveloperId(bundleName),
        .assetAccessGroups = GetAssetAccessGroups(bundleName),
        .keepData = isKeepData_,
        .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr);

    SendBundleSystemEvent(bundleName, BundleEventType::UNINSTALL, userId, appIndex,
        false, false, InstallScene::NORMAL, result);

    ResetInstallProperties();

    PerfProfile::GetInstance().SetBundleUninstallEndTime(GetTickCount());
    return result;
}

ErrCode BundleCloneInstaller::UninstallAllCloneApps(const std::string &bundleName, bool sync, bool isKeepData,
    int32_t userId)
{
    // All clone will be uninstalled when the original application is updated or uninstalled
    APP_LOGI_NOFUNC("UninstallAllCloneApps begin");
    if (bundleName.empty()) {
        APP_LOGE("UninstallAllCloneApps failed due to empty bundle name");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME;
    }
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR;
    }
    if (!dataMgr_->HasUserId(userId)) {
        APP_LOGE("install clone app user %{public}d not exist", userId);
        return ERR_APPEXECFWK_CLONE_UNINSTALL_USER_NOT_EXIST;
    }
    InnerBundleInfo info;
    bool isExist = dataMgr_->FetchInnerBundleInfo(bundleName, info);
    if (!isExist) {
        APP_LOGE("the bundle is not installed");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_EXISTED;
    }
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        APP_LOGE_NOFUNC("the origin application is not installed at current user");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID;
    }
    ErrCode result = ERR_OK;
    DestroyAppCloneParam destroyAppCloneParam;
    if (isKeepData) {
        destroyAppCloneParam.parameters.emplace(ServiceConstants::BMS_PARA_CLONE_IS_KEEP_DATA,
            ServiceConstants::BMS_TRUE);
    }
    for (auto it = userInfo.cloneInfos.begin(); it != userInfo.cloneInfos.end(); it++) {
        if (UninstallCloneAppInternal(bundleName, userId, atoi(it->first.c_str()), sync,
            destroyAppCloneParam) != ERR_OK) {
            APP_LOGE("UninstallCloneApp failed, appIndex %{public}s", it->first.c_str());
            result = ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR;
        }
    }
    APP_LOGI_NOFUNC("UninstallAllCloneApps end");
    return result;
}

ErrCode BundleCloneInstaller::ProcessCloneBundleInstall(const std::string &bundleName,
    const int32_t userId, int32_t &appIndex)
{
    if (bundleName.empty()) {
        APP_LOGE("the bundle name is empty");
        return ERR_APPEXECFWK_CLONE_INSTALL_PARAM_ERROR;
    }

    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();

    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    std::lock_guard bundleGuard(dataMgr->GetBundleMutex(bundleName));
    std::lock_guard<std::mutex> cloneGuard(gCloneInstallerMutex);
    // 1. check whether original application installed or not
    InnerBundleInfo info;
    bool isExist = dataMgr->FetchInnerBundleInfo(bundleName, info);
    if (!isExist) {
        APP_LOGE("the bundle is not installed");
        return ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_EXISTED;
    }
    isBundleCrossAppSharedConfig_ = info.IsBundleCrossAppSharedConfig();
    appDistributionType_ = info.GetAppDistributionType();

    if (DualModeHelper::IsSecondaryMode() &&
        DualModeHelper::IsDiffPackageCategory(info.GetDeviceModeDistributionPolicy())) {
        APP_LOGE("clone install not supported for different-package app in secondary mode, bundle=%{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE;
    }

    // 2. obtain userId
    if (userId < Constants::DEFAULT_USERID) {
        APP_LOGE("userId(%{public}d) invalid", userId);
        return ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST;
    }
    if (!dataMgr->HasUserId(userId)) {
        APP_LOGE("install clone app user %{public}d not exist", userId);
        return ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST;
    }

    // 3. check whether original application installed at current userId or not
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        APP_LOGE("the origin application is not installed at current user");
        return ERR_APPEXECFWK_CLONE_INSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID;
    }

    ErrCode sizeResult = BundleUtil::CheckAppInstancePackageSize(info.GetAllHapPaths());
    if (sizeResult == ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED) {
        APP_LOGE("clone package stat failed %{public}d", sizeResult);
        return ERR_APPEXECFWK_CLONE_INSTALL_INTERNAL_ERROR;
    }
    if (sizeResult == ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE) {
        APP_LOGE("clone package size check failed %{public}d", sizeResult);
        return ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE;
    }
    CHECK_RESULT(sizeResult, "clone package size check failed %{public}d");
    ErrCode ackRes = info.VerifyAndAckCloneAppIndex(userId, appIndex);
    if (ackRes != ERR_OK) {
        APP_LOGE("installCloneApp fail for verifyAndAck res %{public}d", ackRes);
        return ackRes;
    }

    // uid
    std::string cloneBundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, appIndex);
    InnerBundleUserInfo tmpUserInfo;
    tmpUserInfo.bundleName = cloneBundleName;
    tmpUserInfo.bundleUserInfo.userId = userId;
    if (!BundleSpmManager::IsEnabled()) {
        dataMgr->GenerateUidAndGid(tmpUserInfo);
    }
    // SPM ON: no local allocation — a fresh clone takes the AT-allocated identity
    // uid from InitToken below; a keep-data reinstall with a recovered token
    // reuses the uid persisted in the uninstall record.
    BundleUtil::MakeFsConfig(info.GetBundleName(), ServiceConstants::HMDFS_CONFIG_PATH, info.GetAppProvisionType(),
        Constants::APP_PROVISION_TYPE_FILE_NAME);
    int32_t uid = tmpUserInfo.uid;

    // 4. generate the accesstoken id and inherit original permissions
    info.SetAppIndex(appIndex);
    Security::AccessToken::AccessTokenIDEx newTokenIdEx;
    Security::AccessToken::HapInfoCheckResult checkResult;
    AppProvisionInfo appProvisionInfo;
    if (dataMgr->GetAppProvisionInfo(bundleName, userId, appProvisionInfo) != ERR_OK) {
        APP_LOGE("GetAppProvisionInfo failed bundleName:%{public}s", bundleName.c_str());
    }
    bool tokenRecovered = RecoverHapToken(userId, appIndex, newTokenIdEx, info,
        appProvisionInfo.appServiceCapabilities);
    if (!tokenRecovered) {
        newTokenIdEx.tokenIDEx = 0;  // discard partial writes from the failed recovery
    }
    // SPM ON: a BMS uninstall record for this (userId, appIndex) means the AT
    // side kept the identity — PrepareHapIdentity returns that SAME token, and
    // the failure rollback below must NOT delete it.
    bool keepDataReinstall = tokenRecovered;
    if (BundleSpmManager::IsEnabled() && !keepDataReinstall) {
        UninstallBundleInfo uninstallRecord;
        if (dataMgr->GetUninstallBundleInfo(bundleName, uninstallRecord)) {
            std::string recordKey = std::to_string(userId) + "_" + std::to_string(appIndex);
            keepDataReinstall =
                uninstallRecord.userInfos.find(recordKey) != uninstallRecord.userInfos.end();
        }
    }
    // SPM ON: RecoverHapToken never runs (short-circuits to false), so the
    // existBeforeKeepDataApp_ flag would never be set through the OFF recovery
    // path — derive it from the same record existence check so a successful
    // keep-data reinstall still deletes the uninstall record (otherwise the
    // record lingers and poisons later reinstalls / data-dir cleanup).
    if (BundleSpmManager::IsEnabled() && keepDataReinstall) {
        existBeforeKeepDataApp_ = true;
    }
    int32_t identityUid = 0;
    if (!tokenRecovered) {
        // SPM ON: a clone install carries no haps, so its session stays
        // deferred (id 0) — but the identity-reuse shapes of InitToken run
        // UpdateToken BEFORE any PrepareHapIdentity, and UpdateHapPolicy needs
        // a live session (hasPermChecked). Create it with the INSTALLED
        // main-app hap paths whenever the reuse plan is non-empty (the
        // migration-failed keep-data record drives the update-interface
        // fallback with the recorded token id; an S2 live leftover reuses its
        // live token the same way).
        if (BundleSpmManager::IsEnabled()) {
            BundleSpmManager::FreshInstallIdentityPlan identityPlan =
                BundleSpmManager::CheckNewInstallIdentity(userId, bundleName, appIndex,
                    dataMgr.get());
            if (identityPlan.reuseTokenId != 0) {
                ErrCode createRet = spmSession_.CreateSessionByInstalledBundle(info, userId);
                if (createRet != ERR_OK) {
                    APP_LOGE("create spm session failed, bundleName:%{public}s errCode:%{public}d",
                        bundleName.c_str(), createRet);
                    return createRet;
                }
            }
        }
        // dataMgr feeds CheckNewInstallIdentity's keep-data record lookup —
        // pass it under SPM ON only (the OFF path allocates the uid locally
        // above and InitToken's OFF branch must stay a no-op for the clone).
        if (spmSession_.InitToken(info, userId, 0, newTokenIdEx, checkResult,
            appProvisionInfo.appServiceCapabilities, dataMgr.get(), false, &identityUid) != ERR_OK) {
            auto result = BundlePermissionMgr::GetCheckResultMsg(checkResult);
            APP_LOGE("bundleName:%{public}s InitHapToken failed, %{public}s", bundleName.c_str(), result.c_str());
            return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
        }
        if (BundleSpmManager::IsEnabled() && identityUid != 0) {
            // fresh clone or keep-data reinstall under SPM ON: the AT-allocated
            // identity uid is the clone uid (same value for keep-data: the AT
            // side returns the reserved identity)
            uid = identityUid;
            tmpUserInfo.uid = uid;
            tmpUserInfo.gids.clear();
            tmpUserInfo.gids.emplace_back(uid);
        }
    }
    // OFF keep-data reinstall (tokenRecovered): the uid is reconstructed by the
    // by-name allocation below (GenerateBundleId returns the bundle's existing
    // bundleId, so the composed uid equals the one persisted at uninstall).
    ScopeGuard applyAccessTokenGuard([&] {
        // keepDataReinstall: the token from PrepareHapIdentity IS the reserved
        // identity — deleting it would break the keep-data reservation.
        if (keepDataReinstall) {
            return;
        }
        // SPM ON: the freshly created identity lives in the active install
        // session. While the session is not committed the token is never
        // persisted — the session rollback discards it, so no DeleteIdentity is
        // needed. A committed session (post-commit DB failure) keeps the
        // explicit undo at the AddCloneBundle failure site.
        if (BundleSpmManager::IsEnabled() && !spmSession_.IsCommitted()) {
            APP_LOGI("skip delete accessToken on uncommitted spm session, bundleName:%{public}s",
                bundleName.c_str());
            return;
        }
        BundleSpmManager::DeleteToken(newTokenIdEx.tokenIdExStruct.tokenID, bundleName,
            BundleSpmManager::TokenDeleteType::NONE);
    });
    if (BundleSpmManager::IsEnabled() && uid == Constants::INVALID_UID) {
        // Fail fast: neither the AT identity nor the uninstall record provided a
        // uid — an INVALID_UID clone info would break the install downstream. The
        // armed guard above undoes the freshly prepared AT identity on return.
        APP_LOGE("no uid from AT identity or uninstall record, bundleName:%{public}s appIndex:%{public}d",
            bundleName.c_str(), appIndex);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }

    InnerBundleCloneInfo attr = {
        .userId = userId,
        .appIndex = appIndex,
        .uid = uid,
        .appUid = uid,
        .accessTokenId = newTokenIdEx.tokenIdExStruct.tokenID,
        .accessTokenIdEx = newTokenIdEx.tokenIDEx,
        .gids = tmpUserInfo.gids,
    };
    uid_ = uid;
    accessTokenId_ = newTokenIdEx.tokenIdExStruct.tokenID;
    versionCode_ = info.GetVersionCode();
    appId_ = info.GetAppId();
    appIdentifier_ = info.GetAppIdentifier();
    oldAppIds_ = info.GetOldAppIds();

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    ErrCode shareRet = ProcessBundleShareFiles(info, cloneBundleName, userId, newTokenIdEx.tokenIdExStruct.tokenID);
    if (shareRet != ERR_OK) {
        APP_LOGW("InstallCloneApp process shareFiles failed, bundle=%{public}s, appIndex=%{public}d, ret=%{public}d",
            bundleName.c_str(), appIndex, shareRet);
        return shareRet;
    }
#endif

    ScopeGuard createCloneDataDirGuard([&] {
        if (!dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(bundleName, userId, appIndex)) {
            RemoveCloneDataDir(bundleName, userId, appIndex, true);
        }
    });
    ErrCode result = CreateCloneDataDir(info, userId, uid, appIndex);
    if (result != ERR_OK) {
        APP_LOGE("InstallCloneApp create clone dir failed");
        return result;
    }

    ScopeGuard addCloneBundleGuard([&] { dataMgr->RemoveCloneBundle(bundleName, userId, appIndex); });

    // SPM ON: InitToken builds a REAL session (PrepareHapIdentity with
    // sessionId=0 makes the AT side allocate one and write it back), so this
    // Commit is a real FinishInstall. The session carries no bundleInfos, so the
    // empty modulePathMap skips the package-info write. Commit BEFORE the clone
    // info is persisted (agreed ordering: AT first, BMS follows) — on a commit
    // failure the still-armed guards roll the clone info/data dirs back, the
    // session destructor rolls the AT side back, and the clone entry is not in
    // the DB yet.
    int32_t spmCommitRet = spmSession_.Commit({});
    if (spmCommitRet != ERR_OK) {
        APP_LOGE("spm session commit failed, bundleName:%{public}s errCode:%{public}d",
            bundleName.c_str(), spmCommitRet);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }
    ErrCode addRes = dataMgr->AddCloneBundle(bundleName, attr);
    if (addRes != ERR_OK) {
        APP_LOGE("dataMgr add clone bundle fail, bundleName: %{public}s, userId: %{public}d, appIndex: %{public}d",
            bundleName.c_str(), userId, appIndex);
        // The session is already committed but the DB write failed: the explicit
        // undo below owns the deletion — dismiss the guard so it does not issue
        // a second DeleteIdentity for the same (already deleted) identity.
        applyAccessTokenGuard.Dismiss();
        // Undo the freshly committed AT identity (keep-data reserved identities
        // are exempt — the token IS the reservation) so both sides stay clean.
        if (!keepDataReinstall) {
            int32_t delRet = BundleSpmManager::DeleteToken(newTokenIdEx.tokenIdExStruct.tokenID,
                bundleName, BundleSpmManager::TokenDeleteType::NONE);
            if (delRet != ERR_OK) {
                APP_LOGE("undo spm identity failed, bundleName:%{public}s errCode:%{public}d",
                    bundleName.c_str(), delRet);
            }
        }
        return addRes;
    }

    ScopeGuard createEl5DirGuard([&] { RemoveEl5Dir(userInfo, userId, appIndex); });
    CreateEl5Dir(info, userId, uid, appIndex);

    // process icon and label
    {
        auto appIndexes = info.GetCloneBundleAppIndexes();
        // appIndex not exist, need parse
        BundleResourceHelper::AddCloneBundleResourceInfo(bundleName, userId, appIndex,
            appIndexes.find(appIndex) != appIndexes.end());
    }

    // del keep data uninstall bundle info
    (void)DeleteUninstallCloneBundleInfo(bundleName, userId, appIndex);
    // total to commit, avoid rollback
    applyAccessTokenGuard.Dismiss();
    createCloneDataDirGuard.Dismiss();
    addCloneBundleGuard.Dismiss();
    createEl5DirGuard.Dismiss();
    APP_LOGI("InstallCloneApp %{public}s appIndex:%{public}d succesfully", bundleName.c_str(), appIndex);
    return ERR_OK;
}

ErrCode BundleCloneInstaller::ProcessCloneBundleUninstall(const std::string &bundleName,
    int32_t userId, int32_t appIndex, bool sync, const DestroyAppCloneParam &destroyAppCloneParam)
{
    if (bundleName.empty()) {
        APP_LOGE("UninstallCloneApp failed due to empty bundle name");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME;
    }
    if (appIndex < ServiceConstants::CLONE_APP_INDEX_MIN || appIndex > BundleFileUtil::GetCloneMaxCount()) {
        APP_LOGE("Add Clone Bundle Fail, appIndex: %{public}d not in valid range", appIndex);
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX;
    }
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR;
    }
    std::lock_guard<std::mutex> cloneGuard(gCloneInstallerMutex);
    if (!dataMgr_->HasUserId(userId)) {
        APP_LOGE("install clone app user %{public}d not exist", userId);
        return ERR_APPEXECFWK_CLONE_UNINSTALL_USER_NOT_EXIST;
    }
    InnerBundleInfo info;
    bool isExist = dataMgr_->FetchInnerBundleInfo(bundleName, info);
    if (!isExist) {
        APP_LOGE("the bundle is not installed");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_EXISTED;
    }
    isBundleCrossAppSharedConfig_ = info.IsBundleCrossAppSharedConfig();
    appDistributionType_ = info.GetAppDistributionType();
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        APP_LOGE("the origin application is not installed at current user");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID;
    }
    auto it = userInfo.cloneInfos.find(std::to_string(appIndex));
    if (it == userInfo.cloneInfos.end()) {
        APP_LOGE("the clone app is not installed");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_CLONED;
    }
    uid_ = it->second.uid;
    accessTokenId_ = it->second.accessTokenId;
    versionCode_ = info.GetVersionCode();
    appId_ = info.GetAppId();
    appIdentifier_ = info.GetAppIdentifier();
    oldAppIds_ = info.GetOldAppIds();
    if (!AbilityManagerHelper::UninstallApplicationProcesses(bundleName, uid_, false, appIndex)) {
        APP_LOGE("fail to kill running application");
    }
    if (dataMgr_->RemoveCloneBundle(bundleName, userId, appIndex)) {
        APP_LOGE("RemoveCloneBundle failed");
        return ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR;
    }

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    // Unset shareFileInfo for this clone app
    std::string cloneBundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, appIndex);
    int32_t unsetRet = ShareFileHelper::UnsetShareFileInfo(accessTokenId_, cloneBundleName, userId);
    if (unsetRet != 0) {
        APP_LOGW("UninstallCloneApp unset shareFiles failed, bundle=%{public}s, ret=%{public}d",
            cloneBundleName.c_str(), unsetRet);
    }
#endif

    auto iter = destroyAppCloneParam.parameters.find(ServiceConstants::BMS_PARA_CLONE_IS_KEEP_DATA);
    if (iter == destroyAppCloneParam.parameters.end() || iter->second != ServiceConstants::BMS_TRUE) {
        if (RemoveCloneDataDir(bundleName, userId, appIndex, sync) != ERR_OK) {
            APP_LOGW("RemoveCloneDataDir failed");
        }
        RemoveEl5Dir(userInfo, userId, appIndex);

        if (BundleSpmManager::DeleteToken(accessTokenId_, bundleName, BundleSpmManager::TokenDeleteType::NONE) !=
            AccessToken::AccessTokenKitRet::RET_SUCCESS) {
            APP_LOGE("delete AT failed clone");
        }
        DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->DeleteBundle(bundleName, userId, appIndex);
    } else {
        isKeepData_ = true;
        // RESERVE the identity in the AT service so a re-install recovers the
        // same token and uid via PrepareHapIdentity. DeleteToken handles the
        // dual state internally: OFF maps RESERVED_DATA to a no-op (legacy
        // keep-data keeps the token active).
        int32_t reserveRet = BundleSpmManager::DeleteToken(accessTokenId_, bundleName,
            BundleSpmManager::TokenDeleteType::RESERVED_DATA);
        if (reserveRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "reserve identity failed, clone:%{public}s errCode:%{public}d",
                bundleName.c_str(), reserveRet);
        }
        UninstallBundleInfo uninstallBundleInfo;
        uninstallBundleInfo.appId = appId_;
        uninstallBundleInfo.appIdentifier = appIdentifier_;
        uninstallBundleInfo.appProvisionType = info.GetAppProvisionType();
        uninstallBundleInfo.bundleType = info.GetApplicationBundleType();
        uninstallBundleInfo.checkBySpm = info.IsBundleCheckBySpm();
        uninstallBundleInfo.deviceModeDistributionPolicy = info.GetDeviceModeDistributionPolicy();
        uninstallBundleInfo.developerId = info.GetDeveloperId();
        uninstallBundleInfo.assetAccessGroups = info.GetAssetAccessGroups();
        info.GetModuleNames(uninstallBundleInfo.moduleNames);
        std::string key = std::to_string(userId) + "_" + std::to_string(appIndex);
        uninstallBundleInfo.userInfos[key].uid = uid_;
        uninstallBundleInfo.userInfos[key].gids = it->second.gids;
        uninstallBundleInfo.userInfos[key].accessTokenId = accessTokenId_;
        uninstallBundleInfo.userInfos[key].accessTokenIdEx = it->second.accessTokenIdEx;
        if (!dataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "clone update failed");
        }
        BundleResourceHelper::AddUninstallBundleResource(bundleName, userId, appIndex);
    }

    // process icon and label
    {
        InnerBundleInfo info;
        if (dataMgr_->FetchInnerBundleInfo(bundleName, info)) {
            auto appIndexes = info.GetCloneBundleAppIndexes();
            BundleResourceHelper::DeleteCloneBundleResourceInfo(bundleName, userId, appIndex,
                appIndexes.find(appIndex) != appIndexes.end());
        }
    }
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
    if (appControlMgr != nullptr) {
        APP_LOGD("Delete disposed rule when bundleName :%{public}s uninstall", bundleName.c_str());
        appControlMgr->DeleteAllDisposedRuleByBundle(info, appIndex, userId);
    }
#endif
    UninstallDebugAppSandbox(bundleName, uid_, appIndex, info);
    if (!isKeepData_) {
        StopRelable(info, uid_);
    }
    APP_LOGI("UninstallCloneApp %{public}s _ %{public}d succesfully", bundleName.c_str(), appIndex);
    return ERR_OK;
}

bool BundleCloneInstaller::DeleteUninstalledCloneData(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    // SPM ON note: keep-data recovery itself runs through PrepareHapIdentity
    // (the AT side kept the reserved identity); this function only clears the
    // RESERVED data on an explicit user-requested uninstall, so the cleanup
    // must run under SPM ON as well — only the legacy token-recovery semantics
    // were removed.
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("Get dataMgr nullptr");
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        APP_LOGE("the bundle is not uninstalled");
        return false;
    }
    std::string key = std::to_string(userId) + "_" + std::to_string(appIndex);
    auto it = uninstallBundleInfo.userInfos.find(key);
    if (it == uninstallBundleInfo.userInfos.end()) {
        APP_LOGE("the cloneInfo is not found");
        return false;
    }
    if (RemoveCloneDataDir(bundleName, userId, appIndex, false) != ERR_OK) {
        APP_LOGW("RemoveCloneDataDir failed");
    }
    InnerBundleUserInfo userInfo;
    InnerBundleCloneInfo cloneInfo;
    userInfo.bundleName = bundleName;
    userInfo.cloneInfos.emplace(std::to_string(appIndex), cloneInfo);
    RemoveEl5Dir(userInfo, userId, appIndex);
    BundleResourceHelper::DeleteUninstallBundleResource(bundleName, userId, appIndex);
    bool ret = dataMgr_->DeleteUninstallCloneBundleInfo(bundleName, userId, appIndex);
    if (!ret) {
        APP_LOGE("failed %{public}s %{public}d %{public}d", bundleName.c_str(), userId, appIndex);
        return false;
    }
    NotifyBundleEvents installRes = {
        .resultCode = ERR_OK,
        .accessTokenId = it->second.accessTokenId,
        .uid = it->second.uid,
        .bundleType = static_cast<int32_t>(uninstallBundleInfo.bundleType),
        .appIndex = appIndex,
        .bundleName = bundleName,
        .appId = uninstallBundleInfo.appId,
        .appIdentifier = uninstallBundleInfo.appIdentifier,
        .keepData = false,
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    installRes.developerId = uninstallBundleInfo.developerId;
    installRes.SetAssetAccessGroups(uninstallBundleInfo.assetAccessGroups);
    commonEventMgr->NotifyUninstalledBundleCleared(installRes);
    return true;
}

void BundleCloneInstaller::UninstallDebugAppSandbox(const std::string &bundleName, const int32_t uid,
    int32_t appIndex, const InnerBundleInfo& innerBundleInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("call UninstallDebugAppSandbox start");
    bool isDebugApp = innerBundleInfo.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    bool isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    if (isDeveloperMode && isDebugApp) {
        AppSpawnRemoveSandboxDirMsg removeSandboxDirMsg;
        removeSandboxDirMsg.code = MSG_UNINSTALL_DEBUG_HAP;
        removeSandboxDirMsg.bundleName = bundleName;
        removeSandboxDirMsg.bundleIndex = appIndex;
        removeSandboxDirMsg.uid = uid;
        removeSandboxDirMsg.flags = APP_FLAGS_CLONE_ENABLE;
        if (BundleAppSpawnClient::GetInstance().RemoveSandboxDir(removeSandboxDirMsg) != 0) {
            APP_LOGE("RemoveSandboxDir failed");
        }
    }
    APP_LOGD("call UninstallDebugAppSandbox end");
}

ErrCode BundleCloneInstaller::CreateCloneDataDir(InnerBundleInfo &info,
    const int32_t userId, const int32_t &uid, const int32_t &appIndex) const
{
    APP_LOGD("CreateCloneDataDir %{public}s _ %{public}d begin", info.GetBundleName().c_str(), appIndex);
    std::string innerDataDir = BundleCloneCommonHelper::GetCloneDataDir(info.GetBundleName(), appIndex);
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
    createDirParam.hasDriverExtension = info.HasDriverExtension();
    auto result = InstalldClient::GetInstance()->CreateBundleDataDir(createDirParam);
    if (result != ERR_OK) {
        // if user is not activated, access el2-el4 may return ok but dir cannot be created
        if (AccountHelper::IsOsAccountVerified(userId)) {
            APP_LOGE("fail to create data dir, error is %{public}d", result);
            return result;
        } else {
            APP_LOGW("user %{public}d is not activated", userId);
        }
    }
    APP_LOGI("CreateCloneDataDir successfully");
    return result;
}

ErrCode BundleCloneInstaller::RemoveCloneDataDir(
    const std::string bundleName, int32_t userId, int32_t appIndex, bool sync)
{
    std::string key = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
    if (InstalldClient::GetInstance()->RemoveBundleDataDir(key, userId, false, !sync) != ERR_OK) {
        APP_LOGW("CloneApp cannot remove the data dir");
        return ERR_APPEXECFWK_CLONE_INSTALL_INTERNAL_ERROR;
    }
    return ERR_OK;
}

void BundleCloneInstaller::CreateEl5Dir(InnerBundleInfo &info, const int32_t userId,
    const int32_t uid, const int32_t appIndex)
{
    std::vector<RequestPermission> reqPermissions = info.GetAllRequestPermissions();
    auto it = std::find_if(reqPermissions.begin(), reqPermissions.end(), [](const RequestPermission& permission) {
        return permission.name == ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    });
    if (it == reqPermissions.end()) {
        APP_LOGD("no el5 permission");
        return;
    }
    APP_LOGI("el5 -n %{public}s -i %{public}d", info.GetBundleName().c_str(), appIndex);
    CreateDirParam el5Param;
    el5Param.bundleName = info.GetBundleName();
    el5Param.userId = userId;
    el5Param.uid = uid;
    el5Param.gid = uid;
    el5Param.apl = info.GetAppPrivilegeLevel();
    el5Param.isPreInstallApp = info.IsPreInstallApp();
    el5Param.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    el5Param.appIndex = appIndex;
    if (GetDataMgr() != ERR_OK) {
        return;
    }
    dataMgr_->CreateEl5Dir(std::vector<CreateDirParam> {el5Param}, true);
}

void BundleCloneInstaller::RemoveEl5Dir(InnerBundleUserInfo &userInfo,
    int32_t userId, const int32_t appIndex)
{
    APP_LOGI("el5 -n %{public}s -i %{public}d", userInfo.bundleName.c_str(), appIndex);
    std::string key = BundleCloneCommonHelper::GetCloneDataDir(userInfo.bundleName, appIndex);
    std::vector<std::string> dirs;
    dirs.emplace_back(std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR +
        std::to_string(userId) + ServiceConstants::BASE + key);
    dirs.emplace_back(std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR +
        std::to_string(userId) + ServiceConstants::DATABASE + key);
    for (const std::string &dir : dirs) {
        if (InstalldClient::GetInstance()->RemoveDir(
            dir, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR, userInfo.bundleName) != ERR_OK) {
            APP_LOGW("remove el5 dir %{public}s failed", dir.c_str());
        }
    }
    auto it = userInfo.cloneInfos.find(std::to_string(appIndex));
    if (it == userInfo.cloneInfos.end()) {
        APP_LOGE("find cloneInfo failed");
        return;
    }
    EncryptionParam encryptionParam(key, "", 0, userId, EncryptionDirType::APP);
    if (InstalldClient::GetInstance()->DeleteEncryptionKeyId(encryptionParam) != ERR_OK) {
        APP_LOGD("delete encryption key id failed");
    }
}

ErrCode BundleCloneInstaller::GetDataMgr()
{
    if (dataMgr_ == nullptr) {
        dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
        if (dataMgr_ == nullptr) {
            APP_LOGE("Get dataMgr shared_ptr nullptr");
            return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
        }
    }
    return ERR_OK;
}

void BundleCloneInstaller::HandleAppClonePreferenceOnUninstall(const std::string &bundleName,
    int32_t userId, int32_t appIndex)
{
    auto appClonePrefDataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetAppClonePreferenceDataMgr();
    if (appClonePrefDataMgr == nullptr) {
        APP_LOGW_NOFUNC("AppClonePreferenceDataMgr is null, skip preference cleanup");
        return;
    }
    appClonePrefDataMgr->HandleAppCloneUninstalled(bundleName, userId, appIndex);
    APP_LOGI_NOFUNC("handled app clone preference after clone %{public}d uninstall", appIndex);
}

void BundleCloneInstaller::SendBundleSystemEvent(const std::string &bundleName, BundleEventType bundleEventType,
    int32_t userId, int32_t appIndex, bool isPreInstallApp, bool isFreeInstallMode,
    InstallScene preBundleScene, ErrCode errCode)
{
    if (std::find(ServiceConstants::EXPECTED_ERROR.begin(), ServiceConstants::EXPECTED_ERROR.end(), errCode) !=
        ServiceConstants::EXPECTED_ERROR.end()) {
        APP_LOGD("No need report for -e:%{public}d", errCode);
        return;
    }
    EventInfo sysEventInfo;
    sysEventInfo.bundleName = bundleName;
    sysEventInfo.isPreInstallApp = isPreInstallApp;
    sysEventInfo.errCode = errCode;
    sysEventInfo.isFreeInstallMode = isFreeInstallMode;
    sysEventInfo.userId = userId;
    sysEventInfo.appIndex = appIndex;
    sysEventInfo.callingUid = IPCSkeleton::GetCallingUid();
    sysEventInfo.versionCode = versionCode_;
    sysEventInfo.preBundleScene = preBundleScene;
    sysEventInfo.isKeepData = isKeepData_;
    sysEventInfo.startTime = startTime_;
    sysEventInfo.endTime = BundleUtil::GetCurrentTimeMs();
    GetCallingEventInfo(sysEventInfo);
    if (dataMgr_ != nullptr) {
        dataMgr_->GetOdidByBundleName(bundleName, sysEventInfo.odid);
    }
    EventReport::SendBundleSystemEvent(bundleEventType, sysEventInfo);
}

void BundleCloneInstaller::GetCallingEventInfo(EventInfo &eventInfo)
{
    APP_LOGD("GetCallingEventInfo start, bundleName:%{public}s", eventInfo.callingBundleName.c_str());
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

void BundleCloneInstaller::ResetInstallProperties()
{
    uid_ = 0;
    accessTokenId_ = 0;
    versionCode_ = 0;
    appId_ = "";
    appIdentifier_ = "";
    oldAppIds_.clear();
    isBundleCrossAppSharedConfig_ = false;
    isKeepData_ = false;
    existBeforeKeepDataApp_ = false;
    appDistributionType_.clear();
}

std::string BundleCloneInstaller::GetAssetAccessGroups(const std::string &bundleName)
{
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("DataMgr null");
        return Constants::EMPTY_STRING;
    }
    std::vector<std::string> assetAccessGroups;
    ErrCode ret = dataMgr_->GetAssetAccessGroups(bundleName, assetAccessGroups);
    if (ret != ERR_OK) {
        APP_LOGE("GetAssetAccessGroups failed, ret=%{public}d", ret);
        return Constants::EMPTY_STRING;
    }
    std::string assetAccessGroupsStr;
    if (!assetAccessGroups.empty()) {
        std::stringstream assetAccessGroupsStream;
        std::copy(assetAccessGroups.begin(), assetAccessGroups.end(),
            std::ostream_iterator<std::string>(assetAccessGroupsStream, ","));
        assetAccessGroupsStr = assetAccessGroupsStream.str();
        if (!assetAccessGroupsStr.empty()) {
            assetAccessGroupsStr.pop_back();
        }
    }
    return assetAccessGroupsStr;
}

std::string BundleCloneInstaller::GetDeveloperId(const std::string &bundleName)
{
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("DataMgr null");
        return Constants::EMPTY_STRING;
    }
    std::string developerId;
    ErrCode ret = dataMgr_->GetDeveloperId(bundleName, developerId);
    if (ret != ERR_OK) {
        APP_LOGE("GetDeveloperId failed, ret=%{public}d", ret);
    }
    return developerId;
}

bool BundleCloneInstaller::RecoverHapToken(int32_t userId, int32_t appIndex,
    Security::AccessToken::AccessTokenIDEx &accessTokenIdEx, const InnerBundleInfo &innerBundleInfo,
    const std::string &appServiceCapabilities)
{
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: do NOT recover the token/uid from the BMS uninstall record —
        // the AT side kept the identity at keep-data uninstall and
        // PrepareHapIdentity returns the SAME token and uid. The deferred session
        // would also make UpdateToken call UpdateHapPolicy(0) and fail.
        return false;
    }
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("Get dataMgr nullptr");
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    std::string bundleName = innerBundleInfo.GetBundleName();
    if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        return false;
    }
    LOG_I(BMS_TAG_INSTALLER, "bundleName:%{public}s getUninstallBundleInfo success", bundleName.c_str());
    if (uninstallBundleInfo.userInfos.empty()) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName:%{public}s empty userInfos", bundleName.c_str());
        return false;
    }
    std::string key = std::to_string(userId) + "_" + std::to_string(appIndex);
    if (uninstallBundleInfo.userInfos.find(key) != uninstallBundleInfo.userInfos.end()) {
        existBeforeKeepDataApp_ = true;
        accessTokenIdEx.tokenIdExStruct.tokenID =
            uninstallBundleInfo.userInfos.at(key).accessTokenId;
        accessTokenIdEx.tokenIDEx = uninstallBundleInfo.userInfos.at(key).accessTokenIdEx;
        Security::AccessToken::HapInfoCheckResult checkResult;
        if (spmSession_.UpdateToken(accessTokenIdEx, innerBundleInfo, userId,
            checkResult, appServiceCapabilities) == ERR_OK) {
            return true;
        } else {
            auto result = BundlePermissionMgr::GetCheckResultMsg(checkResult);
            APP_LOGE("bundleName:%{public}s UpdateHapToken failed, %{public}s", bundleName.c_str(), result.c_str());
        }
    }
    return false;
}

bool BundleCloneInstaller::DeleteUninstallCloneBundleInfo(const std::string &bundleName, int32_t userId,
    int32_t appIndex)
{
    if (GetDataMgr() != ERR_OK) {
        APP_LOGE("Get dataMgr nullptr");
        return false;
    }
    if (!existBeforeKeepDataApp_) {
        return false;
    }
    if (!dataMgr_->DeleteUninstallCloneBundleInfo(bundleName, userId, appIndex)) {
        LOG_E(BMS_TAG_INSTALLER, "delete failed");
    }
    BundleResourceHelper::DeleteUninstallBundleResource(bundleName, userId, appIndex);
    return true;
}

void BundleCloneInstaller::StopRelable(const InnerBundleInfo &info, int32_t uid)
{
    if (!OHOS::system::GetBoolParameter(ServiceConstants::BMS_RELABEL_PARAM, false)) {
        return;
    }
    CreateDirParam param;
    param.bundleName = info.GetBundleName();
    param.uid = uid;
    param.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    param.apl = info.GetAppPrivilegeLevel();
    param.isPreInstallApp = info.IsPreInstallApp();
    param.stopReason = "ProcessCloneBundleUninstall";
    InstalldClient::GetInstance()->StopSetFileCon(param, ServiceConstants::StopReason::DELETE);
}

ErrCode BundleCloneInstaller::ProcessBundleShareFiles(const InnerBundleInfo &info,
    const std::string &cloneBundleName, const int32_t userId, uint32_t tokenId)
{
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleShareFiles begin, cloneBundleName=%{public}s, userId=%{public}d",
        cloneBundleName.c_str(), userId);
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
                cloneBundleName.c_str(), moduleInfo.moduleName.c_str(), ret);
            return ret;
        }
        int32_t setResult = ShareFileHelper::SetShareFileInfo(shareFilesJson, cloneBundleName, userId, tokenId);
        if (setResult != 0) {
            LOG_W(BMS_TAG_INSTALLER,
                "SetShareFileInfo failed but continuing clone install, clone=%{public}s, ret=%{public}d",
                cloneBundleName.c_str(), setResult);
        }
        return ERR_OK;
    }
    LOG_D(BMS_TAG_INSTALLER, "No shareFiles configuration found for bundle=%{public}s", info.GetBundleName().c_str());
    return ERR_OK;
}
} // AppExecFwk
} // OHOS
