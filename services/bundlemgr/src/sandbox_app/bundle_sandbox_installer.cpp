/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "bundle_sandbox_installer.h"

#include "ability_manager_helper.h"
#include "account_helper.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "datetime_ex.h"
#include "hitrace_meter.h"
#include "bundle_spm_manager.h"
#include "installd_client.h"
#include "perf_profile.h"
#include "share_file_helper.h"
#include "scope_guard.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int16_t DLP_SANDBOX_APP_INDEX = 1000;
} // namespace

using namespace OHOS::Security;

BundleSandboxInstaller::BundleSandboxInstaller()
{
    APP_LOGD("bundle sandbox installer instance is created");
    dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr_ == nullptr) {
        APP_LOGE("Failed to initialize dataMgr_ in constructor");
    }

    if (dataMgr_ != nullptr) {
        sandboxDataMgr_ = dataMgr_->GetSandboxAppHelper()->GetSandboxDataMgr();
        if (sandboxDataMgr_ == nullptr) {
            APP_LOGE("Failed to initialize sandboxDataMgr_ in constructor");
        }
    }
}

BundleSandboxInstaller::~BundleSandboxInstaller()
{
    APP_LOGD("bundle sandbox installer instance is destroyed");
}

ErrCode BundleSandboxInstaller::InstallSandboxApp(const std::string &bundleName, const int32_t &dlpType,
    const int32_t &userId, int32_t &appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("InstallSandboxApp %{public}s begin", bundleName.c_str());

    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());

    if (bundleName.empty()) {
        APP_LOGE("the bundle name is empty");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    if (dataMgr_ == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr failed");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_APP_NOT_EXISTED;
    }
    std::lock_guard bundleGuard(dataMgr_->GetBundleMutex(bundleName));
    bundleName_ = bundleName;

    // 1. check whether original application installed or not
    InnerBundleInfo info;
    bool isExist = false;
    if (!FetchInnerBundleInfo(info, isExist) || !isExist) {
        APP_LOGE("the bundle is not installed");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_APP_NOT_EXISTED;
    }

    // 2. obtain userId
    if (userId < Constants::DEFAULT_USERID) {
        APP_LOGE("userId(%{public}d) is invalid", userId);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    userId_ = userId;

    if (!dataMgr_->HasUserId(userId_)) {
        APP_LOGE("the user %{public}d does not exist when when install sandbox application",
            userId_);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_USER_NOT_EXIST;
    }

    // 3. check whether original application installed at current userId or not
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId_, userInfo)) {
        APP_LOGE("the origin application is not installed at current user");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID;
    }
    ErrCode sizeResult = BundleUtil::CheckAppInstancePackageSize(info.GetAllHapPaths());
    if (sizeResult == ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED) {
        APP_LOGE("sandbox package stat failed %{public}d", sizeResult);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INTERNAL_ERROR;
    }
    if (sizeResult != ERR_OK) {
        APP_LOGE("sandbox package size check failed %{public}d", sizeResult);
        return sizeResult;
    }
    info.CleanInnerBundleUserInfos();
    ScopeGuard sandboxAppGuard([&] { SandboxAppRollBack(info, userId_); });

    // 4. generate the accesstoken id and inherit original permissions
    if (sandboxDataMgr_ == nullptr) {
        APP_LOGE("get sandbox data mgr failed");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    auto newAppIndex = sandboxDataMgr_->GenerateSandboxAppIndex(bundleName_);
    if (newAppIndex == Constants::INITIAL_SANDBOX_APP_INDEX) {
        APP_LOGE("invalid app index generated");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    info.SetAppIndex(newAppIndex);
    info.SetIsSandbox(true);

    Security::AccessToken::AccessTokenIDEx newTokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    AppProvisionInfo appProvisionInfo;
    if (dataMgr_->GetAppProvisionInfo(bundleName, userId, appProvisionInfo) != ERR_OK) {
        APP_LOGE("GetAppProvisionInfo failed bundleName:%{public}s", bundleName.c_str());
    }
    int32_t identityUid = 0;
    if (spmSession_.InitToken(info, userId_, dlpType, newTokenIdEx, checkResult,
        appProvisionInfo.appServiceCapabilities, nullptr, false, &identityUid) != ERR_OK) {
        auto result = BundlePermissionMgr::GetCheckResultMsg(checkResult);
        APP_LOGE("bundleName:%{public}s InitHapToken failed, %{public}s", bundleName_.c_str(), result.c_str());
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }

    // 5. create data dir and generate uid and gid
    userInfo.bundleName = std::to_string(newAppIndex) + Constants::FILE_UNDERLINE + bundleName_;
    // The struct still carries the main app's uid fetched at step 3; reset it so
    // the OFF-path GenerateUidAndGid allocates a sandbox-specific uid instead of
    // short-circuiting on its idempotent already-allocated branch.
    userInfo.uid = Constants::INVALID_UID;
    userInfo.gids.clear();
    if (!BundleSpmManager::IsEnabled()) {
        dataMgr_->GenerateUidAndGid(userInfo);
    }
    // SPM ON: no local allocation — the sandbox takes the AT-allocated identity
    // uid from InitToken above (mirrors the clone installer); a sandbox install
    // always gets a fresh appIndex, so there is no recovered-uid path.
    if (BundleSpmManager::IsEnabled()) {
        if (identityUid == 0) {
            // Fail fast: the AT side did not allocate a uid — an INVALID_UID user
            // info would break the dir creation and persist a broken record.
            APP_LOGE("no uid from AT identity, bundleName:%{public}s", bundleName_.c_str());
            return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
        }
        userInfo.uid = identityUid;
        userInfo.appUid = identityUid;
        userInfo.gids.emplace_back(identityUid);
    }
    BundleUtil::MakeFsConfig(info.GetBundleName(), ServiceConstants::HMDFS_CONFIG_PATH, info.GetAppProvisionType(),
        Constants::APP_PROVISION_TYPE_FILE_NAME);
    userInfo.bundleName = bundleName_;
    info.AddInnerBundleUserInfo(userInfo);
    info.SetBundleInstallTime(BundleUtil::GetCurrentTime(), userId_);
    info.SetBundleUpdateTime(0, userId_);
    info.SetAccessTokenIdEx(newTokenIdEx, userId_);

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    std::string sandboxKey = std::to_string(newAppIndex) + Constants::FILE_UNDERLINE + bundleName_;
    ErrCode shareRet = ProcessBundleShareFiles(info, sandboxKey, userId_, newTokenIdEx.tokenIdExStruct.tokenID);
    if (shareRet != ERR_OK) {
        APP_LOGW("InstallSandboxApp process shareFiles failed, bundle=%{public}s, appIndex=%{public}d, ret=%{public}d",
            bundleName_.c_str(), newAppIndex, shareRet);
        return shareRet;
    }
#endif

    APP_LOGD("InstallSandboxApp generate uid of sandbox is %{public}d", userInfo.uid);
    ErrCode result = CreateSandboxDataDir(info, userInfo.uid, newAppIndex, dlpType);
    if (result != ERR_OK) {
        APP_LOGE("InstallSandboxApp create sandbox dir failed");
        return result;
    }

    // SPM ON: InitToken builds a REAL session (PrepareHapIdentity with
    // sessionId=0 makes the AT side allocate one and write it back), so this
    // Commit is a real FinishInstall. The session carries no bundleInfos, so the
    // empty modulePathMap skips the package-info write. Commit BEFORE the guard
    // is dismissed and BEFORE the sandbox info is persisted. Failure paths:
    // - Commit itself fails (session not committed): the destructor rolls the
    //   AT side back, the still-armed sandboxAppGuard (SandboxAppRollBack)
    //   cleans the token via DeleteToken.
    // - Commit succeeds but SaveSandboxPersistentInfo fails below: the committed
    //   AT identity is undone by SandboxAppRollBack's explicit
    //   DeleteToken(NONE, uid) — NOT by the destructor (committed_ sessions are
    //   no longer rolled back on destruction). Neither the in-memory sandbox
    //   info entry nor the DB record exists yet, so both sides stay consistent.
    int32_t spmCommitRet = spmSession_.Commit({});
    if (spmCommitRet != ERR_OK) {
        APP_LOGE("spm session commit failed, bundleName:%{public}s errCode:%{public}d",
            bundleName_.c_str(), spmCommitRet);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }

    // 6. store new bundleInfo to sandbox data manager
    sandboxDataMgr_->SaveSandboxAppInfo(info, newAppIndex);

    // 7. SaveSandboxPersistentInfo
    bool saveBundleInfoRes = sandboxDataMgr_->SaveSandboxPersistentInfo(std::to_string(newAppIndex) +
        Constants::FILE_UNDERLINE + bundleName_, info);
    if (!saveBundleInfoRes) {
        APP_LOGE("InstallSandboxApp SaveSandboxPersistentInfo failed");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_DATABASE_OPERATION_FAILED;
    }
    sandboxAppGuard.Dismiss();
    dataMgr_->EnableBundle(bundleName_);

    // 8. publish common event
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    ErrCode ret = commonEventMgr->NotifySandboxAppStatus(info, userInfo.uid, userId_, SandboxInstallType::INSTALL);
    if (ret != ERR_OK) {
        APP_LOGE("NotifySandboxAppStatus failed due to error : %{public}d", ret);
    }

    appIndex = newAppIndex;
    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());

    APP_LOGD("InstallSandboxApp %{public}s succesfully", bundleName.c_str());
    return result;
}

ErrCode BundleSandboxInstaller::UninstallSandboxApp(
    const std::string &bundleName, const int32_t &appIndex, const int32_t &userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("UninstallSandboxApp %{public}s _ %{public}d begin", bundleName.c_str(), appIndex);

    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());

    // 1. check userId
    if (dataMgr_ == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    if (userId < Constants::DEFAULT_USERID) {
        APP_LOGE("userId(%{public}d) is invalid", userId);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    userId_ = userId;
    if (!dataMgr_->HasUserId(userId_)) {
        APP_LOGE("The user %{public}d does not exist when uninstall sandbox application", userId_);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_USER_NOT_EXIST;
    }

    // 2. check whether sandbox appinfo can be found from data manager or not
    InnerBundleInfo info;
    if (sandboxDataMgr_ == nullptr) {
        APP_LOGE("get sandbox data mgr failed");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    ErrCode result = ERR_OK;
    if ((result = sandboxDataMgr_->GetSandboxAppInfo(bundleName, appIndex, userId_, info)) != ERR_OK) {
        APP_LOGE("UninstallSandboxApp no sandbox app info can be found");
        return result;
    }

    // 3. check whether sandbox app is installed at current user
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId_, userInfo)) {
        APP_LOGE("the sandbox app is not installed at this user %{public}d", userId_);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID;
    }

    // 4. kill sandbox app process
    if (!AbilityManagerHelper::UninstallApplicationProcesses(info.GetApplicationName(), info.GetUid(userId_))) {
        APP_LOGW("sandbox app process cannot be killed");
    }

    // 5. delete accesstoken id and appIndex
    uint32_t accessTokenId = info.GetAccessTokenId(userId_);
    if (BundleSpmManager::DeleteToken(accessTokenId, info.GetBundleName(),
        BundleSpmManager::TokenDeleteType::NONE) !=
        AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        APP_LOGE("delete accessToken failed");
    }

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    std::string sandboxKey = std::to_string(appIndex) + Constants::FILE_UNDERLINE + bundleName;
    int32_t unsetRet = ShareFileHelper::UnsetShareFileInfo(accessTokenId, sandboxKey, userId_);
    if (unsetRet != 0) {
        APP_LOGW("UninstallSandboxApp unset shareFiles failed, key=%{public}s, appIndex=%{public}d, ret=%{public}d",
            sandboxKey.c_str(), appIndex, unsetRet);
    }
#endif

    if (!sandboxDataMgr_->DeleteSandboxAppIndex(bundleName, appIndex)) {
        APP_LOGE("delete sandbox app index failed");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_DELETE_APP_INDEX_FAILED;
    }

    // 6. remove data dir and uid, gid
    std::string innerBundleName = std::to_string(appIndex) + Constants::FILE_UNDERLINE + bundleName;
    result = InstalldClient::GetInstance()->RemoveBundleDataDir(innerBundleName, userId_);
    if (result != ERR_OK) {
        APP_LOGE("fail to remove data dir: %{public}s, error is %{public}d", innerBundleName.c_str(), result);
        return result;
    }
    userInfo.bundleName = innerBundleName;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr_->RecycleUidAndGid(info);

    // 7. remove new innerBundleInfo from sandData manager
    sandboxDataMgr_->DeleteSandboxAppInfo(bundleName, appIndex);

    // 8. remove sandbox persistent info
    bool saveBundleInfoRes = sandboxDataMgr_->RemoveSandboxPersistentInfo(innerBundleName);
    if (!saveBundleInfoRes) {
        APP_LOGE("UninstallSandboxApp RemoveSandboxPersistentInfo failed");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_DATABASE_OPERATION_FAILED;
    }

    // 9. publish common event
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    result = commonEventMgr->NotifySandboxAppStatus(info, userInfo.uid, userId_, SandboxInstallType::UNINSTALL);
    if (result != ERR_OK) {
        APP_LOGE("NotifySandboxAppStatus failed due to error : %{public}d", result);
    }

    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());

    APP_LOGI("UninstallSandboxApp %{public}s _ %{public}d succesfully", bundleName.c_str(), appIndex);
    return result;
}

ErrCode BundleSandboxInstaller::CreateSandboxDataDir(
    InnerBundleInfo &info, const int32_t &uid, const int32_t &appIndex, const int32_t &dlpType) const
{
    APP_LOGD("CreateSandboxDataDir %{public}s _ %{public}d begin", info.GetBundleName().c_str(), appIndex);
    std::string innerDataDir = std::to_string(appIndex) + Constants::FILE_UNDERLINE + info.GetBundleName();
    CreateDirParam createDirParam;
    createDirParam.bundleName = innerDataDir;
    createDirParam.userId = userId_;
    createDirParam.uid = uid;
    createDirParam.gid = uid;
    createDirParam.apl = info.GetAppPrivilegeLevel();
    // SPM ON: propagate the session id so the installd APL cross-check
    // (GetResolvedApl) covers the derived installers as well, not just the
    // base main path (a zero session id silently skips the check).
    spmSession_.FillCreateDirParam(createDirParam);
    createDirParam.isPreInstallApp = info.IsPreInstallApp();
    createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.isDlpSandbox = (appIndex > DLP_SANDBOX_APP_INDEX);
    createDirParam.dlpType = dlpType;
    auto result = InstalldClient::GetInstance()->CreateBundleDataDir(createDirParam);
    if (result != ERR_OK) {
        // if user is not activated, access el2-el4 may return ok but dir cannot be created
        if (AccountHelper::IsOsAccountVerified(userId_)) {
            APP_LOGE("fail to create sandbox data dir, error is %{public}d", result);
            return result;
        } else {
            APP_LOGW("user %{public}d is not activated", userId_);
        }
    }
    std::string dataBaseDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::DATABASE + innerDataDir;
    info.SetAppDataBaseDir(dataBaseDir);
    APP_LOGI("CreateSandboxDataDir successfully");
    return result;
}

void BundleSandboxInstaller::SandboxAppRollBack(InnerBundleInfo &info, const int32_t &userId)
{
    // when a sandbox is installed failed, some stuff, including uid, gid, appIndex,
    // accessToken Id and the data dir will be removed.
    APP_LOGI("SandboxAppRollBack begin");
    // SPM ON: while the install session is not committed the freshly created
    // identity is never persisted — the session rollback discards it, so no
    // DeleteIdentity is needed. A committed session (SaveSandboxPersistentInfo
    // failure after Commit) still deletes the persisted identity here — that is
    // the undo path for this flow.
    if (!BundleSpmManager::IsEnabled() || spmSession_.IsCommitted()) {
        BundleSpmManager::DeleteToken(info.GetAccessTokenId(userId), info.GetBundleName(),
            BundleSpmManager::TokenDeleteType::NONE);
    } else {
        APP_LOGI("skip delete accessToken on uncommitted spm session, bundleName:%{public}s",
            info.GetBundleName().c_str());
    }
    auto bundleName = info.GetBundleName();
    auto appIndex = info.GetAppIndex();
    if (sandboxDataMgr_ == nullptr) {
        APP_LOGE("get sandbox data mgr failed");
        return;
    }
    sandboxDataMgr_->DeleteSandboxAppIndex(bundleName, appIndex);
    auto key = std::to_string(appIndex) + Constants::FILE_UNDERLINE + bundleName;
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        APP_LOGW("SandboxAppRollBack cannot obtain the userInfo");
    } else {
        userInfo.bundleName = key;
        info.AddInnerBundleUserInfo(userInfo);
        dataMgr_->RecycleUidAndGid(info);
    }
    if (InstalldClient::GetInstance()->RemoveBundleDataDir(key, userId) != ERR_OK) {
        APP_LOGW("SandboxAppRollBack cannot remove the data dir");
    }
    APP_LOGI("SandboxAppRollBack finish");
}

ErrCode BundleSandboxInstaller::UninstallAllSandboxApps(const std::string &bundleName, int32_t userId)
{
    // All sandbox will be uninstalled when the original application is updated or uninstalled
    if (bundleName.empty()) {
        APP_LOGE("UninstallAllSandboxApps failed due to empty bundle name");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }

    if (dataMgr_ == nullptr) {
        APP_LOGE("UninstallAllSandboxApps get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    if (sandboxDataMgr_ == nullptr) {
        APP_LOGE("get sandbox data mgr failed");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    auto sandboxAppInfoMap = sandboxDataMgr_->GetSandboxAppInfoMap();
    for_each(sandboxAppInfoMap.begin(), sandboxAppInfoMap.end(), [&bundleName, &userId, this](
        std::unordered_map<std::string, InnerBundleInfo>::reference info)->void {
        auto pos = info.first.find(bundleName);
        if (pos != std::string::npos && pos > 1) {
            std::string appIndexStr = info.first.substr(0, pos - 1);
            int32_t appIndex = Constants::INITIAL_SANDBOX_APP_INDEX;
            if (!StrToInt(appIndexStr, appIndex)) {
                APP_LOGE("UninstallAllSandboxApps obtain appIndex failed");
                return;
            }
            auto userInfos = info.second.GetInnerBundleUserInfos();
            if (userInfos.empty()) {
                APP_LOGE("userInfos is empty");
                return;
            }
            auto specifiedUserId = (userInfos.begin()->second).bundleUserInfo.userId;
            if (specifiedUserId == userId || userId == Constants::INVALID_USERID) {
                if (this->UninstallSandboxApp(bundleName, appIndex, specifiedUserId) != ERR_OK) {
                    APP_LOGE("UninstallSandboxApp failed");
                    return;
                }
            }
        }
    });
    return ERR_OK;
}

bool BundleSandboxInstaller::FetchInnerBundleInfo(InnerBundleInfo &info, bool &isAppExist)
{
    if (dataMgr_ == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr failed");
        return false;
    }
    isAppExist = dataMgr_->FetchInnerBundleInfo(bundleName_, info);
    return true;
}

ErrCode BundleSandboxInstaller::ProcessBundleShareFiles(const InnerBundleInfo &info,
    const std::string &sandboxKey, const int32_t userId, uint32_t tokenId)
{
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleShareFiles begin, sandbox=%{public}s, userId=%{public}d",
        sandboxKey.c_str(), userId);
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "get dataMgr failed");
        return ERR_APPEXECFWK_NULL_PTR;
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
                "Failed to get shareFiles json for sandbox=%{public}s, module=%{public}s, ret=%{public}d",
                sandboxKey.c_str(), moduleInfo.moduleName.c_str(), ret);
            return ret;
        }
        int32_t setResult = ShareFileHelper::SetShareFileInfo(shareFilesJson, sandboxKey, userId, tokenId);
        if (setResult != 0) {
            LOG_W(BMS_TAG_INSTALLER,
                "SetShareFileInfo failed but continuing sandbox install, sandbox=%{public}s, ret=%{public}d",
                sandboxKey.c_str(), setResult);
        }
        return ERR_OK;
    }
    LOG_D(BMS_TAG_INSTALLER, "No shareFiles configuration found for bundle=%{public}s", info.GetBundleName().c_str());
    return ERR_OK;
}
} // AppExecFwk
} // OHOS
