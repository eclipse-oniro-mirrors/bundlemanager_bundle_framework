/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#include "bundle_permission_mgr.h"

#include "installd_client.h"

#include <cinttypes>

#include "access_token_error.h"
#include "app_log_tag_wrapper.h"
#include "app_log_wrapper.h"
#include "bundle_mgr_service.h"
#include "bundle_parser.h"
#include "bundle_spm_manager.h"
#include "inner_bundle_clone_info.h"
#include "inner_bundle_user_info.h"
#include "inner_cli_sandbox_info.h"
#include "ipc_skeleton.h"
#include "parameter.h"
#include "privacy_kit.h"
#include "tokenid_kit.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
// pre bundle profile
constexpr const char* INSTALL_LIST_PERMISSIONS_CONFIG = "/etc/app/install_list_permissions.json";
constexpr const char* SCENEBOARD_BUNDLE_NAME = "com.ohos.sceneboard";
// install list permissions file
constexpr const char* INSTALL_LIST_PERMISSIONS_FILE_PATH = "/system/etc/app/install_list_permissions.json";
constexpr int16_t BASE_API_VERSION = 1000;
const char* IS_ROOT_MODE_PARAM = "const.debuggable";
const int32_t ROOT_MODE = 1;
const int32_t USER_MODE = 0;
}

using namespace OHOS::Security;
std::map<std::string, DefaultPermission> BundlePermissionMgr::defaultPermissions_;
std::shared_mutex BundlePermissionMgr::defaultPermissionsMutex_;

bool BundlePermissionMgr::Init()
{
    std::vector<std::string> permissionFileList;
#ifdef USE_PRE_BUNDLE_PROFILE
    std::vector<std::string> rootDirList;
    BMSEventHandler::GetPreInstallRootDirList(rootDirList);
    if (rootDirList.empty()) {
        LOG_E(BMS_TAG_DEFAULT, "rootDirList is empty");
        return false;
    }
    for (const auto &item : rootDirList) {
        permissionFileList.push_back(item + INSTALL_LIST_PERMISSIONS_CONFIG);
    }
#else
    permissionFileList.emplace_back(INSTALL_LIST_PERMISSIONS_FILE_PATH);
#endif
    BundleParser bundleParser;
    std::set<DefaultPermission> permissions;
    for (const auto &permissionFile : permissionFileList) {
        if (bundleParser.ParseDefaultPermission(permissionFile, permissions) != ERR_OK) {
            LOG_D(BMS_TAG_DEFAULT, "BundlePermissionMgr::Init failed");
            continue;
        }
    }

    {
        std::unique_lock lock {defaultPermissionsMutex_};
        defaultPermissions_.clear();
        for (const auto &permission : permissions) {
            defaultPermissions_.try_emplace(permission.bundleName, permission);
        }
    }
    LOG_D(BMS_TAG_DEFAULT, "BundlePermissionMgr::Init success");
    return true;
}

void BundlePermissionMgr::UnInit()
{
    LOG_D(BMS_TAG_DEFAULT, "BundlePermissionMgr::UnInit");
    std::unique_lock lock {defaultPermissionsMutex_};
    defaultPermissions_.clear();
}

void BundlePermissionMgr::ConvertPermissionDef(
    const AccessToken::PermissionDef &permDef, PermissionDef &permissionDef)
{
    permissionDef.permissionName = permDef.permissionName;
    permissionDef.bundleName = permDef.bundleName;
    permissionDef.grantMode = permDef.grantMode;
    permissionDef.availableLevel = permDef.availableLevel;
    permissionDef.provisionEnable = permDef.provisionEnable;
    permissionDef.distributedSceneEnable = permDef.distributedSceneEnable;
    permissionDef.isKernelEffect = permDef.isKernelEffect;
    permissionDef.hasValue = permDef.hasValue;
    permissionDef.label = permDef.label;
    permissionDef.labelId = permDef.labelId;
    permissionDef.description = permDef.description;
    permissionDef.descriptionId = permDef.descriptionId;
    permissionDef.availableType = permDef.availableType;
}

// Convert from the struct DefinePermission that parsed from config.json
void BundlePermissionMgr::ConvertPermissionDef(
    AccessToken::PermissionDef &permDef, const DefinePermission &definePermission, const std::string &bundleName)
{
    permDef.permissionName = definePermission.name;
    permDef.bundleName = bundleName;
    permDef.grantMode = [&definePermission]() -> int {
        if (definePermission.grantMode ==
            Profile::DEFINEPERMISSION_GRANT_MODE_SYSTEM_GRANT) {
            return AccessToken::GrantMode::SYSTEM_GRANT;
        }
        if (definePermission.grantMode ==
            Profile::DEFINEPERMISSION_GRANT_MODE_MANUAL_SETTINGS) {
            return AccessToken::GrantMode::MANUAL_SETTINGS;
        }
        return AccessToken::GrantMode::USER_GRANT;
    }();

    permDef.availableLevel = GetTokenApl(definePermission.availableLevel);
    permDef.provisionEnable = definePermission.provisionEnable;
    permDef.distributedSceneEnable = definePermission.distributedSceneEnable;
    permDef.isKernelEffect = definePermission.isKernelEffect;
    permDef.hasValue = definePermission.hasValue;
    permDef.label = definePermission.label;
    permDef.labelId = definePermission.labelId;
    permDef.description = definePermission.description;
    permDef.descriptionId = definePermission.descriptionId;
    permDef.availableType = GetAvailableType(definePermission.availableType);
}

AccessToken::ATokenAvailableTypeEnum BundlePermissionMgr::GetAvailableType(
    const std::string &availableType)
{
    if (availableType == Profile::DEFINEPERMISSION_AVAILABLE_TYPE_MDM) {
        return AccessToken::ATokenAvailableTypeEnum::MDM;
    }
    return AccessToken::ATokenAvailableTypeEnum::NORMAL;
}

AccessToken::ATokenAplEnum BundlePermissionMgr::GetTokenApl(const std::string &apl)
{
    if (apl == Profile::AVAILABLELEVEL_SYSTEM_CORE) {
        return AccessToken::ATokenAplEnum::APL_SYSTEM_CORE;
    }
    if (apl == Profile::AVAILABLELEVEL_SYSTEM_BASIC) {
        return AccessToken::ATokenAplEnum::APL_SYSTEM_BASIC;
    }
    return AccessToken::ATokenAplEnum::APL_NORMAL;
}

AccessToken::HapPolicyParams BundlePermissionMgr::CreateHapPolicyParam(const InnerBundleInfo &innerBundleInfo,
    const std::string &appServiceCapabilities, const bool isDebugGrant)
{
    AccessToken::HapPolicyParams hapPolicy;
    std::string apl = innerBundleInfo.GetAppPrivilegeLevel();
    std::vector<AccessToken::PermissionDef> permDef = GetPermissionDefList(innerBundleInfo);
    hapPolicy.apl = GetTokenApl(apl);
    hapPolicy.domain = "domain";
    hapPolicy.permList = permDef;
    hapPolicy.permStateList = GetPermissionStateFullList(innerBundleInfo);
    hapPolicy.aclRequestedList = innerBundleInfo.GetAllowedAcls();
    hapPolicy.isDebugGrant = isDebugGrant;
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "-n %{public}s apl:%{public}s req permission:%{public}zu acls:%{public}zu",
        innerBundleInfo.GetBundleName().c_str(), apl.c_str(), hapPolicy.permStateList.size(),
        hapPolicy.aclRequestedList.size());
    BundleParser bundleParser;
    hapPolicy.aclExtendedMap = bundleParser.ParseAclExtendedMap(appServiceCapabilities);
    // default permission list
    DefaultPermission permission;
    if (!GetDefaultPermission(innerBundleInfo.GetBundleName(), permission)) {
        return hapPolicy;
    }

#ifdef USE_PRE_BUNDLE_PROFILE
    if (!MatchSignature(permission, innerBundleInfo.GetCertificateFingerprint()) &&
        !MatchSignature(permission, innerBundleInfo.GetAppId()) &&
        !MatchSignature(permission, innerBundleInfo.GetAppIdentifier()) &&
        !MatchSignature(permission, innerBundleInfo.GetOldAppIds())) {
        LOG_W(BMS_TAG_DEFAULT, "bundleName:%{public}s MatchSignature failed", innerBundleInfo.GetBundleName().c_str());
        return hapPolicy;
    }
#endif
    for (const auto &perm: innerBundleInfo.GetAllRequestPermissions()) {
        bool userCancellable = false;
        if (!CheckPermissionInDefaultPermissions(permission, perm.name, userCancellable)) {
            continue;
        }
        AccessToken::PreAuthorizationInfo preAuthorizationInfo;
        preAuthorizationInfo.permissionName = perm.name;
        preAuthorizationInfo.userCancelable = userCancellable;
        hapPolicy.preAuthorizationInfo.emplace_back(preAuthorizationInfo);
    }
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "preAuthInfo size:%{public}zu", hapPolicy.preAuthorizationInfo.size());
    return hapPolicy;
}

int32_t BundlePermissionMgr::DeleteAccessTokenId(const AccessToken::AccessTokenID tokenId, bool isTokenReserved)
{
    return AccessToken::AccessTokenKit::DeleteToken(tokenId, isTokenReserved);
}

int32_t BundlePermissionMgr::ClearUserGrantedPermissionState(const AccessToken::AccessTokenID tokenId)
{
    return AccessToken::AccessTokenKit::ClearUserGrantedPermissionState(tokenId);
}

std::vector<AccessToken::PermissionDef> BundlePermissionMgr::GetPermissionDefList(
    const InnerBundleInfo &innerBundleInfo)
{
    const auto bundleName = innerBundleInfo.GetBundleName();
    const auto defPermissions = innerBundleInfo.GetAllDefinePermissions();
    std::vector<AccessToken::PermissionDef> permList;
    if (!defPermissions.empty()) {
        for (const auto &defPermission : defPermissions) {
            AccessToken::PermissionDef perm;
            LOG_D(BMS_TAG_DEFAULT, "defPermission %{public}s", defPermission.name.c_str());
            ConvertPermissionDef(perm, defPermission, bundleName);
            permList.emplace_back(perm);
        }
    }
    return permList;
}

std::vector<AccessToken::PermissionStateFull> BundlePermissionMgr::GetPermissionStateFullList(
    const InnerBundleInfo &innerBundleInfo)
{
    auto reqPermissions = innerBundleInfo.GetAllRequestPermissions();
    std::vector<AccessToken::PermissionStateFull> permStateFullList;
    if (!reqPermissions.empty()) {
        for (const auto &reqPermission : reqPermissions) {
            AccessToken::PermissionStateFull perState;
            perState.permissionName = reqPermission.name;
            perState.isGeneral = true;
            perState.resDeviceID.emplace_back(innerBundleInfo.GetBaseApplicationInfo().deviceId);
            perState.grantStatus.emplace_back(AccessToken::PermissionState::PERMISSION_DENIED);
            perState.grantFlags.emplace_back(AccessToken::PermissionFlag::PERMISSION_DEFAULT_FLAG);
            if (!reqPermission.requiredFeature.empty()) {
                perState.feature = reqPermission.requiredFeature;
            }
            permStateFullList.emplace_back(perState);
        }
    } else {
        LOG_D(BMS_TAG_DEFAULT, "BundlePermissionMgr::GetPermissionStateFullList requestPermission is empty");
    }
    return permStateFullList;
}

bool BundlePermissionMgr::GetAllReqPermissionStateFull(AccessToken::AccessTokenID tokenId,
    std::vector<AccessToken::PermissionStateFull> &newPermissionState)
{
    int32_t ret = AccessToken::AccessTokenKit::GetReqPermissions(tokenId, newPermissionState,
        Security::AccessToken::PermissionGrantType::ALL);
    if (ret != AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        LOG_E(BMS_TAG_DEFAULT, "GetAllReqPermissionStateFull get user&system grant failed errcode: %{public}d", ret);
        return false;
    }
    return true;
}

bool BundlePermissionMgr::GetRequestPermissionStates(
    BundleInfo &bundleInfo, uint32_t tokenId, const std::string deviceId)
{
    std::vector<std::string> requestPermission = bundleInfo.reqPermissions;
    if (requestPermission.empty()) {
        LOG_D(BMS_TAG_DEFAULT, "GetRequestPermissionStates requestPermission empty");
        return true;
    }
    std::vector<Security::AccessToken::PermissionStateFull> allPermissionState;
    if (!GetAllReqPermissionStateFull(tokenId, allPermissionState)) {
        LOG_W(BMS_TAG_DEFAULT, "BundlePermissionMgr::GetRequestPermissionStates failed");
    }
    for (auto &req : requestPermission) {
        auto iter = std::find_if(allPermissionState.begin(), allPermissionState.end(),
            [req](const auto &perm) {
                return perm.permissionName == req;
            });
        if (iter != allPermissionState.end()) {
            LOG_D(BMS_TAG_DEFAULT, "GetRequestPermissionStates request permission name: %{public}s", req.c_str());
            for (std::vector<std::string>::size_type i = 0; i < iter->resDeviceID.size(); i++) {
                if (iter->resDeviceID[i] == deviceId) {
                    bundleInfo.reqPermissionStates.emplace_back(iter->grantStatus[i]);
                    break;
                }
            }
        } else {
            LOG_NOFUNC_E(BMS_TAG_DEFAULT, "%{public}s not in ATM", req.c_str());
            bundleInfo.reqPermissionStates.emplace_back(
                static_cast<int32_t>(AccessToken::PermissionState::PERMISSION_DENIED));
        }
    }
    return true;
}

bool BundlePermissionMgr::VerifyPermissionByCallingTokenId(const std::string &permissionName,
    const Security::AccessToken::AccessTokenID callerToken)
{
    LOG_D(BMS_TAG_DEFAULT, "VerifyPermissionByCallingTokenId permission %{public}s, callerToken : %{public}u",
        permissionName.c_str(), callerToken);
    if (AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, permissionName) ==
        AccessToken::PermissionState::PERMISSION_GRANTED) {
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "permission denied caller:%{public}u", callerToken);
    return false;
}

bool BundlePermissionMgr::VerifyCallingPermissionForAll(const std::string &permissionName)
{
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    LOG_D(BMS_TAG_DEFAULT, "VerifyCallingPermission permission %{public}s, callerToken : %{public}u",
        permissionName.c_str(), callerToken);
    if (AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, permissionName) ==
        AccessToken::PermissionState::PERMISSION_GRANTED) {
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "permission denied caller:%{public}u", callerToken);
    return false;
}

bool BundlePermissionMgr::VerifyCallingPermissionsForAll(const std::vector<std::string> &permissionNames)
{
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    for (auto permissionName : permissionNames) {
        if (AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, permissionName) ==
            AccessToken::PermissionState::PERMISSION_GRANTED) {
            LOG_D(BMS_TAG_DEFAULT, "verify success");
            return true;
        }
    }
    std::string errorMessage;
    for (auto deniedPermission : permissionNames) {
        errorMessage += deniedPermission + " ";
    }
    LOG_NOFUNC_W(BMS_TAG_DEFAULT, "%{public}s denied callerToken:%{public}u", errorMessage.c_str(), callerToken);
    return false;
}

int32_t BundlePermissionMgr::VerifyPermission(
    const std::string &bundleName, const std::string &permissionName, const int32_t userId)
{
    LOG_D(BMS_TAG_DEFAULT, "VerifyPermission bundleName %{public}s, permission %{public}s", bundleName.c_str(),
        permissionName.c_str());
    AccessToken::AccessTokenID tokenId = AccessToken::AccessTokenKit::GetHapTokenID(userId,
        bundleName, 0);
    return AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, permissionName);
}

bool BundlePermissionMgr::IsCliToolCalling(const uint64_t callerToken)
{
    if (AccessToken::AccessTokenKit::IsCliToolToken(callerToken)) {
        LOG_D(BMS_TAG_DEFAULT, "is cli tool calling caller:%{public}" PRIu64, callerToken);
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "not cli tool calling caller:%{public}" PRIu64, callerToken);
    return false;
}

bool BundlePermissionMgr::VerifyCliToolInstall()
{
    return VerifyCallingPermissionForAll(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP);
}

// Check whether the non-system caller's install capability comes solely from ALLOW_INSTALL_DEBUG_HAP.
bool BundlePermissionMgr::VerifyCliToolInstallOnly()
{
    if (IsSystemApp() || IsSelfCalling() ||
        !VerifyCallingPermissionForAll(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP)) {
        return false;
    }
    // holds none of the regular install permissions
    return !VerifyCallingPermissionsForAll({
        Constants::PERMISSION_INSTALL_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_NORMAL_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_MDM_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_INTERNALTESTING_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_DEVELOPER_ID_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_SELF_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_QUICK_FIX_BUNDLE});
}

ErrCode BundlePermissionMgr::GetPermissionDef(const std::string &permissionName, PermissionDef &permissionDef)
{
    LOG_D(BMS_TAG_DEFAULT, "BundlePermissionMgr::GetPermissionDef permission %{public}s", permissionName.c_str());
    AccessToken::PermissionDef accessTokenPermDef;
    int32_t ret = AccessToken::AccessTokenKit::GetDefPermission(permissionName, accessTokenPermDef, true);
    if (ret == AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        ConvertPermissionDef(accessTokenPermDef, permissionDef);
        return ERR_OK;
    }
    return ERR_BUNDLE_MANAGER_QUERY_PERMISSION_DEFINE_FAILED;
}

bool BundlePermissionMgr::CheckPermissionInDefaultPermissions(const DefaultPermission &defaultPermission,
    const std::string &permissionName, bool &userCancellable)
{
    auto &grantPermission = defaultPermission.grantPermission;
    auto iter = std::find_if(grantPermission.begin(), grantPermission.end(), [&permissionName](const auto &defPerm) {
            return defPerm.name == permissionName;
        });
    if (iter == grantPermission.end()) {
        LOG_D(BMS_TAG_DEFAULT, "can not find permission(%{public}s)", permissionName.c_str());
        return false;
    }

    userCancellable = iter->userCancellable;
    return true;
}

bool BundlePermissionMgr::GetDefaultPermission(
    const std::string &bundleName, DefaultPermission &permission)
{
    std::shared_lock lock {defaultPermissionsMutex_};
    auto iter = defaultPermissions_.find(bundleName);
    if (iter == defaultPermissions_.end()) {
        LOG_NOFUNC_W(BMS_TAG_DEFAULT, "-n %{public}s not exist in defaultPermissions",
            bundleName.c_str());
        return false;
    }

    permission = iter->second;
    return true;
}

bool BundlePermissionMgr::MatchSignature(
    const DefaultPermission &permission, const std::vector<std::string> &signatures)
{
    if (permission.appSignature.empty()) {
        LOG_W(BMS_TAG_DEFAULT, "appSignature is empty");
        return false;
    }
    for (const auto &signature : permission.appSignature) {
        if (std::find(signatures.begin(), signatures.end(), signature) != signatures.end()) {
            return true;
        }
    }

    return false;
}

bool BundlePermissionMgr::MatchSignature(
    const DefaultPermission &permission, const std::string &signature)
{
    if (permission.appSignature.empty() || signature.empty()) {
        LOG_W(BMS_TAG_DEFAULT, "appSignature or signature is empty");
        return false;
    }
    return std::find(permission.appSignature.begin(), permission.appSignature.end(),
        signature) != permission.appSignature.end();
}

int32_t BundlePermissionMgr::GetHapApiVersion()
{
    // get appApiVersion from applicationInfo
    std::string bundleName;
    auto uid = IPCSkeleton::GetCallingUid();
    auto userId = uid / Constants::BASE_USER_RANGE;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return Constants::INVALID_API_VERSION;
    }
    auto ret = dataMgr->GetBundleNameForUid(uid, bundleName);
    if (!ret) {
        LOG_E(BMS_TAG_DEFAULT, "getBundleName failed, uid : %{public}d", uid);
        return Constants::INVALID_API_VERSION;
    }
    ApplicationInfo applicationInfo;
    auto res = dataMgr->GetApplicationInfoV9(bundleName,
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE), userId, applicationInfo);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "getApplicationInfo failed");
        return Constants::INVALID_API_VERSION;
    }
    auto appApiVersion = applicationInfo.apiTargetVersion % BASE_API_VERSION;
    LOG_D(BMS_TAG_DEFAULT, "appApiVersion is %{public}d", appApiVersion);
    auto systemApiVersion = GetSdkApiVersion();
    // api version is the minimum value of {appApiVersion, systemApiVersion}
    return systemApiVersion < appApiVersion ? systemApiVersion :appApiVersion;
}

// if the api has been system api since it is published, then beginSystemApiVersion can be omitted
bool BundlePermissionMgr::VerifySystemApp(int32_t beginSystemApiVersion)
{
    LOG_D(BMS_TAG_DEFAULT, "verifying systemApp");
    uint64_t accessTokenIdEx = IPCSkeleton::GetCallingFullTokenID();
    if (Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(accessTokenIdEx)) {
        return true;
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    LOG_D(BMS_TAG_DEFAULT, "tokenType is %{private}d", tokenType);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_NATIVE ||
        tokenType == AccessToken::ATokenTypeEnum::TOKEN_SHELL ||
        callingUid == Constants::ROOT_UID ||
        callingUid == ServiceConstants::SHELL_UID) {
        LOG_D(BMS_TAG_DEFAULT, "caller tokenType is native, verify success");
        return true;
    }
    if (beginSystemApiVersion != Constants::ALL_VERSIONCODE) {
        auto apiVersion = GetHapApiVersion();
        if (apiVersion == Constants::INVALID_API_VERSION) {
            LOG_E(BMS_TAG_DEFAULT, "get api version failed, system app verification failed");
            return false;
        }
        if (apiVersion < beginSystemApiVersion) {
            LOG_I(BMS_TAG_DEFAULT, "previous app calling, verify success");
            return true;
        }
    }
    LOG_E(BMS_TAG_DEFAULT, "system app verification failed");
    return false;
}

bool BundlePermissionMgr::IsSystemApp()
{
    LOG_D(BMS_TAG_DEFAULT, "verifying systemApp");
    uint64_t accessTokenIdEx = IPCSkeleton::GetCallingFullTokenID();
    if (Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(accessTokenIdEx)) {
        return true;
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_HAP) {
        LOG_W(BMS_TAG_DEFAULT, "IsSystemApp %{public}d,%{public}d,%{public}u",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid(), callerToken);
        return false;
    }
    LOG_D(BMS_TAG_DEFAULT, "caller tokenType is not hap, ignore");
    return true;
}

bool BundlePermissionMgr::IsNativeTokenType()
{
    LOG_D(BMS_TAG_DEFAULT, "begin to verify token type");
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    LOG_D(BMS_TAG_DEFAULT, "tokenType is %{private}d", tokenType);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_NATIVE
        || tokenType == AccessToken::ATokenTypeEnum::TOKEN_SHELL) {
        LOG_D(BMS_TAG_DEFAULT, "caller tokenType is native, verify success");
        return true;
    }
    if (VerifyCallingUid()) {
        LOG_D(BMS_TAG_DEFAULT, "caller is root or foundation or BMS_UID, verify success");
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "caller tokenType not native");
    return false;
}

bool BundlePermissionMgr::IsShellTokenType()
{
    LOG_D(BMS_TAG_DEFAULT, "IsShellTokenType begin");
    if (IPCSkeleton::GetCallingUid() == Constants::DEV_ASSISTANT_UID) {
        LOG_I(BMS_TAG_DEFAULT, "caller is dev assistant, success");
        return true;
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    LOG_D(BMS_TAG_DEFAULT, "tokenType is %{private}d", tokenType);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_SHELL) {
        LOG_D(BMS_TAG_DEFAULT, "caller is shell, success");
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "caller not shell");
    return false;
}

bool BundlePermissionMgr::IsNativeTokenTypeOnly()
{
    LOG_D(BMS_TAG_DEFAULT, "IsNativeTokenTypeOnly begin");
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    LOG_D(BMS_TAG_DEFAULT, "tokenType is %{private}d", tokenType);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        LOG_D(BMS_TAG_DEFAULT, "caller is native, success");
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "caller not native");
    return false;
}

bool BundlePermissionMgr::VerifyCallingUid()
{
    LOG_D(BMS_TAG_DEFAULT, "begin to verify calling uid");
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    LOG_D(BMS_TAG_DEFAULT, "calling uid is %{public}d", callingUid);
    if (callingUid == Constants::ROOT_UID ||
        callingUid == Constants::FOUNDATION_UID ||
        callingUid == ServiceConstants::SHELL_UID ||
        callingUid == ServiceConstants::BMS_UID) {
        LOG_D(BMS_TAG_DEFAULT, "caller is root or foundation, verify success");
        return true;
    }
    LOG_D(BMS_TAG_DEFAULT, "verify calling uid failed");
    return false;
}

bool BundlePermissionMgr::VerifyPreload(const AAFwk::Want &want)
{
    std::string callingBundleName;
    auto uid = IPCSkeleton::GetCallingUid();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return false;
    }
    auto ret = dataMgr->GetBundleNameForUid(uid, callingBundleName);
    if (!ret) {
        return BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
    }
    std::string bundleName = want.GetElement().GetBundleName();
    return bundleName == callingBundleName || callingBundleName == SCENEBOARD_BUNDLE_NAME;
}

bool BundlePermissionMgr::IsCallingUidValid(int32_t uid)
{
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid == uid) {
        return true;
    }
    LOG_E(BMS_TAG_DEFAULT, "IsCallingUidValid failed, uid = %{public}d, calling uid = %{public}d", uid, callingUid);
    return false;
}

bool BundlePermissionMgr::IsSelfCalling()
{
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid == Constants::FOUNDATION_UID) {
        return true;
    }
    return false;
}

bool BundlePermissionMgr::VerifyUninstallPermission()
{
    if (!BundlePermissionMgr::IsSelfCalling() &&
        !BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_INSTALL_BUNDLE,
        ServiceConstants::PERMISSION_UNINSTALL_BUNDLE})) {
        LOG_E(BMS_TAG_DEFAULT, "uninstall bundle permission denied");
        return false;
    }
    return true;
}

bool BundlePermissionMgr::VerifyRecoverPermission()
{
    if (!BundlePermissionMgr::IsSelfCalling() &&
        !BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_INSTALL_BUNDLE,
        ServiceConstants::PERMISSION_RECOVER_BUNDLE})) {
        LOG_E(BMS_TAG_DEFAULT, "recover bundle permission denied");
        return false;
    }
    return true;
}

void BundlePermissionMgr::AddPermissionUsedRecord(
    const std::string &permission, int32_t successCount, int32_t failCount)
{
    LOG_D(BMS_TAG_DEFAULT, "AddPermissionUsedRecord permission:%{public}s", permission.c_str());
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_HAP) {
        int32_t ret = AccessToken::PrivacyKit::AddPermissionUsedRecord(callerToken, permission,
            successCount, failCount);
        if (ret != AccessToken::AccessTokenKitRet::RET_SUCCESS) {
            APP_LOGE("AddPermissionUsedRecord failed, ret = %{public}d", ret);
        }
    }
}

bool BundlePermissionMgr::IsBundleSelfCalling(const std::string &bundleName)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return false;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    LOG_D(BMS_TAG_DEFAULT, "start, callingUid: %{public}d", callingUid);
    std::string callingBundleName;
    if (dataMgr->GetNameForUid(callingUid, callingBundleName) != ERR_OK) {
        return false;
    }
    LOG_D(BMS_TAG_DEFAULT, "bundleName :%{public}s, callingBundleName : %{public}s",
        bundleName.c_str(), callingBundleName.c_str());
    if (bundleName != callingBundleName) {
        LOG_W(BMS_TAG_DEFAULT, "failed, callingUid: %{public}d", callingUid);
        return false;
    }
    LOG_D(BMS_TAG_DEFAULT, "end, verify success");
    return true;
}

bool BundlePermissionMgr::IsBundleSelfCalling(const std::string &bundleName, const int32_t &appIndex)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return false;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    LOG_D(BMS_TAG_DEFAULT, "start, callingUid: %{public}d", callingUid);
    std::string callingBundleName;
    int32_t callerAppIndex = 0;
    ErrCode ret = dataMgr->GetBundleNameAndIndexForUid(callingUid, callingBundleName, callerAppIndex);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "failed, code: %{public}d", ret);
        return false;
    }
    LOG_D(BMS_TAG_DEFAULT,
        "bundleName :%{public}s, callingBundleName : %{public}s appIndex: %{public}d callerAppIndex: %{public}d",
        bundleName.c_str(), callingBundleName.c_str(), appIndex, callerAppIndex);
    if (bundleName != callingBundleName || appIndex != callerAppIndex) {
        LOG_W(BMS_TAG_DEFAULT, "failed, callingUid: %{public}d", callingUid);
        return false;
    }
    LOG_D(BMS_TAG_DEFAULT, "end, verify success");
    return true;
}

bool BundlePermissionMgr::VerifyAcrossUserPermission(const int32_t userId)
{
    // sa no need to check across user permission
    if (BundlePermissionMgr::IsNativeTokenType()) {
        return true;
    }
    if (userId == BundleUtil::GetUserIdByCallingUid()) {
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS)) {
        LOG_E(BMS_TAG_DEFAULT, "verify permission across local account failed");
        return false;
    }
    return true;
}

/**
 * @brief Verify whether the caller is allowed to access data of the target user,
 *        with exemptions for special user IDs and interconnected user scenarios.
 *
 * Compared with VerifyAcrossUserPermission, this method additionally exempts:
 * - DEFAULT_USERID(0) and UNSPECIFIED_USERID as non-cross-user targets
 * - User 0 accessing the current active user (interconnected, not cross-user)
 *
 * @param userId The target user ID to verify access for.
 * @return true if access is allowed (exempted or permission granted);
 *         false if access is denied (cross-user without permission).
 */
bool BundlePermissionMgr::VerifyExemptedCrossUserPermission(int32_t userId)
{
    // Exempt system default user and unspecified user: these are not real cross-user targets
    if (userId == Constants::DEFAULT_USERID ||
        userId == Constants::UNSPECIFIED_USERID) {
        return true;
    }
    // Native token (system ability) does not have user-scoped restrictions
    if (BundlePermissionMgr::IsNativeTokenType()) {
        return true;
    }
    // User 0 and the current active user are interconnected, not considered cross-user
    int32_t callingUserId = BundleUtil::GetUserIdByCallingUid();
    if (callingUserId == Constants::DEFAULT_USERID &&
        userId == AccountHelper::GetCurrentActiveUserId()) {
        return true;
    }
    // Same user accessing own data: no cross-user boundary crossed
    if (userId == callingUserId) {
        return true;
    }
    // For actual cross-user access, verify the INTERACT_ACROSS_LOCAL_ACCOUNTS permission
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS)) {
        return false;
    }
    return true;
}

bool BundlePermissionMgr::VerifyCallingBundleSdkVersion(int32_t beginApiVersion)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return false;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    LOG_D(BMS_TAG_DEFAULT, "start, callingUid: %{public}d", callingUid);
    std::string callingBundleName;
    if (dataMgr->GetNameForUid(callingUid, callingBundleName) != ERR_OK) {
        return false;
    }
    auto userId = callingUid / Constants::BASE_USER_RANGE;
    ApplicationInfo applicationInfo;
    auto res = dataMgr->GetApplicationInfoV9(callingBundleName,
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE), userId, applicationInfo);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "getApplicationInfo failed, callingBundleName:%{public}s", callingBundleName.c_str());
        return false;
    }
    auto systemApiVersion = GetSdkApiVersion();
    auto appApiVersion = applicationInfo.apiTargetVersion;
    // api version is the minimum value of {appApiVersion, systemApiVersion}
    appApiVersion = systemApiVersion < appApiVersion ? systemApiVersion : appApiVersion;
    LOG_D(BMS_TAG_DEFAULT, "appApiVersion: %{public}d", appApiVersion);

    if ((appApiVersion % BASE_API_VERSION) < beginApiVersion) {
        LOG_I(BMS_TAG_DEFAULT, "previous app calling, verify success");
        return true;
    }
    return false;
}

Security::AccessToken::HapInfoParams BundlePermissionMgr::CreateHapInfoParams(const InnerBundleInfo &innerBundleInfo,
    const int32_t userId, const int32_t dlpType)
{
    AccessToken::HapInfoParams hapInfo;
    hapInfo.userID = userId;
    hapInfo.bundleName = innerBundleInfo.GetBundleName();
    hapInfo.instIndex = innerBundleInfo.GetAppIndex();
    hapInfo.appIDDesc = innerBundleInfo.GetAppId();
    hapInfo.dlpType = dlpType;
    hapInfo.apiVersion = innerBundleInfo.GetBaseApplicationInfo().apiTargetVersion;
    hapInfo.isSystemApp = innerBundleInfo.IsSystemApp();
    hapInfo.appDistributionType = innerBundleInfo.GetAppDistributionType();
    hapInfo.isAtomicService = innerBundleInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE;
    hapInfo.appProvisionType = innerBundleInfo.GetAppProvisionType();
    hapInfo.isSkillHap = innerBundleInfo.GetApplicationBundleType() == BundleType::SKILL;
    hapInfo.isSideloadApp = innerBundleInfo.GetApplicationBundleType() == BundleType::APP &&
        innerBundleInfo.GetAppDistributionType() == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER;
    LOG_D(BMS_TAG_DEFAULT, "AccessToken::HapInfoParams isSideloadApp: %{public}d", hapInfo.isSideloadApp);
    return hapInfo;
}

int32_t BundlePermissionMgr::InitHapToken(const InnerBundleInfo &innerBundleInfo, const int32_t userId,
    const int32_t dlpType, Security::AccessToken::AccessTokenIDEx& tokenIdeEx,
    Security::AccessToken::HapInfoCheckResult &checkResult, const std::string &appServiceCapabilities,
    const bool isDebugGrant)
{
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "InitHapToken -n %{public}s -t: %{public}s -g: %{public}d",
        innerBundleInfo.GetBundleName().c_str(), innerBundleInfo.GetAppProvisionType().c_str(), isDebugGrant);
    AccessToken::HapInfoParams hapInfo = CreateHapInfoParams(innerBundleInfo, userId, dlpType);
    AccessToken::HapPolicyParams hapPolicy = CreateHapPolicyParam(innerBundleInfo,
        appServiceCapabilities, isDebugGrant);
#ifdef X86_EMULATOR_MODE
    std::string appId = innerBundleInfo.GetAppId();
    if (appId == (innerBundleInfo.GetBundleName() + "_")) {
        LOG_I(BMS_TAG_DEFAULT, "UnSignatureHap checkIgnore");
        hapPolicy.checkIgnore = AccessToken::HapPolicyCheckIgnore::ACL_IGNORE_CHECK;
    }
#endif
    auto ret = AccessToken::AccessTokenKit::InitHapToken(hapInfo, hapPolicy, tokenIdeEx, checkResult);
    if (AccessToken::AccessTokenError::ERR_SERVICE_ABNORMAL == ret ||
        AccessToken::AccessTokenError::ERR_WRITE_PARCEL_FAILED == ret ||
        AccessToken::AccessTokenError::ERR_READ_PARCEL_FAILED == ret) {
        // try again
        ret = AccessToken::AccessTokenKit::InitHapToken(hapInfo, hapPolicy, tokenIdeEx, checkResult);
    }
    if (ret != AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        LOG_E(BMS_TAG_DEFAULT, "InitHapToken failed, bundleName:%{public}s errCode:%{public}d",
            innerBundleInfo.GetBundleName().c_str(), ret);
        return ret;
    }
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "InitHapToken -n %{public}s -t %{public}u", innerBundleInfo.GetBundleName().c_str(),
        tokenIdeEx.tokenIdExStruct.tokenID);
    return ERR_OK;
}

int32_t BundlePermissionMgr::UpdateHapToken(Security::AccessToken::AccessTokenIDEx& tokenIdeEx,
    const InnerBundleInfo &innerBundleInfo, int32_t userId, Security::AccessToken::HapInfoCheckResult &checkResult,
    const std::string &appServiceCapabilities, bool dataRefresh, const bool isDebugGrant, const bool needInit)
{
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "start UpdateHapToken -n %{public}s -t: %{public}s -g: %{public}d",
        innerBundleInfo.GetBundleName().c_str(), innerBundleInfo.GetAppProvisionType().c_str(), isDebugGrant);
    AccessToken::UpdateHapInfoParams updateHapInfoParams;
    updateHapInfoParams.appIDDesc = innerBundleInfo.GetAppId();
    updateHapInfoParams.apiVersion = innerBundleInfo.GetBaseApplicationInfo().apiTargetVersion;
    updateHapInfoParams.isSystemApp = innerBundleInfo.IsSystemApp();
    updateHapInfoParams.appDistributionType = innerBundleInfo.GetAppDistributionType();
    updateHapInfoParams.isAtomicService = innerBundleInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE;
    //refresh new permissions for application
    updateHapInfoParams.dataRefresh = dataRefresh;
    updateHapInfoParams.appProvisionType = innerBundleInfo.GetAppProvisionType();
    updateHapInfoParams.isSkillHap = innerBundleInfo.GetApplicationBundleType() == BundleType::SKILL;
    updateHapInfoParams.isSideloadApp = innerBundleInfo.GetApplicationBundleType() == BundleType::APP &&
        innerBundleInfo.GetAppDistributionType() == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER;
    LOG_D(BMS_TAG_DEFAULT, "AccessToken::HapInfoParams isSideloadApp: %{public}d", updateHapInfoParams.isSideloadApp);
    AccessToken::HapPolicyParams hapPolicy = CreateHapPolicyParam(innerBundleInfo,
        appServiceCapabilities, isDebugGrant);
#ifdef X86_EMULATOR_MODE
    std::string appId = innerBundleInfo.GetAppId();
    if (appId == (innerBundleInfo.GetBundleName() + "_")) {
        LOG_I(BMS_TAG_DEFAULT, "UnSignatureHap checkIgnore");
        hapPolicy.checkIgnore = AccessToken::HapPolicyCheckIgnore::ACL_IGNORE_CHECK;
    }
#endif
    auto ret = AccessToken::AccessTokenKit::UpdateHapToken(tokenIdeEx, updateHapInfoParams, hapPolicy, checkResult);
    if (AccessToken::AccessTokenError::ERR_SERVICE_ABNORMAL == ret ||
        AccessToken::AccessTokenError::ERR_WRITE_PARCEL_FAILED == ret) {
        // try again
        ret = AccessToken::AccessTokenKit::UpdateHapToken(tokenIdeEx, updateHapInfoParams, hapPolicy, checkResult);
    }
    if (needInit) {
        if (AccessToken::AccessTokenError::ERR_TOKENID_NOT_EXIST == ret) {
            AccessToken::HapInfoParams hapInfo = CreateHapInfoParams(innerBundleInfo, userId, 0);
            hapInfo.isRestore = true;
            hapInfo.tokenID = tokenIdeEx.tokenIdExStruct.tokenID;
            ret = AccessToken::AccessTokenKit::InitHapToken(hapInfo, hapPolicy, tokenIdeEx, checkResult);
        }
    }
    if (ret != AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "UpdateHapToken failed, bundleName:%{public}s errCode:%{public}d",
            innerBundleInfo.GetBundleName().c_str(), ret);
        return ret;
    }
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "end UpdateHapToken");
    return ERR_OK;
}

int32_t BundlePermissionMgr::RestoreHapToken(const InnerBundleInfo &innerBundleInfo, const int32_t userId,
    Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    Security::AccessToken::HapInfoCheckResult &checkResult,
    const std::string &appServiceCapabilities)
{
    AccessToken::HapInfoParams hapInfo = CreateHapInfoParams(innerBundleInfo, userId, 0);
    // Restore with the token id persisted by BMS before the access token database was lost,
    // so that the token id keeps stable and no TOKEN_ID_CHANGE is reported by access token.
    hapInfo.isRestore = true;
    hapInfo.tokenID = tokenIdeEx.tokenIdExStruct.tokenID;
    AccessToken::HapPolicyParams hapPolicy = CreateHapPolicyParam(innerBundleInfo, appServiceCapabilities, false);
    auto ret = AccessToken::AccessTokenKit::InitHapToken(hapInfo, hapPolicy, tokenIdeEx, checkResult);
    if (ret != AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        LOG_E(BMS_TAG_DEFAULT, "RestoreHapToken failed, bundleName:%{public}s errCode:%{public}d",
            innerBundleInfo.GetBundleName().c_str(), ret);
        return ret;
    }
    LOG_I(BMS_TAG_DEFAULT, "RestoreHapToken -n %{public}s -u %{public}d -i %{public}d -t %{public}u",
        innerBundleInfo.GetBundleName().c_str(), userId, innerBundleInfo.GetAppIndex(),
        tokenIdeEx.tokenIdExStruct.tokenID);
    return ERR_OK;
}

std::string BundlePermissionMgr::GetCheckResultMsg(const Security::AccessToken::HapInfoCheckResult &checkResult)
{
    std::string result = "";
    auto permissionName = checkResult.permCheckResult.permissionName;
    auto reason = checkResult.permCheckResult.rule;
    if (reason == Security::AccessToken::PERMISSION_ACL_RULE) {
        result = "PermissionName: " + permissionName;
        return result;
    }
    return result;
}

bool BundlePermissionMgr::CheckUserFromShell(int32_t userId)
{
    // check if from shell call, specified user must be foreground user
    int32_t mode = GetIntParameter(IS_ROOT_MODE_PARAM, USER_MODE);
    if (mode == ROOT_MODE) {
        return true;
    }
    if (!BundlePermissionMgr::IsShellTokenType()) {
        return true;
    }
    if (userId == Constants::DEFAULT_USERID || userId == Constants::U1 ||
        userId == Constants::UNSPECIFIED_USERID) {
        return true;
    }
    if (!AccountHelper::IsUserForeground(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "specified user %{public}d is not foreground user", userId);
        return false;
    }
    return true;
}

bool BundlePermissionMgr::CheckUserForeground(int32_t userId)
{
    if (userId == Constants::DEFAULT_USERID || userId == Constants::U1 ||
        userId == Constants::UNSPECIFIED_USERID) {
        return true;
    }
    if (!AccountHelper::IsUserForeground(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "specified user %{public}d is not foreground user", userId);
        return false;
    }
    return true;
}

namespace {
// The AT-side batch interface hard-caps one call at 2048 bundles: chunk the
// push so a larger default-permission config never trips the kit-side
// ERR_PARAM_INVALID (a rejected batch would drop every bundle in it).
constexpr size_t MAX_PRE_AUTH_LIST_BUNDLE_COUNT = 2048;

// SPM OFF legacy path: the pre-switch refresh loop, kept verbatim so the
// review diff shows an untouched legacy behavior (only lifted out of the
// old RefreshPreAuthorizationForOTA body into this helper).
bool RefreshPreAuthorizationForOTAByToken(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::vector<std::string> &bundleNames)
{
    size_t successCount = 0;
    size_t totalCount = 0;
    for (const std::string &bundleName : bundleNames) {
        InnerBundleInfo innerBundleInfo;
        if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
            LOG_NOFUNC_D(BMS_TAG_DEFAULT, "Bundle %{public}s not installed, skip", bundleName.c_str());
            continue;
        }

        auto &userInfos = innerBundleInfo.GetInnerBundleUserInfos();
        if (userInfos.empty()) {
            LOG_NOFUNC_D(BMS_TAG_DEFAULT, "Bundle %{public}s has no users, skip", bundleName.c_str());
            continue;
        }

        AppProvisionInfo appProvisionInfo;
        if (dataMgr->GetAppProvisionInfo(bundleName, userInfos.begin()->second.bundleUserInfo.userId,
            appProvisionInfo) != ERR_OK) {
            LOG_W(BMS_TAG_DEFAULT, "GetAppProvisionInfo failed -n:%{public}s", bundleName.c_str());
        }

        for (auto &userInfoPair : userInfos) {
            const InnerBundleUserInfo &userInfo = userInfoPair.second;
            int32_t userId = userInfo.bundleUserInfo.userId;

            if (userInfo.accessTokenId != 0) {
                Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
                accessTokenIdEx.tokenIDEx = userInfo.accessTokenIdEx;
                Security::AccessToken::HapInfoCheckResult checkResult;
                totalCount++;
                if (BundlePermissionMgr::UpdateHapToken(accessTokenIdEx, innerBundleInfo, userId,
                    checkResult, appProvisionInfo.appServiceCapabilities, false, false, false) == ERR_OK) {
                    successCount++;
                } else {
                    LOG_NOFUNC_W(BMS_TAG_DEFAULT, "UpdateHapToken failed for %{public}s user %{public}d main app",
                        bundleName.c_str(), userId);
                }
            }

            for (const auto &clonePair : userInfo.cloneInfos) {
                const InnerBundleCloneInfo &cloneInfo = clonePair.second;
                if (cloneInfo.accessTokenId == 0) {
                    continue;
                }
                Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
                accessTokenIdEx.tokenIDEx = cloneInfo.accessTokenIdEx;
                Security::AccessToken::HapInfoCheckResult checkResult;
                totalCount++;
                if (BundlePermissionMgr::UpdateHapToken(accessTokenIdEx, innerBundleInfo, userId,
                    checkResult, appProvisionInfo.appServiceCapabilities, false, false, false) == ERR_OK) {
                    successCount++;
                } else {
                    LOG_NOFUNC_W(BMS_TAG_DEFAULT, "UpdateHapToken failed for %{public}s user %{public}d "
                        "clone appIndex %{public}d", bundleName.c_str(), userId, cloneInfo.appIndex);
                }
            }

            for (const auto &sandboxPair : userInfo.sandboxInfos) {
                const InnerCliSandboxInfo &sandboxInfo = sandboxPair.second;
                if (sandboxInfo.accessTokenId == 0) {
                    continue;
                }
                Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
                accessTokenIdEx.tokenIDEx = sandboxInfo.accessTokenIdEx;
                Security::AccessToken::HapInfoCheckResult checkResult;
                totalCount++;
                if (BundlePermissionMgr::UpdateHapToken(accessTokenIdEx, innerBundleInfo, userId,
                    checkResult, appProvisionInfo.appServiceCapabilities, false, false, false) == ERR_OK) {
                    successCount++;
                } else {
                    LOG_NOFUNC_W(BMS_TAG_DEFAULT, "UpdateHapToken failed for %{public}s user %{public}d "
                        "sandbox appIndex %{public}d", bundleName.c_str(), userId, sandboxInfo.appIndex);
                }
            }
        }
    }

    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "RefreshPreAuthorizationForOTA end, updated %{public}zu/%{public}zu tokens",
        successCount, totalCount);
    return totalCount == 0 || successCount == totalCount;
}

// Dual-mode: the active-mode variant of a dual-mode bundle lives in
// bundleInfos_ under the original name; a variant that only exists for the
// OTHER (inactive) mode — including the same-name different-package ones —
// sits in tempBundleInfos_ under the same original name. Its tokens exist on
// the AT side, so the pre-authorization refresh resolves both tables.
bool FetchActiveOrTempBundleInfo(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::string &bundleName, InnerBundleInfo &innerBundleInfo)
{
    if (dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        return true;
    }
    return dataMgr->FetchTempBundleInfo(bundleName, innerBundleInfo);
}

// Collect the pushable entries: installed bundles with a matched (config +
// signature) default permission, reusing the install-side policy builder so
// the filtering stays identical to the install path. Dual-mode note: one
// entry per ORIGINAL bundle name — the AT side applies it to every token of
// that name, covering both same-name different-package variants (each mode's
// tokens); the signature gate evaluates the resolved active-first variant.
void BuildPreAuthorizationList(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::vector<std::string> &bundleNames,
    std::vector<Security::AccessToken::BundlePreAuthorization> &preAuthorizationList)
{
    preAuthorizationList.reserve(bundleNames.size());
    for (const std::string &bundleName : bundleNames) {
        InnerBundleInfo innerBundleInfo;
        if (!FetchActiveOrTempBundleInfo(dataMgr, bundleName, innerBundleInfo)) {
            LOG_NOFUNC_D(BMS_TAG_DEFAULT, "Bundle %{public}s not installed, skip", bundleName.c_str());
            continue;
        }
        Security::AccessToken::BundlePolicy policy = BundleSpmManager::CreateBundlePolicy(
            innerBundleInfo, 0, false);
        if (policy.preAuthorizationInfo.empty()) {
            LOG_NOFUNC_D(BMS_TAG_DEFAULT, "Bundle %{public}s has no matched pre-authorization, skip",
                bundleName.c_str());
            continue;
        }
        Security::AccessToken::BundlePreAuthorization preAuthorization;
        preAuthorization.bundleName = bundleName;
        preAuthorization.preAuthorizationInfo = std::move(policy.preAuthorizationInfo);
        preAuthorizationList.emplace_back(std::move(preAuthorization));
    }
}

// Push the list in 2048-bundle batches; a failing batch aborts the push (the
// AT side keeps already-applied entries — no cross-batch rollback). The
// success accounting mirrors the legacy path's totalCount semantics: the
// denominator counts the ATTEMPTED (pushable) bundles — filtered-out
// configured bundles never enter the ratio.
bool PushPreAuthorizationList(
    const std::vector<Security::AccessToken::BundlePreAuthorization> &preAuthorizationList)
{
    size_t pushedCount = 0;
    for (size_t start = 0; start < preAuthorizationList.size();
        start += MAX_PRE_AUTH_LIST_BUNDLE_COUNT) {
        size_t end = std::min(start + MAX_PRE_AUTH_LIST_BUNDLE_COUNT, preAuthorizationList.size());
        std::vector<Security::AccessToken::BundlePreAuthorization> batch(
            preAuthorizationList.begin() + static_cast<std::ptrdiff_t>(start),
            preAuthorizationList.begin() + static_cast<std::ptrdiff_t>(end));
        int32_t ret = Security::AccessToken::AccessTokenKit::UpdatePreAuthorizationList(batch);
        if (ret != Security::AccessToken::AccessTokenKitRet::RET_SUCCESS) {
            LOG_NOFUNC_E(BMS_TAG_DEFAULT, "UpdatePreAuthorizationList failed, batch [%{public}zu, %{public}zu) "
                "ret:%{public}d, %{public}zu bundles applied before failure",
                start, end, ret, pushedCount);
            return false;
        }
        pushedCount = end;
    }

    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "RefreshPreAuthorizationForOTA end, pushed %{public}zu/%{public}zu bundles",
        pushedCount, preAuthorizationList.size());
    return true;
}

// SPM ON path: push the pre-authorization list to the AT-side batch interface.
// The AT side scans its own token table and applies the flags to EVERY token of
// each pushed bundle (all users, clones and sandboxes), so BMS no longer
// iterates users or engages sign-verification sessions — the token was already
// verified at install/migration time and the OTA refresh only re-applies the
// grant flags.
bool RefreshPreAuthorizationForOTAByList(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::vector<std::string> &bundleNames)
{
    std::vector<Security::AccessToken::BundlePreAuthorization> preAuthorizationList;
    BuildPreAuthorizationList(dataMgr, bundleNames, preAuthorizationList);
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "pushable %{public}zu/%{public}zu bundles",
        preAuthorizationList.size(), bundleNames.size());
    return PushPreAuthorizationList(preAuthorizationList);
}
} // namespace

bool BundlePermissionMgr::RefreshPreAuthorizationForOTA()
{
    LOG_I(BMS_TAG_DEFAULT, "RefreshPreAuthorizationForOTA start");
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return false;
    }

    std::vector<std::string> bundleNames;
    {
        std::shared_lock lock {defaultPermissionsMutex_};
        if (defaultPermissions_.empty()) {
            LOG_I(BMS_TAG_DEFAULT, "No default permissions configured");
            return true;
        }

        LOG_NOFUNC_I(BMS_TAG_DEFAULT, "Processing %{public}zu bundles with default permissions config",
            defaultPermissions_.size());
        bundleNames.reserve(defaultPermissions_.size());
        for (const auto &permPair : defaultPermissions_) {
            bundleNames.push_back(permPair.first);
        }
    }

    if (!BundleSpmManager::IsEnabled()) {
        return RefreshPreAuthorizationForOTAByToken(dataMgr, bundleNames);
    }
    return RefreshPreAuthorizationForOTAByList(dataMgr, bundleNames);
}
}  // namespace AppExecFwk
}  // namespace OHOS