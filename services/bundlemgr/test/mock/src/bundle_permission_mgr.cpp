/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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
#include <string>
#include <unordered_map>

bool g_isSystemApp = true;
bool g_isNativeTokenType = true;
bool g_verifyPermission = true;
bool g_verifyAcrossUserPermission = true;
bool g_verifyCallingBundleSdkVersion  = true;
bool g_isBundleSelfCalling = true;
bool g_checkUserFromShell = true;
bool g_checkUserForeground = true;
// controllable return value for VerifyCliToolInstallOnly, default false (not the debug-hap channel)
bool g_verifyCliToolInstallOnly = false;
// controllable return value for VerifyCliToolInstall, default false (no ALLOW_INSTALL_DEBUG_HAP)
bool g_verifyCliToolInstall = false;
int32_t g_hapApiVersion = 0;
bool g_isSystemAppFalse = false;
bool g_verifyCallingBundleSdkVersionFalse = false;
bool g_userFromShell = false;
bool g_isSelfCalling = true;
bool g_isShellTokenType = true;
bool g_verifyUninstallPermission = true;
bool g_isCallingUidValid = true;
bool g_verifyPermissionFalse = false;
bool g_isBundleSelfCallingFalse = false;
#ifdef BUNDLE_FRAMEWORK_PERMISSION_RETURN_FALSE
bool g_isBundleSelfCallingWithIndex = false;
#else
bool g_isBundleSelfCallingWithIndex = true;
#endif
bool g_isNativeTokenTypeOnly = true;
bool g_enableGetDistributedBundleInfoPermissionTest = false;
bool g_isCliToolCallingForDistributedTest = true;
bool g_isBundleSelfCallingForDistributedTest = false;
int32_t g_isBundleSelfCallingForDistributedCount = 0;
bool g_isCliToolCalling = true;
// controllable return value for VerifyPermissionByCallingTokenId, default true (granted)
bool g_verifyPermissionByCallingTokenId = true;

namespace {
std::unordered_map<std::string, bool> g_permissionResults;
std::unordered_map<std::string, int32_t> g_permissionCheckCounts;
std::unordered_map<std::string, int32_t> g_permissionSuccessCounts;
std::unordered_map<std::string, int32_t> g_permissionFailCounts;

bool GetPermissionResultForTest(const std::string &permissionName, bool defaultResult)
{
    ++g_permissionCheckCounts[permissionName];
    auto iter = g_permissionResults.find(permissionName);
    if (iter != g_permissionResults.end()) {
        return iter->second;
    }
    return defaultResult;
}

bool GetPermissionsResultForTest(const std::vector<std::string> &permissionNames, bool defaultResult)
{
    for (const auto &permissionName : permissionNames) {
        if (GetPermissionResultForTest(permissionName, defaultResult)) {
            return true;
        }
    }
    return false;
}
} // namespace

void SetVerifyAcrossUserPermissionForTest(bool value)
{
    g_verifyAcrossUserPermission = value;
}

bool GetVerifyAcrossUserPermissionForTest()
{
    return g_verifyAcrossUserPermission;
}

void SetSystemAppForTest(bool value)
{
    g_isSystemApp = value;
}

bool IsSystemAppForTest()
{
    return g_isSystemApp;
}

void SetNativeTokenTypeForTest(bool value)
{
    g_isNativeTokenType = value;
}

void SetVerifyCallingPermissionForTest(bool value)
{
    g_verifyPermission = value;
}

bool GetVerifyCallingPermissionForTest()
{
    return g_verifyPermission;
}

void SetHapApiVersion(int32_t version)
{
    g_hapApiVersion = version;
}

void SetVerifyCallingBundleSdkVersionForTest(bool value)
{
    g_verifyCallingBundleSdkVersion = value;
}

void SetIsBundleSelfCallingForTest(bool value)
{
    g_isBundleSelfCalling = value;
}
void SetSystemAppFalseForTest(bool value)
{
    g_isSystemAppFalse = value;
}

void SetVerifyUninstallPermission(bool value)
{
    g_verifyUninstallPermission = value;
}

void SetVerifyCallingBundleSdkVersionForTestFalse(bool value)
{
    g_verifyCallingBundleSdkVersionFalse = value;
}

void SetUserFromShellForTest(bool value)
{
    g_userFromShell = value;
}

void SetIsSelfCalling(bool value)
{
    g_isSelfCalling = value;
}

void SetIsShellTokenType(bool value)
{
    g_isShellTokenType = value;
}

void SetIsCallingUidValid(bool value)
{
    g_isCallingUidValid = value;
}

void SetCheckUserFromShellForTest(bool value)
{
    g_checkUserFromShell = value;
}

void SetCheckUserForegroundForTest(bool value)
{
    g_checkUserForeground = value;
}

void SetVerifyCliToolInstallOnlyForTest(bool value)
{
    g_verifyCliToolInstallOnly = value;
}

void SetVerifyCliToolInstallForTest(bool value)
{
    g_verifyCliToolInstall = value;
}

void SetVerifyCallingPermissionForTestFalse(bool value)
{
    g_verifyPermissionFalse = value;
}

void SetIsBundleSelfCallingForTestFalse(bool value)
{
    g_isBundleSelfCallingFalse = value;
}

void SetIsBundleSelfCallingWithIndexForTest(bool value)
{
    g_isBundleSelfCallingWithIndex = value;
}

void SetIsNativeTokenTypeOnlyForTest(bool value)
{
    g_isNativeTokenTypeOnly = value;
}

void SetPermissionResultForTest(const std::string &permissionName, bool granted)
{
    g_permissionResults[permissionName] = granted;
}

void SetGetDistributedBundleInfoCallingForTest(
    bool isCliToolCalling, bool isBundleSelfCalling)
{
    g_enableGetDistributedBundleInfoPermissionTest = true;
    g_isCliToolCallingForDistributedTest = isCliToolCalling;
    g_isBundleSelfCallingForDistributedTest = isBundleSelfCalling;
    g_isBundleSelfCallingForDistributedCount = 0;
}

void SetIsCliToolCallingForTest(bool value)
{
    g_isCliToolCalling = value;
}

int32_t GetPermissionCheckCountForTest(const std::string &permissionName)
{
    auto iter = g_permissionCheckCounts.find(permissionName);
    return iter == g_permissionCheckCounts.end() ? 0 : iter->second;
}

int32_t GetPermissionSuccessCountForTest(const std::string &permissionName)
{
    auto iter = g_permissionSuccessCounts.find(permissionName);
    return iter == g_permissionSuccessCounts.end() ? 0 : iter->second;
}

int32_t GetPermissionFailCountForTest(const std::string &permissionName)
{
    auto iter = g_permissionFailCounts.find(permissionName);
    return iter == g_permissionFailCounts.end() ? 0 : iter->second;
}

void SetVerifyPermissionByCallingTokenIdForTest(bool value)
{
    g_verifyPermissionByCallingTokenId = value;
}

int32_t GetIsBundleSelfCallingForDistributedCountForTest()
{
    return g_isBundleSelfCallingForDistributedCount;
}

void ResetTestValues()
{
    g_isNativeTokenType = true;
    g_verifyPermission = true;
    g_isSystemApp = true;
    g_hapApiVersion = 0;
    g_verifyCallingBundleSdkVersion = true;
    g_isBundleSelfCalling = true;
    g_checkUserFromShell = true;
    g_checkUserForeground = true;
    g_verifyCliToolInstallOnly = false;
    g_verifyCliToolInstall = false;
    g_isSystemAppFalse = false;
    g_verifyCallingBundleSdkVersionFalse = false;
    g_userFromShell = false;
    g_isSelfCalling = true;
    g_isShellTokenType = true;
    g_verifyUninstallPermission = true;
    g_isCallingUidValid = true;
    g_verifyPermissionFalse = false;
    g_isBundleSelfCallingFalse = false;
#ifdef BUNDLE_FRAMEWORK_PERMISSION_RETURN_FALSE
    g_isBundleSelfCallingWithIndex = false;
#else
    g_isBundleSelfCallingWithIndex = true;
#endif
    g_permissionResults.clear();
    g_permissionCheckCounts.clear();
    g_permissionSuccessCounts.clear();
    g_permissionFailCounts.clear();
    g_verifyPermissionByCallingTokenId = true;
    g_enableGetDistributedBundleInfoPermissionTest = false;
    g_isCliToolCallingForDistributedTest = true;
    g_isBundleSelfCallingForDistributedTest = false;
    g_isBundleSelfCallingForDistributedCount = 0;
    g_isCliToolCalling = true;
}
namespace OHOS {
int32_t g_testVerifyPermission = 0;
void SetVerifyPermissionForTest(int32_t value)
{
    g_testVerifyPermission = value;
}
// Test knobs for BundleSpmManager::CreateBundlePolicy branch coverage.
bool g_defaultPermissionRet = true;
AppExecFwk::DefaultPermission g_mockDefaultPermission;
bool g_matchSignatureRet = true;
// Instrumentation for BundleSpmManager::DeleteToken tests: call count and the
// isTokenReserved argument of the last DeleteAccessTokenId call.
int32_t g_deleteAccessTokenIdCount = 0;
bool g_deleteAccessTokenIdReserved = false;
// Controllable return values for error-conservation (AC-19) facade tests.
int32_t g_initHapTokenRet = 0;
int32_t g_updateHapTokenRet = 0;
int32_t g_deleteAccessTokenIdRet = 0;
// Argument capture of the last UpdateHapToken call (default branch) for AC-7 passthrough tests.
bool g_updateHapTokenDataRefresh = false;
bool g_updateHapTokenIsDebugGrant = false;
bool g_updateHapTokenNeedInit = true;

// Resets the SPM facade mock control/capture globals; call from test SetUp.
void ResetSpmFacadeMockValues()
{
    g_testVerifyPermission = 0;
    g_defaultPermissionRet = true;
    g_mockDefaultPermission = AppExecFwk::DefaultPermission();
    g_matchSignatureRet = true;
    g_deleteAccessTokenIdCount = 0;
    g_deleteAccessTokenIdReserved = false;
    g_initHapTokenRet = 0;
    g_updateHapTokenRet = 0;
    g_deleteAccessTokenIdRet = 0;
    g_updateHapTokenDataRefresh = false;
    g_updateHapTokenIsDebugGrant = false;
    g_updateHapTokenNeedInit = true;
}
namespace AppExecFwk {
using namespace Security::AccessToken;

#ifdef BUNDLE_FRAMEWORK_PERMISSION_RETURN_FALSE

bool BundlePermissionMgr::VerifyCallingUid()
{
    return false;
}

bool BundlePermissionMgr::VerifyPreload(const AAFwk::Want &want)
{
    return false;
}

bool BundlePermissionMgr::IsCallingUidValid(int32_t uid)
{
    return false;
}

bool BundlePermissionMgr::VerifyPermissionByCallingTokenId(const std::string &permissionName,
    const Security::AccessToken::AccessTokenID callerToken)
{
    return false;
}

bool BundlePermissionMgr::VerifyCallingPermissionForAll(const std::string &permissionName)
{
    return GetPermissionResultForTest(permissionName, g_verifyPermissionFalse);
}

bool BundlePermissionMgr::VerifyCallingPermissionsForAll(const std::vector<std::string> &permissionNames)
{
    return GetPermissionsResultForTest(permissionNames, g_verifyPermissionFalse);
}

bool BundlePermissionMgr::IsCliToolCalling(const uint64_t callerToken)
{
    return false;
}

bool BundlePermissionMgr::VerifyCliToolInstall()
{
    return g_verifyCliToolInstall;
}

bool BundlePermissionMgr::VerifyCliToolInstallOnly()
{
    return g_verifyCliToolInstallOnly;
}

bool BundlePermissionMgr::IsSelfCalling()
{
    return false;
}

bool BundlePermissionMgr::VerifyRecoverPermission()
{
    return false;
}

bool BundlePermissionMgr::VerifyUninstallPermission()
{
    return false;
}

bool BundlePermissionMgr::IsBundleSelfCalling(const std::string &bundleName)
{
    return g_isBundleSelfCallingFalse;
}

bool BundlePermissionMgr::IsBundleSelfCalling(const std::string &bundleName, const int32_t &appIndex)
{
    return g_isBundleSelfCallingWithIndex;
}
int32_t BundlePermissionMgr::DeleteAccessTokenId(const AccessTokenID tokenId, bool isTokenReserved)
{
    g_deleteAccessTokenIdCount++;
    g_deleteAccessTokenIdReserved = isTokenReserved;
    return -1;
}
bool BundlePermissionMgr::VerifyAcrossUserPermission(const int32_t userId)
{
    return false;
}
bool BundlePermissionMgr::VerifyExemptedCrossUserPermission(int32_t userId)
{
    if (userId == Constants::DEFAULT_USERID) {
        return true;
    }
    return BundlePermissionMgr::VerifyAcrossUserPermission(userId);
}
#else
int32_t BundlePermissionMgr::DeleteAccessTokenId(const AccessTokenID tokenId, bool isTokenReserved)
{
    g_deleteAccessTokenIdCount++;
    g_deleteAccessTokenIdReserved = isTokenReserved;
    return g_deleteAccessTokenIdRet;
}


bool BundlePermissionMgr::VerifyCallingUid()
{
    return true;
}

bool BundlePermissionMgr::VerifyPreload(const AAFwk::Want &want)
{
    return true;
}

bool BundlePermissionMgr::IsCallingUidValid(int32_t uid)
{
    return g_isCallingUidValid;
}

bool BundlePermissionMgr::VerifyPermissionByCallingTokenId(const std::string &permissionName,
    const Security::AccessToken::AccessTokenID callerToken)
{
    return g_verifyPermissionByCallingTokenId;
}

bool BundlePermissionMgr::VerifyCallingPermissionForAll(const std::string &permissionName)
{
    return GetPermissionResultForTest(permissionName, g_verifyPermission);
}

bool BundlePermissionMgr::VerifyCallingPermissionsForAll(const std::vector<std::string> &permissionNames)
{
    return GetPermissionsResultForTest(permissionNames, g_verifyPermission);
}

bool BundlePermissionMgr::IsCliToolCalling(const uint64_t callerToken)
{
    if (g_enableGetDistributedBundleInfoPermissionTest) {
        return g_isCliToolCallingForDistributedTest;
    }
    return g_isCliToolCalling;
}

bool BundlePermissionMgr::VerifyCliToolInstall()
{
    return g_verifyCliToolInstall;
}

bool BundlePermissionMgr::VerifyCliToolInstallOnly()
{
    return g_verifyCliToolInstallOnly;
}

bool BundlePermissionMgr::IsSelfCalling()
{
    return g_isSelfCalling;
}

bool BundlePermissionMgr::VerifyRecoverPermission()
{
    return true;
}

bool BundlePermissionMgr::VerifyUninstallPermission()
{
    return g_verifyUninstallPermission;
}

bool BundlePermissionMgr::IsBundleSelfCalling(const std::string &bundleName)
{
    if (g_enableGetDistributedBundleInfoPermissionTest) {
        ++g_isBundleSelfCallingForDistributedCount;
        return g_isBundleSelfCallingForDistributedTest;
    }
    return g_isBundleSelfCalling;
}

bool BundlePermissionMgr::IsBundleSelfCalling(const std::string &bundleName, const int32_t &appIndex)
{
    return g_isBundleSelfCallingWithIndex;
}
bool BundlePermissionMgr::VerifyAcrossUserPermission(const int32_t userId)
{
    return g_verifyPermission && g_verifyAcrossUserPermission;
}
bool BundlePermissionMgr::VerifyExemptedCrossUserPermission(int32_t userId)
{
    if (userId == Constants::DEFAULT_USERID) {
        return true;
    }
    if (BundlePermissionMgr::IsNativeTokenType()) {
        return true;
    }
    return BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS);
}
#endif

#ifdef BUNDLE_NOT_IS_NAYIVE_TOKEN_TYPE
bool BundlePermissionMgr::IsNativeTokenType()
{
    return false;
}
#else
bool BundlePermissionMgr::IsNativeTokenType()
{
    return g_isNativeTokenType;
}
#endif

bool BundlePermissionMgr::IsShellTokenType()
{
    return g_isShellTokenType;
}

bool BundlePermissionMgr::IsNativeTokenTypeOnly()
{
    return g_isNativeTokenTypeOnly;
}

bool BundlePermissionMgr::Init()
{
    return true;
}

void BundlePermissionMgr::UnInit()
{
}

int32_t BundlePermissionMgr::VerifyPermission(const std::string &bundleName, const std::string &permissionName,
    const int32_t userId)
{
    return g_testVerifyPermission;
}

ErrCode BundlePermissionMgr::GetPermissionDef(const std::string &permissionName, PermissionDef &permissionDef)
{
    return ERR_OK;
}

bool BundlePermissionMgr::RequestPermissionFromUser(
    const std::string &bundleName, const std::string &permissionName, const int32_t userId)
{
    return true;
}

bool BundlePermissionMgr::GetRequestPermissionStates(BundleInfo &bundleInfo, uint32_t tokenId,
    const std::string deviceId)
{
    return true;
}

int32_t BundlePermissionMgr::ClearUserGrantedPermissionState(const AccessTokenID tokenId)
{
    return 0;
}

bool BundlePermissionMgr::GetAllReqPermissionStateFull(AccessTokenID tokenId,
    std::vector<PermissionStateFull> &newPermissionState)
{
    return true;
}

#ifdef BUNDLE_FRAMEWORK_SYSTEM_APP_FALSE
bool BundlePermissionMgr::VerifySystemApp(int32_t beginApiVersion)
{
    return false;
}

bool BundlePermissionMgr::IsSystemApp()
{
    return g_isSystemAppFalse;
}

// for old api
bool BundlePermissionMgr::VerifyCallingBundleSdkVersion(int32_t beginApiVersion)
{
    return g_verifyCallingBundleSdkVersionFalse;
}

bool BundlePermissionMgr::CheckUserFromShell(int32_t userId)
{
    return g_userFromShell;
}
#else
bool BundlePermissionMgr::VerifySystemApp(int32_t beginApiVersion)
{
    return true;
}

bool BundlePermissionMgr::IsSystemApp()
{
    return g_isSystemApp;
}

bool BundlePermissionMgr::CheckUserFromShell(int32_t userId)
{
    return g_checkUserFromShell;
}

// for old api
bool BundlePermissionMgr::VerifyCallingBundleSdkVersion(int32_t beginApiVersion)
{
    return g_verifyCallingBundleSdkVersion;
}
#endif

bool BundlePermissionMgr::CheckUserForeground(int32_t userId)
{
    return g_checkUserForeground;
}

int32_t BundlePermissionMgr::GetHapApiVersion()
{
    return g_hapApiVersion;
}

std::vector<Security::AccessToken::PermissionDef> BundlePermissionMgr::GetPermissionDefList(
    const InnerBundleInfo &innerBundleInfo)
{
    std::vector<Security::AccessToken::PermissionDef> vec;
    return vec;
}

std::vector<PermissionStateFull> BundlePermissionMgr::GetPermissionStateFullList(
    const InnerBundleInfo &innerBundleInfo)
{
    std::vector<PermissionStateFull> vec;
    return vec;
}

Security::AccessToken::ATokenAplEnum BundlePermissionMgr::GetTokenApl(const std::string &apl)
{
    return Security::AccessToken::ATokenAplEnum::APL_NORMAL;
}

Security::AccessToken::HapPolicyParams BundlePermissionMgr::CreateHapPolicyParam(
    const InnerBundleInfo &innerBundleInfo, const std::string &appServiceCapabilities,
    const bool isDebugGrant)
{
    Security::AccessToken::HapPolicyParams policy;
    return policy;
}

void BundlePermissionMgr::ConvertPermissionDef(const Security::AccessToken::PermissionDef &permDef,
    PermissionDef &permissionDef)
{
}

void BundlePermissionMgr::ConvertPermissionDef(
    Security::AccessToken::PermissionDef &permDef, const DefinePermission &defPermission,
    const std::string &bundleName)
{
}

bool BundlePermissionMgr::GetDefaultPermission(const std::string &bundleName, DefaultPermission &permission)
{
    // Test knob: drive the "no default permission configured" branch of
    // BundleSpmManager::CreateBundlePolicy; when enabled the injectable mock
    // permission is handed out so the pre-authorization branch is covered too.
    if (!g_defaultPermissionRet) {
        return false;
    }
    permission = g_mockDefaultPermission;
    return true;
}

bool BundlePermissionMgr::MatchSignature(const DefaultPermission &permission,
    const std::string &signature)
{
    return g_matchSignatureRet;
}

bool BundlePermissionMgr::MatchSignature(const DefaultPermission &permission,
    const std::vector<std::string> &signatures)
{
    return g_matchSignatureRet;
}

bool BundlePermissionMgr::CheckPermissionInDefaultPermissions(const DefaultPermission &defaultPermission,
    const std::string &permissionName, bool &userCancellable)
{
    return true;
}

bool BundlePermissionMgr::RefreshPreAuthorizationForOTA()
{
    return true;
}

void BundlePermissionMgr::AddPermissionUsedRecord(
    const std::string &permission, int32_t successCount, int32_t failCount)
{
    g_permissionSuccessCounts[permission] += successCount;
    g_permissionFailCounts[permission] += failCount;
}


Security::AccessToken::HapInfoParams CreateHapInfoParams(const InnerBundleInfo &innerBundleInfo,
    const int32_t userId, const int32_t dlpType)
{
    Security::AccessToken::HapInfoParams params;
    return params;
}

#ifdef BUNDLE_FRAMEWORK_PERMISSION_RETURN_FALSE
int32_t BundlePermissionMgr::InitHapToken(const InnerBundleInfo &innerBundleInfo, const int32_t userId,
    const int32_t dlpType, Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    Security::AccessToken::HapInfoCheckResult &checkResult, const std::string &appServiceCapabilities,
    const bool isDebugGrant)
{
    return -1;
}

int32_t BundlePermissionMgr::UpdateHapToken(Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    const InnerBundleInfo &innerBundleInfo, int32_t userId, Security::AccessToken::HapInfoCheckResult &checkResult,
    const std::string &appServiceCapabilities, bool dataRefresh,
    const bool isDebugGrant, const bool needInit)
{
    return -1;
}

int32_t BundlePermissionMgr::RestoreHapToken(const InnerBundleInfo &innerBundleInfo,
    const int32_t userId, Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    Security::AccessToken::HapInfoCheckResult &checkResult,
    const std::string &appServiceCapabilities)
{
    return -1;
}
#else
int32_t BundlePermissionMgr::InitHapToken(const InnerBundleInfo &innerBundleInfo, const int32_t userId,
    const int32_t dlpType, Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    Security::AccessToken::HapInfoCheckResult &checkResult, const std::string &appServiceCapabilities,
    const bool isDebugGrant)
{
    return g_initHapTokenRet;
}

int32_t BundlePermissionMgr::UpdateHapToken(Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    const InnerBundleInfo &innerBundleInfo, int32_t userId, Security::AccessToken::HapInfoCheckResult &checkResult,
    const std::string &appServiceCapabilities, bool dataRefresh,
    const bool isDebugGrant, const bool needInit)
{
    g_updateHapTokenDataRefresh = dataRefresh;
    g_updateHapTokenIsDebugGrant = isDebugGrant;
    g_updateHapTokenNeedInit = needInit;
    return g_updateHapTokenRet;
}

int32_t BundlePermissionMgr::RestoreHapToken(const InnerBundleInfo &innerBundleInfo,
    const int32_t userId, Security::AccessToken::AccessTokenIDEx &tokenIdeEx,
    Security::AccessToken::HapInfoCheckResult &checkResult,
    const std::string &appServiceCapabilities)
{
    return 0;
}
#endif
std::string BundlePermissionMgr::GetCheckResultMsg(const Security::AccessToken::HapInfoCheckResult &checkResult)
{
    return "";
}
} // AppExecFwk
} // OHOS