/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include "accesstoken_kit.h"
#include "access_token_error.h"

#include <map>
#include <set>
#include <unordered_map>

#include "interfaces/hap_verify.h"
#include "parameters.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
#ifdef BUNDLE_PERMISSION_DEF_LIST
#ifdef BUNDLE_PERMISSION_DEF_TRUE
static constexpr int GRANT_STATUS = 100;
#endif
#endif
// Mirrors ACCESS_TOKEN_DB_ERROR_PARAM in bundle_service_constants.h; duplicated to keep the
// test mock free of service headers.
constexpr const char* MOCK_DB_ERROR_PARAM = "persist.accesstoken.permission.dberror";
// controllable per-permission results for VerifyAccessToken, empty by default (keeps original behavior)
std::unordered_map<std::string, int> g_verifyAccessTokenResults;
// registered permission -> opcode mappings for the TransferPermissionToOpcode
// stub; permissions absent here are answered as unknown (transfer fails)
std::unordered_map<std::string, uint32_t> g_permissionOpcodes;
// runtime-controllable token type for GetTokenTypeFlag, defaults keep the
// original compile-time behavior of each section
#ifdef BUNDLE_PERMISSION_DEF_LIST
ATokenTypeEnum g_tokenTypeFlag = TOKEN_SHELL;
#else
#ifdef BUNDLE_FRAMEWORK_SYSTEM_APP_FALSE
ATokenTypeEnum g_tokenTypeFlag = TOKEN_INVALID;
#else
ATokenTypeEnum g_tokenTypeFlag = TOKEN_NATIVE;
#endif
#endif
unsigned int g_accessTokenID = 0;
int32_t g_errCode = 0;
std::vector<int32_t> g_initHapTokenRetSeq;
std::vector<HapInfoParams> g_initHapTokenCalls;
std::vector<HapPolicyParams> g_initHapPolicyCalls;
int32_t g_resetRecoveryStatusRet = 0;
int32_t g_resetRecoveryStatusCallCount = 0;
int32_t g_updateHapTokenCallCount = 0;
int32_t g_updateHapTokenRet = 0;
// Recording knobs for UpdatePreAuthorizationList (the SPM ON OTA pre-auth
// batch refresh): the last call's list snapshot and the call count let tests
// pin the batch content and the 2048-bundle chunking contract.
int32_t g_spmUpdatePreAuthorizationListRet = 0;
int32_t g_spmUpdatePreAuthorizationListCallCount = 0;
std::vector<BundlePreAuthorization> g_spmUpdatePreAuthorizationListLastList;
// ---- SPM ON-mode control variables: default values keep the symbol-only stub
// behavior for the OFF-mode targets; the ON-mode target
// (unittest/bms_spm_manager_on_test) drives the SPM branches through them. ----
int32_t g_spmCheckHapSignInfoRet = 0;
// Recording knob for the mode-aware GetHapSignInfo overload: the MultipleMode
// value of the last call (tests pin the dual-mode dispatch contract).
int32_t g_spmLastGetHapSignInfoMode = -100;
int32_t g_spmCheckHapSignInfoSessionId = 0;
// Records the userIdForEnterpriseSign of the last BundleHapList handed to
// CheckHapSignInfo so tests can pin the cross-process skip-resign contract
// (userId == -1).
int32_t g_spmCheckHapSignInfoLastUserId = 0;
std::vector<TrustedBundleInfo> g_spmTrustedBundleInfos;
// Per-hap-file provision registry (SetSpmTrustedProvisionForHapFileForTest):
// file name -> provision raw. When the fixed vector above is empty but this
// registry is not, CheckHapSignInfo builds one trusted entry per hap path of
// the current install from it, so multi-bundle and directory installs (whose
// hap enumeration order is not deterministic) always get a count- and
// order-matching answer.
std::map<std::string, std::string> g_spmTrustedProvisionsByHapFile;
// Optional per-hap-file app-id overrides (the third parameter of
// SetSpmTrustedProvisionForHapFileForTest): the app id the real AT side
// would derive from the hap's SIGNATURE BLOCK (which a provision-raw-only
// mock cannot reproduce — two haps can share the same profile JSON but
// carry different signing certificates). Mirrors the AT-side value handed
// over through TrustedBundleInfo::profileData.appId, which
// ParseTrustedBundleInfo copies over the JSON-derived one.
std::map<std::string, std::string> g_spmTrustedAppIdsByHapFile;
// Session-cache mirror: the entries the last CheckHapSignInfo answered with,
// standing in for what the real AT side caches under the session id it
// allocated. GetCacheSignInfoBySessionId serves them for a matching session.
std::vector<TrustedBundleInfo> g_spmLastCheckHapSignInfoEntries;
int32_t g_spmCheckHapPermissionInfoRet = 0;
int32_t g_spmCheckHapPermissionInfoCallCount = 0;
InstallTypeEnum g_bootInstallType = InstallTypeEnum::TYPE_REPLACE;
// Records the MultipleMode of the last CheckHapPermissionInfo call (sentinel
// -100 = no call yet): the AT side moved the install mode from
// CheckHapSignInfo's BundleHapList to CheckHapPermissionInfo (AT PR #5133), so
// tests pin the dual-mode install contract here — a different-package install
// verifies its permissions against the SUB-mode identity.
int32_t g_spmCheckHapPermissionInfoLastMode = -100;
// Session-policy knob for GetCachePolicyBySessionId (InstallSession::
// VerifyPermission): the granted-request permission list the session policy
// serves; default empty = the session grants nothing.
std::vector<std::string> g_spmCachePolicyReqPermissions;
// Result knob for GetCachePolicyBySessionId: non-zero simulates the failed
// session-policy query (session gone / AT error) VerifyPermission must deny
// with the registered code and never cache — the next gate still retries the
// raw query.
int32_t g_spmGetCachePolicyRet = 0;
// Call counter: pins the session-scope query deduplication of VerifyPermission
// (first query per bundleName caches, later gates reuse the cached answer).
int32_t g_spmGetCachePolicyCallCount = 0;
// Session-liveness modeling for GetCachePolicyBySessionId: when >= 0 the mock
// answers only for this session id — any other id (including the deferred/
// moved-from sentinel 0) fails like the real AT's ERR_SESSION_NOT_EXIST.
// -1 keeps the legacy lenient mode (answer for any session id) so targets
// that never populate the knob keep their existing expectations.
int32_t g_spmGetCachePolicySessionId = -1;
// Session-name modeling for GetCachePolicyBySessionId: when non-empty the
// mock answers only for this bundleName — a mismatching name fails like the
// real AT's ERR_PARAM_INVALID (a session matches exactly one bundle name, so
// the dual-mode "other" name of a call site is denied and never cached).
// Empty keeps the legacy any-name mode.
std::string g_spmGetCachePolicyBundleName;
int32_t g_spmPrepareHapIdentityRet = 0;
// Call counter: tests assert the S2 reuse path never reaches PrepareHapIdentity.
int32_t g_spmPrepareHapIdentityCallCount = 0;
uint64_t g_spmPrepareIdentityTokenId = 0;
int32_t g_spmPrepareIdentityUid = 0;
// Follow-user identity mode (see SetSpmPrepareIdentityUidFollowUserForTest):
// a fresh uid is allocated inside the requesting user's uid segment instead
// of the single staged uid.
bool g_spmPrepareIdentityUidFollowUser = false;
// Session-id write-back knob for PrepareHapIdentity: mirrors the real AT
// contract where a deferred caller (session id 0) makes the AT side allocate
// the session and write the id back. CheckSignAndInitSession rejects an empty
// hap list (aligned with the OFF checker), so the unit tests engage an active
// session through the deferred InitToken path with this knob.
int32_t g_spmPrepareIdentitySessionId = 0;
// Forces PrepareHapIdentity to ignore the desired uid and return the knob uid,
// so tests can construct the "AT did not adopt the desired uid and reallocated
// a new one" (mismatch) path that the default adopt-or-reallocate mock cannot.
bool g_spmPrepareIdentityForceReallocate = false;
int32_t g_spmUpdateHapPolicyRet = 0;
// Call counter: tests assert whether the drift repair inside InstallSession::
// UpdateToken re-issued the policy update (first call on the recorded id,
// retry on the identity's live token).
int32_t g_spmUpdateHapPolicyCallCount = 0;
// Optional result sequence for UpdateHapPolicy: when non-empty each call pops
// the next entry (drives the drift-repair branch — first call 12100004, retry
// succeeds via the scalar knob); when exhausted or empty the scalar
// g_spmUpdateHapPolicyRet applies.
std::vector<int32_t> g_spmUpdateHapPolicyRetSeq;
// Out-param knob for GetHapBaseInfoByUid (the SPM ON reverse-lookup fallback):
// default -1 = not found, 0 + filled g_spmGetHapBaseInfo = resolved.
int32_t g_spmGetHapBaseInfoByUidRet = -1;
Security::AccessToken::HapBaseInfo g_spmGetHapBaseInfo;
// Out-param knob for UpdateHapPolicy's uidOut: drives the uid-change branch of
// InstallSession::UpdateToken (0 = no/unchanged uid reported).
int32_t g_spmUpdateHapPolicyUidOut = 0;
int32_t g_spmFinishInstallRet = 0;
// Optional result sequence: when non-empty each FinishInstall call pops the
// next entry (drives the transient-failure-then-retry-succeeds branch); when
// exhausted or empty the scalar g_spmFinishInstallRet applies.
std::vector<int32_t> g_spmFinishInstallRetSeq;
int32_t g_spmFinishInstallCallCount = 0;
bool g_spmFinishInstallLastPersistent = false;
// Records the entry count of the last FinishInstall module-path map (drives
// the InstallSession::Commit engaged-path-map fallback assertions).
int32_t g_spmFinishInstallLastModulePathCount = 0;
// Return-value knobs for the recovery paths (TryRecoverUidError /
// TryRecoverAlreadyExistError) and the module-uninstall re-sign flow.
int32_t g_spmMigrateInstalledBundlesRet = 0;
bool g_spmMigratePopulateResults = false;
// Injectable handshake gap for CheckMigratedUidSet: when non-empty the mock
// reports exactly these uids as unreceived (drives the partial-failure
// fallback marking tests where only the uninstall-retained identity is
// missing).
std::set<int32_t> g_spmCheckMigratedUidSetUnreceived;
// Optional per-call errcode sequence for MigrateInstalledBundles: when
// non-empty each call pops the front entry as the errcode populated into
// every per-bundle result (still gated by g_spmMigratePopulateResults); when
// exhausted or empty the scalar g_spmMigrateInstalledBundlesRet applies.
// Lets a suite play "first migration succeeds, retry fails" through one knob.
std::vector<int32_t> g_spmMigrateErrcodeSeq;
int32_t g_spmFinishMigrationRet = 0;
int32_t g_spmIsMigrationDoneRet = 0;
bool g_spmIsMigrationDoneValue = false;
int32_t g_spmDeleteIdentityRet = 0;
// Controllable GetHapTokenID result: 0 (default) means "no token on the AT
// side" (clean state / S3 split state); a non-zero value drives the
// fresh-install reconciliation (S2 leftover) and the update-branch identity
// pre-check.
unsigned int g_spmGetHapTokenIDRet = 0;
// Recording knobs for MigrateInstalledBundles: the parallel lists must carry
// the same entry count (alignment contract consumed by the AT side).
int32_t g_spmLastMigratedBaseInfoCount = 0;
int32_t g_spmLastMigratedUidCount = 0;
// Recording knobs for DeleteIdentity: the recovery path currently deletes by
// bundle name with tokenId == 0 (which the AT side interprets as "every token
// of the bundle"); tests can assert the call shape and make that blast radius
// visible instead of silently succeeding.
uint64_t g_lastDeleteIdentityTokenId = 0;
std::string g_lastDeleteIdentityBundleName;
int32_t g_lastDeleteIdentityType = 0;

void ResetSpmKitMockValuesForTest()
{
    g_spmCheckHapSignInfoRet = 0;
    g_spmCheckHapSignInfoSessionId = 0;
    g_spmCheckHapSignInfoLastUserId = 0;
    g_spmTrustedBundleInfos.clear();
    g_spmTrustedProvisionsByHapFile.clear();
    g_spmTrustedAppIdsByHapFile.clear();
    g_spmLastCheckHapSignInfoEntries.clear();
    g_spmCheckHapPermissionInfoRet = 0;
    g_spmCheckHapPermissionInfoCallCount = 0;
    g_bootInstallType = InstallTypeEnum::TYPE_REPLACE;
    g_spmCheckHapPermissionInfoLastMode = -100;
    g_spmCachePolicyReqPermissions.clear();
    g_spmGetCachePolicyRet = 0;
    g_spmGetCachePolicyCallCount = 0;
    g_spmGetCachePolicySessionId = -1;
    g_spmGetCachePolicyBundleName.clear();
    g_spmPrepareHapIdentityRet = 0;
    g_spmPrepareHapIdentityCallCount = 0;
    g_spmPrepareIdentityTokenId = 0;
    g_spmPrepareIdentityUid = 0;
    g_spmPrepareIdentityUidFollowUser = false;
    g_spmPrepareIdentitySessionId = 0;
    g_spmPrepareIdentityForceReallocate = false;
    g_spmUpdateHapPolicyRet = 0;
    g_spmUpdateHapPolicyCallCount = 0;
    g_spmUpdateHapPolicyRetSeq.clear();
    g_spmUpdateHapPolicyUidOut = 0;
    g_spmGetHapBaseInfoByUidRet = -1;
    g_spmGetHapBaseInfo = Security::AccessToken::HapBaseInfo();
    g_spmFinishInstallRet = 0;
    g_spmFinishInstallRetSeq.clear();
    g_spmFinishInstallCallCount = 0;
    g_spmFinishInstallLastPersistent = false;
    g_spmFinishInstallLastModulePathCount = 0;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = false;
    g_spmCheckMigratedUidSetUnreceived.clear();
    g_spmMigrateErrcodeSeq.clear();
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmLastMigratedBaseInfoCount = 0;
    g_spmLastMigratedUidCount = 0;
    g_spmDeleteIdentityRet = 0;
    g_lastDeleteIdentityTokenId = 0;
    g_lastDeleteIdentityBundleName.clear();
    g_lastDeleteIdentityType = 0;
    g_spmGetHapTokenIDRet = 0;
    g_spmUpdatePreAuthorizationListRet = 0;
    g_spmUpdatePreAuthorizationListCallCount = 0;
    g_spmUpdatePreAuthorizationListLastList.clear();
}

void SetAccessTokenIDForTest(unsigned int value)
{
    g_accessTokenID = value;
}

void SetErrCodeForTest(int32_t value)
{
    g_errCode = value;
}

void SetPermissionDeniedForTest(const std::string& permissionName, bool denied)
{
    if (denied) {
        g_verifyAccessTokenResults[permissionName] = -1;
    } else {
        g_verifyAccessTokenResults.erase(permissionName);
    }
}

void PushInitHapTokenResultForTest(int32_t ret)
{
    g_initHapTokenRetSeq.push_back(ret);
}

void ClearInitHapTokenMockStateForTest()
{
    g_initHapTokenRetSeq.clear();
    g_initHapTokenCalls.clear();
    g_initHapPolicyCalls.clear();
    g_resetRecoveryStatusRet = 0;
    g_resetRecoveryStatusCallCount = 0;
    g_updateHapTokenCallCount = 0;
    g_updateHapTokenRet = 0;
}

size_t GetInitHapTokenCallCountForTest()
{
    return g_initHapTokenCalls.size();
}

HapInfoParams GetInitHapInfoParamsForTest(size_t index)
{
    if (index >= g_initHapTokenCalls.size()) {
        return HapInfoParams();
    }
    return g_initHapTokenCalls[index];
}

HapPolicyParams GetInitHapPolicyParamsForTest(size_t index)
{
    if (index >= g_initHapPolicyCalls.size()) {
        return HapPolicyParams();
    }
    return g_initHapPolicyCalls[index];
}

int32_t GetResetDatabaseRecoveryStatusCallCountForTest()
{
    return g_resetRecoveryStatusCallCount;
}

void SetResetDatabaseRecoveryStatusResultForTest(int32_t ret)
{
    g_resetRecoveryStatusRet = ret;
}

int32_t GetUpdateHapTokenCallCountForTest()
{
    return g_updateHapTokenCallCount;
}

void SetUpdateHapTokenResultForTest(int32_t ret)
{
    g_updateHapTokenRet = ret;
}

void SetSpmTrustedBundleInfosForTest(const std::vector<TrustedBundleInfo>& bundleInfos)
{
    g_spmTrustedBundleInfos = bundleInfos;
}

void SetSpmCheckHapSignInfoSessionIdForTest(int32_t sessionId)
{
    g_spmCheckHapSignInfoSessionId = sessionId;
}

void SetSpmPrepareIdentityForTest(uint64_t tokenId, int32_t uid)
{
    g_spmPrepareIdentityTokenId = tokenId;
    g_spmPrepareIdentityUid = uid;
}

void SetSpmPrepareIdentityResultForTest(int32_t ret)
{
    g_spmPrepareHapIdentityRet = ret;
}

void SetSpmPrepareIdentityUidFollowUserForTest(bool followUser)
{
    g_spmPrepareIdentityUidFollowUser = followUser;
}

void SetSpmTrustedProvisionForHapFileForTest(const std::string& hapFileName,
    const std::string& provisionRaw, const std::string& appId)
{
    g_spmTrustedProvisionsByHapFile[hapFileName] = provisionRaw;
    if (!appId.empty()) {
        g_spmTrustedAppIdsByHapFile[hapFileName] = appId;
    }
}

namespace {
// Top-level provision field parsed by appverify into ProvisionInfo::
// appPrivilegeCapabilities; "AllowAppShareLibrary" is the privilege
// BundleInstallChecker requires for installing SHARED-type bundles.
const char* const SPM_APP_PRIVILEGE_CAPABILITIES_FIELD =
    R"(, "app-privilege-capabilities": ["AllowAppShareLibrary"])";
}

std::string MakeSpmDebugProvisionRawForTest(const std::string& bundleName,
    bool allowAppShareLibrary)
{
    // Build the optional field BEFORE the literal concatenation: splicing a
    // conditional expression into the raw-string chain would swallow the code
    // text into the literal (the closing delimiter )" is only found at the
    // very end), corrupting the JSON.
    std::string privileges;
    if (allowAppShareLibrary) {
        privileges = SPM_APP_PRIVILEGE_CAPABILITIES_FIELD;
    }
    return R"({
        "version-code": 1,
        "version-name": "1.0.0",
        "uuid": "bms-spm-test",
        "type": "debug",
        "bundle-info": {
            "developer-id": "bms-spm-test",
            "development-certificate": "bms-spm-test-cert",
            "bundle-name": ")" + bundleName + R"(",
            "apl": "normal",
            "app-feature": "hos_normal_app"
        })" + privileges + R"(
    })";
}

std::string MakeSpmReleaseProvisionRawForTest(const std::string& bundleName,
    const std::string& appDistributionType, bool allowAppShareLibrary, const std::string& appFeature,
    const std::string& apl, const std::string& appIdentifier)
{
    std::string privileges;
    if (allowAppShareLibrary) {
        privileges = SPM_APP_PRIVILEGE_CAPABILITIES_FIELD;
    }
    // The legacy OpenHarmony profiles predate app-identifiers: an empty
    // appIdentifier omits the field so the parsed ProvisionInfo matches the
    // real profile (a fabricated value would surface in CheckAppIdentifier's
    // keep-data/appIdentifier comparisons).
    std::string identifierField;
    if (!appIdentifier.empty()) {
        identifierField = "\n            \"app-identifier\": \"" + appIdentifier + "\",";
    }
    return R"({
        "version-code": 1,
        "version-name": "1.0.0",
        "uuid": "bms-spm-test",
        "type": "release",
        "app-distribution-type": ")" + appDistributionType + R"(",
        "bundle-info": {
            "developer-id": "bms-spm-test",
            "distribution-certificate": "bms-spm-test-cert",
            "bundle-name": ")" + bundleName + R"(",
            "apl": ")" + apl + R"(",)" + identifierField + R"(
            "app-feature": ")" + appFeature + R"("
        })" + privileges + R"(
    })";
}

AccessTokenIDEx AccessTokenKit::AllocHapToken(const HapInfoParams& info, const HapPolicyParams& policy)
{
    AccessTokenIDEx token;
    token.tokenIDEx = 1;
    token.tokenIdExStruct.tokenID = 1;
    token.tokenIdExStruct.tokenAttr = 1;
    return token;
}

#ifdef BUNDLE_PERMISSION_START_FULL_FALSE
int AccessTokenKit::GetDefPermissions(AccessTokenID tokenID, std::vector<PermissionDef>& permList)
{
#ifdef BUNDLE_PERMISSION_DEF_TRUE
    PermissionDef PermissionDef;
    PermissionDef.permissionName = "testName";
    permList.push_back(PermissionDef);
    return 0;
#else
    return -1;
#endif
}
#else
int AccessTokenKit::GetDefPermissions(AccessTokenID tokenID, std::vector<PermissionDef>& permList)
{
    return 0;
}
#endif


#ifdef BUNDLE_PERMISSION_DEF_LIST
int AccessTokenKit::GetReqPermissions(
    AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList, PermissionGrantType filter)
{
    #ifdef BUNDLE_PERMISSION_DEF_TRUE
    PermissionStateFull permissionStateFull;
    permissionStateFull.permissionName = "testName";
    permissionStateFull.resDeviceID.push_back("100");
    permissionStateFull.grantStatus.push_back(GRANT_STATUS);
    reqPermList.push_back(permissionStateFull);
    return 0;
    #else
    return -1;
    #endif
}

int AccessTokenKit::GetReqPermissions(AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList,
    bool isSystemGrant)
{
    #ifdef BUNDLE_PERMISSION_DEF_TRUE
    PermissionStateFull permissionStateFull;
    permissionStateFull.permissionName = "testName";
    permissionStateFull.resDeviceID.push_back("100");
    permissionStateFull.grantStatus.push_back(GRANT_STATUS);
    reqPermList.push_back(permissionStateFull);
    return 0;
    #else
    return -1;
    #endif
}

int AccessTokenKit::GrantPermission(AccessTokenID tokenID, const std::string& permissionName, uint32_t flag)
{
    return 1;
}

int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    auto verifyIter = g_verifyAccessTokenResults.find(permissionName);
    if (verifyIter != g_verifyAccessTokenResults.end()) {
        return verifyIter->second;
    }
#ifdef BUNDLE_PERMISSION_DEF_TRUE
    if (permissionName == "testName") {
        return 0;
    } else {
        return -1;
    }
#else
    return -1;
#endif
}

int AccessTokenKit::GetDefPermission(
    const std::string& permissionName, PermissionDef& permissionDefResult, bool needResource)
{
    return 0;
}

ATokenTypeEnum AccessTokenKit::GetTokenTypeFlag(AccessTokenID tokenID)
{
    return g_tokenTypeFlag;
}
#else
int AccessTokenKit::GetReqPermissions(
    AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList, PermissionGrantType filter)
{
    return 0;
}

int AccessTokenKit::GetReqPermissions(AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList,
    bool isSystemGrant)
{
    return 0;
}

int AccessTokenKit::GrantPermission(AccessTokenID tokenID, const std::string& permissionName, uint32_t flag)
{
    return 0;
}

int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    auto verifyIter = g_verifyAccessTokenResults.find(permissionName);
    if (verifyIter != g_verifyAccessTokenResults.end()) {
        return verifyIter->second;
    }
    return 0;
}

int AccessTokenKit::GetDefPermission(
    const std::string& permissionName, PermissionDef& permissionDefResult, bool needResource)
{
    return -1;
}

ATokenTypeEnum AccessTokenKit::GetTokenTypeFlag(AccessTokenID tokenID)
{
    return g_tokenTypeFlag;
}
#endif

int AccessTokenKit::VerifyAccessToken(
    AccessTokenID callerTokenID, AccessTokenID firstTokenID, const std::string& permissionName)
{
    return 0;
}

int AccessTokenKit::DeleteToken(AccessTokenID tokenID, bool isTokenReserved)
{
    return 0;
}

int AccessTokenKit::ClearUserGrantedPermissionState(AccessTokenID tokenID)
{
    return 0;
}

AccessTokenID AccessTokenKit::GetHapTokenID(int userID, const std::string& bundleName, int instIndex)
{
    return g_spmGetHapTokenIDRet;
}

AccessTokenIDEx AccessTokenKit::GetHapTokenIDEx(int userID, const std::string& bundleName, int instIndex)
{
    AccessTokenIDEx tokenIdEx;
    tokenIdEx.tokenIdExStruct.tokenID = g_accessTokenID;
    return tokenIdEx;
}

int AccessTokenKit::GetNativeTokenInfo(AccessTokenID tokenID, NativeTokenInfo &nativeTokenInfo)
{
    nativeTokenInfo.processName = "foundation";
    return 0;
}

int32_t AccessTokenKit::InitHapToken(const HapInfoParams& info, HapPolicyParams& policy,
    AccessTokenIDEx& fullTokenId, HapInfoCheckResult& checkResult)
{
#ifdef X86_EMULATOR_MODE
    if (policy.checkIgnore != HapPolicyCheckIgnore::ACL_IGNORE_CHECK) {
        return -1;
    }
#endif
    g_initHapTokenCalls.push_back(info);
    g_initHapPolicyCalls.push_back(policy);
    int32_t ret = 0;
    if (!g_initHapTokenRetSeq.empty()) {
        ret = g_initHapTokenRetSeq.front();
        g_initHapTokenRetSeq.erase(g_initHapTokenRetSeq.begin());
    }
    if (ret == 0) {
        fullTokenId.tokenIDEx = 1;
        checkResult.permCheckResult.permissionName = "test"; // invalid Name
    }
    return ret;
}

int32_t AccessTokenKit::ResetDatabaseRecoveryStatus()
{
    ++g_resetRecoveryStatusCallCount;
    if (g_resetRecoveryStatusRet != 0) {
        // Faithful to the access_token service contract (4883.diff): on failure the
        // dberror parameter is left untouched, so the next mount point re-enters recovery.
        return g_resetRecoveryStatusRet;
    }
    // Success clears the marker, mirroring SetParameter("persist.accesstoken.permission.dberror",
    // "0") on the service side; this is the latch that makes the second mount point idempotent.
    OHOS::system::SetParameter(MOCK_DB_ERROR_PARAM, "0");
    return g_resetRecoveryStatusRet;
}

int32_t AccessTokenKit::UpdateHapToken(AccessTokenIDEx& tokenIdEx, const UpdateHapInfoParams& info,
    const HapPolicyParams& policy, HapInfoCheckResult& checkResult)
{
    ++g_updateHapTokenCallCount;
    if (g_updateHapTokenRet != 0) {
        return g_updateHapTokenRet;
    }
#ifdef X86_EMULATOR_MODE
    if (policy.checkIgnore != HapPolicyCheckIgnore::ACL_IGNORE_CHECK) {
        return -1;
    }
#endif
    if (info.isSystemApp) {
        tokenIdEx.tokenIdExStruct.tokenAttr = 1;
    } else {
        tokenIdEx.tokenIdExStruct.tokenAttr = 0;
    }
    checkResult.permCheckResult.permissionName = "test"; // invalid Name
    return 0;
}

int32_t AccessTokenKit::UpdatePreAuthorizationList(
    const std::vector<BundlePreAuthorization>& preAuthorizationList)
{
    ++g_spmUpdatePreAuthorizationListCallCount;
    g_spmUpdatePreAuthorizationListLastList = preAuthorizationList;
    return g_spmUpdatePreAuthorizationListRet;
}

int AccessTokenKit::GetHapTokenInfo(AccessTokenID tokenID, HapTokenInfo& hapTokenInfoRes)
{
    hapTokenInfoRes.bundleName = "tokenBundle";
    return g_errCode;
}

bool AccessTokenKit::IsCliToolToken(uint64_t tokenId)
{
    return true;
}

void SetVerifyAccessTokenResultForTest(const std::string& permissionName, int result)
{
    g_verifyAccessTokenResults[permissionName] = result;
}

void SetTokenTypeFlagForTest(ATokenTypeEnum tokenType)
{
    g_tokenTypeFlag = tokenType;
}

void ResetVerifyAccessTokenResultsForTest()
{
    g_verifyAccessTokenResults.clear();
}

bool AccessTokenKit::TransferPermissionToOpcode(const std::string& permissionName, uint32_t& permCode)
{
    auto opcodeIter = g_permissionOpcodes.find(permissionName);
    if (opcodeIter == g_permissionOpcodes.end()) {
        return false;
    }
    permCode = opcodeIter->second;
    return true;
}

// TransferOpcodeToPermission has no production caller in this component; the
// stub is kept so the mock stays a faithful mirror of the real
// accesstoken_kit.h API surface (test code may exercise either direction).
bool AccessTokenKit::TransferOpcodeToPermission(uint32_t permCode, std::string& permissionName)
{
    for (const auto &item : g_permissionOpcodes) {
        if (item.second == permCode) {
            permissionName = item.first;
            return true;
        }
    }
    return false;
}

void SetPermissionOpcodeForTest(const std::string& permissionName, uint32_t permCode)
{
    g_permissionOpcodes[permissionName] = permCode;
}

void ResetPermissionOpcodesForTest()
{
    g_permissionOpcodes.clear();
}

// ---- SPM stubs: symbol-only with the default control values; the ON-mode
// target drives them through the g_spm* control variables above. ----
int32_t AccessTokenKit::CheckHapSignInfo(const BundleHapList& list, uint32_t flag, int32_t& sessionId,
    std::vector<TrustedBundleInfo>& bundleInfo, HapVerifyResultInfo& resultInfo)
{
    g_spmCheckHapSignInfoLastUserId = list.userIdForEnterpriseSign;
    sessionId = g_spmCheckHapSignInfoSessionId;
    if (!g_spmTrustedBundleInfos.empty()) {
        bundleInfo = g_spmTrustedBundleInfos;
    } else if (!g_spmTrustedProvisionsByHapFile.empty()) {
        // Serve the per-hap-file registry: exactly one entry per hap path of
        // this install, in this install's hap order (the count/shape contract
        // of the real AT side; directory installs enumerate in no guaranteed
        // order, so entries are matched per file, not by a fixed sequence).
        // A hap missing from the registry yields an empty answer so the
        // install fails closed, like an AT refusing to verify it.
        std::vector<TrustedBundleInfo> entries;
        for (const auto& hapPath : list.hapPaths) {
            auto separatorPos = hapPath.find_last_of('/');
            std::string hapFileName = (separatorPos == std::string::npos)
                ? hapPath : hapPath.substr(separatorPos + 1);
            auto it = g_spmTrustedProvisionsByHapFile.find(hapFileName);
            if (it == g_spmTrustedProvisionsByHapFile.end()) {
                entries.clear();
                break;
            }
            TrustedBundleInfo entry;
            entry.profileData.provisionRaw = it->second;
            auto appIdIt = g_spmTrustedAppIdsByHapFile.find(hapFileName);
            if (appIdIt != g_spmTrustedAppIdsByHapFile.end()) {
                entry.profileData.appId = appIdIt->second;
            }
            entries.emplace_back(entry);
        }
        bundleInfo = entries;
    }
    // Mirror the AT-side session cache: the entries answered above are what
    // the AT caches under the session id it allocated.
    g_spmLastCheckHapSignInfoEntries = bundleInfo;
    return g_spmCheckHapSignInfoRet;
}

int32_t AccessTokenKit::CheckHapPermissionInfo(int32_t sessionId, InstallTypeEnum type,
    MultipleMode mode, HapInfoCheckResult& result)
{
    ++g_spmCheckHapPermissionInfoCallCount;
    g_bootInstallType = type;
    g_spmCheckHapPermissionInfoLastMode = static_cast<int32_t>(mode);
    return g_spmCheckHapPermissionInfoRet;
}

namespace {
thread_local std::vector<HapTokenIdentity> bootIdentities;
thread_local std::vector<HapTokenIdentity> bootCommittedIdentities;
thread_local std::vector<int32_t> bootPathResults;
thread_local std::vector<size_t> bootBatchSizes;
thread_local int32_t bootListResult = ERR_SERVICE_ABNORMAL;
thread_local int32_t bootQueries = 0;
}

void SetBootReconcileResponses(int32_t listResult, const std::vector<HapTokenIdentity>& identities,
    const std::vector<int32_t>& pathResults)
{
    bootListResult = listResult;
    bootIdentities = identities;
    bootCommittedIdentities.clear();
    bootPathResults = pathResults;
    bootBatchSizes.clear();
    bootQueries = 0;
}

void SetBootCommittedIdentityForTest(const HapTokenIdentity& identity)
{
    bootCommittedIdentities = {identity};
}

std::vector<size_t> GetBootReconcileBatchSizes()
{
    return bootBatchSizes;
}

int32_t GetBootReconcileQueryCount()
{
    return bootQueries;
}

int32_t AccessTokenKit::GetHapTokenIdentityList(std::vector<HapTokenIdentity>& infos)
{
    ++bootQueries;
    infos = bootIdentities;
    return bootListResult;
}

int32_t AccessTokenKit::ReconcileHapPathInfoList(const std::vector<HapReconcileInfo>& infos)
{
    auto index = bootBatchSizes.size();
    bootBatchSizes.emplace_back(infos.size());
    return index < bootPathResults.size() ? bootPathResults[index] : RET_SUCCESS;
}

int32_t AccessTokenKit::GetHapIdentity(const HapBaseInfo& info, Identity& identity)
{
    for (const auto &entry : bootIdentities) {
        if (entry.baseInfo.bundleName == info.bundleName && entry.baseInfo.userID == info.userID &&
            entry.baseInfo.instIndex == info.instIndex) {
            identity = entry.identity;
            return RET_SUCCESS;
        }
    }
    return ERR_TOKENID_NOT_EXIST;
}

int32_t AccessTokenKit::PrepareHapIdentity(int32_t& sessionId, const HapBaseInfo& info,
    const BundlePolicy& policy, Identity& identity)
{
    ++g_spmPrepareHapIdentityCallCount;
    if (sessionId == 0 && g_spmPrepareIdentitySessionId != 0) {
        // Mirrors the real AT contract: a deferred caller (session id 0) makes
        // the AT side allocate the session and write the id back.
        sessionId = g_spmPrepareIdentitySessionId;
    }
    if (identity.uid != 0 && !g_spmPrepareIdentityForceReallocate) {
        // Mirrors the AT adopt-or-reallocate contract: a desired uid passed by the
        // caller is adopted and returned unchanged.
    } else if (g_spmPrepareIdentityUidFollowUser && g_spmPrepareIdentityUid > 0) {
        // Mirrors the real AT contract: a fresh uid is allocated INSIDE the
        // uid segment of the user the identity is prepared for (HapBaseInfo.
        // userID), keeping the bundle-id offset of the staged uid — a single
        // fixed uid cannot satisfy the per-user uid segment consistency
        // check when one install fans out to several users. The range value
        // mirrors Constants::BASE_USER_RANGE (the AT side does not know BMS
        // constants).
        constexpr int32_t MOCK_BASE_USER_RANGE = 200000;
        identity.uid = info.userID * MOCK_BASE_USER_RANGE +
            g_spmPrepareIdentityUid % MOCK_BASE_USER_RANGE;
    } else {
        // Mirrors the real AT allocation invariant: the uid always falls
        // inside the INSTALLING user's uid segment — rebase the configured
        // mock uid (a single user's segment sample) onto the segment of the
        // user this call actually runs for (HapBaseInfo.userID; user 0 is a
        // real installing user, e.g. the OTA all-user loop), so cross-user
        // installs pass the BMS-side user-segment consistency check like
        // they do against a real AT side. A non-positive configured uid (the
        // "AT did not allocate" error injection) is passed through as-is:
        // rebasing it would fabricate a valid uid and mask the fail-fast
        // contract the callers test against.
        identity.uid = g_spmPrepareIdentityUid;
        if (info.userID >= 0 && identity.uid > 0) {
            constexpr int32_t BASE_USER_RANGE = 200000;
            identity.uid = info.userID * BASE_USER_RANGE +
                (identity.uid % BASE_USER_RANGE);
        }
    }
    identity.tokenId = g_spmPrepareIdentityTokenId;
    return g_spmPrepareHapIdentityRet;
}

int32_t AccessTokenKit::UpdateHapPolicy(int32_t sessionId, AccessTokenIDEx& tokenIdEx,
    const BundlePolicy& policy, int32_t& uid)
{
    // Mirrors the real AT contract (AT PR #5133): the low 32 bits locate the
    // token; the high 32 bits (tokenAttr) are refreshed in place on success and
    // left untouched on the error path. The mock keeps the attr unchanged.
    ++g_spmUpdateHapPolicyCallCount;
    uid = g_spmUpdateHapPolicyUidOut;
    if (!g_spmUpdateHapPolicyRetSeq.empty()) {
        int32_t ret = g_spmUpdateHapPolicyRetSeq.front();
        g_spmUpdateHapPolicyRetSeq.erase(g_spmUpdateHapPolicyRetSeq.begin());
        return ret;
    }
    return g_spmUpdateHapPolicyRet;
}

int32_t AccessTokenKit::FinishInstall(int32_t sessionId, bool isPersistent,
    const std::map<std::string, std::string>& modulePathMap)
{
    ++g_spmFinishInstallCallCount;
    g_spmFinishInstallLastPersistent = isPersistent;
    g_spmFinishInstallLastModulePathCount = static_cast<int32_t>(modulePathMap.size());
    int32_t ret = g_spmFinishInstallRet;
    if (!g_spmFinishInstallRetSeq.empty()) {
        ret = g_spmFinishInstallRetSeq.front();
        g_spmFinishInstallRetSeq.erase(g_spmFinishInstallRetSeq.begin());
    }
    if (isPersistent && ret == RET_SUCCESS && !bootCommittedIdentities.empty()) {
        bootIdentities.insert(bootIdentities.end(), bootCommittedIdentities.begin(), bootCommittedIdentities.end());
        bootCommittedIdentities.clear();
    }
    return ret;
}

int32_t AccessTokenKit::GetHapSignInfo(const std::string& bundleName, uint32_t flag,
    std::vector<TrustedBundleInfo>& bundleInfo)
{
    return 0;
}

int32_t AccessTokenKit::GetHapSignInfo(const std::string& bundleName, uint32_t flag,
    MultipleMode mode, std::vector<TrustedBundleInfo>& bundleInfo)
{
    g_spmLastGetHapSignInfoMode = static_cast<int32_t>(mode);
    return 0;
}

int32_t AccessTokenKit::GetCacheSignInfoBySessionId(int32_t sessionId, uint32_t flag,
    std::vector<TrustedBundleInfo>& bundleInfo)
{
    // Mirrors the AT-side session cache contract: CheckHapSignInfo caches the
    // trusted bundle info under the session id it allocated, and a later query
    // by that id returns the cached entries (the installd provision-dependent
    // steps of an SPM ON install consume them). An unknown session id or an
    // empty cached answer still yields an empty list, preserving the
    // fail-closed fallback of the installd provision queries for every other
    // target that never populates the control variables.
    if (sessionId != 0 && sessionId == g_spmCheckHapSignInfoSessionId) {
        bundleInfo = g_spmLastCheckHapSignInfoEntries;
    }
    return 0;
}

int32_t AccessTokenKit::GetCachePolicyBySessionId(int32_t sessionId, const std::string& bundleName,
    BundlePolicyInfo& bundlePolicyInfo)
{
    // Serves the mocked session policy: the granted-request permission list
    // InstallSession::VerifyPermission matches against. Default empty = the
    // session grants nothing (the deny path), matching the pre-knob stub.
    // g_spmGetCachePolicyRet drives the failure path (session gone / query
    // failed); the call counter pins the session-scope query deduplication.
    // The liveness/name knobs opt a test into the real AT contract: a session
    // id that does not exist fails with ERR_SESSION_NOT_EXIST, and a
    // bundleName that does not match the session's single name fails with
    // ERR_PARAM_INVALID — both denied and never cached by VerifyPermission.
    ++g_spmGetCachePolicyCallCount;
    if (g_spmGetCachePolicyRet != 0) {
        return g_spmGetCachePolicyRet;
    }
    if (g_spmGetCachePolicySessionId >= 0 && sessionId != g_spmGetCachePolicySessionId) {
        return AccessTokenError::ERR_SESSION_NOT_EXIST;
    }
    if (!g_spmGetCachePolicyBundleName.empty() && bundleName != g_spmGetCachePolicyBundleName) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    bundlePolicyInfo.reqPermissions = g_spmCachePolicyReqPermissions;
    return 0;
}

int32_t AccessTokenKit::DeleteIdentity(AccessTokenID tokenID, const std::string& bundleName,
    ReservedType type)
{
    g_lastDeleteIdentityTokenId = tokenID;
    g_lastDeleteIdentityBundleName = bundleName;
    g_lastDeleteIdentityType = static_cast<int32_t>(type);
    return g_spmDeleteIdentityRet;
}

int32_t AccessTokenKit::MigrateInstalledBundles(const std::vector<MigratedInfo>& migratedInfoList,
    std::vector<BundleMigrateResult>& results)
{
    // Recording knobs: the migration lists must stay aligned (one uid per base
    // info) — tests pin the alignment so a conditional staging bug cannot
    // silently bind clone identities to the wrong uids.
    if (!migratedInfoList.empty()) {
        g_spmLastMigratedBaseInfoCount =
            static_cast<int32_t>(migratedInfoList[0].hapBaseInfoList.size());
        g_spmLastMigratedUidCount = static_cast<int32_t>(migratedInfoList[0].uidList.size());
    } else {
        g_spmLastMigratedBaseInfoCount = 0;
        g_spmLastMigratedUidCount = 0;
    }
    if (g_spmMigratePopulateResults) {
        results.clear();
        int32_t errcode = (g_spmMigrateInstalledBundlesRet == 0)
            ? 0 : g_spmMigrateInstalledBundlesRet;
        if (!g_spmMigrateErrcodeSeq.empty()) {
            errcode = g_spmMigrateErrcodeSeq.front();
            g_spmMigrateErrcodeSeq.erase(g_spmMigrateErrcodeSeq.begin());
        }
        for (size_t i = 0; i < migratedInfoList.size(); ++i) {
            BundleMigrateResult r;
            r.errcode = errcode;
            results.push_back(r);
        }
    }
    return g_spmMigrateInstalledBundlesRet;
}

int32_t AccessTokenKit::FinishMigration()
{
    return g_spmFinishMigrationRet;
}

int32_t AccessTokenKit::IsMigrationDone(bool& isDone)
{
    isDone = g_spmIsMigrationDoneValue;
    return g_spmIsMigrationDoneRet;
}

int32_t AccessTokenKit::CheckMigratedUidSet(
    const std::set<int32_t, std::less<int32_t>, std::allocator<int32_t>>& totalUids,
    std::set<int32_t, std::less<int32_t>, std::allocator<int32_t>>& unreceivedUids)
{
    (void)totalUids;
    unreceivedUids = g_spmCheckMigratedUidSetUnreceived;
    return 0;
}

int32_t AccessTokenKit::GetHapBaseInfoByUid(int32_t uid, HapBaseInfo& info)
{
    if (g_spmGetHapBaseInfoByUidRet != 0) {
        return g_spmGetHapBaseInfoByUidRet;
    }
    info = g_spmGetHapBaseInfo;
    return 0;
}
}
}
}
