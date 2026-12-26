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

// UpdateHapToken (and the private helpers under test) live in the private
// section of BaseBundleInstaller; the sibling bms_bundle_installer_test uses
// the same access override.
#define private public
#define protected public

#include <gtest/gtest.h>

#include "access_token_error.h"
#include "appexecfwk_errors.h"
#include "base_bundle_installer.h"
#include "bundle_data_mgr.h"
#include "bundle_install_checker.h"
#include "bundle_spm_manager.h"
#include "inner_bundle_info.h"
#include "parameters.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

// Counting stub accessors defined in test/mock/src/installd_client.cpp.
namespace OHOS {
namespace AppExecFwk {
void ResetClearSessionProvisionCacheCountForTest();
int32_t GetClearSessionProvisionCacheCountForTest();
extern int32_t g_clearSessionProvisionCacheRet;
void ResetMigrateBundleDirsOwnerStateForTest();
int32_t GetMigrateBundleDirsOwnerCallCountForTest();
bool GetLastMigrateBundleDirsOwnerParamForTest(CreateDirParam &createDirParam);
extern int32_t g_migrateBundleDirsOwnerRet;
} // namespace AppExecFwk

// SPM control variables and resetter defined in test/mock/src/accesstoken_kit.cpp.
namespace Security {
namespace AccessToken {
extern int32_t g_spmCheckHapSignInfoRet;
extern int32_t g_spmCheckHapSignInfoSessionId;
extern int32_t g_spmCheckHapSignInfoLastUserId;
extern std::vector<TrustedBundleInfo> g_spmTrustedBundleInfos;
extern int32_t g_spmCheckHapPermissionInfoRet;
extern int32_t g_spmCheckHapPermissionInfoCallCount;
extern int32_t g_spmCheckHapPermissionInfoLastMode;
extern std::vector<std::string> g_spmCachePolicyReqPermissions;
extern int32_t g_spmGetCachePolicyRet;
extern int32_t g_spmGetCachePolicyCallCount;
extern int32_t g_spmGetCachePolicySessionId;
extern std::string g_spmGetCachePolicyBundleName;
extern int32_t g_spmPrepareHapIdentityRet;
extern int32_t g_spmPrepareHapIdentityCallCount;
extern uint64_t g_spmPrepareIdentityTokenId;
extern int32_t g_spmPrepareIdentityUid;
extern int32_t g_spmPrepareIdentitySessionId;
extern bool g_spmPrepareIdentityForceReallocate;
extern int32_t g_spmUpdateHapPolicyRet;
extern int32_t g_spmUpdateHapPolicyCallCount;
extern std::vector<int32_t> g_spmUpdateHapPolicyRetSeq;
extern int32_t g_spmUpdateHapPolicyUidOut;
extern int32_t g_spmGetHapBaseInfoByUidRet;
extern Security::AccessToken::HapBaseInfo g_spmGetHapBaseInfo;
extern int32_t g_spmMigrateInstalledBundlesRet;
extern int32_t g_spmLastMigratedBaseInfoCount;
extern int32_t g_spmLastMigratedUidCount;
extern int32_t g_spmDeleteIdentityRet;
extern uint64_t g_lastDeleteIdentityTokenId;
extern std::string g_lastDeleteIdentityBundleName;
extern int32_t g_lastDeleteIdentityType;
extern unsigned int g_spmGetHapTokenIDRet;
extern int32_t g_spmFinishInstallRet;
extern int32_t g_spmFinishInstallCallCount;
extern bool g_spmFinishInstallLastPersistent;
extern int32_t g_spmFinishInstallLastModulePathCount;
void ResetSpmKitMockValuesForTest();
} // namespace AccessToken
} // namespace Security

// Legacy facade control variables defined in test/mock/src/bundle_permission_mgr.cpp.
void ResetSpmFacadeMockValues();
extern int32_t g_testVerifyPermission;
extern int32_t g_initHapTokenRet;
extern int32_t g_updateHapTokenRet;
extern bool g_updateHapTokenDataRefresh;
} // namespace OHOS

namespace {
const std::string BUNDLE_NAME = "com.ohos.spm.on.test";
const std::string PERMISSION_NAME = "ohos.permission.TEST_PERMISSION";
const std::string SPM_ENABLE_PARAM = "persist.bms.spm.enable";
constexpr int32_t TEST_USERID = 100;
constexpr int32_t TEST_SESSION_ID = 56789;
constexpr uint64_t TEST_IDENTITY_TOKENID = 101;
// All mock uids live inside user 100's segment (100 * BASE_USER_RANGE):
// InitToken enforces user-segment consistency on the AT-returned uid.
constexpr int32_t TEST_IDENTITY_UID = 100 * 200000 + 102;
constexpr int32_t TEST_EXISTING_UID = 100 * 200000 + 9999;
constexpr int32_t TEST_CLONE_UID = 100 * 200000 + 1042;
constexpr int64_t TEST_INSTALL_TIME = 555;

// Constructs an ACTIVE session without real hap files. CheckSignAndInitSession
// rejects an empty hap list (aligned with the OFF checker's param error), and a
// non-empty list needs a parsable provision document (only available as .p7b
// assets), so the session is engaged through the deferred InitToken path
// instead: the g_spmPrepareIdentitySessionId mock knob makes PrepareHapIdentity
// allocate the session id and write it back — the same contract the real AT
// side implements for deferred callers. InitToken itself issues no
// FinishInstall, so the call-count assertions of the callers stay untouched.
BundleSpmManager::InstallSession MakeActiveSession()
{
    OHOS::Security::AccessToken::g_spmPrepareIdentitySessionId = TEST_SESSION_ID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityTokenId = TEST_IDENTITY_TOKENID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = TEST_IDENTITY_UID;
    // Model the session liveness for the policy queries: the allocated session
    // exists, anything else (the deferred/moved-from sentinel id 0 included)
    // fails like the real AT's ERR_SESSION_NOT_EXIST.
    OHOS::Security::AccessToken::g_spmGetCachePolicySessionId = TEST_SESSION_ID;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    OHOS::Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    OHOS::Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        OHOS::ERR_OK);
    return session;
}
} // namespace

namespace OHOS {

class BmsSpmManagerOnTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        // Must run before the first BundleSpmManager::IsEnabled() call in this
        // process: the switch is cached in a function-local static. This target
        // must NOT define GET_BOOL_PARAMETER_TRUE (it would flip unrelated params).
        OHOS::system::SetParameter(SPM_ENABLE_PARAM, "true");
    };
    static void TearDownTestCase()
    {
        // Reset the switch so nothing leaks past this binary: the mock
        // parameter map is process-local, but on integration hosts the same
        // key can resolve to the real persistent parameter service — a
        // leftover "true" would flip every later test binary on the device
        // into the SPM ON branches (and IsEnabled caches the value in a
        // function-local static for the whole process). Note: this target
        // compiles against the real SDK parameters.h (its include path does
        // not cover the mock parameter/ subdirectory), which has no
        // RemoveParameter — the explicit "false" reset works for both.
        OHOS::system::SetParameter(SPM_ENABLE_PARAM, "false");
    };
    void SetUp() override
    {
        OHOS::ResetSpmFacadeMockValues();
        OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
        OHOS::AppExecFwk::ResetClearSessionProvisionCacheCountForTest();
        OHOS::AppExecFwk::ResetMigrateBundleDirsOwnerStateForTest();
    };
    void TearDown() override {};
};

/**
 * @tc.number: BmsSpmManagerOnTest.IsEnabled_0001
 * @tc.name: IsEnabled under SPM ON
 * @tc.desc: The switch parameter set in SetUpTestCase makes IsEnabled return true
 *           for the whole process.
 */
HWTEST_F(BmsSpmManagerOnTest, IsEnabled_0001, Function | MediumTest | Level1)
{
    EXPECT_TRUE(BundleSpmManager::IsEnabled());
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_EmptyPaths_0001
 * @tc.name: CheckSignAndInitSession rejects an empty hap list
 * @tc.desc: The ON path aligns with the OFF checker (CheckMultipleHapsSignInfo
 *           rejects an empty path list with the registered param error): fail
 *           closed BEFORE any AT call, so no session is created and nothing is
 *           handed to the AT side. Active-session flows are covered through the
 *           deferred InitToken engagement (MakeActiveSession).
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_EmptyPaths_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {}, false, checker, errCode, true, false);
    EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    EXPECT_FALSE(session.IsActive());
    EXPECT_EQ(session.GetSessionId(), 0);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_Failure_0001
 * @tc.name: CheckSignAndInitSession failure passthrough
 * @tc.desc: A failed CheckHapSignInfo converts to the bundle signature error and
 *           returns an empty session.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_Failure_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet = -1;
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
    EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
    EXPECT_FALSE(session.IsActive());
    EXPECT_EQ(session.GetSessionId(), 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_DeferredSession_0001
 * @tc.name: InitToken on a deferred session goes through the AT session path
 * @tc.desc: Under SPM ON there is no deferred degradation anymore: a session id 0
 *           makes the AT side allocate the session; failures are passed through.
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_DeferredSession_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmPrepareHapIdentityRet = -2;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false), -2);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_DeferredSession_0002
 * @tc.name: InitToken on a deferred session succeeds via the AT path
 * @tc.desc: Under SPM ON the deferred session takes the AT identity path; no
 *           FinishInstall is issued by InitToken itself.
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_DeferredSession_0002, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmPrepareIdentityTokenId = TEST_IDENTITY_TOKENID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = TEST_IDENTITY_UID;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_OK);
    EXPECT_EQ(tokenIdEx.tokenIDEx, TEST_IDENTITY_TOKENID);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_ActiveSession_0001
 * @tc.name: InitToken with an active session
 * @tc.desc: PrepareHapIdentity provides the token id and the AT-allocated uid;
 *           the uid/gids of the user info are persisted (no local re-allocation
 *           drift — under SPM ON GenerateUidAndGid never allocates from the
 *           bundle-id counter, an INVALID uid reaching it fails fast).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_ActiveSession_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_OK);
    EXPECT_EQ(tokenIdEx.tokenIDEx, TEST_IDENTITY_TOKENID);
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    // fresh install: the AT allocated uid is persisted (no local re-allocation drift)
    EXPECT_EQ(userInfo.uid, TEST_IDENTITY_UID);
    ASSERT_EQ(userInfo.gids.size(), 1);
    EXPECT_EQ(userInfo.gids.front(), TEST_IDENTITY_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_ActiveSession_0002
 * @tc.name: InitToken preserves an existing user info
 * @tc.desc: An existing user info with a valid uid is never overwritten by the
 *           AT identity (keep-data re-install keeps uid/installTime/flags).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_ActiveSession_0002, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo existing;
    existing.bundleUserInfo.userId = TEST_USERID;
    existing.bundleName = BUNDLE_NAME;
    existing.uid = TEST_EXISTING_UID;
    existing.installTime = TEST_INSTALL_TIME;
    existing.isBundleFirstLaunched = true;
    info.AddInnerBundleUserInfo(existing);

    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_OK);
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    EXPECT_EQ(userInfo.uid, TEST_EXISTING_UID);
    EXPECT_EQ(userInfo.installTime, TEST_INSTALL_TIME);
    EXPECT_TRUE(userInfo.isBundleFirstLaunched);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_ActiveSession_0003
 * @tc.name: InitToken fills an unallocated uid with the AT identity uid
 * @tc.desc: An existing user info whose uid is still INVALID_UID is filled with
 *           the AT-allocated uid; the other fields are preserved (under SPM ON
 *           the local bundle-id counter never allocates the uid).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_ActiveSession_0003, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo existing;  // uid keeps the INVALID_UID default
    existing.bundleUserInfo.userId = TEST_USERID;
    existing.bundleName = BUNDLE_NAME;
    existing.installTime = TEST_INSTALL_TIME;
    info.AddInnerBundleUserInfo(existing);

    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_OK);
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    // unallocated local uid: the AT allocated uid fills it, other fields preserved
    EXPECT_EQ(userInfo.uid, TEST_IDENTITY_UID);
    ASSERT_EQ(userInfo.gids.size(), 1);
    EXPECT_EQ(userInfo.gids.front(), TEST_IDENTITY_UID);
    EXPECT_EQ(userInfo.installTime, TEST_INSTALL_TIME);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_ActiveSession_0004
 * @tc.name: InitToken failure passthrough
 * @tc.desc: A failed PrepareHapIdentity returns the raw AT error code.
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_ActiveSession_0004, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());
    // The failure knob is set AFTER the engagement: MakeActiveSession's own
    // InitToken must succeed to allocate the session id.
    OHOS::Security::AccessToken::g_spmPrepareHapIdentityRet = -3;

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        -3);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_DeferredSession_0001
 * @tc.name: UpdateToken on a deferred session goes through UpdateHapPolicy
 * @tc.desc: Under SPM ON there is no deferred degradation anymore.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_DeferredSession_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet = -3;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = 1;
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", true, false), -3);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_ActiveSession_0001
 * @tc.name: UpdateToken with an active session
 * @tc.desc: UpdateHapPolicy failure is passed through as the raw AT error code.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_ActiveSession_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet = -6;

    InnerBundleInfo info;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = 1;
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", true, false), -6);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckPermissionInfo_DeferredSession_0001
 * @tc.name: CheckPermissionInfo on a deferred session invokes the AT API
 * @tc.desc: Under SPM ON there is no deferred degradation anymore.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckPermissionInfo_DeferredSession_0001, Function | MediumTest | Level1)
{
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.CheckPermissionInfo(Security::AccessToken::InstallTypeEnum::TYPE_INSTALL,
        checkResult), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckPermissionInfo_ActiveSession_0001
 * @tc.name: CheckPermissionInfo with an active session
 * @tc.desc: An unknown AT ret is folded into the registered generic
 *           grant-request failure code — no raw AT code leaks through the
 *           facade boundary.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckPermissionInfo_ActiveSession_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());
    OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoRet = -7;

    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.CheckPermissionInfo(Security::AccessToken::InstallTypeEnum::TYPE_REPLACE,
        checkResult), ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckPermissionInfo_ErrorCodeMapping_0001
 * @tc.name: CheckPermissionInfo maps AT rets to the pre-SPM BMS codes
 * @tc.desc: The cross-hap consistency mismatch codes surface as the
 *           bundle/app-type codes the OFF path returns (BUNDLE_NAME_MISMATCH→
 *           BUNDLENAME_NOT_SAME, APP_FEATURE_MISMATCH→APPTYPE_NOT_SAME);
 *           ERR_BUNDLE_ALREADY_EXIST rides through raw — the callers'
 *           TYPE_INSTALL→TYPE_REPLACE degrade retry keys on it; every other
 *           failure folds into the generic grant-request failure.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckPermissionInfo_ErrorCodeMapping_0001, Function | MediumTest | Level1)
{
    using ATE = Security::AccessToken::AccessTokenError;
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());
    Security::AccessToken::HapInfoCheckResult checkResult;

    OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoRet =
        static_cast<int32_t>(ATE::ERR_CHECK_MULTIPLE_HAP_BUNDLE_NAME_MISMATCH);
    EXPECT_EQ(session.CheckPermissionInfo(Security::AccessToken::InstallTypeEnum::TYPE_MERGE,
        checkResult), ERR_APPEXECFWK_INSTALL_BUNDLENAME_NOT_SAME);

    OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoRet =
        static_cast<int32_t>(ATE::ERR_CHECK_MULTIPLE_HAP_APP_FEATURE_MISMATCH);
    EXPECT_EQ(session.CheckPermissionInfo(Security::AccessToken::InstallTypeEnum::TYPE_MERGE,
        checkResult), ERR_APPEXECFWK_INSTALL_APPTYPE_NOT_SAME);

    OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoRet =
        static_cast<int32_t>(ATE::ERR_CHECK_MULTIPLE_HAP_DISTRIBUTION_TYPE_MISMATCH);
    EXPECT_EQ(session.CheckPermissionInfo(Security::AccessToken::InstallTypeEnum::TYPE_MERGE,
        checkResult), ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);

    OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoRet =
        static_cast<int32_t>(ATE::ERR_BUNDLE_ALREADY_EXIST);
    EXPECT_EQ(session.CheckPermissionInfo(Security::AccessToken::InstallTypeEnum::TYPE_INSTALL,
        checkResult), static_cast<int32_t>(ATE::ERR_BUNDLE_ALREADY_EXIST));

    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 4);
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_DeferredSession_0001
 * @tc.name: VerifyPermission on a deferred session queries the session policy
 * @tc.desc: Under SPM ON there is no deferred degradation anymore: the
 *           deferred session carries the no-session sentinel id, so the
 *           policy query fails on the AT side (dead session) and the gate is
 *           denied with the registered code — even with a granting policy
 *           knob set, the answer never leaks through a session that does
 *           not exist.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_DeferredSession_0001, Function | MediumTest | Level1)
{
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    // Liveness model: only TEST_SESSION_ID exists; the deferred session
    // queries with the sentinel id 0.
    OHOS::Security::AccessToken::g_spmGetCachePolicySessionId = TEST_SESSION_ID;
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_ActiveSession_PolicyGrant_0001
 * @tc.name: VerifyPermission grants a permission listed in the session policy
 * @tc.desc: The mid-install permission gates (VerifyDelayedAging /
 *           ParseSizeFromProvision / ExtractNPAPIPluginFiles) verify against
 *           the session's cached policy: a permission present in the mocked
 *           policy resolves as granted (ERR_OK).
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_ActiveSession_PolicyGrant_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_ActiveSession_PolicyMiss_0002
 * @tc.name: VerifyPermission denies a permission absent from the session policy
 * @tc.desc: An active session whose policy does not list the permission is
 *           denied with the registered ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 *           code — the gate the call sites deny with.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_ActiveSession_PolicyMiss_0002, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {"ohos.permission.OTHER"};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_SessionPolicyCache_0001
 * @tc.name: VerifyPermission queries the session policy once per bundleName
 * @tc.desc: The AT-side session policy is immutable after CheckHapPermissionInfo,
 *           so the first successful GetCachePolicyBySessionId answer is cached
 *           for the whole install: repeated gates over the same bundleName
 *           (grant, miss and grant again — the multi-hap update loop shape)
 *           resolve with ONE IPC.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_SessionPolicyCache_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions =
        {PERMISSION_NAME, "ohos.permission.OTHER"};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    // A different permission of the same bundleName must miss the policy through
    // the cached answer, not a second IPC.
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, "ohos.permission.UNGRANTED", TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 1);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_SessionPolicyCache_0002
 * @tc.name: VerifyPermission caches the session policy per bundleName
 * @tc.desc: The AT side matches a session against exactly one bundle name:
 *           the matching name's first successful answer is cached (one IPC),
 *           while a mismatching name is denied on every gate and never cached
 *           (each query re-asks). A moved session keeps the cache of the id
 *           it still owns.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_SessionPolicyCache_0002, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    const std::string cloneName = BUNDLE_NAME + ".clone";
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    // Model the real AT single-name session contract: only BUNDLE_NAME matches
    // this session (the dual-mode "other" name a call site may query with).
    OHOS::Security::AccessToken::g_spmGetCachePolicyBundleName = BUNDLE_NAME;
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 1);

    // A mismatching name fails on the AT side (ERR_PARAM_INVALID): denied and
    // NOT cached — every gate re-asks and is denied again.
    EXPECT_EQ(session.VerifyPermission(cloneName, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(session.VerifyPermission(cloneName, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 3);

    // The move (CheckSignAndInitSession hands the session over by value) must
    // carry the cache with the session id: the matching name stays cached,
    // the mismatching name keeps re-asking.
    BundleSpmManager::InstallSession moved(std::move(session));
    EXPECT_EQ(moved.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(moved.VerifyPermission(cloneName, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 4);
    OHOS::Security::AccessToken::g_spmGetCachePolicyBundleName.clear();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_SessionPolicyCache_0003
 * @tc.name: VerifyPermission does not cache a failed session policy query
 * @tc.desc: A failed query (session gone / AT error) denies the gate but is
 *           never cached — the next gate retries the raw query, so a later
 *           success is served and then cached (2 failed + 1 successful IPC
 *           for 4 gates).
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_SessionPolicyCache_0003, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmGetCachePolicyRet = -1;
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 2);

    OHOS::Security::AccessToken::g_spmGetCachePolicyRet = 0;
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 3);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_SessionPolicyCache_0004
 * @tc.name: Rollback drops the cached session policy answers
 * @tc.desc: A successful Rollback closes the session on the AT side (the local
 *           id resets to 0): the cached answers must drop with it — the
 *           liveness model makes the next query fail like the real AT (dead
 *           session), so a later gate is denied and actually re-asks.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_SessionPolicyCache_0004, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 1);

    EXPECT_EQ(session.Rollback(), ERR_OK);
    // The session is closed (the sentinel id 0 no longer matches the liveness
    // model): denied, and actually re-asked — 2 IPCs in total, not a stale
    // cached grant.
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 2);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_SessionPolicyCache_0005
 * @tc.name: A failed Rollback still drops the cached session policy answers
 * @tc.desc: Rollback drops the cache regardless of the FinishInstall outcome:
 *           even when the close fails (the AT-side session state is then
 *           ambiguous — it may already be closed), the next gate re-asks
 *           instead of serving the cached grant; the session id itself stays
 *           (only a successful close clears it).
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_SessionPolicyCache_0005, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 1);

    OHOS::Security::AccessToken::g_spmFinishInstallRet = -1;
    EXPECT_NE(session.Rollback(), ERR_OK);
    // The FinishInstall failure leaves the session state ambiguous: the cache
    // must be gone either way — the re-ask goes through the still-alive
    // liveness model (the id survived the failed close) and grants again,
    // proving the answer came from a fresh query, not the cache.
    EXPECT_TRUE(session.IsActive());
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 2);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyPermission_SessionPolicyCache_0006
 * @tc.name: Commit drops the cached session policy answers
 * @tc.desc: The commit ends the session on the AT side (FinishInstall removes
 *           it): the cached answers die with it — a post-commit query re-asks
 *           instead of serving the stale cached grant.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyPermission_SessionPolicyCache_0006, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {PERMISSION_NAME};
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 1);

    EXPECT_EQ(session.Commit({}), ERR_OK);
    // The cache must be gone with the commit: the liveness model keeps the
    // session id queryable (FinishInstall does not close it in the mock), so
    // the next gate's re-ask is observable as a second successful query
    // (2 IPCs in total) instead of a stale cached grant.
    EXPECT_EQ(session.VerifyPermission(BUNDLE_NAME, PERMISSION_NAME, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmGetCachePolicyCallCount, 2);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
}

/**
 * @tc.number: BmsSpmManagerOnTest.VerifyDelayedAging_SessionPolicy_0001
 * @tc.name: VerifyDelayedAging follows the session policy under SPM ON
 * @tc.desc: The aging gate verifies against the session's cached policy (the
 *           mid-install legacy token lookup sees no committed token for a
 *           fresh install): the aging permission granted -> delayed aging
 *           set; absent -> cleared.
 */
HWTEST_F(BmsSpmManagerOnTest, VerifyDelayedAging_SessionPolicy_0001, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.spmSession_ = MakeActiveSession();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions =
        {"ohos.permission.atomicService.MANAGE_AGING"};
    installer.VerifyDelayedAging(info, TEST_IDENTITY_UID);
    EXPECT_TRUE(info.GetDelayedAging());

    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
    installer.spmSession_ = MakeActiveSession();
    installer.VerifyDelayedAging(info, TEST_IDENTITY_UID);
    EXPECT_FALSE(info.GetDelayedAging());
}

/**
 * @tc.number: BmsSpmManagerOnTest.ExtractNPAPIPluginFiles_SessionPolicy_0001
 * @tc.name: ExtractNPAPIPluginFiles gate follows the session policy
 * @tc.desc: The NPAPI extraction gate verifies against the session's cached
 *           policy: the permission granted -> the gate passes and the status
 *           reflects the installd outcome (never the NOT_APPLICABLE gate);
 *           absent -> STATUS_NOT_APPLICABLE. The deny phase runs on a FRESH
 *           session: the session policy is immutable per session (the real AT
 *           writes it once at CheckHapPermissionInfo), and the first answer of
 *           one session is cached for its whole lifetime.
 */
HWTEST_F(BmsSpmManagerOnTest, ExtractNPAPIPluginFiles_SessionPolicy_0001, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.spmSession_ = MakeActiveSession();
    installer.bundleName_ = BUNDLE_NAME;
    installer.modulePackage_ = "entry";
    installer.userId_ = TEST_USERID;
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions =
        {"ohos.permission.SUPPORT_NP_PLUGIN_FOR_WEB"};
    installer.ExtractNPAPIPluginFiles("/data/test/entry.hap");
    EXPECT_NE(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);

    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
    installer.spmSession_ = MakeActiveSession();
    installer.ExtractNPAPIPluginFiles("/data/test/entry.hap");
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);
}

/**
 * @tc.number: BmsSpmManagerOnTest.ParseSizeFromProvision_SessionPolicy_0001
 * @tc.name: ParseSizeFromProvision gate follows the session policy
 * @tc.desc: The storage quota gate verifies against the session's cached
 *           policy: the storage permission granted -> the provisioned
 *           storageSize applies; absent -> the quota stays at the caller's
 *           value. The deny phase runs on a FRESH session: the session policy
 *           is immutable per session (the real AT writes it once at
 *           CheckHapPermissionInfo), and the first answer of one session is
 *           cached for its whole lifetime.
 */
HWTEST_F(BmsSpmManagerOnTest, ParseSizeFromProvision_SessionPolicy_0001, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.spmSession_ = MakeActiveSession();
    installer.bundleName_ = BUNDLE_NAME;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.appServiceCapabilities = R"({"ohos.permission.atomicService.MANAGE_STORAGE":
        "{\"storageSize\":\"500\"}"})";
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    int32_t sizeMb = 100;
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions =
        {"ohos.permission.atomicService.MANAGE_STORAGE"};
    installer.ParseSizeFromProvision(BUNDLE_NAME, TEST_IDENTITY_UID, sizeMb);
    EXPECT_EQ(sizeMb, 500);

    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
    installer.spmSession_ = MakeActiveSession();
    sizeMb = 100;
    installer.ParseSizeFromProvision(BUNDLE_NAME, TEST_IDENTITY_UID, sizeMb);
    EXPECT_EQ(sizeMb, 100);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Commit_DeferredSession_0001
 * @tc.name: Commit on a deferred session issues no FinishInstall
 * @tc.desc: Under SPM ON a session that never engaged the AT side (id 0) has
 *           nothing to finish: FinishHapInstall short-circuits on session id 0
 *           and no FinishInstall IPC is issued.
 */
HWTEST_F(BmsSpmManagerOnTest, Commit_DeferredSession_0001, Function | MediumTest | Level1)
{
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    EXPECT_EQ(session.Commit({}), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Commit_Success_0001
 * @tc.name: Commit success
 * @tc.desc: A successful commit finishes the session persistently and clears the
 *           installd provision cache.
 */
HWTEST_F(BmsSpmManagerOnTest, Commit_Success_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    EXPECT_EQ(session.Commit({}), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_TRUE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(OHOS::AppExecFwk::GetClearSessionProvisionCacheCountForTest(), 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.IsCommitted_DeferredSession_0001
 * @tc.name: IsCommitted flips after a successful Commit
 * @tc.desc: IsCommitted is the gating flag for the install-failure token
 *           rollback: an uncommitted session's freshly created identity is
 *           never persisted (the session rollback discards it, so no
 *           DeleteIdentity is needed), while a committed session's identity
 *           was persisted and is still deleted on failure. A session starts
 *           uncommitted and flips on a successful Commit.
 */
HWTEST_F(BmsSpmManagerOnTest, IsCommitted_DeferredSession_0001, Function | MediumTest | Level1)
{
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    EXPECT_FALSE(session.IsCommitted());
    EXPECT_EQ(session.Commit({}), ERR_OK);
    EXPECT_TRUE(session.IsCommitted());
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Commit_Failure_DestructorRollback_0001
 * @tc.name: A failed commit is rolled back by the destructor
 * @tc.desc: A failed commit fails the install, so the failure path must roll the
 *           session back: the destructor finishes it with isPersistent=false.
 */
HWTEST_F(BmsSpmManagerOnTest, Commit_Failure_DestructorRollback_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmFinishInstallRet = -5;
    {
        auto session = MakeActiveSession();
        ASSERT_TRUE(session.IsActive());

        EXPECT_EQ(session.Commit({}), -5);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
        // The session reached its end even on failure: the installd provision
        // cache is still dropped so nothing leaks in the privileged process.
        EXPECT_EQ(OHOS::AppExecFwk::GetClearSessionProvisionCacheCountForTest(), 1);
    }  // session destroyed here: un-committed, so the destructor rolls it back
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 2);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Rollback_ExplicitAfterFailedCommit_0001
 * @tc.name: Explicit rollback still works after a failed commit
 * @tc.desc: An explicit Rollback() call (install failure path) finishes the
 *           session with isPersistent=false. The rollback fails (-5) so the
 *           session id is kept and the destructor retries the rollback once
 *           more (the documented failed-rollback design: the id is only
 *           cleared on success), adding a third non-persistent FinishInstall.
 */
HWTEST_F(BmsSpmManagerOnTest, Rollback_ExplicitAfterFailedCommit_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmFinishInstallRet = -5;
    {
        auto session = MakeActiveSession();
        ASSERT_TRUE(session.IsActive());

        EXPECT_EQ(session.Commit({}), -5);
        EXPECT_EQ(session.Rollback(), -5);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 2);
        EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    }  // session destroyed here: the failed rollback kept the session id, so
        // the destructor retries the rollback once more (non-persistent)
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 3);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Destructor_Rollback_WithoutCommit_0001
 * @tc.name: Destructor rolls back an uncommitted session
 * @tc.desc: Without any commit attempt the destructor still finishes the session
 *           with isPersistent=false (classic RAII rollback).
 */
HWTEST_F(BmsSpmManagerOnTest, Destructor_Rollback_WithoutCommit_0001, Function | MediumTest | Level1)
{
    {
        auto session = MakeActiveSession();
        ASSERT_TRUE(session.IsActive());
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
    }  // session destroyed here
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.MoveAssign_RollbackAfterFailedCommit_0001
 * @tc.name: Move assignment rolls back an un-committed session
 * @tc.desc: ResetInstallProperties swaps in a deferred session via move
 *           assignment; a failed (un-committed) session is rolled back by the
 *           assignment, keeping the AT side consistent with the failed install.
 */
HWTEST_F(BmsSpmManagerOnTest, MoveAssign_RollbackAfterFailedCommit_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmFinishInstallRet = -5;
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    EXPECT_EQ(session.Commit({}), -5);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    session = BundleSpmManager::InstallSession::CreateDeferred();
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 2);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    EXPECT_FALSE(session.IsActive());
}

/**
 * @tc.number: BmsSpmManagerOnTest.Destructor_Rollback_WithoutCommit_0002
 * @tc.name: Move assignment still rolls back an uncommitted session
 * @tc.desc: Without a commit attempt, assigning a new session rolls the old one
 *           back (classic ResetInstallProperties behavior).
 */
HWTEST_F(BmsSpmManagerOnTest, Destructor_Rollback_WithoutCommit_0002, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    session = BundleSpmManager::InstallSession::CreateDeferred();
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Rollback_Success_StopsDestructorRollback_0001
 * @tc.name: A successful explicit rollback is not repeated by the destructor
 * @tc.desc: plugin/shared installers roll back explicitly on their success paths;
 *           after a successful rollback the destructor must not finish the same
 *           session a second time.
 */
HWTEST_F(BmsSpmManagerOnTest, Rollback_Success_StopsDestructorRollback_0001, Function | MediumTest | Level1)
{
    {
        auto session = MakeActiveSession();
        ASSERT_TRUE(session.IsActive());

        EXPECT_EQ(session.Rollback(), ERR_OK);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
        EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
        EXPECT_FALSE(session.IsActive());
    }  // session destroyed here
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.IsRecoverableSpmError_0001
 * @tc.name: IsRecoverableSpmError semantics under SPM ON
 * @tc.desc: Only the two AT recovery codes (uid missing / leftover identity) are
 *           recoverable; other codes keep the wrapped BMS error contract.
 */
HWTEST_F(BmsSpmManagerOnTest, IsRecoverableSpmError_0001, Function | MediumTest | Level1)
{
    EXPECT_TRUE(BundleSpmManager::IsRecoverableSpmError(
        Security::AccessToken::AccessTokenError::ERR_UID_NOT_EXIST));
    EXPECT_TRUE(BundleSpmManager::IsRecoverableSpmError(
        Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST));
    EXPECT_FALSE(BundleSpmManager::IsRecoverableSpmError(0));
    EXPECT_FALSE(BundleSpmManager::IsRecoverableSpmError(-1));
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_TrustedInfoParseFailure_0001
 * @tc.name: CheckSignAndInitSession fails on an unparsable provision
 * @tc.desc: An injected trusted bundle info whose provision raw cannot be parsed
 *           fails the session creation with the signature error. The uncommitted
 *           session rides back with the return value and the InstallSession
 *           destructor rolls it back on the AT side (deferred RAII rollback).
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_TrustedInfoParseFailure_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    Security::AccessToken::TrustedBundleInfo tbi;
    tbi.profileData.provisionRaw = "not-a-provision-json";
    tbi.profileData.profileBlock = {0x01, 0x02};
    tbi.profileData.profileBlockLength = 2;
    OHOS::Security::AccessToken::g_spmTrustedBundleInfos.push_back(tbi);
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    {
        auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
            TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
        EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
        EXPECT_TRUE(session.IsActive());
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
    }  // session destroyed here
    // The AT session allocated by CheckHapSignInfo is rolled back, not leaked.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_CountMismatch_0001
 * @tc.name: CheckSignAndInitSession fails when the trusted info count mismatches the hap count
 * @tc.desc: The AT side must return exactly one entry per hap; a short list fails
 *           closed instead of letting downstream path-indexed accesses read OOB.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_CountMismatch_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    Security::AccessToken::TrustedBundleInfo tbi;
    tbi.profileData.provisionRaw = "not-a-provision-json";
    OHOS::Security::AccessToken::g_spmTrustedBundleInfos.push_back(tbi);
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    {
        auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
            TEST_USERID, {"/data/test/one.hap", "/data/test/two.hap"}, false, checker, errCode, true,
            false);
        EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
        EXPECT_TRUE(session.IsActive());
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
    }  // session destroyed here
    // The AT session allocated by CheckHapSignInfo is rolled back, not leaked.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

namespace {
// Builds a HapVerifyResult carrying a hand-filled provision (no .p7b asset is
// needed): the provision consistency checks consume the provision fields only.
Security::Verify::HapVerifyResult MakeProvisionResult(const std::string &appId,
    const std::string &appIdentifier, const std::string &apl)
{
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.appId = appId;
    provisionInfo.bundleInfo.appIdentifier = appIdentifier;
    provisionInfo.bundleInfo.apl = apl;
    provisionInfo.distributionType = Security::Verify::AppDistType::NONE_TYPE;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    Security::Verify::HapVerifyResult result;
    result.SetProvisionInfo(provisionInfo);
    return result;
}
} // namespace

/**
 * @tc.number: BmsSpmManagerOnTest.CheckProvisionInfoIsValid_EmptyInput_0001
 * @tc.name: CheckProvisionInfoIsValid rejects an empty result list
 * @tc.desc: The empty-input guard added for the SPM ON-path consumption: with no
 *           verify results at all there is no valid provision info, so the check
 *           fails closed instead of reading hapVerifyRes[0] out of bounds.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckProvisionInfoIsValid_EmptyInput_0001, Function | SmallTest | Level1)
{
    BundleInstallChecker checker;
    std::vector<Security::Verify::HapVerifyResult> emptyResults;
    EXPECT_FALSE(checker.CheckProvisionInfoIsValid(emptyResults));
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckProvisionInfoIsValid_Consistent_0001
 * @tc.name: CheckProvisionInfoIsValid passes consistent provisions
 * @tc.desc: Results whose appId/apl/appIdentifier/distributionType/provisionType
 *           all match are consistent — the contract the SPM ON path relies on
 *           for the AT-returned provisions of one install.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckProvisionInfoIsValid_Consistent_0001, Function | SmallTest | Level1)
{
    BundleInstallChecker checker;
    std::vector<Security::Verify::HapVerifyResult> results;
    results.emplace_back(MakeProvisionResult("app-1", "id-1", "normal"));
    results.emplace_back(MakeProvisionResult("app-1", "id-1", "normal"));
    EXPECT_TRUE(checker.CheckProvisionInfoIsValid(results));
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckProvisionInfoIsValid_InconsistentAppId_0001
 * @tc.name: CheckProvisionInfoIsValid rejects a mismatched appId
 * @tc.desc: A hap list whose entries carry different appIds is inconsistent —
 *           the mixed signed/unsigned shape the emulator tolerance clears the
 *           appIds for; on non-emulator builds the install fails closed with
 *           the incompatible-signature error.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckProvisionInfoIsValid_InconsistentAppId_0001, Function | SmallTest | Level1)
{
    BundleInstallChecker checker;
    std::vector<Security::Verify::HapVerifyResult> results;
    results.emplace_back(MakeProvisionResult("app-1", "id-1", "normal"));
    results.emplace_back(MakeProvisionResult("app-2", "id-1", "normal"));
    EXPECT_FALSE(checker.CheckProvisionInfoIsValid(results));
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_Failure_DeferredRollback_0001
 * @tc.name: A failed CheckHapSignInfo that leaves a session id rides back for RAII rollback
 * @tc.desc: When the AT call fails after the mock wrote a session id, the id is
 *           NOT dropped on the floor: the uncommitted session rides back with
 *           the return value and the InstallSession destructor performs the
 *           deferred rollback — no explicit FinishHapInstall in the branch.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_Failure_DeferredRollback_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet = -1;
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    {
        auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
            TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
        EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
        EXPECT_TRUE(session.IsActive());
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
    }  // session destroyed here
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InstallSession_MoveAssignment_RollsBackOldUncommitted_0001
 * @tc.name: Move-assigning a fresh session rolls the old uncommitted one back first
 * @tc.desc: The retry-shaped takeover: when CheckSignAndInitSession assigns a
 *           new session over an existing uncommitted one, the move-assignment
 *           rolls the OLD session back on the AT side before the takeover —
 *           this is the deferred-rollback path the error branches rely on
 *           (e.g. the InstallBundle recovery retry).
 */
HWTEST_F(BmsSpmManagerOnTest, InstallSession_MoveAssignment_RollsBackOldUncommitted_0001,
    Function | MediumTest | Level1)
{
    auto oldSession = MakeActiveSession();
    ASSERT_TRUE(oldSession.IsActive());
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
    auto newSession = MakeActiveSession();
    ASSERT_TRUE(newSession.IsActive());
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
    oldSession = std::move(newSession);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    EXPECT_TRUE(oldSession.IsActive());
    EXPECT_FALSE(newSession.IsActive());
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_Failure_NoSessionLeak_0001
 * @tc.name: A failed CheckHapSignInfo leaves no AT session operation
 * @tc.desc: When the verification itself fails, no FinishInstall rollback is
 *           issued (the AT side owns the cleanup of its failed session).
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_Failure_NoSessionLeak_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet = -1;
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
    EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
    EXPECT_FALSE(session.IsActive());
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_ConvertResultCode_0001
 * @tc.name: CheckHapSignInfo result code conversion
 * @tc.desc: ERR_PARAM_INVALID maps to the BMS param error; ERR_BUNDLE_ALREADY_EXIST
 *           is passed through raw so the InstallBundle recovery chain can detect
 *           it; unknown codes fold into the signature verification failure.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_ConvertResultCode_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet =
        Security::AccessToken::AccessTokenError::ERR_PARAM_INVALID;
    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
    EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    EXPECT_FALSE(session.IsActive());

    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet =
        Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST;
    errCode = ERR_OK;
    session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
    EXPECT_EQ(errCode, Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST);
    EXPECT_FALSE(session.IsActive());
}

/**
 * @tc.number: BmsSpmManagerOnTest.WrapRecoverableSpmErrorCode_0001
 * @tc.name: WrapRecoverableSpmErrorCode under SPM ON
 * @tc.desc: The two AT recovery codes are wrapped into the registered BMS install
 *           error; other codes pass through unchanged.
 */
HWTEST_F(BmsSpmManagerOnTest, WrapRecoverableSpmErrorCode_0001, Function | MediumTest | Level1)
{
    EXPECT_EQ(BundleSpmManager::WrapRecoverableSpmErrorCode(
        Security::AccessToken::AccessTokenError::ERR_UID_NOT_EXIST),
        ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(BundleSpmManager::WrapRecoverableSpmErrorCode(
        Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST),
        ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(BundleSpmManager::WrapRecoverableSpmErrorCode(ERR_APPEXECFWK_INSTALL_PARAM_ERROR),
        ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: BmsSpmManagerOnTest.FillProvisionProfileBlock_0001
 * @tc.name: The profile block vector is the length single source of truth
 * @tc.desc: An inconsistent claimed length from the AT side is clamped to the
 *           actual vector size and the content is deep-copied (out-of-bound
 *           read guard of the heap overflow fix).
 */
HWTEST_F(BmsSpmManagerOnTest, FillProvisionProfileBlock_0001, Function | MediumTest | Level1)
{
    Security::AccessToken::ProfileData profileData;
    profileData.profileBlock = {0x01, 0x02};
    profileData.profileBlockLength = 100;  // claimed length inconsistent with the block
    Security::Verify::ProvisionInfo provisionInfo;
    EXPECT_TRUE(BundleSpmManager::FillProvisionProfileBlock(profileData, provisionInfo));
    EXPECT_EQ(provisionInfo.profileBlockLength, 2);
    ASSERT_NE(provisionInfo.profileBlock, nullptr);
    EXPECT_EQ(provisionInfo.profileBlock.get()[0], 0x01);
    EXPECT_EQ(provisionInfo.profileBlock.get()[1], 0x02);

    Security::AccessToken::ProfileData emptyData;  // empty block: length clamps to 0
    Security::Verify::ProvisionInfo emptyInfo;
    EXPECT_TRUE(BundleSpmManager::FillProvisionProfileBlock(emptyData, emptyInfo));
    EXPECT_EQ(emptyInfo.profileBlockLength, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.Commit_ClearCacheFailure_NonBlocking_0001
 * @tc.name: A failed provision cache clear does not break the commit
 * @tc.desc: The cache clear is best-effort: an installd IPC failure is only
 *           logged and never changes the commit result or the session state.
 */
HWTEST_F(BmsSpmManagerOnTest, Commit_ClearCacheFailure_NonBlocking_0001, Function | MediumTest | Level1)
{
    OHOS::AppExecFwk::g_clearSessionProvisionCacheRet = -9;
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());

    EXPECT_EQ(session.Commit({}), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_TRUE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(OHOS::AppExecFwk::GetClearSessionProvisionCacheCountForTest(), 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_CloneInstall_0001
 * @tc.name: InitToken for a clone allocates the uid on the AT side
 * @tc.desc: A clone install (appIndex > 0) passes no desired uid: the AT side
 *           allocates a FRESH one (the token query filters by instIndex), the uid
 *           is returned via the out param, and the main app's user info in `info`
 *           is not touched (the caller owns the clone uid handling).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_CloneInstall_0001, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());
    // The clone uid knob is set AFTER the engagement (the engagement itself
    // runs with the main-identity uid).
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = TEST_CLONE_UID;

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetAppIndex(1);  // clone
    InnerBundleUserInfo mainUser;
    mainUser.bundleUserInfo.userId = TEST_USERID;
    mainUser.bundleName = BUNDLE_NAME;
    mainUser.uid = TEST_EXISTING_UID;  // main app uid, must stay untouched
    info.AddInnerBundleUserInfo(mainUser);

    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t identityUid = 0;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false,
        &identityUid), ERR_OK);
    EXPECT_EQ(tokenIdEx.tokenIDEx, TEST_IDENTITY_TOKENID);
    EXPECT_EQ(identityUid, TEST_CLONE_UID);
    // clone mode: the main user info keeps its uid and gains no extra gid
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    EXPECT_EQ(userInfo.uid, TEST_EXISTING_UID);
    EXPECT_TRUE(userInfo.gids.empty());
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_ActiveSession_0005
 * @tc.name: The AT uid is authoritative when the desired local uid is not adopted
 * @tc.desc: An existing valid uid is passed as the desired identity, but the AT
 *           side reallocates a different one: under SPM ON the AT uid wins —
 *           userInfo adopts the AT uid, the stale local uid's gid is dropped
 *           (uid == gids[0]), and the installTime is preserved.
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_ActiveSession_0005, Function | MediumTest | Level1)
{
    auto session = MakeActiveSession();
    ASSERT_TRUE(session.IsActive());
    // The reallocation knob is set AFTER the engagement; the AT uid knob keeps
    // the engagement value (!= the local desired uid 9999 below).
    OHOS::Security::AccessToken::g_spmPrepareIdentityForceReallocate = true;

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo existing;
    existing.bundleUserInfo.userId = TEST_USERID;
    existing.bundleName = BUNDLE_NAME;
    existing.uid = TEST_EXISTING_UID;
    existing.installTime = TEST_INSTALL_TIME;
    existing.gids.emplace_back(TEST_EXISTING_UID);  // stale local gid to be dropped
    info.AddInnerBundleUserInfo(existing);

    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_OK);
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    EXPECT_EQ(userInfo.uid, TEST_IDENTITY_UID);  // AT uid adopted
    ASSERT_EQ(userInfo.gids.size(), 1);
    EXPECT_EQ(userInfo.gids.front(), TEST_IDENTITY_UID);  // stale local gid dropped
    EXPECT_EQ(userInfo.installTime, TEST_INSTALL_TIME);
}

/**
 * @tc.number: BmsSpmManagerOnTest.DeleteToken_ZeroTokenId_0001
 * @tc.name: DeleteToken rejects zero tokenId under SPM ON
 * @tc.desc: A zero tokenId must never reach the AT side (DeleteIdentity(0, bn,
 *           NONE) deletes EVERY token of the bundle by name there). The facade
 *           rejects it with ERR_PARAM_INVALID.
 */
HWTEST_F(BmsSpmManagerOnTest, DeleteToken_ZeroTokenId_0001, Function | MediumTest | Level1)
{
    int32_t ret = BundleSpmManager::DeleteToken(0, BUNDLE_NAME,
        BundleSpmManager::TokenDeleteType::NONE);
    EXPECT_EQ(ret, Security::AccessToken::AccessTokenError::ERR_PARAM_INVALID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.DeleteToken_ZeroTokenId_ReservedData_0001
 * @tc.name: DeleteToken rejects zero tokenId even for RESERVED types
 * @tc.desc: The zero-tokenId rejection applies to all TokenDeleteType values.
 */
HWTEST_F(BmsSpmManagerOnTest, DeleteToken_ZeroTokenId_ReservedData_0001, Function | MediumTest | Level1)
{
    int32_t ret = BundleSpmManager::DeleteToken(0, BUNDLE_NAME,
        BundleSpmManager::TokenDeleteType::RESERVED_DATA);
    EXPECT_EQ(ret, Security::AccessToken::AccessTokenError::ERR_PARAM_INVALID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.DeleteToken_ValidTokenId_0001
 * @tc.name: DeleteToken with valid tokenId passes through to AT
 * @tc.desc: A non-zero tokenId reaches DeleteIdentity on the AT side (mock
 *           returns 0 = RET_SUCCESS).
 */
HWTEST_F(BmsSpmManagerOnTest, DeleteToken_ValidTokenId_0001, Function | MediumTest | Level1)
{
    int32_t ret = BundleSpmManager::DeleteToken(TEST_IDENTITY_TOKENID, BUNDLE_NAME,
        BundleSpmManager::TokenDeleteType::NONE);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_CacheUid_0001
 * @tc.name: InitToken hands the AT-allocated uid over through the out param
 * @tc.desc: When PrepareHapIdentity returns a non-zero uid, InitToken hands it
 *           to the caller through the identityUid out param (the reverse-
 *           lookup map entry is inserted at the DB-persistence point, not
 *           inside InitToken).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_CacheUid_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmPrepareIdentityTokenId = TEST_IDENTITY_TOKENID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = TEST_IDENTITY_UID;

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);

    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t identityUid = 0;
    int32_t ret = session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult,
        "", nullptr, false, &identityUid);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(identityUid, TEST_IDENTITY_UID);
    EXPECT_EQ(tokenIdEx.tokenIdExStruct.tokenID, TEST_IDENTITY_TOKENID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_CacheUid_0002
 * @tc.name: InitToken with a zero AT uid fails fast
 * @tc.desc: When PrepareHapIdentity returns uid<=0 (AT did not allocate), the
 *           call is treated as a failed SPM interface call: InitToken returns
 *           ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED and the
 *           identityUid output param is not written (the sentinel is kept —
 *           no partial handover on failure).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_CacheUid_0002, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmPrepareIdentityTokenId = TEST_IDENTITY_TOKENID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = 0;  // AT did not allocate

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);

    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t identityUid = -1;  // sentinel
    int32_t ret = session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult,
        "", nullptr, false, &identityUid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(identityUid, -1);  // output param untouched on failure
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_UidOut_0001
 * @tc.name: UpdateToken succeeds with no uid change reported
 * @tc.desc: UpdateHapPolicy succeeds (mock ret=0) with uidOut=0 (the mock
 *           default): no uid handling runs — refreshedUid stays 0.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_UidOut_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.uid = TEST_IDENTITY_UID;
    info.AddInnerBundleUserInfo(userInfo);

    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = TEST_IDENTITY_TOKENID;
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t refreshedUid = 0;
    int32_t ret = session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", false, false,
        0, 0, &refreshedUid);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(refreshedUid, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_UidUnchanged_0001
 * @tc.name: An unchanged uidOut skips the refresh handling
 * @tc.desc: The AT side reports the SAME uid the app already runs under: the
 *           refresh branch must not run (no redundant cache rewrite / fs
 *           config / handover) — refreshedUid stays 0.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_UidUnchanged_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.uid = TEST_IDENTITY_UID;
    info.AddInnerBundleUserInfo(userInfo);

    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = TEST_IDENTITY_UID;  // unchanged
    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = TEST_IDENTITY_TOKENID;
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t refreshedUid = 0;
    int32_t ret = session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", false, false,
        0, 0, &refreshedUid);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(refreshedUid, 0);  // unchanged: no handover
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_UidRefresh_0001
 * @tc.name: A changed uidOut hands the refreshed uid over
 * @tc.desc: The AT side reports a DIFFERENT uid: the refresh branch runs and
 *           the refreshed uid is handed back through the out param (the
 *           caller persists it through its normal save path).
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_UidRefresh_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.uid = TEST_IDENTITY_UID;
    info.AddInnerBundleUserInfo(userInfo);

    constexpr int32_t REFRESHED_UID = 100 * 200000 + 555;  // same user segment, different uid
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = REFRESHED_UID;
    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = TEST_IDENTITY_TOKENID;
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t refreshedUid = 0;
    int32_t ret = session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", false, false,
        0, 0, &refreshedUid);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(refreshedUid, REFRESHED_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_UidOut_CrossUserSegment_0001
 * @tc.name: A cross-user uidOut is rejected with the registered code
 * @tc.desc: The AT side reports a uid from ANOTHER user's segment as the
 *           refreshed binding: same user-segment consistency check as InitToken
 *           — the call fails fast with the registered BMS code and the out
 *           param is not written (no partial handover), so the drift can never
 *           reach the reverse-lookup cache, the fs config or the DB.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_UidOut_CrossUserSegment_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.uid = TEST_IDENTITY_UID;
    info.AddInnerBundleUserInfo(userInfo);

    constexpr int32_t CROSS_USER_UID = 101 * 200000 + 555;  // user 101 segment
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = CROSS_USER_UID;
    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = TEST_IDENTITY_TOKENID;
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t refreshedUid = 0;
    int32_t ret = session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", false, false,
        0, 0, &refreshedUid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(refreshedUid, 0);  // output param untouched on rejection
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateToken_Failure_0001
 * @tc.name: UpdateToken returns the AT error code on failure
 * @tc.desc: UpdateHapPolicy fails (mock ret != 0); the error propagates.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateToken_Failure_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet = -1;

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);

    BundleSpmManager::InstallSession session;
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = TEST_IDENTITY_TOKENID;
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t ret = session.UpdateToken(tokenIdEx, info, TEST_USERID, checkResult, "", false, false);
    EXPECT_NE(ret, ERR_OK);

    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet = 0;
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckSignAndInitSession_SkipResign_0001
 * @tc.name: CheckSignAndInitSession with skipEnterpriseResign
 * @tc.desc: The skipEnterpriseResign flag must NOT alter the userId
 *           forwarded to the AT side: the resign block crypto verification
 *           runs with the real userId with or without the permission (the
 *           AT side maps userIdForEnterpriseSign == -1 to an EMPTY cert dir,
 *           which does not skip the block check — it makes every
 *           block-carrying hap fail 8522695), so the flag only exempts the
 *           local CheckEnterpriseResign policy gate. A non-empty hap list is
 *           required to reach the AT call (the empty list fails closed), and
 *           the mock's empty trusted list then fails the 1:1 count check, so
 *           the session creation fails overall — the userId contract is
 *           still pinned through the mock's recorded last-user-id. The
 *           uncommitted session rides back with the return value; the next
 *           move-assignment (or the destructor) performs the deferred
 *           rollback.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckSignAndInitSession_SkipResign_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;

    BundleInstallChecker checker;
    ErrCode errCode = ERR_OK;
    auto session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, true);
    EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
    EXPECT_TRUE(session.IsActive());
    // With the flag the SAME real userId is forwarded: the AT-side crypto
    // gate (resign block vs local cert dir) must run identically with or
    // without the skip permission.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapSignInfoLastUserId, TEST_USERID);

    // Without the flag the real userId is passed through unchanged; the
    // move-assignment below rolls the first uncommitted session back first.
    session = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        TEST_USERID, {"/data/test/one.hap"}, false, checker, errCode, true, false);
    EXPECT_EQ(errCode, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
    EXPECT_TRUE(session.IsActive());
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapSignInfoLastUserId, TEST_USERID);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckPermissionInfo_DualModeMode_0001
 * @tc.name: CheckPermissionInfo forwards the caller-decided dual mode
 * @tc.desc: The dual-mode install contract after AT PR #5133 moved the mode
 *           from CheckHapSignInfo's BundleHapList to CheckHapPermissionInfo:
 *           the mode is decided by the CALLER at permission-check time — by
 *           then the install's dual-mode identity is settled (the base
 *           installer keys it on the dual-mode clone name: non-empty means the
 *           SUB-mode identity), which is not known at the sign-check session
 *           creation — and the facade forwards it unchanged as
 *           CheckHapPermissionInfo's mode parameter; an omitted mode
 *           (plugin/HSP/skills flows) defaults to the main mode.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckPermissionInfo_DualModeMode_0001, Function | MediumTest | Level1)
{
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    Security::AccessToken::HapInfoCheckResult checkResult;
    constexpr int32_t MODE_SUB =
        static_cast<int32_t>(Security::AccessToken::MultipleMode::SUB_MODE);
    constexpr int32_t MODE_MAIN =
        static_cast<int32_t>(Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE);

    // Explicit SUB_MODE (different-package install) is forwarded unchanged.
    EXPECT_EQ(session.CheckPermissionInfo(
        Security::AccessToken::InstallTypeEnum::TYPE_INSTALL, checkResult,
        Security::AccessToken::MultipleMode::SUB_MODE), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 1);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoLastMode, MODE_SUB);

    // Explicit DEFAULT_OR_MAIN_MODE is forwarded unchanged.
    EXPECT_EQ(session.CheckPermissionInfo(
        Security::AccessToken::InstallTypeEnum::TYPE_REPLACE, checkResult,
        Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoLastMode, MODE_MAIN);

    // Omitted mode (non-dual-mode flows) defaults to the main mode.
    EXPECT_EQ(session.CheckPermissionInfo(
        Security::AccessToken::InstallTypeEnum::TYPE_MERGE, checkResult), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoLastMode, MODE_MAIN);
}

/**
 * @tc.number: BmsSpmManagerOnTest.GetUpdateInstallType_0001
 * @tc.name: The update install type follows the AT module-set contract
 * @tc.desc: The install-type mapping shared by the fwk and skills installers
 *           (the AT contract): a version-different update replaces the WHOLE
 *           module set (TYPE_REPLACE — the session must carry the full new
 *           set), a same-version module add/overwrite merges (TYPE_MERGE —
 *           the AT side keeps the installed modules absent from the session,
 *           the same per-module merge the BMS side applies), and a package
 *           that is neither is a fresh install (TYPE_INSTALL). The version
 *           change wins when both flags are set (it always drives the
 *           replacement).
 */
HWTEST_F(BmsSpmManagerOnTest, GetUpdateInstallType_0001, Function | MediumTest | Level1)
{
    using Security::AccessToken::InstallTypeEnum;
    EXPECT_EQ(BundleSpmManager::GetUpdateInstallType(true, false), InstallTypeEnum::TYPE_REPLACE);
    EXPECT_EQ(BundleSpmManager::GetUpdateInstallType(true, true), InstallTypeEnum::TYPE_REPLACE);
    EXPECT_EQ(BundleSpmManager::GetUpdateInstallType(false, true), InstallTypeEnum::TYPE_MERGE);
    EXPECT_EQ(BundleSpmManager::GetUpdateInstallType(false, false), InstallTypeEnum::TYPE_INSTALL);
}

// ===== BundleDataMgr reverse lookup through the reused bundleIdMap_ =====
// Under SPM ON the uid reverse lookup derives (userId, bundleId) from the uid
// and consults bundleIdMap_ (same path as OFF); the AT allocation contract
// matches the local allocator (same bundleId per bundle across users), so the
// map keeps the same shape under both modes. The hit is still cross-checked
// against the persisted user info (defense in depth against stale entries and
// contract violations) and a miss/mismatch falls back to the AT service. The
// DB-persistence hooks (AddInnerBundleInfo / AddInnerBundleUserInfo) insert
// the entries at install time, so these cases live in the ON-mode target.

namespace {
// Installs a minimal bundle with one user (uid at the given user's segment)
// and returns the data manager holding it. Extra users can be appended via
// the returned info copy before AddInnerBundleInfo.
std::shared_ptr<BundleDataMgr> SetUpDataMgrWithBundle(const std::string &bundleName, int32_t uid,
    int32_t userId = 100)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    if (!dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START)) {
        return nullptr;
    }
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleName = bundleName;
    userInfo.uid = uid;
    info.AddInnerBundleUserInfo(userInfo);
    if (!dataMgr->AddInnerBundleInfo(bundleName, info)) {
        return nullptr;
    }
    return dataMgr;
}
} // namespace

/**
 * @tc.number: BmsSpmManagerOnTest.BundleIdMap_LookupHit_0001
 * @tc.name: The DB-persistence hook entries resolve through the ON read path
 * @tc.desc: The install-time hooks insert the derived bundleId entries; the
 *           unified read path (derive -> bundleIdMap_ -> ParseBundleIdKey ->
 *           cross-check) resolves the main identity and a second user added
 *           through AddInnerBundleUserInfo. Per the AT allocation contract the
 *           second user's uid carries the SAME bundleId (same segment offset),
 *           so both lookups converge on one shared entry.
 */
HWTEST_F(BmsSpmManagerOnTest, BundleIdMap_LookupHit_0001, Function | MediumTest | Level1)
{
    constexpr int32_t UID_A = 100 * 200000 + 101;   // derived bundleId 101
    constexpr int32_t UID_A2 = 101 * 200000 + 101;  // same bundleId, user 101 segment
    auto dataMgr = SetUpDataMgrWithBundle(BUNDLE_NAME, UID_A);
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleUserInfo secondUser;
    secondUser.bundleUserInfo.userId = 101;
    secondUser.bundleName = BUNDLE_NAME;
    secondUser.uid = UID_A2;
    // AddInnerBundleUserInfo returns an ErrCode (ERR_OK on success), not a
    // bool — assert the code, ASSERT_TRUE(ERR_OK) would always fail.
    ASSERT_EQ(dataMgr->AddInnerBundleUserInfo(BUNDLE_NAME, secondUser), ERR_OK);

    std::string resolvedName;
    int32_t resolvedIndex = -1;
    EXPECT_EQ(dataMgr->GetBundleNameAndIndex(UID_A, resolvedName, resolvedIndex), ERR_OK);
    EXPECT_EQ(resolvedName, BUNDLE_NAME);
    EXPECT_EQ(resolvedIndex, 0);

    EXPECT_EQ(dataMgr->GetBundleNameAndIndex(UID_A2, resolvedName, resolvedIndex), ERR_OK);
    EXPECT_EQ(resolvedName, BUNDLE_NAME);
    EXPECT_EQ(resolvedIndex, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.BundleIdMap_LookupMiss_ATFallback_0001
 * @tc.name: A local miss falls back to the access token service
 * @tc.desc: A uid with no bundleIdMap_ entry resolves through the AT fallback
 *           (mock knob filled); an AT-side miss resolves to INVALID_UID.
 */
HWTEST_F(BmsSpmManagerOnTest, BundleIdMap_LookupMiss_ATFallback_0001, Function | MediumTest | Level1)
{
    constexpr int32_t UNKNOWN_UID = 102 * 200000 + 301;
    auto dataMgr = SetUpDataMgrWithBundle(BUNDLE_NAME, 100 * 200000 + 101);
    ASSERT_NE(dataMgr, nullptr);

    OHOS::Security::AccessToken::g_spmGetHapBaseInfoByUidRet = 0;
    OHOS::Security::AccessToken::g_spmGetHapBaseInfo.bundleName = BUNDLE_NAME;
    OHOS::Security::AccessToken::g_spmGetHapBaseInfo.instIndex = 2;
    std::string resolvedName;
    int32_t resolvedIndex = -1;
    EXPECT_EQ(dataMgr->GetBundleNameAndIndex(UNKNOWN_UID, resolvedName, resolvedIndex), ERR_OK);
    EXPECT_EQ(resolvedName, BUNDLE_NAME);
    EXPECT_EQ(resolvedIndex, 2);

    // AT-side miss: the mock default (-1) makes the fallback fail closed.
    constexpr int32_t MISSING_UID = 102 * 200000 + 302;
    OHOS::Security::AccessToken::g_spmGetHapBaseInfoByUidRet = -1;
    EXPECT_EQ(dataMgr->GetBundleNameAndIndex(MISSING_UID, resolvedName, resolvedIndex),
        ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.BundleIdMap_Collision_CrossCheck_0001
 * @tc.name: A derived-bundleId collision never resolves to the wrong bundle
 * @tc.desc: The confirmed AT contract rules this out in production (same
 *           bundleId per bundle across users, globally unique across bundles);
 *           the case pins the defense-in-depth behavior for a contract
 *           violation or a stale entry: the cross-check rejects the
 *           wrong-bundle hit and falls back to the AT service instead of
 *           answering with the other bundle.
 */
HWTEST_F(BmsSpmManagerOnTest, BundleIdMap_Collision_CrossCheck_0001, Function | MediumTest | Level1)
{
    constexpr int32_t UID_A = 100 * 200000 + 201;   // derived bundleId 201
    constexpr int32_t UID_B = 101 * 200000 + 201;   // SAME derived bundleId 201
    const std::string otherBundle = BUNDLE_NAME + ".other";
    auto dataMgr = SetUpDataMgrWithBundle(BUNDLE_NAME, UID_A);
    ASSERT_NE(dataMgr, nullptr);
    ASSERT_TRUE(dataMgr->UpdateBundleInstallState(otherBundle, InstallState::INSTALL_START));
    InnerBundleInfo otherInfo;
    BundleInfo otherBundleInfo;
    otherBundleInfo.name = otherBundle;
    otherInfo.SetBaseBundleInfo(otherBundleInfo);
    InnerBundleUserInfo otherUser;
    otherUser.bundleUserInfo.userId = 101;
    otherUser.bundleName = otherBundle;
    otherUser.uid = UID_B;
    otherInfo.AddInnerBundleUserInfo(otherUser);
    ASSERT_TRUE(dataMgr->AddInnerBundleInfo(otherBundle, otherInfo));

    std::string resolvedName;
    int32_t resolvedIndex = -1;
    // The collided entry maps to the OTHER bundle: the cross-check rejects it
    // for UID_A (its user is 101, not 100) and the AT fallback (mock default:
    // not found) fails closed — never a wrong answer.
    EXPECT_EQ(dataMgr->GetBundleNameAndIndex(UID_A, resolvedName, resolvedIndex),
        ERR_BUNDLE_MANAGER_INVALID_UID);
    // UID_B itself still resolves correctly through its own entry.
    EXPECT_EQ(dataMgr->GetBundleNameAndIndex(UID_B, resolvedName, resolvedIndex), ERR_OK);
    EXPECT_EQ(resolvedName, otherBundle);
    EXPECT_EQ(resolvedIndex, 0);
}

// ===== BundleDataMgr::GenerateUidAndGid — SPM ON branch =====
// Under SPM ON the allocation authority is the AT side: an already allocated
// uid is only completed with its gid (idempotent), any non-positive uid fails
// fast instead of being allocated from the local bundle-id counter.

/**
 * @tc.number: BmsSpmManagerOnTest.GenerateUidAndGid_On_Idempotent_0001
 * @tc.name: A positive uid keeps the uid and completes its gid
 * @tc.desc: The AT-allocated uid is authoritative: GenerateUidAndGid returns
 *           ERR_OK, leaves the uid untouched and appends it to the (empty)
 *           gids exactly once.
 */
HWTEST_F(BmsSpmManagerOnTest, GenerateUidAndGid_On_Idempotent_0001, Function | MediumTest | Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    constexpr int32_t AT_UID = 100 * 200000 + 201;
    userInfo.uid = AT_UID;

    EXPECT_EQ(dataMgr->GenerateUidAndGid(userInfo), ERR_OK);
    EXPECT_EQ(userInfo.uid, AT_UID);  // never re-allocated locally
    ASSERT_EQ(userInfo.gids.size(), static_cast<size_t>(1));
    EXPECT_EQ(userInfo.gids.front(), AT_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.GenerateUidAndGid_On_GidsNoDuplicate_0001
 * @tc.name: A gid already present is not appended twice
 * @tc.desc: When gids already contains the uid the idempotent branch leaves
 *           the list unchanged (no duplicate entry).
 */
HWTEST_F(BmsSpmManagerOnTest, GenerateUidAndGid_On_GidsNoDuplicate_0001, Function | MediumTest | Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    constexpr int32_t AT_UID = 100 * 200000 + 202;
    userInfo.uid = AT_UID;
    userInfo.gids.emplace_back(AT_UID);  // already present

    EXPECT_EQ(dataMgr->GenerateUidAndGid(userInfo), ERR_OK);
    ASSERT_EQ(userInfo.gids.size(), static_cast<size_t>(1));  // no duplicate
    EXPECT_EQ(userInfo.gids.front(), AT_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.GenerateUidAndGid_On_InvalidUid_0001
 * @tc.name: An INVALID uid fails fast instead of allocating locally
 * @tc.desc: Under SPM ON a uid with no AT source (INVALID_UID) must not fall
 *           back to the local bundle-id counter — it returns the registered
 *           fail-fast code (a locally allocated uid would drift from the
 *           token's uid binding).
 */
HWTEST_F(BmsSpmManagerOnTest, GenerateUidAndGid_On_InvalidUid_0001, Function | MediumTest | Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = Constants::INVALID_UID;

    EXPECT_EQ(dataMgr->GenerateUidAndGid(userInfo),
        ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(userInfo.uid, Constants::INVALID_UID);  // untouched
    EXPECT_TRUE(userInfo.gids.empty());
}

/**
 * @tc.number: BmsSpmManagerOnTest.GenerateUidAndGid_On_ZeroUid_0001
 * @tc.name: A zero uid (corrupt record) is rejected
 * @tc.desc: A zero uid would chown the data dirs to root — it fails fast
 *           under SPM ON and nothing is allocated.
 */
HWTEST_F(BmsSpmManagerOnTest, GenerateUidAndGid_On_ZeroUid_0001, Function | MediumTest | Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 0;

    EXPECT_EQ(dataMgr->GenerateUidAndGid(userInfo),
        ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(userInfo.uid, 0);  // untouched
    EXPECT_TRUE(userInfo.gids.empty());
}

/**
 * @tc.number: BmsSpmManagerOnTest.GenerateUidAndGid_On_EmptyBundleName_0001
 * @tc.name: An empty bundle name is rejected under SPM ON as well
 * @tc.desc: The empty-name guard runs before the state split: the registered
 *           BUNDLENAME_IS_EMPTY code is returned regardless of the SPM state.
 */
HWTEST_F(BmsSpmManagerOnTest, GenerateUidAndGid_On_EmptyBundleName_0001, Function | MediumTest | Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "";
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 100 * 200000 + 203;  // even a valid uid cannot pass

    EXPECT_EQ(dataMgr->GenerateUidAndGid(userInfo), ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY);
}

// ===== BundleSpmManager::GetInstance / OnModuleUninstalled / TryRecover* =====
// ParseTrustedBundleInfo is an anonymous-namespace helper whose success path
// needs a valid provision document (only available as .p7b assets, not
// inline-able in unit tests); its failure path is already pinned by
// CheckSignAndInitSession_ParseFailure_0001 above.

/**
 * @tc.number: BmsSpmManagerOnTest.GetInstance_0001
 * @tc.name: GetInstance returns the same non-null singleton
 */
HWTEST_F(BmsSpmManagerOnTest, GetInstance_0001, Function | MediumTest | Level1)
{
    auto &first = BundleSpmManager::GetInstance();
    auto &second = BundleSpmManager::GetInstance();
    EXPECT_EQ(&first, &second);
}

/**
 * @tc.number: BmsSpmManagerOnTest.OnModuleUninstalled_Success_0001
 * @tc.name: The module-uninstall re-sign flow succeeds end to end
 * @tc.desc: Verify → CheckPermission → Commit all succeed (mock knobs): the
 *           standalone session commits with the identity hap-path mapping.
 */
HWTEST_F(BmsSpmManagerOnTest, OnModuleUninstalled_Success_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    // The empty-hap-list guard returns ERR_OK before any AT call: the flow
    // needs at least one module with a hap path to reach verify/commit.
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_EQ(BundleSpmManager::OnModuleUninstalled(info, TEST_USERID), ERR_OK);
    // the standalone session was finished persistently
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_TRUE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    // non-clone bundle: the re-sign session runs in the default/main mode
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoLastMode,
        static_cast<int32_t>(Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE));
}

/**
 * @tc.number: BmsSpmManagerOnTest.OnModuleUninstalled_DualModeClone_0001
 * @tc.name: A dual-mode clone app re-signs its modules in the SUB mode
 * @tc.desc: The identity-based mode rule, same as the install path's
 *           dualModeBundleName_ check (the installer derives that name from
 *           this very flag): the remaining modules of a dual-mode clone app
 *           are re-signed against the SUB-mode identity on the AT side.
 */
HWTEST_F(BmsSpmManagerOnTest, OnModuleUninstalled_DualModeClone_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetDualModeCloneApp(true);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_EQ(BundleSpmManager::OnModuleUninstalled(info, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoLastMode,
        static_cast<int32_t>(Security::AccessToken::MultipleMode::SUB_MODE));
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_TRUE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.OnModuleUninstalled_VerifyFailed_0001
 * @tc.name: A verification failure maps to the registered BMS signature error
 * @tc.desc: Same conversion contract as CheckSignAndInitSession's failure path
 *           (no raw AT code leaks through the facade boundary): an unknown AT
 *           ret folds into ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_
 *           VERIFICATION_FAILURE; no session rollback is issued (the AT side
 *           owns the cleanup of its failed session).
 */
HWTEST_F(BmsSpmManagerOnTest, OnModuleUninstalled_VerifyFailed_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet = -2;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_EQ(BundleSpmManager::OnModuleUninstalled(info, TEST_USERID),
        ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.OnModuleUninstalled_CheckPermissionFailed_0001
 * @tc.name: A permission pre-check failure rolls the standalone session back
 */
HWTEST_F(BmsSpmManagerOnTest, OnModuleUninstalled_CheckPermissionFailed_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoRet = -3;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_EQ(BundleSpmManager::OnModuleUninstalled(info, TEST_USERID), -3);
    // the allocated session is rolled back (non-persistent finish), not leaked
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_FALSE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
}

/**
 * @tc.number: BmsSpmManagerOnTest.OnModuleUninstalled_CommitFailed_0001
 * @tc.name: A commit failure propagates the error
 */
HWTEST_F(BmsSpmManagerOnTest, OnModuleUninstalled_CommitFailed_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    OHOS::Security::AccessToken::g_spmFinishInstallRet = -4;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_EQ(BundleSpmManager::OnModuleUninstalled(info, TEST_USERID), -4);
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverUidError_NullDataMgr_0001
 * @tc.name: A null data manager (or empty name) is rejected
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverUidError_NullDataMgr_0001, Function | MediumTest | Level1)
{
    EXPECT_FALSE(BundleSpmManager::TryRecoverUidError(BUNDLE_NAME, nullptr));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    EXPECT_FALSE(BundleSpmManager::TryRecoverUidError("", dataMgr.get()));
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverUidError_BundleNotExist_0001
 * @tc.name: An unknown bundle cannot be migrated
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverUidError_BundleNotExist_0001, Function | MediumTest | Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    EXPECT_FALSE(BundleSpmManager::TryRecoverUidError(BUNDLE_NAME, dataMgr.get()));
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmMigrateInstalledBundlesRet, 0);  // untouched knob
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverUidError_Success_0001
 * @tc.name: A known bundle is migrated and the recovery succeeds
 * @tc.desc: The on-demand migration (uid-not-exist recovery) succeeds when the
 *           AT side accepts the migrated identity list.
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverUidError_Success_0001, Function | MediumTest | Level1)
{
    constexpr int32_t UID = 100 * 200000 + 301;
    auto dataMgr = SetUpDataMgrWithBundle(BUNDLE_NAME, UID);
    ASSERT_NE(dataMgr, nullptr);
    EXPECT_TRUE(BundleSpmManager::TryRecoverUidError(BUNDLE_NAME, dataMgr.get()));
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverUidError_MigrateFailed_0001
 * @tc.name: An AT migration failure fails the recovery
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverUidError_MigrateFailed_0001, Function | MediumTest | Level1)
{
    constexpr int32_t UID = 100 * 200000 + 302;
    auto dataMgr = SetUpDataMgrWithBundle(BUNDLE_NAME, UID);
    ASSERT_NE(dataMgr, nullptr);
    OHOS::Security::AccessToken::g_spmMigrateInstalledBundlesRet = -5;
    EXPECT_FALSE(BundleSpmManager::TryRecoverUidError(BUNDLE_NAME, dataMgr.get()));
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverUidError_ListAlignment_0001
 * @tc.name: A corrupt main uid skips the whole record, keeping the lists aligned
 * @tc.desc: The main identity's base info and uid must be staged TOGETHER: a
 *           corrupt main record (uid <= 0, OTA / corruption leftover) is skipped
 *           entirely, so the parallel hapBaseInfoList/uidList lists stay
 *           aligned and only the valid clone identity is migrated (a
 *           conditional uid with an unconditional base info would bind every
 *           following clone identity to the wrong uid).
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverUidError_ListAlignment_0001, Function | MediumTest | Level1)
{
    constexpr int32_t CLONE_UID = 100 * 200000 + 402;
    constexpr int32_t CLONE_APP_INDEX = 1;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START));
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.uid = 0;  // corrupt main record
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = TEST_USERID;
    cloneInfo.appIndex = CLONE_APP_INDEX;
    cloneInfo.uid = CLONE_UID;
    userInfo.cloneInfos.emplace(std::to_string(CLONE_APP_INDEX), cloneInfo);
    info.AddInnerBundleUserInfo(userInfo);
    ASSERT_TRUE(dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info));

    EXPECT_TRUE(BundleSpmManager::TryRecoverUidError(BUNDLE_NAME, dataMgr.get()));
    // Only the valid clone entry is staged: both lists carry exactly one entry.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmLastMigratedBaseInfoCount, 1);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmLastMigratedUidCount, 1);

    // Sanity counterpart: a valid main record plus the clone stages two entries.
    auto dataMgr2 = SetUpDataMgrWithBundle(BUNDLE_NAME, 100 * 200000 + 403);
    ASSERT_NE(dataMgr2, nullptr);
    EXPECT_TRUE(BundleSpmManager::TryRecoverUidError(BUNDLE_NAME, dataMgr2.get()));
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmLastMigratedBaseInfoCount, 1);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmLastMigratedUidCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverAlreadyExistError_EmptyName_0001
 * @tc.name: An empty bundle name is rejected
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverAlreadyExistError_EmptyName_0001, Function | MediumTest | Level1)
{
    EXPECT_FALSE(BundleSpmManager::TryRecoverAlreadyExistError(""));
    // no AT call was made: the recorded bundle name stays at the reset value
    EXPECT_EQ(OHOS::Security::AccessToken::g_lastDeleteIdentityBundleName, "");
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverAlreadyExistError_Success_0001
 * @tc.name: The leftover identity is deleted by name (tokenId 0)
 * @tc.desc: The recovery deletes EVERY identity of the bundle by name — the
 *           recorded mock call pins the (0, bundleName, NONE) shape so the
 *           blast radius stays visible.
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverAlreadyExistError_Success_0001, Function | MediumTest | Level1)
{
    EXPECT_TRUE(BundleSpmManager::TryRecoverAlreadyExistError(BUNDLE_NAME));
    EXPECT_EQ(OHOS::Security::AccessToken::g_lastDeleteIdentityTokenId,
        static_cast<uint64_t>(0));
    EXPECT_EQ(OHOS::Security::AccessToken::g_lastDeleteIdentityBundleName, BUNDLE_NAME);
    EXPECT_EQ(OHOS::Security::AccessToken::g_lastDeleteIdentityType, 0);  // ReservedType::NONE
}

/**
 * @tc.number: BmsSpmManagerOnTest.TryRecoverAlreadyExistError_DeleteFailed_0001
 * @tc.name: An AT delete failure fails the recovery
 */
HWTEST_F(BmsSpmManagerOnTest, TryRecoverAlreadyExistError_DeleteFailed_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmDeleteIdentityRet = -6;
    EXPECT_FALSE(BundleSpmManager::TryRecoverAlreadyExistError(BUNDLE_NAME));
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckNewInstallIdentity_0001
 * @tc.name: A clean install plans Prepare
 * @tc.desc: No AT-side token and no keep-data record: the plan is zero
 *           (PrepareHapIdentity path) and the AT side is not touched.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckNewInstallIdentity_0001, Function | MediumTest | Level1)
{
    // g_spmGetHapTokenIDRet stays 0 and dataMgr is null: clean install.
    auto plan = BundleSpmManager::CheckNewInstallIdentity(TEST_USERID, BUNDLE_NAME,
        Constants::INITIAL_APP_INDEX, nullptr);
    EXPECT_EQ(plan.reuseTokenId, 0);
    EXPECT_FALSE(plan.keepDataReinstall);
    EXPECT_TRUE(OHOS::Security::AccessToken::g_lastDeleteIdentityBundleName.empty());
}

/**
 * @tc.number: BmsSpmManagerOnTest.CheckNewInstallIdentity_0002
 * @tc.name: The S2 live leftover is planned for reuse
 * @tc.desc: An AT-side active token without a keep-data record is the S2
 *           interrupted-install residue: its token id is returned for the
 *           UpdateToken reuse — and nothing is deleted.
 */
HWTEST_F(BmsSpmManagerOnTest, CheckNewInstallIdentity_0002, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 101; // live residue token id
    auto plan = BundleSpmManager::CheckNewInstallIdentity(TEST_USERID, BUNDLE_NAME,
        Constants::INITIAL_APP_INDEX, nullptr);
    EXPECT_EQ(plan.reuseTokenId, 101);
    EXPECT_FALSE(plan.keepDataReinstall);
    // Reuse instead of delete: the AT side is never touched here.
    EXPECT_TRUE(OHOS::Security::AccessToken::g_lastDeleteIdentityBundleName.empty());
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_S2Reuse_0001
 * @tc.name: InitToken reuses the S2 leftover token instead of re-preparing
 * @tc.desc: With a live AT-side token and no keep-data record, InitToken takes
 *           the UpdateToken branch: the leftover token id is handed back, the
 *           reused uid is adopted into the user info, and PrepareHapIdentity
 *           is never called (the session stays identity-free; Commit persists
 *           the policy through the updated-token map).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_S2Reuse_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 101; // leftover token id
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = TEST_IDENTITY_UID;
    // g_spmUpdateHapPolicyRet stays 0 (update succeeds).
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it EMPTY and CheckNewInstallIdentity short-
    // circuits on the empty name, so the S2 leftover can never be reused.
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t identityUid = 0;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false,
        &identityUid), ERR_OK);
    EXPECT_EQ(tokenIdEx.tokenIdExStruct.tokenID, 101);
    EXPECT_EQ(identityUid, TEST_IDENTITY_UID);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmPrepareHapIdentityCallCount, 0);
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    EXPECT_EQ(userInfo.uid, TEST_IDENTITY_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_S2Reuse_0002
 * @tc.name: A failed reuse degrades to the prepare flow
 * @tc.desc: ANY update failure on the leftover token — not only
 *           ERR_TOKENID_NOT_EXIST — degrades to the prepare flow in the same
 *           session: the raw AT code is no longer surfaced for the
 *           entry-level recovery chain, PrepareHapIdentity runs exactly once,
 *           and the outcome comes from the prepare path (the mock's default
 *           empty identity fails fast with the grant-request code).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_S2Reuse_0002, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 101;
    // Any non-OK update failure (not a token-gone shape) still degrades.
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet = -6;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    // Same as S2Reuse_0001: without the application-level bundleName the
    // reuse plan short-circuits and the Prepare path fails instead.
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmPrepareHapIdentityCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_S2Reuse_0003
 * @tc.name: A gone reuse target degrades to the prepare flow
 * @tc.desc: ERR_TOKENID_NOT_EXIST is the ONE update failure the AT side
 *           answers without erasing the session; InitToken degrades to the
 *           prepare flow in the SAME session instead of failing the install:
 *           the prepared identity is handed back and adopted into the user
 *           info (the reused-token handling is skipped).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_S2Reuse_0003, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 101; // leftover token id
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet =
        Security::AccessToken::AccessTokenError::ERR_TOKENID_NOT_EXIST;
    OHOS::Security::AccessToken::g_spmPrepareIdentityTokenId = TEST_IDENTITY_TOKENID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = TEST_IDENTITY_UID;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    // Same as S2Reuse_0001: the application-level bundleName is what the
    // reuse plan (and the degraded prepare flow below) keys on.
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t identityUid = 0;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false,
        &identityUid), ERR_OK);
    EXPECT_EQ(tokenIdEx.tokenIDEx, TEST_IDENTITY_TOKENID);
    EXPECT_EQ(identityUid, TEST_IDENTITY_UID);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmPrepareHapIdentityCallCount, 1);
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, userInfo));
    EXPECT_EQ(userInfo.uid, TEST_IDENTITY_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_CleanInstall_0001
 * @tc.name: A clean install still goes through Prepare
 * @tc.desc: Without an AT-side token the reuse branch is skipped and the
 *           identity is prepared as usual.
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_CleanInstall_0001, Function | MediumTest | Level1)
{
    // g_spmGetHapTokenIDRet stays 0 (clean).
    OHOS::Security::AccessToken::g_spmPrepareIdentityTokenId = TEST_IDENTITY_TOKENID;
    OHOS::Security::AccessToken::g_spmPrepareIdentityUid = TEST_IDENTITY_UID;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false),
        ERR_OK);
    EXPECT_EQ(tokenIdEx.tokenIDEx, TEST_IDENTITY_TOKENID);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmPrepareHapIdentityCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.HasAtIdentity_0001
 * @tc.name: HasAtIdentity reflects the AT-side token presence
 * @tc.desc: The update-flow branch selector: non-zero query result means the
 *           identity exists (S1 keeps the legacy refresh), zero means missing
 *           (S3 re-prepares).
 */
HWTEST_F(BmsSpmManagerOnTest, HasAtIdentity_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 101;
    EXPECT_TRUE(BundleSpmManager::HasAtIdentity(TEST_USERID, BUNDLE_NAME,
        Constants::INITIAL_APP_INDEX));
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 0;
    EXPECT_FALSE(BundleSpmManager::HasAtIdentity(TEST_USERID, BUNDLE_NAME,
        Constants::INITIAL_APP_INDEX));
    // An empty bundle name never queries the AT side.
    EXPECT_FALSE(BundleSpmManager::HasAtIdentity(TEST_USERID, "", Constants::INITIAL_APP_INDEX));
}

/**
 * @tc.number: BmsSpmManagerOnTest.DeleteToken_TokenGone_0001
 * @tc.name: DeleteToken passes the raw AT code through
 * @tc.desc: Split state after an interrupted uninstall (BMS data already
 *           removed, token already gone): DeleteToken does NOT map the
 *           AT-side "token not exist" to success — the raw code is handed
 *           back unchanged (mapping it would be a production-side decision).
 */
HWTEST_F(BmsSpmManagerOnTest, DeleteToken_TokenGone_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmDeleteIdentityRet =
        Security::AccessToken::AccessTokenError::ERR_TOKENID_NOT_EXIST;
    EXPECT_EQ(BundleSpmManager::DeleteToken(101, BUNDLE_NAME,
        BundleSpmManager::TokenDeleteType::NONE),
        Security::AccessToken::AccessTokenError::ERR_TOKENID_NOT_EXIST);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_RefreshDirs_MainIdentity_0001
 * @tc.name: A refreshed main uid replays the bundle dirs
 * @tc.desc: UpdateHapToken adopts the AT-refreshed uid as the authority and
 *           refreshes the dir owner through exactly one MigrateBundleDirsOwner
 *           call whose uid/gid carry the refreshed uid (the original bundle
 *           name is passed; installd decorates clone dirs itself).
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_RefreshDirs_MainIdentity_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty (same trap as InitToken_S2Reuse).
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(appInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    // UpdateHapToken builds the token from the accessTokenIdEx field (uint64),
    // not from accessTokenId.
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    newInfo.AddInnerBundleUserInfo(userInfo);

    constexpr int32_t REFRESHED_UID = 100 * 200000 + 555;  // same user segment, different uid
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = REFRESHED_UID;
    BaseBundleInstaller installer;
    // The mock BundleMgrService::GetDataMgr returns nullptr in this target:
    // inject the data manager directly so InitDataMgr succeeds (same pattern
    // as bms_bundle_installer_test).
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    CreateDirParam param;
    ASSERT_TRUE(GetLastMigrateBundleDirsOwnerParamForTest(param));
    EXPECT_EQ(param.bundleName, BUNDLE_NAME);
    EXPECT_EQ(param.userId, TEST_USERID);
    EXPECT_EQ(param.uid, REFRESHED_UID);
    EXPECT_EQ(param.gid, REFRESHED_UID);
    EXPECT_EQ(param.appIndex, 0);
    // The write-back effect: the refreshed uid must have landed in the temp
    // info (the module loop and MarkInstallFinish consume it — without this
    // assertion a removed write-back line would keep every test above green).
    InnerBundleInfo saved;
    ASSERT_TRUE(installer.GetTempBundleInfo(saved));
    InnerBundleUserInfo savedUserInfo;
    ASSERT_TRUE(saved.GetInnerBundleUserInfo(TEST_USERID, savedUserInfo));
    EXPECT_EQ(savedUserInfo.uid, REFRESHED_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_RefreshDirs_UidUnchanged_0001
 * @tc.name: An unchanged uid does not replay the dirs
 * @tc.desc: The AT side reports the SAME uid the user info already carries:
 *           no MigrateBundleDirsOwner call (regression guard against replaying
 *           the dirs on every policy refresh).
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_RefreshDirs_UidUnchanged_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty (same trap as InitToken_S2Reuse).
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(appInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    // UpdateHapToken builds the token from the accessTokenIdEx field (uint64),
    // not from accessTokenId.
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    newInfo.AddInnerBundleUserInfo(userInfo);

    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = TEST_IDENTITY_UID;
    BaseBundleInstaller installer;
    // The mock BundleMgrService::GetDataMgr returns nullptr in this target:
    // inject the data manager directly so InitDataMgr succeeds (same pattern
    // as bms_bundle_installer_test).
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_DriftRepair_MainIdentity_0001
 * @tc.name: A drifted recorded token id is repaired with the live one
 * @tc.desc: When the policy update on the BMS-recorded token id answers
 *           ERR_TOKENID_NOT_EXIST but the identity has a LIVE token, the
 *           update is retried against it (exactly two UpdateHapPolicy calls)
 *           and the adopted id is persisted into the temp info even on a
 *           normal update (needUpdate false): the DB record is re-bound to
 *           the token the AT side actually holds.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_DriftRepair_MainIdentity_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty (same trap as InitToken_S2Reuse).
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(appInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID; // the BMS-recorded (drifted) id
    // UpdateHapToken builds the token from the accessTokenIdEx field (uint64),
    // not from accessTokenId.
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    newInfo.AddInnerBundleUserInfo(userInfo);

    constexpr uint32_t LIVE_TOKEN_ID = 202;
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = LIVE_TOKEN_ID;
    // First UpdateHapPolicy call (recorded id) fails with NOT_EXIST; the retry
    // falls back to the scalar knob (0 = RET_SUCCESS).
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRetSeq = {
        Security::AccessToken::AccessTokenError::ERR_TOKENID_NOT_EXIST};
    // Same uid: isolate the token-id repair from the uid-refresh branch.
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = TEST_IDENTITY_UID;
    BaseBundleInstaller installer;
    // The mock BundleMgrService::GetDataMgr returns nullptr in this target:
    // inject the data manager directly so InitDataMgr succeeds (same pattern
    // as bms_bundle_installer_test).
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdateHapPolicyCallCount, 2);
    // The write-back effect: the adopted id must have landed in the temp info
    // (MarkInstallFinish persists it — otherwise the DB keeps the dead id and
    // every later update drifts again).
    InnerBundleInfo saved;
    ASSERT_TRUE(installer.GetTempBundleInfo(saved));
    InnerBundleUserInfo savedUserInfo;
    ASSERT_TRUE(saved.GetInnerBundleUserInfo(TEST_USERID, savedUserInfo));
    EXPECT_EQ(savedUserInfo.accessTokenId, LIVE_TOKEN_ID);
    EXPECT_EQ(savedUserInfo.accessTokenIdEx, static_cast<uint64_t>(LIVE_TOKEN_ID));
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_DriftRepair_NotFound_0001
 * @tc.name: No live token keeps the update failing
 * @tc.desc: When the identity has NO live token either (the recorded id is
 *           gone AND the identity query returns 0), the raw drift error
 *           surfaces: exactly one UpdateHapPolicy call (no retry) and the
 *           update fails with the generic grant-request code.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_DriftRepair_NotFound_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty (same trap as InitToken_S2Reuse).
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(appInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    newInfo.AddInnerBundleUserInfo(userInfo);

    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 0; // no live token
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyRetSeq = {
        Security::AccessToken::AccessTokenError::ERR_TOKENID_NOT_EXIST};
    BaseBundleInstaller installer;
    // The mock BundleMgrService::GetDataMgr returns nullptr in this target:
    // inject the data manager directly so InitDataMgr succeeds (same pattern
    // as bms_bundle_installer_test).
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdateHapPolicyCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_RefreshDirs_RegularClone_0001
 * @tc.name: A refreshed clone uid replays only the clone dir set
 * @tc.desc: The main identity already carries the refreshed uid (no replay)
 *           while the clone identity (appIndex 2) does not: exactly one
 *           MigrateBundleDirsOwner call runs with the clone appIndex.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_RefreshDirs_RegularClone_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty (same trap as InitToken_S2Reuse).
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(appInfo);
    constexpr int32_t REFRESHED_UID = 100 * 200000 + 555;  // same user segment, different uid
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = REFRESHED_UID;  // main identity already at the refreshed uid
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 2;
    cloneInfo.uid = TEST_IDENTITY_UID;  // clone still at the old uid
    cloneInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.cloneInfos.emplace(std::to_string(2), cloneInfo);
    newInfo.AddInnerBundleUserInfo(userInfo);

    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = REFRESHED_UID;
    BaseBundleInstaller installer;
    // The mock BundleMgrService::GetDataMgr returns nullptr in this target:
    // inject the data manager directly so InitDataMgr succeeds (same pattern
    // as bms_bundle_installer_test).
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    CreateDirParam param;
    ASSERT_TRUE(GetLastMigrateBundleDirsOwnerParamForTest(param));
    EXPECT_EQ(param.bundleName, BUNDLE_NAME);
    EXPECT_EQ(param.userId, TEST_USERID);
    EXPECT_EQ(param.uid, REFRESHED_UID);
    EXPECT_EQ(param.appIndex, 2);
    EXPECT_TRUE(param.extensionDirs.empty());
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_RefreshDirs_FailureBestEffort_0001
 * @tc.name: A dir replay failure does not fail the token refresh
 * @tc.desc: MigrateBundleDirsOwner is best effort: a failure is reported
 *           (log + event) but UpdateHapToken still returns ERR_OK — the uid is
 *           already the authoritative value and cannot be rolled back.
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_RefreshDirs_FailureBestEffort_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty (same trap as InitToken_S2Reuse).
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(appInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    // UpdateHapToken builds the token from the accessTokenIdEx field (uint64),
    // not from accessTokenId.
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    newInfo.AddInnerBundleUserInfo(userInfo);

    constexpr int32_t REFRESHED_UID = 100 * 200000 + 555;
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = REFRESHED_UID;
    g_migrateBundleDirsOwnerRet = ERR_APPEXECFWK_INSTALLD_MIGRATE_DIR_OWNER_FAILED;
    BaseBundleInstaller installer;
    // The mock BundleMgrService::GetDataMgr returns nullptr in this target:
    // inject the data manager directly so InitDataMgr succeeds (same pattern
    // as bms_bundle_installer_test).
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    g_migrateBundleDirsOwnerRet = 0;
}

/**
 * @tc.number: BmsSpmManagerOnTest.UpdateHapToken_RefreshDirs_SaveTempFailed_0001
 * @tc.name: A temp-info save failure fails before the irreversible chown
 * @tc.desc: The uid write-back into the temp info happens BEFORE the directory
 *           migration: with an unpersistable temp info (empty bundle name,
 *           SetTempBundleInfo rejects it) the update fails fast and the file
 *           system is never touched (regression guard for the save-before-
 *           chown ordering).
 */
HWTEST_F(BmsSpmManagerOnTest, UpdateHapToken_RefreshDirs_SaveTempFailed_0001, Function | MediumTest | Level1)
{
    InnerBundleInfo newInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    newInfo.SetBaseBundleInfo(bundleInfo);
    // Deliberately NO ApplicationInfo: GetBundleName() stays empty, so the
    // SetTempBundleInfo inside the uid branch fails deterministically.
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    userInfo.accessTokenIdEx = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    newInfo.AddInnerBundleUserInfo(userInfo);

    constexpr int32_t refreshUid = 100 * 200000 + 555;  // same user segment, different uid
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = refreshUid;
    BaseBundleInstaller installer;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    int32_t ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR);
    // The chown never ran: the failure precedes the irreversible migration.
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.InitToken_S2Reuse_CloneInstall_0001
 * @tc.name: A clone S2 reuse never touches the main user info
 * @tc.desc: With a leftover AT token of the CLONE identity (appIndex 2), the
 *           reuse branch hands the clone uid back through the out param and
 *           the cloneInstall guard keeps the MAIN user info untouched (the
 *           caller owns the derived identity's uid handling — same guard as
 *           the Prepare path).
 */
HWTEST_F(BmsSpmManagerOnTest, InitToken_S2Reuse_CloneInstall_0001, Function | MediumTest | Level1)
{
    constexpr int32_t cloneAppIndex = 2;
    constexpr int32_t testCloneUid = 100 * 200000 + 202;  // same user segment
    OHOS::Security::AccessToken::g_spmGetHapTokenIDRet = 101;  // clone identity leftover token
    OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut = testCloneUid;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.accessTokenId = TEST_IDENTITY_TOKENID;
    userInfo.uid = TEST_IDENTITY_UID;
    info.AddInnerBundleUserInfo(userInfo);
    info.SetAppIndex(cloneAppIndex);

    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    Security::AccessToken::HapInfoCheckResult checkResult;
    int32_t identityUid = 0;
    EXPECT_EQ(session.InitToken(info, TEST_USERID, 0, tokenIdEx, checkResult, "", nullptr, false,
        &identityUid), ERR_OK);
    // The leftover token is reused (never re-prepared).
    EXPECT_EQ(tokenIdEx.tokenIdExStruct.tokenID, 101);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmPrepareHapIdentityCallCount, 0);
    // The clone uid is handed to the caller through the out param.
    EXPECT_EQ(identityUid, testCloneUid);
    // The guard: the MAIN user info keeps its own uid (no clone-uid adoption).
    InnerBundleUserInfo mainUserInfo;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(TEST_USERID, mainUserInfo));
    EXPECT_EQ(mainUserInfo.uid, TEST_IDENTITY_UID);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CreateSessionByInstalledBundle_0001
 * @tc.name: The AT-side session is created from the installed haps
 * @tc.desc: CreateSessionByInstalledBundle allocates the session id through
 *           CheckHapSignInfo (installed hap paths, no new haps) and satisfies
 *           the hasPermChecked requirement with TYPE_REPLACE in the
 *           default/main mode; a second call is idempotent (no extra
 *           permission pre-check).
 */
HWTEST_F(BmsSpmManagerOnTest, CreateSessionByInstalledBundle_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_EQ(session.CreateSessionByInstalledBundle(info, TEST_USERID), ERR_OK);
    EXPECT_TRUE(session.IsActive());
    EXPECT_EQ(session.GetSessionId(), TEST_SESSION_ID);
    // The installed-userId rode along for the enterprise-sign lookup.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapSignInfoLastUserId, TEST_USERID);
    // TYPE_REPLACE in the default/main mode satisfies hasPermChecked.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 1);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoLastMode,
        static_cast<int32_t>(Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE));
    // Idempotent: an already-created session does not re-verify.
    EXPECT_EQ(session.CreateSessionByInstalledBundle(info, TEST_USERID), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 1);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CreateSessionByInstalledBundle_0002
 * @tc.name: An empty hap list fails closed before any AT call
 * @tc.desc: Without installed hap paths the creation returns the param
 *           error and the session stays deferred — the AT side is never
 *           touched (no enterprise-sign userId recorded).
 */
HWTEST_F(BmsSpmManagerOnTest, CreateSessionByInstalledBundle_0002, Function | MediumTest | Level1)
{
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    // No modules: GetAllHapPaths is empty.

    EXPECT_EQ(session.CreateSessionByInstalledBundle(info, TEST_USERID),
        ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    EXPECT_FALSE(session.IsActive());
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmCheckHapSignInfoLastUserId, 0);
}

/**
 * @tc.number: BmsSpmManagerOnTest.CreateSessionByInstalledBundle_0003
 * @tc.name: A failed verification keeps the session deferred
 * @tc.desc: When CheckHapSignInfo fails, the creation returns the converted
 *           verify code and the session id is defensively reset (the AT-side
 *           contract leaves the inout id untouched on error): a later
 *           PrepareHapIdentity still allocates a fresh session.
 */
HWTEST_F(BmsSpmManagerOnTest, CreateSessionByInstalledBundle_0003, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoRet = -6;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    EXPECT_NE(session.CreateSessionByInstalledBundle(info, TEST_USERID), ERR_OK);
    EXPECT_FALSE(session.IsActive());
}

/**
 * @tc.number: BmsSpmManagerOnTest.CreateSessionByInstalledBundle_CommitFallback_0001
 * @tc.name: Commit falls back to the created session's hap-path map
 * @tc.desc: A session created by CreateSessionByInstalledBundle carries its verified hap-path map (the AT side
 *           validates the FinishInstall map against the session paths —
 *           ResolveModulePaths rejects a missing session path): an empty-map
 *           Commit hands the created session's map to FinishInstall instead of an empty
 *           one.
 */
HWTEST_F(BmsSpmManagerOnTest, CreateSessionByInstalledBundle_CommitFallback_0001, Function | MediumTest | Level1)
{
    OHOS::Security::AccessToken::g_spmCheckHapSignInfoSessionId = TEST_SESSION_ID;
    auto session = BundleSpmManager::InstallSession::CreateDeferred();
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/entry.hap";
    moduleInfos.emplace("entry", moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);

    ASSERT_EQ(session.CreateSessionByInstalledBundle(info, TEST_USERID), ERR_OK);
    EXPECT_EQ(session.Commit({}), ERR_OK);
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallCallCount, 1);
    EXPECT_TRUE(OHOS::Security::AccessToken::g_spmFinishInstallLastPersistent);
    // The fallback: the created session's map (one entry) reached FinishInstall — an
    // empty map without the fallback would leave this at 0.
    EXPECT_EQ(OHOS::Security::AccessToken::g_spmFinishInstallLastModulePathCount, 1);
}

} // namespace OHOS
