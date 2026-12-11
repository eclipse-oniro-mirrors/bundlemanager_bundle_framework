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

#define private public

#include <gtest/gtest.h>

#include <cerrno>
#include <cstdint>
#include <string>
#include <vector>

#include "appexecfwk_errors.h"
#include "application_info.h"
#include "bundle_constants.h"
#include "bundle_mgr_host_impl.h"
#include "bundle_mgr_service.h"
#include "ipc/reconcile_cache_param.h"
#include "message_parcel.h"
#include "string_ex.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::AppExecFwk;
// Test-double knobs of the mock IPC skeleton (test/mock/src/mock_ipc_skeleton.cpp):
// drive the calling uid observed by the foundation-only query gate,
// bms_bundle_permission_system_app_test precedent.
void SetGetCallingUid(int32_t uid);
void ResetCallingUid();

namespace OHOS {
namespace AppExecFwk {
// Test-double accessors of the mock InstalldClient (test/mock/src/installd_client.cpp):
// record the query transfer call and inject the armed result/param.
void ResetParseReconcileCacheStateForTest();
int32_t GetParseReconcileCacheCallCountForTest();
bool GetLastParseReconcileCacheParamForTest(std::string &bundleName);
void SetParseReconcileCacheResultForTest(ErrCode ret, const ReconcileCacheParam &param);
// v13: batch query transfer knobs of the same mock client.
int32_t GetQueryAllReconcileCacheCallCountForTest();
void SetQueryAllReconcileCacheResultForTest(ErrCode ret, const std::vector<ReconcileCacheParam> &params);
}  // namespace AppExecFwk

namespace {
constexpr const char *QUERY_TEST_BUNDLE_NAME = "com.example.reconcilequery";
constexpr uint32_t QUERY_TEST_VERSION_CODE = 100;
// User ids of the injected multi-user record (v13 ascending-set contract).
constexpr int32_t QUERY_TEST_USER_ID = 100;
constexpr int32_t QUERY_TEST_USER_ID2 = 101;
// The second armed record carries a single-user (id 0) set: proves the user
// field transfers per record, not per batch.
constexpr int32_t QUERY_TEST_SINGLE_USER_ID = 0;
// Parcel::WriteParcelable (c_utils) prefixes the field stream with a non-null
// meta tag; the installd client consumes the same tag via ReadParcelable.
constexpr int32_t PARCELABLE_META_TAG = 1;

ReconcileCacheParam BuildInjectedParam()
{
    ReconcileCacheParam param;
    param.bundleName = QUERY_TEST_BUNDLE_NAME;
    param.versionCode = QUERY_TEST_VERSION_CODE;
    param.entryModuleName = "entry";
    param.entryAbilityName = "EntryAbility";
    param.entryVisible = true;
    param.isSystemApp = false;
    // Non-default bundle type proves the field really travels through the
    // reply stream.
    param.bundleType = static_cast<int32_t>(BundleType::APP_SERVICE_FWK);
    ReconcileCacheModule entryModule;
    entryModule.moduleName = "entry";
    entryModule.hapPath = "/data/app/el1/bundle/100/com.example.reconcilequery/entry.hap";
    param.modules.push_back(entryModule);
    ReconcileCacheModule featureModule;
    featureModule.moduleName = "feature";
    featureModule.hapPath = "/data/app/el1/bundle/100/com.example.reconcilequery/feature.hap";
    param.modules.push_back(featureModule);
    // v13: a multi-user set proves the user field travels through the reply
    // stream after the module list.
    param.userIds = {QUERY_TEST_USER_ID, QUERY_TEST_USER_ID2};
    return param;
}
}  // namespace

class BmsCacheFileQueryTest : public testing::Test {
public:
    BmsCacheFileQueryTest();
    ~BmsCacheFileQueryTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

BmsCacheFileQueryTest::BmsCacheFileQueryTest()
{}

BmsCacheFileQueryTest::~BmsCacheFileQueryTest()
{}

void BmsCacheFileQueryTest::SetUpTestCase()
{}

void BmsCacheFileQueryTest::TearDownTestCase()
{}

void BmsCacheFileQueryTest::SetUp()
{
    ResetParseReconcileCacheStateForTest();
}

void BmsCacheFileQueryTest::TearDown()
{}

#ifdef VERIFY_CALLING_PERMISSION_FOR_ALL_RETURN_TRUE
/**
 * @tc.number: BmsCacheFileQueryTest_0001
 * @tc.name: QueryReconcileCacheAuthorized
 * @tc.desc: Authorized query transfers the bundle name to installd (v11 single
 *           shared copy, no user dimension) and the reply
 *           carries the record field set: Int32(ERR_OK) + param
 *           marshalling stream (AC-7.1; v12: the retired isExist bool leaves
 *           the state set fully encoded in the result code).
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0001, TestSize.Level1)
{
    ReconcileCacheParam injected = BuildInjectedParam();
    SetParseReconcileCacheResultForTest(ERR_OK, injected);
    // the query is foundation-only; drive the mock IPC skeleton's calling
    // uid to the foundation identity for the request and reset afterwards
    // (bms_bundle_permission_system_app_test knob precedent).
    SetGetCallingUid(Constants::FOUNDATION_UID);

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_OK);

    int32_t result = ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_OK);
    // WriteParcelable prefixes the field stream with a non-null meta tag (1)
    // before calling Marshalling (Parcel::WriteParcelable in c_utils); the
    // reply mirrors the installd PARSE protocol whose client consumes the
    // same tag through ReadParcelable<ReconcileCacheParam>().
    int32_t parcelableTag = 0;
    ASSERT_TRUE(reply.ReadInt32(parcelableTag));
    EXPECT_EQ(parcelableTag, PARCELABLE_META_TAG);
    EXPECT_EQ(Str16ToStr8(reply.ReadString16()), injected.bundleName);
    uint32_t versionCode = 0;
    ASSERT_TRUE(reply.ReadUint32(versionCode));
    EXPECT_EQ(versionCode, injected.versionCode);
    EXPECT_EQ(Str16ToStr8(reply.ReadString16()), injected.entryModuleName);
    EXPECT_EQ(Str16ToStr8(reply.ReadString16()), injected.entryAbilityName);
    bool entryVisible = false;
    ASSERT_TRUE(reply.ReadBool(entryVisible));
    EXPECT_EQ(entryVisible, injected.entryVisible);
    bool isSystemApp = true;
    ASSERT_TRUE(reply.ReadBool(isSystemApp));
    EXPECT_EQ(isSystemApp, injected.isSystemApp);
    int32_t bundleType = -1;
    ASSERT_TRUE(reply.ReadInt32(bundleType));
    EXPECT_EQ(bundleType, injected.bundleType);
    int32_t moduleSize = -1;
    ASSERT_TRUE(reply.ReadInt32(moduleSize));
    ASSERT_EQ(moduleSize, static_cast<int32_t>(injected.modules.size()));
    for (int32_t i = 0; i < moduleSize; ++i) {
        EXPECT_EQ(Str16ToStr8(reply.ReadString16()), injected.modules[i].moduleName);
        EXPECT_EQ(Str16ToStr8(reply.ReadString16()), injected.modules[i].hapPath);
    }
    // v13: the user set rides after the module list in the reply stream.
    int32_t userIdSize = -1;
    ASSERT_TRUE(reply.ReadInt32(userIdSize));
    ASSERT_EQ(userIdSize, static_cast<int32_t>(injected.userIds.size()));
    for (size_t i = 0; i < injected.userIds.size(); ++i) {
        int32_t userId = -1;
        ASSERT_TRUE(reply.ReadInt32(userId));
        EXPECT_EQ(userId, injected.userIds[i]);
    }

    // Transfer consistency: the installd client mock recorded the call arguments.
    std::string transferredBundleName;
    ASSERT_TRUE(GetLastParseReconcileCacheParamForTest(transferredBundleName));
    EXPECT_EQ(transferredBundleName, QUERY_TEST_BUNDLE_NAME);
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 1);
    ResetCallingUid();
}

/**
 * @tc.number: BmsCacheFileQueryTest_0002
 * @tc.name: QueryReconcileCacheNoRecord
 * @tc.desc: No-record query is the normal business path: the installd NOT_EXIST
 *           code (a pure slot-boundary value, unchanged by the business-code
 *           extraction at the relay) is carried in the reply with no record
 *           stream (AC-7.2; v12: the dedicated code replaces the former
 *           ERR_OK + isExist=false pair, the tool maps it back to the
 *           historical {"isExist": false} output).
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0002, TestSize.Level1)
{
    SetParseReconcileCacheResultForTest(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST,
        ReconcileCacheParam());
    // foundation-only query — drive the calling uid to the foundation identity.
    SetGetCallingUid(Constants::FOUNDATION_UID);

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);
    // No bool flag and no record stream follow the code (v12 reply layout).
    EXPECT_EQ(reply.GetReadPosition(), reply.GetWritePosition());
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 1);
    ResetCallingUid();
}

/**
 * @tc.number: BmsCacheFileQueryTest_0003
 * @tc.name: QueryReconcileCacheEmptyBundleNameRejected
 * @tc.desc: An empty bundleName is rejected by the installd client param validation and
 *           the error is carried in the reply without reaching the transfer (10027208).
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0003, TestSize.Level1)
{
    // foundation-only query — drive the calling uid to the foundation identity.
    SetGetCallingUid(Constants::FOUNDATION_UID);
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache("", reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // Param validation happens before the recorded transfer call.
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 0);
    ResetCallingUid();
}

/**
 * @tc.number: BmsCacheFileQueryTest_0004
 * @tc.name: QueryReconcileCacheTransferErrorPassthrough
 * @tc.desc: An installd IO failure (pure slot-boundary code, unchanged by the
 *           relay's business-code extraction) is propagated: the reply result
 *           field equals the transferred error code and the call reached installd.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0004, TestSize.Level1)
{
    SetParseReconcileCacheResultForTest(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED,
        ReconcileCacheParam());
    // foundation-only query — drive the calling uid to the foundation identity.
    SetGetCallingUid(Constants::FOUNDATION_UID);

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 1);
    ResetCallingUid();
}

/**
 * @tc.number: BmsCacheFileQueryTest_0005
 * @tc.name: QueryReconcileCacheNonFoundationUidDenied
 * @tc.desc: A non-foundation caller (uid != 5523) is rejected with 8521226 even
 *           though the permission gate passes, and the installd transfer is
 *           never reached.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0005, TestSize.Level1)
{
    // Force a deterministic non-foundation calling uid regardless of the
    // state left by earlier cases in this executable.
    SetGetCallingUid(Constants::ROOT_UID);
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    // The foundation gate blocks before the installd transfer.
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 0);
    ResetCallingUid();
}

/**
 * @tc.number: BmsCacheFileQueryTest_0006
 * @tc.name: QueryReconcileCacheParseFailedPassthrough
 * @tc.desc: A present-but-corrupt cache file surfaces as the installd
 *           PARSE_FAILED code (pure slot-boundary value, unchanged by the
 *           relay's business-code extraction): the reply result field equals
 *           the transferred code, no record stream follows, and the call
 *           reached installd (v12 AC: parse failure is distinguishable from
 *           the NOT_EXIST no-record state and from IO RW_FAILED).
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0006, TestSize.Level1)
{
    SetParseReconcileCacheResultForTest(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED,
        ReconcileCacheParam());
    // foundation-only query — drive the calling uid to the foundation identity.
    SetGetCallingUid(Constants::FOUNDATION_UID);

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED);
    // No record stream follows a failure code (v12 reply layout).
    EXPECT_EQ(reply.GetReadPosition(), reply.GetWritePosition());
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 1);
    ResetCallingUid();
}
/**
 * @tc.number: BmsCacheFileQueryTest_0007
 * @tc.name: QueryReconcileCacheErrnoMergedCodeExtracted
 * @tc.desc: The installd host errno-merges business codes before the reply
 *           (parcel_macro.h: codes >= APPEXECFWK_INSTALLD_ERR_OFFSET carry
 *           the errno in the low bits — e.g. NOT_EXIST + ENOENT right after
 *           the failing stat), and the proxy returns the combined code
 *           as-is: the relay must floor it back to the pure business code
 *           (ExtractInstalldBusinessErrCode) so the tool-facing reply keeps
 *           the v12 state set exactly — the no-record state stays NOT_EXIST,
 *           never an unknown merged value.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0007, TestSize.Level1)
{
    // ENOENT is the errno the operator leaves behind on the not-exit path
    // (stat fails, the code returns NOT_EXIST without clearing errno); the
    // host-side parcel macro then folds it into the wire code.
    const ErrCode mergedCode = static_cast<ErrCode>(
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST + ENOENT);
    SetParseReconcileCacheResultForTest(mergedCode, ReconcileCacheParam());
    // foundation-only query — drive the calling uid to the foundation identity.
    SetGetCallingUid(Constants::FOUNDATION_UID);

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);
    // No record stream follows a failure code (v12 reply layout).
    EXPECT_EQ(reply.GetReadPosition(), reply.GetWritePosition());
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 1);
    ResetCallingUid();
}
/**
 * @tc.number: BmsCacheFileQueryTest_0200
 * @tc.name: QueryAllReconcileCacheListTransfer
 * @tc.desc: v13 batch query (installd-only surface, no BMS relay): the
 *           client hands the armed record list through verbatim — every
 *           record keeps its full field set including the user ids, and
 *           the transfer is observable on the client boundary.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0200, TestSize.Level1)
{
    std::vector<ReconcileCacheParam> armed;
    ReconcileCacheParam first = BuildInjectedParam();
    first.bundleName = "com.example.batch.a";
    armed.push_back(first);
    ReconcileCacheParam second = BuildInjectedParam();
    second.bundleName = "com.example.batch.b";
    second.userIds = {QUERY_TEST_SINGLE_USER_ID};
    armed.push_back(second);
    SetQueryAllReconcileCacheResultForTest(ERR_OK, armed);
    std::vector<ReconcileCacheParam> params;
    EXPECT_EQ(InstalldClient::GetInstance()->QueryAllReconcileCache(params), ERR_OK);
    ASSERT_EQ(params.size(), 2u);
    EXPECT_EQ(params[0].bundleName, "com.example.batch.a");
    EXPECT_EQ(params[1].bundleName, "com.example.batch.b");
    // Field integrity through the transfer (spot checks incl. the user set).
    EXPECT_EQ(params[0].versionCode, QUERY_TEST_VERSION_CODE);
    ASSERT_EQ(params[0].userIds.size(), 2u);
    EXPECT_EQ(params[0].userIds[0], QUERY_TEST_USER_ID);
    EXPECT_EQ(params[0].userIds[1], QUERY_TEST_USER_ID2);
    ASSERT_EQ(params[1].userIds.size(), 1u);
    EXPECT_EQ(params[1].userIds[0], QUERY_TEST_SINGLE_USER_ID);
    EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 1);
}
/**
 * @tc.number: BmsCacheFileQueryTest_0201
 * @tc.name: QueryAllReconcileCacheErrorPassthrough
 * @tc.desc: v13: a walk-level failure (directory unreadable) surfaces as the
 *           armed error code verbatim — the caller distinguishes it from the
 *           ERR_OK empty-list normal state.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0201, TestSize.Level1)
{
    SetQueryAllReconcileCacheResultForTest(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED,
        std::vector<ReconcileCacheParam>());
    std::vector<ReconcileCacheParam> params;
    EXPECT_EQ(InstalldClient::GetInstance()->QueryAllReconcileCache(params),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    EXPECT_TRUE(params.empty());
    EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 1);
}
/**
 * @tc.number: BmsCacheFileQueryTest_0202
 * @tc.name: QueryAllReconcileCacheEmptyListIsOk
 * @tc.desc: v13: an empty armed list with ERR_OK is the normal no-records
 *           state (missing/empty directory) — not a failure.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0202, TestSize.Level1)
{
    SetQueryAllReconcileCacheResultForTest(ERR_OK, std::vector<ReconcileCacheParam>());
    std::vector<ReconcileCacheParam> params;
    EXPECT_EQ(InstalldClient::GetInstance()->QueryAllReconcileCache(params), ERR_OK);
    EXPECT_TRUE(params.empty());
    EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 1);
}
#else
/**
 * @tc.number: BmsCacheFileQueryTest_0100
 * @tc.name: QueryReconcileCachePermissionDenied
 * @tc.desc: An unauthorized caller gets 8521226 both as the business return and in the
 *           reply, and the installd transfer is never reached (AC-7.3).
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0100, TestSize.Level1)
{
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    MessageParcel reply;
    auto ret = hostImpl->QueryReconcileCache(QUERY_TEST_BUNDLE_NAME, reply);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    int32_t result = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(result));
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    // The single permission gate blocks before the installd transfer.
    EXPECT_EQ(GetParseReconcileCacheCallCountForTest(), 0);
}
#endif
/**
 * @tc.number: BmsCacheFileQueryTest_0300
 * @tc.name: GetCleanCacheCallerAppPrefersBundleName
 * @tc.desc: The cache clean event caller field keeps the resolved bundle name
 *           verbatim when one exists for the calling uid.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0300, TestSize.Level1)
{
    EXPECT_EQ(BundleMgrHostImpl::GetCleanCacheCallerApp("com.example.cleaner", 12345),
        "com.example.cleaner");
    EXPECT_EQ(BundleMgrHostImpl::GetCleanCacheCallerApp("com.example.cleaner", 0),
        "com.example.cleaner");
}
/**
 * @tc.number: BmsCacheFileQueryTest_0301
 * @tc.name: GetCleanCacheCallerAppFallsBackToUid
 * @tc.desc: When GetBundleNameForUid left the bundle name empty (uid without a
 *           bundle record), the caller field carries the calling uid as a
 *           string so subscribers can still identify the origin.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0301, TestSize.Level1)
{
    EXPECT_EQ(BundleMgrHostImpl::GetCleanCacheCallerApp("", 12345), "12345");
    EXPECT_EQ(BundleMgrHostImpl::GetCleanCacheCallerApp("", 0), "0");
}
/**
 * @tc.number: BmsCacheFileQueryTest_0302
 * @tc.name: NotifyCleanCacheEventZeroSizeGuard
 * @tc.desc: The host impl drops the notify when nothing was cleaned
 *           (cleanedSize == 0), so subscribers never see no-op clean reports.
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0302, TestSize.Level1)
{
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    CleanCacheEventParams params;
    params.callerApp = "com.example.cleaner";
    params.userId = QUERY_TEST_USER_ID;
    params.apiName = "cleanBundleCacheFilesAndGetSize";
    params.cleanedAppCount = 0;
    params.cleanedSize = 0;
    // Guarded call: returns immediately without touching the event queue.
    hostImpl->NotifyCleanCacheEvent(params);
}
/**
 * @tc.number: BmsCacheFileQueryTest_0303
 * @tc.name: NotifyCleanCacheEventEnqueueNoCrash
 * @tc.desc: A non-zero cleaned size enqueues the async publish through the
 *           BundleCommonEventMgr singleton without crashing (event content is
 *           verified by BmsBundleCommonEventMgrTest).
 */
HWTEST_F(BmsCacheFileQueryTest, BmsCacheFileQueryTest_0303, TestSize.Level1)
{
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    CleanCacheEventParams params;
    params.callerApp = "com.example.cleaner";
    params.userId = QUERY_TEST_USER_ID;
    params.apiName = "CleanBundlePartialCacheAutomatic";
    params.cleanedAppCount = 1;
    params.cleanedSize = 4096;
    hostImpl->NotifyCleanCacheEvent(params);
}
}  // namespace OHOS
