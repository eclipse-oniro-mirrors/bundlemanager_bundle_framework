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
#include <cstdint>
#include <gtest/gtest.h>
#include <memory>

#include "appexecfwk_errors.h"
#include "bundle_data_mgr.h"
#include "bundle_installer.h"
#include "bundle_mgr_service.h"
#include "bundle_user_mgr_host_impl.h"
#include "dual_mode_helper.h"
#include "inner_bundle_info.h"
#include "install_param.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "ipc/reconcile_cache_param.h"
#include "mock_status_receiver.h"
#include "reconcile_cache_helper.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {
// Hook observability helpers implemented in test/mock/src/mock_installd_host_impl.cpp.
void ResetMockInstalldReconcileCache();
void SetMockReconcileCacheResult(ErrCode result);
int32_t GetMockInstalldCreateReconcileCacheCallCount();
bool GetMockInstalldCreateReconcileCacheCall(size_t index, ReconcileCacheParam &param);
bool GetMockInstalldCreateReconcileCacheCallSeq(size_t index, uint64_t &seq);
int32_t GetMockInstalldRemoveReconcileCacheCallCount();
bool GetMockInstalldRemoveReconcileCacheCall(size_t index, std::string &bundleName);
bool GetMockInstalldRemoveReconcileCacheCallSeq(size_t index, uint64_t &seq);
int32_t GetMockInstalldBatchCreateReconcileCacheCallCount();
int32_t GetMockInstalldBatchCreateReconcileCacheParamCount(size_t callIndex);
}  // namespace AppExecFwk

namespace {
const std::string BUNDLE_NAME = "com.ohos.resourcedemo";
const std::string ENTRY_MODULE = "entry";
// Second module injected into the persisted info for the module-uninstall
// rebuild case (no two-module hap resource is needed).
const std::string FEATURE_MODULE = "feature";
const std::string CLONE_PREFIX = "+clone-10000+";
const int32_t USER_ID = 100;
const int32_t USER_ID2 = 101;
const uint32_t VERSION_CODE = 1000000;
// fabricated cross-app HSP bundle name — distinct from BUNDLE_NAME so the
// by-param uninstall cases never collide with the com.ohos.resourcedemo
// fabricated records.
const std::string HSP_NAME = "com.ohos.test.reconcilehsp";
}  // namespace

class BmsCacheFileLifecycleUnitTest : public testing::Test {
public:
    BmsCacheFileLifecycleUnitTest();
    ~BmsCacheFileLifecycleUnitTest() override;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    static void StartInstalldService();
    static std::shared_ptr<BundleDataMgr> GetDataMgr();

private:
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
    static std::shared_ptr<InstalldService> installdService_;
};

std::shared_ptr<BundleMgrService> BmsCacheFileLifecycleUnitTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();
std::shared_ptr<InstalldService> BmsCacheFileLifecycleUnitTest::installdService_ =
    std::make_shared<InstalldService>();

BmsCacheFileLifecycleUnitTest::BmsCacheFileLifecycleUnitTest() {}

BmsCacheFileLifecycleUnitTest::~BmsCacheFileLifecycleUnitTest() {}

void BmsCacheFileLifecycleUnitTest::SetUpTestCase()
{
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    // No fixture-level user registration: the per-user cases fabricate the
    // info-local user maps themselves, and the RemoveUser cases register
    // their own userIds.
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    StartInstalldService();
}

void BmsCacheFileLifecycleUnitTest::TearDownTestCase()
{
    if (installdService_ != nullptr) {
        installdService_->Stop();
    }
    ResetMockInstalldReconcileCache();
}

void BmsCacheFileLifecycleUnitTest::SetUp()
{
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_OK);
}

void BmsCacheFileLifecycleUnitTest::TearDown()
{
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_OK);
}

void BmsCacheFileLifecycleUnitTest::StartInstalldService()
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

std::shared_ptr<BundleDataMgr> BmsCacheFileLifecycleUnitTest::GetDataMgr()
{
    return bundleMgrService_->GetDataMgr();
}

/**
 * @tc.number: ReconcileCacheHelper_0100
 * @tc.name: BuildParam maps the persisted info to the v2 record field set
 * @tc.desc: 1. BuildParam copies bundleName/versionCode/entry triple/visibility/
 *              isSystemApp/modules(name+hapPath) from the info (VM-1 field set)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, ReconcileCacheHelper_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = VERSION_CODE;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo application;
    application.name = BUNDLE_NAME;
    application.bundleName = BUNDLE_NAME;
    application.isSystemApp = true;
    info.SetBaseApplicationInfo(application);

    const std::string abilityKey = BUNDLE_NAME + "." + ENTRY_MODULE + ".EntryAbility";
    InnerAbilityInfo ability;
    ability.name = "EntryAbility";
    ability.bundleName = BUNDLE_NAME;
    ability.moduleName = ENTRY_MODULE;
    ability.visible = true;
    info.InsertAbilitiesInfo(abilityKey, ability);

    InnerModuleInfo module;
    module.moduleName = ENTRY_MODULE;
    module.name = ENTRY_MODULE;
    module.modulePackage = ENTRY_MODULE;
    module.isEntry = true;
    module.isStageBasedModel = true;
    module.entryAbilityKey = abilityKey;
    module.hapPath = "/data/app/el1/bundle/public/" + BUNDLE_NAME + "/entry.hap";
    std::map<std::string, InnerModuleInfo> modules;
    modules[ENTRY_MODULE] = module;
    info.AddInnerModuleInfo(modules);

    ReconcileCacheParam param;
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, param));
    EXPECT_EQ(param.bundleName, BUNDLE_NAME);
    EXPECT_EQ(param.versionCode, VERSION_CODE);
    EXPECT_EQ(param.entryModuleName, ENTRY_MODULE);
    EXPECT_EQ(param.entryAbilityName, "EntryAbility");
    EXPECT_TRUE(param.entryVisible);
    EXPECT_TRUE(param.isSystemApp);
    ASSERT_EQ(param.modules.size(), static_cast<size_t>(1));
    EXPECT_EQ(param.modules[0].moduleName, ENTRY_MODULE);
    EXPECT_EQ(param.modules[0].hapPath, module.hapPath);
    // v13: no persisted user records -> the derived user set is empty (the
    // per-user map is the authoritative install-user state).
    EXPECT_TRUE(param.userIds.empty());
}

/**
 * @tc.number: ReconcileCacheHelper_0200
 * @tc.name: BuildParam derives the dual-mode clone effective bundle name
 * @tc.desc: 1. A persisted clone-app record maps to the prefixed name
 *              +clone-10000+<bundleName>
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, ReconcileCacheHelper_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = VERSION_CODE;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo application;
    application.name = BUNDLE_NAME;
    application.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(application);
    info.SetDualModeCloneApp(true);

    ReconcileCacheParam param;
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, param));
    EXPECT_EQ(param.bundleName, CLONE_PREFIX + BUNDLE_NAME);
    EXPECT_EQ(param.bundleName, DualModeHelper::GetDualModeBundleName(BUNDLE_NAME));
}

/**
 * @tc.number: ReconcileCacheHelper_0300
 * @tc.name: BuildParam rejects an empty bundle name
 * @tc.desc: 1. a record without a bundle name -> false (v11: BuildParam has
 *              no userId parameter to reject anymore)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, ReconcileCacheHelper_0300, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = VERSION_CODE;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo application;
    application.name = BUNDLE_NAME;
    application.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(application);

    ReconcileCacheParam param;
    InnerBundleInfo empty;
    EXPECT_FALSE(ReconcileCacheHelper::BuildParam(empty, param));
}

namespace {
// Direct-derivation resource for the v13 user-set unit cases: a normal-app
// info carrying the given installed users (no install flow needed —
// BuildParam reads only the persisted field set).
InnerBundleInfo MakeUserInfoWithUsers(const std::vector<int32_t> &userIds)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = VERSION_CODE;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo application;
    application.name = BUNDLE_NAME;
    application.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(application);
    for (int32_t userId : userIds) {
        InnerBundleUserInfo userInfo;
        userInfo.bundleName = BUNDLE_NAME;
        userInfo.bundleUserInfo.userId = userId;
        info.AddInnerBundleUserInfo(userInfo);
    }
    return info;
}
}

/**
 * @tc.number: ReconcileCacheHelper_0400
 * @tc.name: BuildParam derives the user set from the per-user map (v13)
 * @tc.desc: 1. a normal-app record's userIds mirrors the persisted
 *              innerBundleUserInfos map — sorted unique ascending (the two
 *              users are fed out of order to prove the sort/dedup)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, ReconcileCacheHelper_0400, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID2, USER_ID});
    ReconcileCacheParam param;
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, param));
    ASSERT_EQ(param.userIds.size(), 2u);
    EXPECT_EQ(param.userIds[0], USER_ID);
    EXPECT_EQ(param.userIds[1], USER_ID2);
}

/**
 * @tc.number: ReconcileCacheHelper_0500
 * @tc.name: BuildParam keeps the SHARED user set empty even with user records (v13)
 * @tc.desc: 1. a shared-bundle HSP has no user concept — the branch takes
 *              precedence over the per-user map, so persisted user records
 *              (however they got there) never leak into the record
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, ReconcileCacheHelper_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID});
    info.SetApplicationBundleType(BundleType::SHARED);
    ReconcileCacheParam param;
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, param));
    EXPECT_EQ(param.bundleType, static_cast<int32_t>(BundleType::SHARED));
    EXPECT_TRUE(param.userIds.empty());
}

/**
 * @tc.number: ReconcileCacheHelper_0600
 * @tc.name: BuildParam keeps the APP_SERVICE_FWK user set empty (v14)
 * @tc.desc: 1. the system-level HSP type has no user concept — the branch
 *              takes precedence over the per-user map, so persisted user
 *              records (however they got there) never leak into the record
 *              (v14: v13 briefly anchored user 0, an invented fact — the
 *              type keeps no per-user DB records, so the honest derivation
 *              is the empty array, same as SHARED)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, ReconcileCacheHelper_0600, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID});
    info.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    ReconcileCacheParam param;
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, param));
    EXPECT_EQ(param.bundleType, static_cast<int32_t>(BundleType::APP_SERVICE_FWK));
    EXPECT_TRUE(param.userIds.empty());
}

/**
 * @tc.number: UpdateCacheOnUserRemoval_0100
 * @tc.name: removing one of several users rewrites the record with the collapsed set (v13)
 * @tc.desc: 1. the info still carries both users (the call runs before the
 *              per-user DB removal, INV-8) — the rewrite addresses the same
 *              record name and carries the remaining user only
 *           2. no Remove happens: the record survives for the other user
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, UpdateCacheOnUserRemoval_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID, USER_ID2});
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(info, USER_ID);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    ASSERT_EQ(recorded.userIds.size(), 1u);
    EXPECT_EQ(recorded.userIds[0], USER_ID2);
}

/**
 * @tc.number: UpdateCacheOnUserRemoval_0200
 * @tc.name: removing the last user deletes the record (v13)
 * @tc.desc: 1. an empty collapsed set means no user has the bundle installed
 *              — the record must not survive (same terminal state as the
 *              full uninstall path): one Remove, no Create
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, UpdateCacheOnUserRemoval_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID});
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(info, USER_ID);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, BUNDLE_NAME);
}

/**
 * @tc.number: UpdateCacheOnUserRemoval_0300
 * @tc.name: a shared-bundle record is untouched by user removal (v13)
 * @tc.desc: 1. SHARED carries no user dimension — the update is a no-op for
 *              the record (no Create, no Remove: the record already holds
 *              the empty set)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, UpdateCacheOnUserRemoval_0300, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID});
    info.SetApplicationBundleType(BundleType::SHARED);
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(info, USER_ID);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: UpdateCacheOnUserRemoval_0400
 * @tc.name: an info without a bundle name is refused silently (v13)
 * @tc.desc: 1. the early return fires before any derivation — no cache IPC
 *              at all (INV-3: nothing to address, nothing to rewrite)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, UpdateCacheOnUserRemoval_0400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(info, USER_ID);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: UpdateCacheOnUserRemoval_0500
 * @tc.name: an APP_SERVICE_FWK record is untouched by user removal (v14)
 * @tc.desc: 1. the system-level HSP type carries no user dimension — the
 *              guard (v14: extended from SHARED-only) makes the update a
 *              no-op for the record (no Create, no Remove: an empty derived
 *              set must never reach the "last user gone -> remove" branch;
 *              the type is unreachable here through the per-user-existence
 *              precondition, the guard is a total-contract defense)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, UpdateCacheOnUserRemoval_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID});
    info.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(info, USER_ID);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_Ota_BatchBoundary_0100
 * @tc.name: the batch transfer pre-checks the record count on the caller side (v15, AC-13.3)
 * @tc.desc: 1. a list one entry over the parcel count bound is refused by the
 *              client-side mirror of the proxy pre-check (the mock
 *              environment routes to the local stub host, so the real proxy
 *              never executes and the mirror is where the contract lives)
 *              with PARAM_ERROR before anything reaches the host
 *           2. nothing arrives installd-side: the batch hook observed zero
 *              calls, and the refused caller still observes the contract
 *              failure count of zero
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_Ota_BatchBoundary_0100, Function | SmallTest | Level1)
{
    ResetMockInstalldReconcileCache();
    std::vector<ReconcileCacheParam> oversized(
        static_cast<size_t>(MAX_RECONCILE_CACHE_PARCEL_COUNT) + 1);
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldClient::GetInstance()->BatchCreateReconcileCache(oversized, failedCount),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // The refusal contract zeroes the failure count before returning.
    EXPECT_EQ(failedCount, 0);
    // Refused before the wire: nothing reached the host impl.
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_Ota_BatchBoundary_0200
 * @tc.name: a batch at exactly the parcel count bound is legal (v15, AC-13.3)
 * @tc.desc: 1. a list of exactly MAX_RECONCILE_CACHE_PARCEL_COUNT records
 *              passes the caller-side pre-check (the bound is inclusive),
 *              travels the in-process stub chain, and returns ERR_OK with a
 *              zero failure count
 *           2. the host impl observed exactly one call carrying the whole
 *              record list (the legal count range is the closed interval
 *              [0, MAX])
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_Ota_BatchBoundary_0200, Function | SmallTest | Level1)
{
    ResetMockInstalldReconcileCache();
    std::vector<ReconcileCacheParam> atBound(
        static_cast<size_t>(MAX_RECONCILE_CACHE_PARCEL_COUNT));
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldClient::GetInstance()->BatchCreateReconcileCache(atBound, failedCount),
        ERR_OK);
    EXPECT_EQ(failedCount, 0);
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0),
        static_cast<int32_t>(MAX_RECONCILE_CACHE_PARCEL_COUNT));
}

/**
 * @tc.number: Lifecycle_Ota_BatchEmpty_0100
 * @tc.name: an empty list is a legal no-op across the in-process stub chain (v15, AC-13.3)
 * @tc.desc: 1. an empty batch travels the in-process client->stub-host chain
 *              and returns ERR_OK with a zero failure count
 *           2. the host impl observed exactly one empty-list call
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_Ota_BatchEmpty_0100, Function | SmallTest | Level1)
{
    ResetMockInstalldReconcileCache();
    std::vector<ReconcileCacheParam> empty;
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldClient::GetInstance()->BatchCreateReconcileCache(empty, failedCount),
        ERR_OK);
    EXPECT_EQ(failedCount, 0);
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0), 0);
}

/**
 * @tc.number: Lifecycle_ByParamUninstall_0100
 * @tc.name: whole-package by-param uninstall removes the single shared record (VM-12, AC-9.1, v11)
 * @tc.desc: 1. fabricate a single-version cross-app HSP record
 *           2. the by-param uninstall with ALL_VERSIONCODE takes the
 *              whole-package branch; the single shared cache record is
 *              removed exactly once and no Create happens (v11: no user
 *              dimension in the transfer; the remove-before-DB-delete
 *              ordering contract lives in UninstallHspBundle,
 *              base_bundle_installer.cpp)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_ByParamUninstall_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    // Idempotent cleanup: a failed earlier case may leave the fabricated record.
    dataMgr->bundleInfos_.erase(HSP_NAME);
    dataMgr->installStates_.erase(HSP_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = HSP_NAME;
    info.SetApplicationBundleType(BundleType::SHARED);
    info.SetUserId(USER_ID);
    info.baseBundleInfo_->versionCode = VERSION_CODE;
    InnerModuleInfo entryModule;
    entryModule.moduleName = ENTRY_MODULE;
    entryModule.name = ENTRY_MODULE;
    entryModule.modulePackage = ENTRY_MODULE;
    entryModule.versionCode = VERSION_CODE;
    info.InsertInnerSharedModuleInfo(ENTRY_MODULE, entryModule);
    dataMgr->bundleInfos_[HSP_NAME] = info;
    dataMgr->installStates_[HSP_NAME] = InstallState::INSTALL_SUCCESS;

    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    UninstallParam param;
    param.bundleName = HSP_NAME;
    // Whole package: no versionCode means ALL_VERSIONCODE.
    auto installer = std::make_shared<BundleInstaller>(0, receiver);
    installer->Uninstall(param);
    EXPECT_EQ(receiver->GetResultCode(), ERR_OK);

    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, HSP_NAME);

    dataMgr->bundleInfos_.erase(HSP_NAME);
    dataMgr->installStates_.erase(HSP_NAME);
}

/**
 * @tc.number: Lifecycle_ByParamUninstall_0200
 * @tc.name: single-version by-param uninstall deletes then rebuilds the record (VM-12, AC-9.1, v11)
 * @tc.desc: 1. fabricate a two-version cross-app HSP record
 *           2. uninstalling the lower version keeps the record alive with the
 *              remaining version: the single shared cache is deleted and then
 *              REBUILT from the post-removal state — the Remove transfer
 *              strictly precedes the Create transfer (pinned by the mock's
 *              shared op-sequence counter; the DB-relative ordering contract
 *              lives in UninstallHspAndBundle, base_bundle_installer.cpp)
 *              (Create 1x with the remaining fields; v11: no user dimension
 *              in either transfer)
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_ByParamUninstall_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(HSP_NAME);
    dataMgr->installStates_.erase(HSP_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = HSP_NAME;
    info.SetApplicationBundleType(BundleType::SHARED);
    info.SetUserId(USER_ID);
    info.baseBundleInfo_->versionCode = VERSION_CODE;
    InnerModuleInfo entryModule;
    entryModule.moduleName = ENTRY_MODULE;
    entryModule.name = ENTRY_MODULE;
    entryModule.modulePackage = ENTRY_MODULE;
    entryModule.versionCode = VERSION_CODE;
    InnerModuleInfo featureModule;
    featureModule.moduleName = FEATURE_MODULE;
    featureModule.name = FEATURE_MODULE;
    featureModule.modulePackage = FEATURE_MODULE;
    featureModule.versionCode = VERSION_CODE + 1;
    info.InsertInnerSharedModuleInfo(ENTRY_MODULE, entryModule);
    info.InsertInnerSharedModuleInfo(FEATURE_MODULE, featureModule);
    dataMgr->bundleInfos_[HSP_NAME] = info;
    dataMgr->installStates_[HSP_NAME] = InstallState::INSTALL_SUCCESS;

    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    UninstallParam param;
    param.bundleName = HSP_NAME;
    // Remove the lower version only: a higher one remains, so the record
    // must be rebuilt instead of removed.
    param.versionCode = static_cast<int32_t>(VERSION_CODE);
    auto installer = std::make_shared<BundleInstaller>(0, receiver);
    installer->Uninstall(param);
    EXPECT_EQ(receiver->GetResultCode(), ERR_OK);

    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, HSP_NAME);
    ReconcileCacheParam created;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, created));
    EXPECT_EQ(created.bundleName, HSP_NAME);
    EXPECT_EQ(created.versionCode, VERSION_CODE);
    // The rebuild ordering contract (v10, ADR-13): the old shared record is
    // removed before the post-removal Create — pinned through the shared
    // monotonic counter of the mock observability.
    uint64_t removeSeq = 0;
    uint64_t createSeq = 0;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCallSeq(0, removeSeq));
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCallSeq(0, createSeq));
    EXPECT_LT(removeSeq, createSeq);

    dataMgr->bundleInfos_.erase(HSP_NAME);
    dataMgr->installStates_.erase(HSP_NAME);
}

/**
 * @tc.number: Lifecycle_ByParamUninstall_Failure_0100
 * @tc.name: cache failure never changes the by-param uninstall result (VM-12, INV-3)
 * @tc.desc: 1. RemoveReconcileCache is injected to return RW_FAILED
 *           2. the whole-package by-param uninstall still succeeds with ERR_OK
 *              and the failed hook was still attempted exactly once
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_ByParamUninstall_Failure_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(HSP_NAME);
    dataMgr->installStates_.erase(HSP_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = HSP_NAME;
    info.SetApplicationBundleType(BundleType::SHARED);
    info.SetUserId(USER_ID);
    info.baseBundleInfo_->versionCode = VERSION_CODE;
    InnerModuleInfo entryModule;
    entryModule.moduleName = ENTRY_MODULE;
    entryModule.name = ENTRY_MODULE;
    entryModule.modulePackage = ENTRY_MODULE;
    entryModule.versionCode = VERSION_CODE;
    info.InsertInnerSharedModuleInfo(ENTRY_MODULE, entryModule);
    dataMgr->bundleInfos_[HSP_NAME] = info;
    dataMgr->installStates_[HSP_NAME] = InstallState::INSTALL_SUCCESS;

    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    UninstallParam param;
    param.bundleName = HSP_NAME;
    auto installer = std::make_shared<BundleInstaller>(0, receiver);
    installer->Uninstall(param);
    EXPECT_EQ(receiver->GetResultCode(), ERR_OK);

    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);

    dataMgr->bundleInfos_.erase(HSP_NAME);
    dataMgr->installStates_.erase(HSP_NAME);
}

/**
 * @tc.number: Lifecycle_RemoveUser_0100
 * @tc.name: user removal without bundles never touches the shared cache (VM-13, AC-9.2, v11)
 * @tc.desc: 1. a fresh user with no installed bundles takes the early-exit
 *              branch of ProcessRemoveUser
 *           2. v11 reverse assertion: the user-removal chain performs NO
 *              cache IPC at all (Create 0, Remove 0) and the removal still
 *              returns ERR_OK — the cache is a single bundle-level shared
 *              copy, so deleting a user must not clean or rewrite it
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_RemoveUser_0100, Function | SmallTest | Level1)
{
    const int32_t removeUserId = 102;
    GetDataMgr()->AddUserId(removeUserId);
    ResetMockInstalldReconcileCache();
    auto bundleUserMgrHostImpl = std::make_shared<BundleUserMgrHostImpl>();
    auto ret = bundleUserMgrHostImpl->RemoveUser(removeUserId);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_RemoveUser_Failure_0100
 * @tc.name: a cache failure is irrelevant to the user removal result (VM-13, INV-3, v11)
 * @tc.desc: 1. the reconcile-cache mock is injected to return RW_FAILED
 *           2. v11 reverse assertion: the user-removal chain never touches
 *              the cache, so the injected failure is never even attempted
 *              (Create 0, Remove 0) and ProcessRemoveUser completes with
 *              ERR_OK
 */
HWTEST_F(BmsCacheFileLifecycleUnitTest, Lifecycle_RemoveUser_Failure_0100, Function | SmallTest | Level1)
{
    const int32_t removeUserId = 103;
    GetDataMgr()->AddUserId(removeUserId);
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    auto bundleUserMgrHostImpl = std::make_shared<BundleUserMgrHostImpl>();
    auto ret = bundleUserMgrHostImpl->RemoveUser(removeUserId);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

}  // namespace OHOS
