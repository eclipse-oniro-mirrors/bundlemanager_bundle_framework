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
#include <memory>

#include "accesstoken_kit.h"
#include "appexecfwk_errors.h"
#include "bundle_data_mgr.h"
#include "bundle_install_checker.h"
#include "bundle_installer.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_service_event_handler.h"
#include "bundle_multiuser_installer.h"
#include "bundle_user_mgr_host_impl.h"
#include "dual_mode_helper.h"
#include "inner_bundle_info.h"
#include "inner_shared_bundle_installer.h"
#include "install_param.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "ipc/reconcile_cache_param.h"
#include "mock_status_receiver.h"
#include "parameters.h"
#include "preinstall_data_storage_interface.h"
#include "reconcile_cache_helper.h"
#include "scope_guard.h"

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
int32_t GetMockInstalldRemoveReconcileCacheCallCount();
bool GetMockInstalldRemoveReconcileCacheCall(size_t index, std::string &bundleName);
int32_t GetMockInstalldBatchCreateReconcileCacheCallCount();
int32_t GetMockInstalldBatchCreateReconcileCacheParamCount(size_t callIndex);
bool GetMockInstalldBatchCreateReconcileCacheParam(size_t callIndex, size_t paramIndex,
    ReconcileCacheParam &param);
}  // namespace AppExecFwk

namespace {
// Same install resource as bms_extend_resource_manager_test: a real hap the
// mocked installd stack accepts (all extract steps return ERR_OK), so the
// full install/update/uninstall flows run end to end and the reconcile cache
// hooks are reached through the real success points.
const std::string BUNDLE_PATH = "/data/test/resource/bms/resource_manager/resourceManagerTest.hap";
const std::string BUNDLE_NAME = "com.ohos.resourcedemo";
const std::string ENTRY_MODULE = "entry";
// Second module injected into the persisted info for the module-uninstall
// rebuild case (no two-module hap resource is needed).
const std::string FEATURE_MODULE = "feature";
const std::string CLONE_PREFIX = "+clone-10000+";
// Dual-mode injection params (same keys as bms_bundle_data_mgr_dual_mode_test;
// test mode bypasses the IsDualModeDevice cache so SetParameter is immediate):
// with the switch on, ispcmode/mainmode are read from the test keys, so the
// OTA-walk dual-mode gate can be exercised without dual-mode hardware.
const char * const TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
const char * const TEST_ISPCMODE_PARAM = "persist.bms.ispcmode";
const char * const TEST_MAINMODE_PARAM = "persist.bms.mainmode";
const int32_t USER_ID = 100;
const int32_t USER_ID2 = 101;
const uint32_t VERSION_CODE = 1000000;
// fabricated cross-app HSP bundle name — independent of
// BUNDLE_NAME so the by-param uninstall cases never touch the real hap's
// installed record.
const std::string HSP_NAME = "com.ohos.test.reconcilehsp";
constexpr int32_t EXPECTED_BATCH_CALLS = 1;
}  // namespace

// Seeded in-memory IPreInstallDataStorage: the rdb-backed production storage
// is unavailable in the host test environment, and the fresh by-name install
// branch resolves its bundle paths through this interface only.
class StubPreInstallDataStorage : public IPreInstallDataStorage {
public:
    explicit StubPreInstallDataStorage(const PreInstallBundleInfo &preInstallBundleInfo)
        : preInstallBundleInfo_(preInstallBundleInfo) {}
    ~StubPreInstallDataStorage() override = default;
    bool SavePreInstallStorageBundleInfo(const PreInstallBundleInfo &preInstallBundleInfo) override
    {
        preInstallBundleInfo_ = preInstallBundleInfo;
        return true;
    }
    bool LoadAllPreInstallBundleInfos(std::vector<PreInstallBundleInfo> &preInstallBundleInfos) override
    {
        preInstallBundleInfos.push_back(preInstallBundleInfo_);
        return true;
    }
    bool DeletePreInstallStorageBundleInfo(const PreInstallBundleInfo &preInstallBundleInfo) override
    {
        return true;
    }
    bool LoadPreInstallBundleInfo(const std::string &bundleName,
        PreInstallBundleInfo &preInstallBundleInfo) override
    {
        if (bundleName != preInstallBundleInfo_.GetBundleName()) {
            return false;
        }
        preInstallBundleInfo = preInstallBundleInfo_;
        return true;
    }
private:
    PreInstallBundleInfo preInstallBundleInfo_;
};

class BmsCacheFileLifecycleTest : public testing::Test {
public:
    BmsCacheFileLifecycleTest();
    ~BmsCacheFileLifecycleTest() override;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    static ErrCode InstallBundle(const std::string &bundlePath);
    static ErrCode UninstallBundle(const std::string &bundleName);
    static ErrCode UninstallModule(const std::string &bundleName, const std::string &modulePackage);
    static ErrCode InstallByBundleNameForUser(const std::string &bundleName, int32_t userId);
    static void StartInstalldService();
    static std::shared_ptr<BundleDataMgr> GetDataMgr();

private:
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
    static std::shared_ptr<InstalldService> installdService_;
};

std::shared_ptr<BundleMgrService> BmsCacheFileLifecycleTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();
std::shared_ptr<InstalldService> BmsCacheFileLifecycleTest::installdService_ =
    std::make_shared<InstalldService>();

BmsCacheFileLifecycleTest::BmsCacheFileLifecycleTest() {}

BmsCacheFileLifecycleTest::~BmsCacheFileLifecycleTest() {}

void BmsCacheFileLifecycleTest::SetUpTestCase()
{
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    // Both users exist so the OTA rebuild can walk a multi-user bundle.
    bundleMgrService_->GetDataMgr()->AddUserId(USER_ID);
    bundleMgrService_->GetDataMgr()->AddUserId(USER_ID2);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    StartInstalldService();
}

void BmsCacheFileLifecycleTest::TearDownTestCase()
{
    if (installdService_ != nullptr) {
        installdService_->Stop();
    }
    ResetMockInstalldReconcileCache();
}

void BmsCacheFileLifecycleTest::SetUp()
{
    // Drop a bundle left installed by a failed case so every case starts clean;
    // the result is irrelevant (not installed -> error, installed -> removed).
    UninstallBundle(BUNDLE_NAME);
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_OK);
    // Keep the one-shot OTA rebuild flag clear so every case starts from the
    // "rebuild pending" state (the mock BmsParam map is process-wide).
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsParam != nullptr) {
        bmsParam->DeleteBmsParam("otaFlag");
    }
}

void BmsCacheFileLifecycleTest::TearDown()
{
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_OK);
}

void BmsCacheFileLifecycleTest::StartInstalldService()
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

std::shared_ptr<BundleDataMgr> BmsCacheFileLifecycleTest::GetDataMgr()
{
    return bundleMgrService_->GetDataMgr();
}

ErrCode BmsCacheFileLifecycleTest::InstallBundle(const std::string &bundlePath)
{
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = USER_ID;
    bool result = installer->Install(bundlePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsCacheFileLifecycleTest::UninstallBundle(const std::string &bundleName)
{
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    InstallParam installParam;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USER_ID;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsCacheFileLifecycleTest::UninstallModule(const std::string &bundleName, const std::string &modulePackage)
{
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    InstallParam installParam;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USER_ID;
    bool result = installer->Uninstall(bundleName, modulePackage, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsCacheFileLifecycleTest::InstallByBundleNameForUser(const std::string &bundleName, int32_t userId)
{
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    // Direct BundleInstaller: synchronous, no BundleInstallerManager queue, so
    // the by-name flow (record rebuild for the operating user) runs to
    // completion before GetResultCode returns.
    auto installer = std::make_shared<BundleInstaller>(0, receiver);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = userId;
    installParam.isCreateUser = true;
    installer->InstallByBundleName(bundleName, installParam);
    return receiver->GetResultCode();
}

/**
 * @tc.number: ReconcileCacheHelper_0100
 * @tc.name: BuildParam maps the persisted info to the v2 record field set
 * @tc.desc: 1. BuildParam copies bundleName/versionCode/entry triple/visibility/
 *              isSystemApp/modules(name+hapPath) from the info (VM-1 field set)
 */
HWTEST_F(BmsCacheFileLifecycleTest, ReconcileCacheHelper_0100, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, ReconcileCacheHelper_0200, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, ReconcileCacheHelper_0300, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, ReconcileCacheHelper_0400, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, ReconcileCacheHelper_0500, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, ReconcileCacheHelper_0600, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, UpdateCacheOnUserRemoval_0100, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, UpdateCacheOnUserRemoval_0200, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, UpdateCacheOnUserRemoval_0300, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, UpdateCacheOnUserRemoval_0400, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, UpdateCacheOnUserRemoval_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo info = MakeUserInfoWithUsers({USER_ID});
    info.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(info, USER_ID);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_Install_0100
 * @tc.name: install success creates the cache record with the installed fields
 * @tc.desc: 1. install succeeds (ERR_OK)
 *           2. CreateReconcileCache is called exactly once (v11: single
 *              shared copy, no user dimension), and every record field
 *              matches the persisted info (AC-1.1)
 *           3. no Remove call happens on install
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Install_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);

    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));

    InnerBundleInfo info;
    ASSERT_TRUE(GetDataMgr()->FetchInnerBundleInfo(BUNDLE_NAME, info));
    AbilityInfo mainAbility;
    info.GetMainAbilityInfo(mainAbility);
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    EXPECT_EQ(recorded.versionCode, info.GetVersionCode());
    EXPECT_EQ(recorded.versionCode, VERSION_CODE);
    EXPECT_EQ(recorded.entryModuleName, mainAbility.moduleName);
    EXPECT_EQ(recorded.entryAbilityName, mainAbility.name);
    EXPECT_EQ(recorded.entryVisible, mainAbility.visible);
    EXPECT_EQ(recorded.isSystemApp, info.IsSystemApp());
    ASSERT_EQ(recorded.modules.size(), info.GetInnerModuleInfos().size());
    const auto &installedModules = info.GetInnerModuleInfos();
    size_t index = 0;
    for (const auto &item : installedModules) {
        EXPECT_EQ(recorded.modules[index].moduleName, item.first);
        EXPECT_EQ(recorded.modules[index].hapPath, item.second.hapPath);
        ++index;
    }
}

/**
 * @tc.number: Lifecycle_Install_Failure_0100
 * @tc.name: cache failure never changes the install result (VM-6, INV-3)
 * @tc.desc: 1. CreateReconcileCache is injected to return RW_FAILED
 *           2. the install still succeeds with ERR_OK
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Install_Failure_0100, Function | SmallTest | Level1)
{
    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    EXPECT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    // The hook attempted the create and swallowed the failure internally.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
}

/**
 * @tc.number: Lifecycle_Update_0100
 * @tc.name: update success rewrites the record through the install path (AC-2.1)
 * @tc.desc: 1. install then update (REPLACE_EXISTING) both succeed
 *           2. each success rewrites the same single shared record (v11)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Update_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);

    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_Update_SingleCopy_0100
 * @tc.name: an update rewrites the single shared cache record once (v11)
 * @tc.desc: 1. install for user 100 and add user 101 to the record (the same
 *              bundle installed for two users)
 *           2. a version update of the bundle rewrites the ONE shared cache
 *              record with the committed record content — the record is
 *              bundle-level, so one copy covers every installed user (v11
 *              single copy; the v10 per-user fan-out is revoked)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Update_SingleCopy_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);

    // The single shared copy is rewritten exactly once with the committed
    // record content — one write covers both installed users.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    EXPECT_EQ(recorded.versionCode, VERSION_CODE);
    // v13: the rewritten user set mirrors the persisted per-user map —
    // both installed users, sorted ascending.
    ASSERT_EQ(recorded.userIds.size(), 2u);
    EXPECT_EQ(recorded.userIds[0], USER_ID);
    EXPECT_EQ(recorded.userIds[1], USER_ID2);
}

/**
 * @tc.number: Lifecycle_Update_SingleCopy_Failure_0100
 * @tc.name: a single-copy cache failure never blocks the update (INV-3, v11)
 * @tc.desc: 1. install for user 100, add user 101 to the record, inject a
 *              reconcile-cache RW failure
 *           2. the update still succeeds with ERR_OK and the single shared
 *              copy write was still attempted (a write failure never changes
 *              the install result)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Update_SingleCopy_Failure_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    EXPECT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    // The single shared copy write was attempted despite the injected failure.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
}

/**
 * @tc.number: Lifecycle_Uninstall_0100
 * @tc.name: full uninstall removes the single shared cache record (AC-3.1)
 * @tc.desc: 1. install then uninstall both succeed
 *           2. RemoveReconcileCache is called exactly once with the bundle
 *              name (v11: the single shared copy, no user dimension); no
 *              Create call happens on uninstall
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Uninstall_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();
    ASSERT_EQ(UninstallBundle(BUNDLE_NAME), ERR_OK);

    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_Uninstall_Failure_0100
 * @tc.name: cache failure never changes the uninstall result (VM-9, INV-3)
 * @tc.desc: 1. RemoveReconcileCache is injected to return RW_FAILED
 *           2. the uninstall still succeeds with ERR_OK
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Uninstall_Failure_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    EXPECT_EQ(UninstallBundle(BUNDLE_NAME), ERR_OK);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
}

/**
 * @tc.number: Lifecycle_Uninstall_Failure_Rebuild_0100
 * @tc.name: a failed uninstall rebuilds the cache from the surviving record (R-15, v10)
 * @tc.desc: 1. install for user 100; uninstall the bundle for user 101 with
 *              isKeepData — user 101 has no record, so the uninstall fails
 *              with USER_NOT_INSTALL_HAP and the DB record survives
 *           2. the failure tail rebuilds the single shared cache copy from
 *              the surviving record (v11: one Create, no user dimension);
 *              no Remove happened because the pre-DB delete points never ran
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Uninstall_Failure_Rebuild_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();

    auto installer = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
    ASSERT_NE(installer, nullptr);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USER_ID2;
    installParam.isKeepData = true;
    bool dispatched = installer->Uninstall(BUNDLE_NAME, installParam, receiver);
    EXPECT_TRUE(dispatched);
    EXPECT_NE(receiver->GetResultCode(), ERR_OK);

    // The DB record survived; the failure tail rebuilt the single shared copy.
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    EXPECT_EQ(recorded.versionCode, VERSION_CODE);
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
}

/**
 * @tc.number: Lifecycle_ModuleUninstall_0100
 * @tc.name: module uninstall deletes then rebuilds the record with the remaining modules (v10)
 * @tc.desc: 1. install; inject a second module into the persisted info
 *           2. uninstalling one module keeps the bundle installed, so the
 *              covered cache is deleted BEFORE the module DB removal and
 *              REBUILT after it (Create, module list = the remaining one)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ModuleUninstall_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    // Grow the installed record to two modules so a module uninstall keeps the
    // bundle alive (single-module uninstall removes the whole bundle).
    auto dataMgr = GetDataMgr();
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerModuleInfo feature;
    feature.moduleName = FEATURE_MODULE;
    feature.name = FEATURE_MODULE;
    feature.modulePackage = FEATURE_MODULE;
    feature.isStageBasedModel = true;
    feature.versionCode = info.GetVersionCode();
    feature.hapPath = "/data/app/el1/bundle/public/" + BUNDLE_NAME + "/feature.hap";
    info.FetchInnerModuleInfos()[FEATURE_MODULE] = feature;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    ASSERT_EQ(UninstallModule(BUNDLE_NAME, FEATURE_MODULE), ERR_OK);

    // v11 (R-15): the pre-DB delete drops the single shared copy first ...
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, BUNDLE_NAME);
    // ... and the wrapper tail rebuilds from the post-removal state.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    // The rebuilt record reflects the post-uninstall state: only the entry module.
    ASSERT_EQ(recorded.modules.size(), static_cast<size_t>(1));
    EXPECT_EQ(recorded.modules[0].moduleName, ENTRY_MODULE);
}

/**
 * @tc.number: Lifecycle_ModuleUninstall_0200
 * @tc.name: removing the last module via the module-uninstall entry removes the record
 * @tc.desc: 1. install (single module); uninstall it via the module-uninstall entry
 *           2. the whole bundle is gone, so the record is REMOVED (isBundleExist_
 *              = false branch of the 3-arg uninstall path)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ModuleUninstall_0200, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();
    ASSERT_EQ(UninstallModule(BUNDLE_NAME, ENTRY_MODULE), ERR_OK);

    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_ModuleUninstall_SingleCopy_0100
 * @tc.name: module uninstall rewrites the single shared record for every covered user (AC-10.2, v11)
 * @tc.desc: 1. install for user 100, add user 101 to the record, grow the
 *              record to two modules
 *           2. uninstalling one module deletes the ONE shared cache before
 *              the module DB removal and rebuilds it afterwards (the single
 *              copy covers both installed users; v11 single copy, the v10
 *              per-user fan-out is revoked)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ModuleUninstall_SingleCopy_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    InnerModuleInfo feature;
    feature.moduleName = FEATURE_MODULE;
    feature.name = FEATURE_MODULE;
    feature.modulePackage = FEATURE_MODULE;
    feature.isStageBasedModel = true;
    feature.versionCode = info.GetVersionCode();
    feature.hapPath = "/data/app/el1/bundle/public/" + BUNDLE_NAME + "/feature.hap";
    info.FetchInnerModuleInfos()[FEATURE_MODULE] = feature;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    ASSERT_EQ(UninstallModule(BUNDLE_NAME, FEATURE_MODULE), ERR_OK);

    // Single delete before the module DB removal, single rebuild after it —
    // the one shared copy covers both installed users.
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    ASSERT_EQ(recorded.modules.size(), static_cast<size_t>(1));
    EXPECT_EQ(recorded.modules[0].moduleName, ENTRY_MODULE);
}

/**
 * @tc.number: Lifecycle_Ota_0100
 * @tc.name: OTA rebuild creates one single shared record per bundle (AC-4.1)
 * @tc.desc: 1. install for user 100; add user 101 to the bundle's installed users
 *           2. InnerProcessReconcileCacheForOTA creates exactly ONE record for
 *              the bundle (v11: bundle-level single shared copy covering both
 *              installed users), matching the persisted info (the synchronous
 *              core of the async OTA rebuild)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    auto dataMgr = GetDataMgr();
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    BMSEventHandler::InnerProcessReconcileCacheForOTA();

    // One single shared record covers the whole installed-user set, handed
    // over in one batch transfer (v15): no per-record create IPC anymore.
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 1);
    ASSERT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldBatchCreateReconcileCacheParam(0, 0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    EXPECT_EQ(recorded.versionCode, VERSION_CODE);
    // v13: the OTA rebuild's record carries the full installed-user set
    // derived from the DB snapshot it walked.
    ASSERT_EQ(recorded.userIds.size(), 2u);
    EXPECT_EQ(recorded.userIds[0], USER_ID);
    EXPECT_EQ(recorded.userIds[1], USER_ID2);
}

/**
 * @tc.number: Lifecycle_Ota_Failure_0100
 * @tc.name: OTA rebuild tolerates per-bundle failures without blocking (ADR-6)
 * @tc.desc: 1. the batch create is injected to return RW_FAILED (the armed
 *              knob now drives the one batch transfer)
 *           2. InnerProcessReconcileCacheForOTA still collects every record
 *              and issues the single batch transfer (attempted, no crash)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_Failure_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    auto dataMgr = GetDataMgr();
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    BMSEventHandler::InnerProcessReconcileCacheForOTA();
    // The failed transfer did not stop the walk: the one batch carrying the
    // bundle was still attempted (transfer-level failure — the walk counts
    // the whole batch failed; per-bundle stragglers are repaired by hooks).
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 1);
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0), 1);
    ReconcileCacheParam attempted;
    ASSERT_TRUE(GetMockInstalldBatchCreateReconcileCacheParam(0, 0, attempted));
    EXPECT_EQ(attempted.bundleName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_Ota_FlagSkip_0100
 * @tc.name: set OTA flag skips the rebuild walk entirely (AC-4.1, R-11)
 * @tc.desc: 1. UpdateOtaFlag(REBUILD_RECONCILE_CACHE) marks the one-shot done
 *           2. ProcessReconcileCacheForOTA returns synchronously and issues
 *              no CreateReconcileCache IPC; the flag value round-trips
 *              through the existing signed otaFlag parsing unchanged
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_FlagSkip_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    // The install hook above already issued cache IPC; start counting here.
    ResetMockInstalldReconcileCache();
    ASSERT_TRUE(BMSEventHandler::UpdateOtaFlag(OTAFlag::REBUILD_RECONCILE_CACHE));
    bool isHandled = false;
    ASSERT_TRUE(BMSEventHandler::CheckOtaFlag(OTAFlag::REBUILD_RECONCILE_CACHE, isHandled));
    ASSERT_TRUE(isHandled);

    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->ProcessReconcileCacheForOTA();
    // Flag set: the walk is skipped synchronously, no batch (or per-record)
    // IPC was issued.
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_Ota_DualMode_0100
 * @tc.name: OTA rebuild covers the other mode's apps on dual-mode devices (AC-4.4)
 * @tc.desc: 1. turn on the dual-mode injection params; install (main map) and
 *              plant a hidden clone variant in tempBundleInfos_ (the other
 *              mode's storage, original name as key, clone flag on)
 *           2. InnerProcessReconcileCacheForOTA rebuilds BOTH records: the
 *              primary under its original name and the clone under the
 *              +clone-10000+ variable name — same-name occupants are
 *              independent records, no key-based dedup
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_DualMode_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    auto dataMgr = GetDataMgr();
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    info.SetDualModeCloneApp(true);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = info;

    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM, "0");
    OHOS::system::SetParameter(TEST_MAINMODE_PARAM, "0");
    ScopeGuard dualModeGuard([&] {
        OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
        dataMgr->tempBundleInfos_.erase(BUNDLE_NAME);
    });
    ASSERT_TRUE(DualModeHelper::IsDualModeDevice())
        << "dual-mode injection params must drive IsDualModeDevice to true";

    ResetMockInstalldReconcileCache();
    BMSEventHandler::InnerProcessReconcileCacheForOTA();

    // Primary record (bundleInfos_) + clone record (tempBundleInfos_) travel
    // in the ONE batch transfer (v15).
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 1);
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0), 2);
    bool seenPrimary = false;
    bool seenClone = false;
    for (size_t i = 0; i < 2; ++i) {
        ReconcileCacheParam recorded;
        ASSERT_TRUE(GetMockInstalldBatchCreateReconcileCacheParam(0, i, recorded));
        EXPECT_EQ(recorded.versionCode, VERSION_CODE);
        if (recorded.bundleName == BUNDLE_NAME) {
            seenPrimary = true;
        } else if (recorded.bundleName == CLONE_PREFIX + BUNDLE_NAME) {
            seenClone = true;
        }
    }
    EXPECT_TRUE(seenPrimary);
    EXPECT_TRUE(seenClone);
}

/**
 * @tc.number: Lifecycle_Ota_DualMode_0200
 * @tc.name: non-dual-mode devices never enumerate the hidden map (AC-4.4)
 * @tc.desc: 1. plant a clone variant in tempBundleInfos_ with the injection
 *              switch off (non-dual-mode device)
 *           2. the walk rebuilds only the main-map records; the hidden-map
 *              gate stays short-circuited (tempBundleInfos_ is never
 *              populated on real non-dual-mode devices)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_DualMode_0200, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    auto dataMgr = GetDataMgr();
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    info.SetDualModeCloneApp(true);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = info;
    ScopeGuard tempGuard([&] {
        dataMgr->tempBundleInfos_.erase(BUNDLE_NAME);
    });
    ASSERT_FALSE(DualModeHelper::IsDualModeDevice())
        << "injection switch off must keep IsDualModeDevice false";

    ResetMockInstalldReconcileCache();
    BMSEventHandler::InnerProcessReconcileCacheForOTA();

    // Only the main-map record was rebuilt; the hidden map was not walked.
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 1);
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldBatchCreateReconcileCacheParam(0, 0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_Ota_Sync_0100
 * @tc.name: rebuild runs inline in the OTA boot flow and completes before return (AC-4.2, R-11)
 * @tc.desc: 1. with the flag clear, ProcessReconcileCacheForOTA returns only
 *              after the walk, the single batch transfer and the flag write
 *              are all done (v16: no detached thread, no async window)
 *           2. the batch carries one shared record even with two installed
 *              users, and a second trigger issues no further IPC
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_Sync_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    auto dataMgr = GetDataMgr();
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    ResetMockInstalldReconcileCache();
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    // v16: the rebuild is synchronous — when the call returns, the single
    // batch transfer has already happened (one shared record for both
    // installed users) and the flag is already set. No polling and no async
    // window in which a concurrent update hook's fresh record could be
    // overwritten by the walk's snapshot.
    handler->ProcessReconcileCacheForOTA();

    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), EXPECTED_BATCH_CALLS);
    ASSERT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    ASSERT_EQ(GetMockInstalldBatchCreateReconcileCacheParamCount(0), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldBatchCreateReconcileCacheParam(0, 0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);

    bool flagSet = false;
    ASSERT_TRUE(BMSEventHandler::CheckOtaFlag(OTAFlag::REBUILD_RECONCILE_CACHE, flagSet));
    ASSERT_TRUE(flagSet);

    ResetMockInstalldReconcileCache();
    handler->ProcessReconcileCacheForOTA();
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_Ota_BatchBoundary_0100
 * @tc.name: the batch transfer pre-checks the record count on the caller side (v15, AC-13.3)
 * @tc.desc: 1. a list one entry over the parcel count bound is handed to the
 *              real client+proxy chain: the proxy refuses it with PARAM_ERROR
 *              before anything reaches the wire
 *           2. nothing arrives installd-side: the batch hook observed zero
 *              calls (recorded across the whole true IPC chain)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_BatchBoundary_0100, Function | SmallTest | Level1)
{
    ResetMockInstalldReconcileCache();
    std::vector<ReconcileCacheParam> oversized(
        static_cast<size_t>(MAX_RECONCILE_CACHE_PARCEL_COUNT) + 1);
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldClient::GetInstance()->BatchCreateReconcileCache(oversized, failedCount),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // Refused before the wire: nothing reached the host impl.
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_Ota_BatchEmpty_0100
 * @tc.name: an empty list is a legal no-op across the true chain (v15, AC-13.3)
 * @tc.desc: 1. an empty batch travels the real client+proxy+host chain and
 *              returns ERR_OK with a zero failure count
 *           2. the host impl observed exactly one empty-list call
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_BatchEmpty_0100, Function | SmallTest | Level1)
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
 * @tc.number: Lifecycle_Ota_BatchEmptyWalk_0100
 * @tc.name: the OTA walk skips the batch transfer when nothing is collected (v15)
 * @tc.desc: 1. with no settled bundle records, the walk collects an empty
 *              list and skips the batch IPC entirely
 *           2. zero batch calls are observed (a legal no-op would also be
 *              ERR_OK, but no transfer is issued at all)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Ota_BatchEmptyWalk_0100, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    auto dataMgr = GetDataMgr();
    // Snapshot and clear the settled map: the walk collects nothing.
    auto savedInfos = dataMgr->bundleInfos_;
    dataMgr->bundleInfos_.clear();
    ScopeGuard restoreGuard([&] {
        dataMgr->bundleInfos_ = savedInfos;
    });

    ResetMockInstalldReconcileCache();
    BMSEventHandler::InnerProcessReconcileCacheForOTA();
    EXPECT_EQ(GetMockInstalldBatchCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_RecordRebuild_0100
 * @tc.name: record-rebuild for a new user rewrites the single shared cache (v11)
 * @tc.desc: 1. install for user 100, then install-by-bundle-name for user
 *              101: the bundle already exists, so the flow takes the
 *              record-rebuild branch (record-level commit with the merged
 *              user set) that never passes through the InstallBundle
 *              success tail
 *           2. the pre-DB write rewrites the ONE shared copy of the
 *              committed record (v11: single copy covering the merged user
 *              set {100, 101}); no Remove call happens
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RecordRebuild_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();

    ASSERT_EQ(InstallByBundleNameForUser(BUNDLE_NAME, USER_ID2), ERR_OK);

    // v11: the record-rebuild commit point writes the single shared copy —
    // one Create covers the merged user set ({100, 101}).
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    EXPECT_EQ(recorded.versionCode, VERSION_CODE);
}

/**
 * @tc.number: Lifecycle_RecordRebuild_Failure_0100
 * @tc.name: cache failure never changes the record-rebuild result (INV-3)
 * @tc.desc: 1. CreateReconcileCache is injected to return RW_FAILED
 *           2. the install-by-bundle-name for the new user still returns ERR_OK
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RecordRebuild_Failure_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();
    SetMockReconcileCacheResult(ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);

    EXPECT_EQ(InstallByBundleNameForUser(BUNDLE_NAME, USER_ID2), ERR_OK);
    // The single shared copy write was attempted and the failure was
    // swallowed internally.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
}

/**
 * @tc.number: Lifecycle_RecordRebuild_0200
 * @tc.name: by-name retry for an already-covered user writes nothing
 * @tc.desc: 1. install for user 100, then install-by-bundle-name for user 100
 *           2. the user record already exists, so the flow fails fast with no
 *              record write and no CreateReconcileCache IPC
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RecordRebuild_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();

    EXPECT_NE(InstallByBundleNameForUser(BUNDLE_NAME, USER_ID), ERR_OK);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_FreshByName_0100
 * @tc.name: fresh by-name install creates the single shared cache record
 * @tc.desc: 1. with the bundle absent and a seeded preinstall storage entry,
 *              install-by-bundle-name takes the fresh branch (direct
 *              ProcessBundleInstall) that bypasses the InstallBundle tail
 *           2. CreateReconcileCache is called exactly once (v11: the single
 *              shared copy, no user dimension)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_FreshByName_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(BUNDLE_NAME);
    preInstallBundleInfo.AddBundlePath(BUNDLE_PATH);
    auto originalStorage = dataMgr->preInstallDataStorage_;
    dataMgr->preInstallDataStorage_ = std::make_shared<StubPreInstallDataStorage>(preInstallBundleInfo);
    ResetMockInstalldReconcileCache();

    ErrCode result = InstallByBundleNameForUser(BUNDLE_NAME, USER_ID2);
    dataMgr->preInstallDataStorage_ = originalStorage;
    ASSERT_EQ(result, ERR_OK);

    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_InstallExisted_0100
 * @tc.name: InstallExisted for another user rewrites the single shared record
 * @tc.desc: 1. install for user 100, then BundleMultiUserInstaller::
 *              InstallExistedApp for user 101 (the record-only multi-user
 *              path outside BaseBundleInstaller)
 *           2. CreateReconcileCache is called exactly once (v11: the single
 *              shared copy covering the merged user set); a retry for the
 *              same user adds no write and issues no IPC
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_InstallExisted_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();

    BundleMultiUserInstaller installer;
    ASSERT_EQ(installer.InstallExistedApp(BUNDLE_NAME, USER_ID2, false, false), ERR_OK);

    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    EXPECT_EQ(recorded.versionCode, VERSION_CODE);
    // v13: the record-only multi-user path derives the user set from the
    // in-flight terminal info — the NEW user rides the same single write
    // (the snapshot carries the added user before the cache write).
    ASSERT_EQ(recorded.userIds.size(), 2u);
    EXPECT_EQ(recorded.userIds[0], USER_ID);
    EXPECT_EQ(recorded.userIds[1], USER_ID2);

    // The user record already exists: the early return must not re-create it.
    ResetMockInstalldReconcileCache();
    EXPECT_EQ(installer.InstallExistedApp(BUNDLE_NAME, USER_ID2, false, false), ERR_OK);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

/**
 * @tc.number: Lifecycle_ByParamUninstall_0100
 * @tc.name: whole-package by-param uninstall removes the single shared record (VM-12, AC-9.1, v11)
 * @tc.desc: 1. fabricate a single-version cross-app HSP record
 *           2. the by-param uninstall with ALL_VERSIONCODE takes the
 *              whole-package branch; the single shared cache record is
 *              removed exactly once BEFORE the record delete (v11: no user
 *              dimension in the transfer) and no Create happens
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ByParamUninstall_0100, Function | SmallTest | Level1)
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
 *              remaining version: the single shared cache is deleted BEFORE
 *              the module DB removal and REBUILT after it from the
 *              post-removal state (Create 1x with the remaining fields;
 *              v11: no user dimension in either transfer)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ByParamUninstall_0200, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ByParamUninstall_Failure_0100, Function | SmallTest | Level1)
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
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RemoveUser_0100, Function | SmallTest | Level1)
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
 * @tc.number: Lifecycle_RemoveUser_0200
 * @tc.name: user removal with installed bundles never touches the shared cache (VM-13, AC-9.2, v11)
 * @tc.desc: 1. install the real hap for USER_ID so ProcessRemoveUser takes
 *              the main path (InnerUninstallBundle runs per bundle)
 *           2. v11 reverse assertion: the user-removal chain itself performs
 *              no cache IPC of its own; the only Remove observed (exactly 1)
 *              comes from the standard single-copy maintenance of the
 *              per-bundle uninstall of BUNDLE_NAME, and no Create happens
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RemoveUser_0200, Function | SmallTest | Level1)
{
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    ResetMockInstalldReconcileCache();
    auto bundleUserMgrHostImpl = std::make_shared<BundleUserMgrHostImpl>();
    auto ret = bundleUserMgrHostImpl->RemoveUser(USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    // The user-deletion chain itself issues no cache IPC: the single Remove
    // below is the per-bundle uninstall's standard single-copy maintenance.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, BUNDLE_NAME);
}

/**
 * @tc.number: Lifecycle_RemoveUser_0300
 * @tc.name: user removal with remaining users rewrites the record with the collapsed set (v13)
 * @tc.desc: 1. install the real hap for USER_ID, then add USER_ID2 to the
 *              bundle's installed users
 *           2. removing USER_ID rewrites the single shared record with the
 *              collapsed user set (USER_ID2 only) instead of deleting it —
 *              the record survives for the remaining user (v13: the update
 *              runs before the per-user DB removal, INV-8), one Create and
 *              no Remove
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RemoveUser_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    ASSERT_EQ(InstallBundle(BUNDLE_PATH), ERR_OK);
    InnerBundleInfo info;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info));
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = USER_ID2;
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    ResetMockInstalldReconcileCache();
    auto bundleUserMgrHostImpl = std::make_shared<BundleUserMgrHostImpl>();
    auto ret = bundleUserMgrHostImpl->RemoveUser(USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    // The record survives for the remaining user — rewritten, not removed.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    ReconcileCacheParam recorded;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, recorded));
    EXPECT_EQ(recorded.bundleName, BUNDLE_NAME);
    ASSERT_EQ(recorded.userIds.size(), 1u);
    EXPECT_EQ(recorded.userIds[0], USER_ID2);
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
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_RemoveUser_Failure_0100, Function | SmallTest | Level1)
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

namespace {
// Cross-app HSP lifecycle resource (test/sceneProject/unittest/bundle_hsp):
// hsp_C (versionCode 1000000) and hsp_C2 (1000001) are two versions of the
// same shared bundle com.example.hsptest. The rollback cases drive
// InnerSharedBundleInstaller directly so the replay is deterministic; a
// two-bundle batch instead would depend on the unordered_map iteration
// order of SharedBundleInstaller::innerInstallers_.
const std::string HSP_BUNDLE_NAME = "com.example.hsptest";
const std::string HSP_C_PATH = "/data/test/resource/bms/hsp/hsp_C.hsp";
const std::string HSP_C2_PATH = "/data/test/resource/bms/hspC2/hsp_C2.hsp";
const uint32_t HSP_C_VERSION_CODE = 1000000;
const uint32_t HSP_C2_VERSION_CODE = 1000001;
// Same SPM ON prerequisites as bms_bundle_hsp_test: the mocked access-token
// boundary is fed the per-hsp provision data the real AT side would return
// (the provision bundle name is cross-checked against the hsp package name),
// so the whole SPM ON chain runs inside ParseFiles. These cases sit last in
// the suite on purpose: the per-hap registry they feed is process-wide state.
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// InitToken rejects a uid outside the installing user's uid segment.
constexpr int32_t TEST_SPM_UID = USER_ID * Constants::BASE_USER_RANGE + 102;

void SetUpSpmTrustedSignInfoForHsp()
{
    const std::string provision = Security::AccessToken::MakeSpmDebugProvisionRawForTest(HSP_BUNDLE_NAME);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("hsp_C.hsp", provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("hsp_C2.hsp", provision);
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}

// Idempotent state cleanup: a failed earlier HSP case may leave the shared
// bundle behind. A stale AppProvisionInfoManager entry is harmless
// (AddAppProvisionInfo's return value is ignored by the installer), so only
// the data manager state is erased.
void EraseHspState()
{
    auto dataMgr = BmsCacheFileLifecycleTest::GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    dataMgr->bundleInfos_.erase(HSP_BUNDLE_NAME);
    dataMgr->installStates_.erase(HSP_BUNDLE_NAME);
}
}  // namespace

/**
 * @tc.number: Lifecycle_HspInstall_0100
 * @tc.name: cross-app HSP install writes the cache before each DB commit (R1 F-01, v10)
 * @tc.desc: 1. a pure-HSP install takes the ProcessBundleInstall early-return
 *              branch, so the BaseBundleInstaller commit points are
 *              unreachable; the InnerSharedBundleInstaller pipeline owns the
 *              write points: one cache write precedes EACH record-level DB
 *              commit (the SaveBundleInfoToStorage insert and the
 *              MarkInstallFinish final commit)
 *           2. each write carries bundleType SHARED with the same record
 *              content (v11: the single shared copy — one write per DB
 *              commit, no user dimension in the transfer), never one per user
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_HspInstall_0100, Function | SmallTest | Level1)
{
    EraseHspState();
    SetUpSpmTrustedSignInfoForHsp();
    ErrCode result = InstallBundle(HSP_C_PATH);
    EXPECT_EQ(result, ERR_OK);

    // One write before EACH record-level DB commit of the shared pipeline
    // (SaveBundleInfoToStorage + MarkInstallFinish), all rewriting the same
    // single shared copy.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 2);
    for (size_t i = 0; i < 2; ++i) {
        ReconcileCacheParam created;
        ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(i, created));
        EXPECT_EQ(created.bundleName, HSP_BUNDLE_NAME);
        EXPECT_EQ(created.bundleType, static_cast<int32_t>(BundleType::SHARED));
        EXPECT_EQ(created.versionCode, HSP_C_VERSION_CODE);
        // v13: the shared bundle has no user concept — the record's user
        // set stays empty on every write (owner contract for HSPs).
        EXPECT_TRUE(created.userIds.empty());
    }

    EraseHspState();
}

/**
 * @tc.number: Lifecycle_HspRollback_0100
 * @tc.name: fresh-install rollback removes the record written by the install (R1 F-01 symmetric cleanup)
 * @tc.desc: 1. drive the InnerSharedBundleInstaller synchronously (parsed from
 *              the real hsp_C file through the mocked installd stack)
 *           2. replay what SharedBundleInstaller's ScopeGuard does to an
 *              already-finished bundle when a later bundle in the batch fails:
 *              the fresh-install rollback branch deletes the shared bundle
 *              info and must also remove the record just written
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_HspRollback_0100, Function | SmallTest | Level1)
{
    EraseHspState();
    SetUpSpmTrustedSignInfoForHsp();
    InnerSharedBundleInstaller installer(HSP_C_PATH);
    InstallCheckParam checkParam;
    ASSERT_EQ(installer.ParseFiles(checkParam), ERR_OK);
    InstallParam installParam;
    ASSERT_EQ(installer.Install(installParam), ERR_OK);
    // v10: the install pipeline wrote the cache before each of its two
    // record-level DB commits.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 2);
    InnerBundleInfo installedInfo;
    EXPECT_TRUE(GetDataMgr()->FetchInnerBundleInfo(HSP_BUNDLE_NAME, installedInfo));

    installer.RollBack();

    // No further write after the rollback: the delete owns the cleanup.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 2);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 1);
    std::string removedName;
    ASSERT_TRUE(GetMockInstalldRemoveReconcileCacheCall(0, removedName));
    EXPECT_EQ(removedName, HSP_BUNDLE_NAME);
    InnerBundleInfo info;
    EXPECT_FALSE(GetDataMgr()->FetchInnerBundleInfo(HSP_BUNDLE_NAME, info));

    EraseHspState();
}

/**
 * @tc.number: Lifecycle_HspRollback_0200
 * @tc.name: update rollback restores the pre-update record before the DB restore (R1 F-01, v12)
 * @tc.desc: 1. install hsp_C (v1000000), then drive the hsp_C2 (v1000001)
 *              update of the same bundle through the same installer entry
 *           2. replay the batch rollback of the update: the update branch
 *              REBUILDS the cache from the pre-update info BEFORE the DB
 *              restore (v12: RestoreCache is the rollback mirror of the
 *              pre-commit write — same atomic same-name replace; INV-8 keeps
 *              the cache-side action ahead of the DB-side action); the
 *              rebuilt record carries the old versionCode and no removal
 *              happens; the bundle stays installed at the old version
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_HspRollback_0200, Function | SmallTest | Level1)
{
    EraseHspState();
    SetUpSpmTrustedSignInfoForHsp();
    InnerSharedBundleInstaller v1(HSP_C_PATH);
    InstallCheckParam checkParam;
    ASSERT_EQ(v1.ParseFiles(checkParam), ERR_OK);
    InstallParam installParam;
    ASSERT_EQ(v1.Install(installParam), ERR_OK);

    ResetMockInstalldReconcileCache();
    InnerSharedBundleInstaller v2(HSP_C2_PATH);
    ASSERT_EQ(v2.ParseFiles(checkParam), ERR_OK);
    ASSERT_EQ(v2.Install(installParam), ERR_OK);
    // The update pipeline wrote the cache before each of its two
    // record-level DB commits (SaveBundleInfoToStorage + MarkInstallFinish).
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 2);
    ReconcileCacheParam updated;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, updated));
    EXPECT_EQ(updated.versionCode, HSP_C2_VERSION_CODE);

    v2.RollBack();

    // Rollback (R-15, v12): restore-then-restore-DB — the rebuild re-creates
    // the record from the pre-update info (the third create carries the OLD
    // versionCode) and the delete path never runs; the file matches the DB
    // state the rollback restores.
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 3);
    EXPECT_EQ(GetMockInstalldRemoveReconcileCacheCallCount(), 0);
    ReconcileCacheParam restored;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(2, restored));
    EXPECT_EQ(restored.versionCode, HSP_C_VERSION_CODE);
    InnerBundleInfo info;
    EXPECT_TRUE(GetDataMgr()->FetchInnerBundleInfo(HSP_BUNDLE_NAME, info));
    EXPECT_EQ(info.GetVersionCode(), static_cast<int32_t>(HSP_C_VERSION_CODE));

    EraseHspState();
}
}  // namespace OHOS
