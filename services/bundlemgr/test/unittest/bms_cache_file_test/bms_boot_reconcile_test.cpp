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

#include <algorithm>
#include <cerrno>
#include <memory>
#include <unordered_map>
#include <gtest/gtest.h>

#define private public
#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "appexecfwk_errors.h"
#include "bms_param.h"
#include "bundle_boot_reconcile.h"
#include "bundle_data_mgr.h"
#include "bundle_data_storage_interface.h"
#include "bundle_install_checker.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_service_event_handler.h"
#include "bundle_service_constants.h"
#include "bundle_spm_manager.h"
#include "dual_mode_helper.h"
#include "installd/installd_service.h"
#include "parameters.h"
#include "preinstall_data_storage_interface.h"
#include "reconcile_cache_helper.h"
#include "scope_guard.h"
#undef private

using namespace testing::ext;

namespace OHOS::AppExecFwk {
void ResetMockInstalldReconcileCache();
void SetMockReconcileCacheResult(ErrCode result);
int32_t GetMockInstalldCreateReconcileCacheCallCount();
bool GetMockInstalldCreateReconcileCacheCall(size_t index, ReconcileCacheParam &param);
void ResetParseReconcileCacheStateForTest();
const std::vector<std::string> &GetParseReconcileCacheCallsForTest();
int32_t GetQueryAllReconcileCacheCallCountForTest();
void SetQueryAllReconcileCacheResultForTest(ErrCode ret, const std::vector<ReconcileCacheParam> &params);
void SetParseReconcileCacheResultForTest(ErrCode ret, const ReconcileCacheParam &param);
void ResetMigrateBundleDirsOwnerStateForTest();
void SetBootReconcileDataDirForTest(const std::string &path, int32_t uid);
int32_t GetMigrateBundleDirsOwnerCallCountForTest();
extern int32_t g_migrateBundleDirsOwnerRet;

namespace {
namespace AT = OHOS::Security::AccessToken;
const std::string NAME = "com.ohos.resourcedemo";
const std::string HAP = "/data/test/resource/bms/resource_manager/resourceManagerTest.hap";
constexpr int32_t USER = 100;
constexpr int32_t OTHER = 101;
constexpr int32_t TOKEN = 1234;
constexpr auto MISSING = ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST + ENOENT;
constexpr auto READ_ERROR = ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED + EACCES;
constexpr auto TEST_MODE = "persist.bms.test_dual_mode";
constexpr auto PC_MODE = "persist.bms.ispcmode";
constexpr auto MAIN_MODE = "persist.bms.mainmode";

class ReconcileStorage final : public IBundleDataStorage {
public:
    bool SaveStorageBundleInfo(const InnerBundleInfo &info) override
    {
        ++writes;
        if (!writable) {
            return false;
        }
        saved = info;
        return true;
    }

    bool LoadAllData(std::map<std::string, InnerBundleInfo> &) override { return false; }
    bool DeleteStorageBundleInfo(const InnerBundleInfo &) override { return false; }
    ErrCode SaveStorageBundleInfoWithCode(const InnerBundleInfo &) override
    {
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }

    bool ReplaceInstalledIdentity(const std::string &, const InnerBundleUserInfo &,
        const InnerBundleUserInfo &replacement) override
    {
        ++identityWrites;
        lastToken = replacement.accessTokenIdEx;
        return writable;
    }

    int32_t identityWrites = 0;
    uint64_t lastToken = 0;
    bool writable = true;
    int32_t writes = 0;
    InnerBundleInfo saved;
};

class PreinstallSource final : public IPreInstallDataStorage {
public:
    bool LoadAllPreInstallBundleInfos(std::vector<PreInstallBundleInfo> &infos) override
    {
        infos = {source};
        return true;
    }
    bool LoadPreInstallBundleInfo(const std::string &name, PreInstallBundleInfo &info) override
    {
        info = source;
        return name == source.GetBundleName();
    }
    bool SavePreInstallStorageBundleInfo(const PreInstallBundleInfo &) override { return false; }
    bool DeletePreInstallStorageBundleInfo(const PreInstallBundleInfo &) override { return false; }

    PreInstallBundleInfo source;
};

void SetUpBootInstallSignInfo(int32_t sessionId = 7)
{
    AT::SetSpmTrustedProvisionForHapFileForTest(HAP.substr(HAP.find_last_of('/') + 1),
        AT::MakeSpmReleaseProvisionRawForTest(NAME, "app_gallery"));
    AT::SetSpmCheckHapSignInfoSessionIdForTest(sessionId);
}

AT::HapTokenIdentity IdentityFor(int32_t id)
{
    AT::HapTokenIdentity item {};
    item.baseInfo.bundleName = NAME;
    item.baseInfo.userID = id;
    item.baseInfo.instIndex = Constants::INITIAL_APP_INDEX;
    item.identity.uid = Constants::INVALID_UID;
    item.identity.appUid = id * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID;
    item.identity.tokenId = TOKEN + id;
    return item;
}

class BmsBootReconcileTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        auto service = DelayedSingleton<BundleMgrService>::GetInstance();
        service->InitBmsParam();
        service->InitBundleInstaller();
        service->InitBundleDataMgr();
        installd_ = std::make_shared<InstalldService>();
        installd_->Start();
    }

    static void TearDownTestCase()
    {
        installd_->Stop();
        installd_.reset();
    }

    void SetUp() override
    {
        ResetMockInstalldReconcileCache();
        ResetParseReconcileCacheStateForTest();
        ResetMigrateBundleDirsOwnerStateForTest();
        AT::ResetSpmKitMockValuesForTest();
        AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {}, {});
        ASSERT_TRUE(system::SetParameter(TEST_MODE, "true"));
        ASSERT_TRUE(system::SetParameter(PC_MODE, "-1"));
        ASSERT_FALSE(DualModeHelper::IsDualModeDevice());
        pre_->source.SetBundleName(NAME);
        pre_->source.SetRemovable(true);
        pre_->source.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
        pre_->source.AddBundlePath(HAP);
        db_.preInstallDataStorage_ = pre_;
        db_.dataStorage_ = storage_;
        db_.AddUserId(USER);
        db_.AddUserId(OTHER);
    }

    void TearDown() override
    {
        SetBootReconcileDataDirForTest("", 0);
        system::SetParameter(PC_MODE, oldPc_);
        system::SetParameter(MAIN_MODE, oldMain_);
        system::SetParameter(TEST_MODE, oldTest_);
        ResetMockInstalldReconcileCache();
        ResetParseReconcileCacheStateForTest();
        ResetMigrateBundleDirsOwnerStateForTest();
        AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {}, {});
        AT::ResetSpmKitMockValuesForTest();
    }

protected:
    void RunBoot()
    {
        auto lifetime = std::make_shared<bool>(true);
        ReconcileBundlesOnBoot(db_, lifetime);
    }

    void Cache(const ReconcileCacheParam &file)
    {
        SetQueryAllReconcileCacheResultForTest(ERR_OK, {file});
        SetParseReconcileCacheResultForTest(ERR_OK, file);
    }

    void Seed(const std::string &name = NAME, bool preinstalled = false)
    {
        auto &info = db_.bundleInfos_[name];
        ApplicationInfo app;
        app.bundleName = name;
        info.SetBaseApplicationInfo(app);
        info.SetIsPreInstallApp(preinstalled);
        InnerModuleInfo module {};
        module.hapPath = HAP;
        info.InsertInnerModuleInfo("entry", module);
        info.SetCurrentModulePackage("entry");
        InnerBundleUserInfo user;
        user.bundleName = name;
        user.bundleUserInfo.userId = USER;
        user.uid = IdentityFor(USER).identity.appUid;
        user.appUid = user.uid;
        user.accessTokenId = TOKEN;
        user.accessTokenIdEx = TOKEN;
        info.AddInnerBundleUserInfo(user);
        db_.installStates_[name] = InstallState::INSTALL_SUCCESS;
    }

    void SeedFromHap()
    {
        ASSERT_NO_FATAL_FAILURE(ReadHap());
        Seed();
        auto &installed = db_.bundleInfos_.at(NAME);
        InnerBundleUserInfo user;
        ASSERT_TRUE(installed.GetInnerBundleUserInfo(USER, user));
        installed = profile_;
        user.bundleUserInfo.enabled = false;
        user.installTime = 123;
        installed.AddInnerBundleUserInfo(user);
        installed.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::SUB_ONLY);
    }

    // Read the actual test package once as the expected profile, without an installer transaction.
    void ReadHap()
    {
        BundleInstallChecker checker;
        std::unordered_map<std::string, InnerBundleInfo> parsed;
        ASSERT_TRUE(checker.CheckAndParseInstalledHaps({HAP}, true, parsed));
        ASSERT_EQ(parsed.size(), 1U);
        profile_ = parsed.begin()->second;
        ASSERT_EQ(profile_.GetBundleName(), NAME);
        ASSERT_TRUE(ReconcileCacheHelper::BuildParam(profile_, file_));
        ASSERT_EQ(file_.modules.size(), 1U);
        file_.userIds = {OTHER};
    }

    inline static std::shared_ptr<InstalldService> installd_;
    const std::string oldTest_ = system::GetParameter(TEST_MODE, "false");
    const std::string oldPc_ = system::GetParameter(PC_MODE, "0");
    const std::string oldMain_ = system::GetParameter(MAIN_MODE, "0");
    BundleDataMgr db_;
    std::shared_ptr<ReconcileStorage> storage_ = std::make_shared<ReconcileStorage>();
    std::shared_ptr<PreinstallSource> pre_ = std::make_shared<PreinstallSource>();
    InnerBundleInfo profile_;
    ReconcileCacheParam file_;
};

HWTEST_F(BmsBootReconcileTest, ExpiredLifetimeAndFailedQueryStopBothPasses, Function | SmallTest | Level1)
{
    Seed();
    ReconcileBundlesOnBoot(db_, {});
    EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 0);
    SetQueryAllReconcileCacheResultForTest(READ_ERROR, {});
    RunBoot();
    EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 1);
    EXPECT_TRUE(GetParseReconcileCacheCallsForTest().empty());
    EXPECT_EQ(AT::GetBootReconcileQueryCount(), 0);
}

HWTEST_F(BmsBootReconcileTest, DualModesSkipCacheButKeepAtm, Function | SmallTest | Level1)
{
    Seed();
    ASSERT_TRUE(system::SetParameter(MAIN_MODE, "0"));
    for (const char *mode : {"0", "1"}) {
        ASSERT_TRUE(system::SetParameter(PC_MODE, mode));
        ASSERT_TRUE(DualModeHelper::IsDualModeDevice());
        AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {}, {});
        RunBoot();
        EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 0);
        EXPECT_EQ(AT::GetBootReconcileQueryCount(), BundleSpmManager::IsEnabled() ? 1 : 0);
    }
}

HWTEST_F(BmsBootReconcileTest, MainThenPreinstalledThenOtherAcrossActions, Function | SmallTest | Level1)
{
    Seed("com.aaa.other");
    Seed("com.zzz.pre", true);
    file_.bundleName = "com.ohos.sceneboard";
    ReconcileCacheParam clone;
    clone.bundleName = "+clone-10000+" + NAME;
    SetQueryAllReconcileCacheResultForTest(ERR_OK, {file_, clone});
    SetParseReconcileCacheResultForTest(READ_ERROR, {});
    RunBoot();
    EXPECT_EQ(GetParseReconcileCacheCallsForTest(),
        (std::vector<std::string> {file_.bundleName, "com.zzz.pre", "com.aaa.other"}));
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

HWTEST_F(BmsBootReconcileTest, MissingCacheUsesHapAndDbUsersOnly, Function | SmallTest | Level1)
{
    Seed();
    auto &installed = db_.bundleInfos_.at(NAME);
    InnerBundleUserInfo user;
    user.bundleName = NAME;
    user.bundleUserInfo.userId = OTHER;
    installed.AddInnerBundleUserInfo(user);
    const ErrCode errors[] = {MISSING, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED + EINVAL,
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST, ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED};
    for (auto error : errors) {
        SCOPED_TRACE(error);
        ResetMockInstalldReconcileCache();
        SetParseReconcileCacheResultForTest(error, {});
        RunBoot();
        ASSERT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
        ReconcileCacheParam written;
        ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, written));
        EXPECT_EQ(written.bundleName, NAME);
        EXPECT_EQ(written.versionCode, 1000000U);
        EXPECT_EQ(written.userIds, (std::vector<int32_t> {USER, OTHER}));
        EXPECT_EQ(installed.GetVersionCode(), 0U);
        EXPECT_EQ(storage_->writes, 0);
        EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
    }
}

HWTEST_F(BmsBootReconcileTest, RecheckDoesNotOverwriteExistingOrUnreadableCache, Function | SmallTest | Level1)
{
    Seed();
    file_.bundleName = NAME;
    SetParseReconcileCacheResultForTest(ERR_OK, file_);
    RunBoot();
    SetParseReconcileCacheResultForTest(READ_ERROR, {});
    RunBoot();
    EXPECT_EQ(GetParseReconcileCacheCallsForTest().size(), 2U);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    EXPECT_EQ(storage_->writes, 0);
}

HWTEST_F(BmsBootReconcileTest, FailedCacheWriteCanRetryNextBoot, Function | SmallTest | Level1)
{
    Seed();
    SetParseReconcileCacheResultForTest(MISSING, {});
    SetMockReconcileCacheResult(READ_ERROR);
    RunBoot();
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 1);
    SetMockReconcileCacheResult(ERR_OK);
    RunBoot();
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 2);
    EXPECT_EQ(storage_->writes, 0);
}

HWTEST_F(BmsBootReconcileTest, MissingDbUsesOnlyValidUniqueCacheUsersAndAtm, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(ReadHap());
    ++file_.versionCode;
    file_.userIds = {OTHER, OTHER, -1, 999};
    Cache(file_);
    auto identity = IdentityFor(OTHER);
    AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {identity}, {});
    RunBoot();
    ASSERT_EQ(storage_->writes, 1);
    EXPECT_EQ(storage_->saved.GetVersionCode(), profile_.GetVersionCode());
    EXPECT_EQ(storage_->saved.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(storage_->saved.GetInnerBundleUserInfos().size(), 1U);
    InnerBundleUserInfo user;
    ASSERT_TRUE(storage_->saved.GetInnerBundleUserInfo(OTHER, user));
    EXPECT_EQ(user.uid, identity.identity.appUid);
    EXPECT_EQ(user.appUid, user.uid);
    EXPECT_EQ(user.accessTokenIdEx, identity.identity.tokenId);
    EXPECT_EQ(user.accessTokenId, identity.identity.tokenId);
    EXPECT_EQ(user.installTime, 0);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

HWTEST_F(BmsBootReconcileTest, MissingDbRejectsInvalidSourceOrEmptyUsers, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(ReadHap());
    Cache(file_);
    auto otherFile = file_;
    otherFile.bundleName += ".other";
    SetParseReconcileCacheResultForTest(ERR_OK, otherFile);
    RunBoot();
    auto bad = file_;
    bad.modules.clear();
    Cache(bad);
    RunBoot();
    bad = file_;
    bad.modules.front().hapPath += ".missing";
    Cache(bad);
    RunBoot();
    file_.userIds.clear();
    Cache(file_);
    RunBoot();
    EXPECT_EQ(GetParseReconcileCacheCallsForTest().size(), 4U);
    EXPECT_EQ(storage_->writes, 0);
    EXPECT_TRUE(db_.bundleInfos_.empty());
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
}

HWTEST_F(BmsBootReconcileTest, IdentityFailuresNeverPublishPartialDb, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(ReadHap());
    file_.userIds = {USER, OTHER};
    Cache(file_);
    auto wrong = IdentityFor(OTHER);
    wrong.identity.appUid = IdentityFor(USER).identity.appUid;
    AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {IdentityFor(USER), wrong}, {});
    RunBoot();
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    EXPECT_TRUE(db_.bundleInfos_.empty());
    AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {IdentityFor(USER), IdentityFor(OTHER)}, {});
    g_migrateBundleDirsOwnerRet = ERR_APPEXECFWK_INSTALLD_MIGRATE_DIR_OWNER_FAILED;
    RunBoot();
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 2);
    EXPECT_EQ(storage_->writes, 0);
    g_migrateBundleDirsOwnerRet = ERR_OK;
    storage_->writable = false;
    RunBoot();
    EXPECT_EQ(storage_->writes, 1);
    EXPECT_TRUE(db_.bundleInfos_.empty());
    EXPECT_TRUE(db_.installStates_.empty());
}

HWTEST_F(BmsBootReconcileTest, MissingBothRestoresOnlyRequiredPreinstall, Function | SmallTest | Level1)
{
    SetParseReconcileCacheResultForTest(MISSING, {});
    RunBoot();
    pre_->source.SetRemovable(false);
    pre_->source.SetIsUninstalled(true);
    RunBoot();
    EXPECT_TRUE(GetParseReconcileCacheCallsForTest().empty());
    pre_->source.SetIsUninstalled(false);
    SetParseReconcileCacheResultForTest(READ_ERROR, {});
    RunBoot();
    EXPECT_EQ(storage_->writes, 0);
    SetParseReconcileCacheResultForTest(MISSING, {});
    AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {IdentityFor(USER), IdentityFor(OTHER)}, {});
    RunBoot();
    ASSERT_EQ(storage_->writes, 1);
    EXPECT_FALSE(storage_->saved.IsRemovable());
    EXPECT_EQ(storage_->saved.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::MAIN_ONLY);
    ReconcileCacheParam written;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, written));
    EXPECT_EQ(written.userIds, (std::vector<int32_t> {USER, OTHER}));
    for (auto id : written.userIds) {
        InnerBundleUserInfo user;
        ASSERT_TRUE(storage_->saved.GetInnerBundleUserInfo(id, user));
        EXPECT_EQ(user.uid, IdentityFor(id).identity.appUid);
        EXPECT_EQ(user.accessTokenIdEx, IdentityFor(id).identity.tokenId);
    }
}

HWTEST_F(BmsBootReconcileTest, UserDifferencesAndConcurrentRepairAreNoOps, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(SeedFromHap());
    Cache(file_);
    RunBoot();
    EXPECT_TRUE(GetParseReconcileCacheCallsForTest().empty());
    auto stale = file_;
    stale.entryVisible = !file_.entryVisible;
    SetQueryAllReconcileCacheResultForTest(ERR_OK, {stale});
    RunBoot();
    EXPECT_EQ(GetParseReconcileCacheCallsForTest(), std::vector<std::string> {NAME});
    SetParseReconcileCacheResultForTest(READ_ERROR, {});
    RunBoot();
    EXPECT_EQ(storage_->writes, 0);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

HWTEST_F(BmsBootReconcileTest, OnlyCacheStalePreservesFileUsers, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(SeedFromHap());
    auto stale = file_;
    stale.entryAbilityName += ".old";
    stale.modules.front().hapPath += ".missing";
    Cache(stale);
    RunBoot();
    EXPECT_EQ(storage_->writes, 0);
    ReconcileCacheParam written;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, written));
    EXPECT_EQ(written.entryAbilityName, file_.entryAbilityName);
    ASSERT_EQ(written.modules.size(), 1U);
    EXPECT_EQ(written.modules.front().hapPath, HAP);
    EXPECT_EQ(written.userIds, file_.userIds);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
}

HWTEST_F(BmsBootReconcileTest, OnlyDbStalePublishesAfterSave, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(SeedFromHap());
    auto &installed = db_.bundleInfos_.at(NAME);
    auto stale = installed.GetBaseBundleInfo();
    ++stale.versionCode;
    installed.SetBaseBundleInfo(stale);
    Cache(file_);
    storage_->writable = false;
    RunBoot();
    ASSERT_EQ(storage_->writes, 1);
    EXPECT_EQ(installed.GetVersionCode(), stale.versionCode);
    storage_->writable = true;
    RunBoot();
    EXPECT_EQ(storage_->writes, 2);
    EXPECT_EQ(installed.GetVersionCode(), file_.versionCode);
    EXPECT_EQ(installed.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_FALSE(installed.HasInnerBundleUserInfo(OTHER));
    InnerBundleUserInfo user;
    ASSERT_TRUE(storage_->saved.GetInnerBundleUserInfo(USER, user));
    EXPECT_FALSE(user.bundleUserInfo.enabled);
    EXPECT_EQ(user.installTime, 123);
    EXPECT_EQ(user.accessTokenIdEx, TOKEN);
    EXPECT_EQ(user.uid, IdentityFor(USER).identity.appUid);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
    RunBoot();
    EXPECT_EQ(storage_->writes, 2);
}

HWTEST_F(BmsBootReconcileTest, BothStaleRepairedIndependently, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(SeedFromHap());
    auto &installed = db_.bundleInfos_.at(NAME);
    auto stale = installed.GetBaseBundleInfo();
    ++stale.versionCode;
    installed.SetBaseBundleInfo(stale);
    auto badFile = file_;
    badFile.versionCode += 2;
    Cache(badFile);
    storage_->writable = false;
    RunBoot();
    EXPECT_EQ(installed.GetVersionCode(), stale.versionCode);
    ReconcileCacheParam written;
    ASSERT_TRUE(GetMockInstalldCreateReconcileCacheCall(0, written));
    EXPECT_EQ(written.versionCode, file_.versionCode);
    EXPECT_EQ(written.userIds, file_.userIds);
    storage_->writable = true;
    SetMockReconcileCacheResult(READ_ERROR);
    RunBoot();
    EXPECT_EQ(installed.GetVersionCode(), file_.versionCode);
    EXPECT_EQ(storage_->writes, 2);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 2);
}

HWTEST_F(BmsBootReconcileTest, RejectDifferentApplicationIdentifier, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(SeedFromHap());
    db_.bundleInfos_.at(NAME).SetAppIdentifier("other.identifier");
    ++file_.versionCode;
    Cache(file_);
    RunBoot();
    EXPECT_EQ(GetParseReconcileCacheCallsForTest().size(), 1U);
    EXPECT_EQ(storage_->writes, 0);
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}

HWTEST_F(BmsBootReconcileTest, StorageGuardsRejectConflictingState, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    EXPECT_FALSE(db_.SaveBootReconcileBundle(info));
    Seed();
    info = db_.bundleInfos_.at(NAME);
    EXPECT_FALSE(db_.SaveBootReconcileBundle(info));
    auto bundle = info.GetBaseBundleInfo();
    ++bundle.versionCode;
    info.SetBaseBundleInfo(bundle);
    db_.installStates_.erase(NAME);
    EXPECT_FALSE(db_.UpdateBootReconcileBundle(info));
    db_.installStates_[NAME] = InstallState::UPDATING_SUCCESS;
    info.SetDualModeCloneApp(true);
    EXPECT_FALSE(db_.UpdateBootReconcileBundle(info));
    EXPECT_FALSE(db_.SaveBootReconcileBundle(info));
    info.SetDualModeCloneApp(false);
    EXPECT_EQ(storage_->writes, 0);
    EXPECT_TRUE(db_.UpdateBootReconcileBundle(info));
    EXPECT_TRUE(db_.UpdateBootReconcileBundle(info));
    EXPECT_EQ(storage_->writes, 1);
    db_.bundleInfos_.erase(NAME);
    EXPECT_FALSE(db_.UpdateBootReconcileBundle(info));
    EXPECT_FALSE(db_.SaveBootReconcileBundle(info));
}

HWTEST_F(BmsBootReconcileTest, AtmRejectsAmbiguousAndInvalidIdentities, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(db_.bundleInfos_.at(NAME), file_));
    Cache(file_);
    auto item = IdentityFor(USER);
    AT::SetBootReconcileResponses(ERR_OK, {item, item}, {});
    RunBoot();
    item.identity.tokenId = 0;
    AT::SetBootReconcileResponses(ERR_OK, {item}, {});
    RunBoot();
    item = IdentityFor(USER);
    item.identity.appUid = Constants::INVALID_UID;
    AT::SetBootReconcileResponses(ERR_OK, {item}, {});
    RunBoot();
    EXPECT_EQ(storage_->identityWrites, 0);
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 0);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
    EXPECT_EQ(AT::GetBootReconcileBatchSizes(), std::vector<size_t> {1});
}

HWTEST_F(BmsBootReconcileTest, AtmFailedIdentitySaveRetainsOldToken, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    auto &info = db_.bundleInfos_.at(NAME);
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, file_));
    Cache(file_);
    auto item = IdentityFor(USER);
    AT::SetBootReconcileResponses(ERR_OK, {item}, {});
    storage_->writable = false;
    RunBoot();
    InnerBundleUserInfo user;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(USER, user));
    EXPECT_EQ(user.accessTokenIdEx, TOKEN);
    storage_->writable = true;
    RunBoot();
    ASSERT_TRUE(info.GetInnerBundleUserInfo(USER, user));
    EXPECT_EQ(user.accessTokenIdEx, item.identity.tokenId);
    EXPECT_EQ(storage_->lastToken, item.identity.tokenId);
    RunBoot();
    EXPECT_EQ(storage_->identityWrites, 2);
}

HWTEST_F(BmsBootReconcileTest, AtmReplaysMigrationAfterPartialRepair, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    auto &info = db_.bundleInfos_.at(NAME);
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, file_));
    Cache(file_);
    const auto dir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[0] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(USER) + ServiceConstants::BASE + NAME;
    auto item = IdentityFor(USER);
    const auto oldUid = item.identity.appUid;
    ++item.identity.appUid;
    SetBootReconcileDataDirForTest(dir, oldUid);
    AT::SetBootReconcileResponses(ERR_OK, {item}, {});
    storage_->writable = false;
    RunBoot();
    InnerBundleUserInfo current;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(USER, current));
    EXPECT_EQ(current.uid, oldUid);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    storage_->writable = true;
    RunBoot();
    ASSERT_TRUE(info.GetInnerBundleUserInfo(USER, current));
    EXPECT_EQ(current.uid, item.identity.appUid);
    EXPECT_EQ(current.appUid, item.identity.appUid);
    EXPECT_EQ(current.accessTokenIdEx, item.identity.tokenId);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 2);
    RunBoot();
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 2);
    EXPECT_EQ(storage_->identityWrites, 2);
}

HWTEST_F(BmsBootReconcileTest, AtmMigrationFailureBlocksIdentityWrite, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    auto &info = db_.bundleInfos_.at(NAME);
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, file_));
    Cache(file_);
    const auto dir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[0] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(USER) + ServiceConstants::BASE + NAME;
    const auto item = IdentityFor(USER);
    SetBootReconcileDataDirForTest(dir, item.identity.appUid + 1);
    g_migrateBundleDirsOwnerRet = ERR_APPEXECFWK_INSTALLD_MIGRATE_DIR_OWNER_FAILED;
    AT::SetBootReconcileResponses(ERR_OK, {item}, {});
    RunBoot();
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    EXPECT_EQ(storage_->identityWrites, 0);
    InnerBundleUserInfo current;
    ASSERT_TRUE(info.GetInnerBundleUserInfo(USER, current));
    EXPECT_EQ(current.accessTokenIdEx, TOKEN);
}

HWTEST_F(BmsBootReconcileTest, AtmMissingIdentityRequiresValidSession, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(db_.bundleInfos_.at(NAME), file_));
    Cache(file_);
    AT::SetBootReconcileResponses(ERR_OK, {}, {});
    AT::SetSpmPrepareIdentityForTest(TOKEN, IdentityFor(USER).identity.appUid);
    // A session without a trusted profile must stop before permission checks.
    AT::SetSpmCheckHapSignInfoSessionIdForTest(7);
    RunBoot();
    EXPECT_EQ(AT::g_spmCheckHapPermissionInfoCallCount, 0);
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 0);
    SetUpBootInstallSignInfo(0);
    RunBoot();
    EXPECT_EQ(AT::g_spmCheckHapPermissionInfoCallCount, 0);
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 0);
    AT::SetSpmCheckHapSignInfoSessionIdForTest(7);
    AT::SetSpmPrepareIdentityResultForTest(AT::ERR_PARAM_INVALID);
    RunBoot();
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 1);
    EXPECT_FALSE(AT::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(storage_->identityWrites, 0);
    EXPECT_EQ(AT::GetBootReconcileBatchSizes(), (std::vector<size_t> {1, 1, 1}));
}

HWTEST_F(BmsBootReconcileTest, AtmMissingIdentityInstallsBeforePublishing, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(db_.bundleInfos_.at(NAME), file_));
    Cache(file_);
    AT::SetBootReconcileResponses(ERR_OK, {}, {});
    SetUpBootInstallSignInfo();
    auto item = IdentityFor(USER);
    AT::SetSpmPrepareIdentityForTest(item.identity.tokenId, item.identity.appUid);
    AT::SetBootCommittedIdentityForTest(item);
    AT::g_spmCheckHapPermissionInfoRet = AT::ERR_PARAM_INVALID;
    RunBoot();
    EXPECT_EQ(AT::g_spmCheckHapPermissionInfoCallCount, 1);
    EXPECT_EQ(AT::g_spmCheckHapSignInfoLastUserId, USER);
    EXPECT_EQ(AT::g_bootInstallType, AT::InstallTypeEnum::TYPE_INSTALL);
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 0);
    EXPECT_FALSE(AT::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(storage_->identityWrites, 0);

    AT::g_spmCheckHapPermissionInfoRet = ERR_OK;
    RunBoot();
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 1);
    EXPECT_TRUE(AT::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(AT::g_spmFinishInstallLastModulePathCount, 1);
    EXPECT_EQ(storage_->identityWrites, 1);
    EXPECT_EQ(storage_->lastToken, item.identity.tokenId);
    RunBoot();
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 1);
    EXPECT_EQ(storage_->identityWrites, 1);
}

HWTEST_F(BmsBootReconcileTest, MissingIdentityDefersWriteOnCommitOrReadbackFailure, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(db_.bundleInfos_.at(NAME), file_));
    Cache(file_);
    AT::SetBootReconcileResponses(ERR_OK, {}, {});
    SetUpBootInstallSignInfo();
    const auto item = IdentityFor(USER);
    AT::SetSpmPrepareIdentityForTest(item.identity.tokenId, item.identity.appUid);
    AT::g_spmFinishInstallRet = AT::ERR_PARAM_INVALID;
    RunBoot();
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 1);
    EXPECT_FALSE(AT::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(storage_->identityWrites, 0);
    AT::g_spmFinishInstallRet = ERR_OK;
    RunBoot();
    EXPECT_TRUE(AT::g_spmFinishInstallLastPersistent);
    EXPECT_EQ(storage_->identityWrites, 0);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
    InnerBundleUserInfo current;
    ASSERT_TRUE(db_.bundleInfos_.at(NAME).GetInnerBundleUserInfo(USER, current));
    EXPECT_EQ(current.uid, item.identity.appUid);
    EXPECT_EQ(current.accessTokenIdEx, TOKEN);
}

HWTEST_F(BmsBootReconcileTest, OnlyScannedFieldsChangeAndSecondMergeIsNoOp, Function | SmallTest | Level1)
{
    Seed();
    auto &installed = db_.bundleInfos_.at(NAME);
    InnerModuleInfo extra {};
    extra.moduleName = "dbOnly";
    installed.InsertInnerModuleInfo(extra.moduleName, extra);
    InnerAbilityInfo ability;
    ability.visible = true;
    ability.uid = IdentityFor(USER).identity.appUid;
    installed.InsertAbilitiesInfo("entry.Main", ability);
    InnerBundleInfo scan;
    InnerModuleInfo entry {};
    entry.isEntry = true;
    entry.entryAbilityKey = "entry.Main";
    entry.hapPath = HAP;
    scan.InsertInnerModuleInfo("entry", entry);
    ability.visible = false;
    ability.uid = -1;
    scan.InsertAbilitiesInfo("entry.Main", ability);
    InnerExtensionInfo extension {};
    extension.name = "AddedExtension";
    scan.InsertExtensionInfo("entry.Extension", extension);
    ASSERT_TRUE(installed.ReconcileHapProfile(scan));
    EXPECT_EQ(installed.GetInnerModuleInfos().count("dbOnly"), 1U);
    EXPECT_FALSE(installed.GetInnerAbilityInfos().at("entry.Main").visible);
    EXPECT_EQ(installed.GetInnerAbilityInfos().at("entry.Main").uid, IdentityFor(USER).identity.appUid);
    EXPECT_EQ(installed.GetInnerExtensionInfos().count("entry.Extension"), 1U);
    EXPECT_FALSE(installed.ReconcileHapProfile(scan));
}

HWTEST_F(BmsBootReconcileTest, RejectInvalidOrMissingAtmRecordWithoutSession, Function | SmallTest | Level1)
{
    ASSERT_NO_FATAL_FAILURE(ReadHap());
    Cache(file_);
    auto identity = IdentityFor(OTHER);
    identity.identity.tokenId = 0;
    AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {identity}, {});
    RunBoot();
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 1);
    AT::SetBootReconcileResponses(AT::ERR_SERVICE_ABNORMAL, {}, {});
    RunBoot();
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 2);
    EXPECT_EQ(storage_->writes, 0);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
}

HWTEST_F(BmsBootReconcileTest, AtmSkipsInvalidInstallStateAndConcurrentRounds, Function | SmallTest | Level1)
{
    if (!BundleSpmManager::IsEnabled()) {
        GTEST_SKIP();
    }
    Seed();
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(db_.bundleInfos_.at(NAME), file_));
    Cache(file_);
    AT::SetBootReconcileResponses(ERR_OK, {}, {});
    std::vector<std::string> names;
    auto active = db_.BeginBootReconcile(names);
    ASSERT_NE(active, nullptr);
    RunBoot();
    EXPECT_EQ(AT::GetBootReconcileQueryCount(), 0);
    active.reset();
    db_.installStates_.erase(NAME);
    RunBoot();
    EXPECT_EQ(AT::GetBootReconcileQueryCount(), 1);
    EXPECT_TRUE(AT::GetBootReconcileBatchSizes().empty());
    EXPECT_EQ(AT::g_spmPrepareHapIdentityCallCount, 0);
}

HWTEST_F(BmsBootReconcileTest, ModuleOrderingDoesNotTriggerRepair, Function | SmallTest | Level1)
{
    Seed();
    auto &info = db_.bundleInfos_.at(NAME);
    InnerModuleInfo feature {};
    feature.hapPath = "feature.hap";
    info.InsertInnerModuleInfo("feature", feature);
    ASSERT_TRUE(ReconcileCacheHelper::BuildParam(info, file_));
    std::reverse(file_.modules.begin(), file_.modules.end());
    Cache(file_);
    RunBoot();
    EXPECT_TRUE(GetParseReconcileCacheCallsForTest().empty());
    file_.modules.pop_back();
    SetQueryAllReconcileCacheResultForTest(ERR_OK, {file_});
    RunBoot();
    EXPECT_EQ(GetParseReconcileCacheCallsForTest(), std::vector<std::string> {NAME});
    EXPECT_EQ(GetMockInstalldCreateReconcileCacheCallCount(), 0);
}
HWTEST_F(BmsBootReconcileTest, InitialCacheBuildEnablesOnlyNextBoot, Function | SmallTest | Level1)
{
    auto params = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(params, nullptr);
    std::string previous;
    const bool hadFlag = params->GetBmsParam("otaFlag", previous);
    ScopeGuard restore([&] {
        if (hadFlag) {
            params->SaveBmsParam("otaFlag", previous);
        } else {
            params->DeleteBmsParam("otaFlag");
        }
    });
    params->DeleteBmsParam("otaFlag");
    BMSEventHandler first;
    first.PrepareBootReconcile(db_);
    EXPECT_FALSE(first.IsBootReconcileReady());
    bool handled = false;
    ASSERT_TRUE(BMSEventHandler::CheckOtaFlag(OTAFlag::REBUILD_RECONCILE_CACHE, handled));
    EXPECT_TRUE(handled);
    first.PrepareBootReconcile(db_);
    EXPECT_FALSE(first.IsBootReconcileReady());
    EXPECT_EQ(GetQueryAllReconcileCacheCallCountForTest(), 0);
}
} // namespace
} // namespace OHOS::AppExecFwk
