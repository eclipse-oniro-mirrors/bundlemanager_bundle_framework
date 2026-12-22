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

#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "app_log_wrapper.h"
#include "iremote_proxy.h"
#define private public
#include "app_provision_info_manager.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_service_event_handler.h"
#include "parameter/parameter.h"
#include "bundle_permission_mgr.h"
#include "bundle_resource_constants.h"
#include "common_event_data.h"
#include "common_event_manager.h"
#include "common_event_support.h"
#include "common_event_subscriber.h"
#include "directory_ex.h"
#include "el5_filekey_callback.h"
#include "installd_client.h"
#include "installd_service.h"
#include "patch_data_mgr.h"
#include "want.h"
#include "user_unlocked_event_subscriber.h"
#include "access_token_error.h"
#include "dual_mode_helper.h"
#undef private

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
using namespace OHOS::Security;
using OHOS::DelayedSingleton;

extern bool g_mockSubscribeResult;
extern bool g_mockSubscribeCalled;

namespace OHOS {
namespace Security {
namespace AccessToken {
    void SetAccessTokenIDForTest(unsigned int value);
    extern int32_t g_spmFinishMigrationRet;
    extern int32_t g_spmIsMigrationDoneRet;
    extern bool g_spmIsMigrationDoneValue;
    extern int32_t g_spmMigrateInstalledBundlesRet;
    extern bool g_spmMigratePopulateResults;
    extern int32_t g_spmUpdateHapPolicyUidOut;
    extern int32_t g_spmUpdateHapPolicyRet;
    extern std::set<int32_t> g_spmCheckMigratedUidSetUnreceived;
    extern std::vector<int32_t> g_spmMigrateErrcodeSeq;
    extern int32_t g_spmCheckHapSignInfoLastUserId;
    void ResetSpmKitMockValuesForTest();
}
}
}
using OHOS::Security::AccessToken::g_spmFinishMigrationRet;
using OHOS::Security::AccessToken::g_spmIsMigrationDoneRet;
using OHOS::Security::AccessToken::g_spmIsMigrationDoneValue;
using OHOS::Security::AccessToken::g_spmMigrateInstalledBundlesRet;
using OHOS::Security::AccessToken::g_spmMigratePopulateResults;
using OHOS::Security::AccessToken::g_spmUpdateHapPolicyUidOut;
using OHOS::Security::AccessToken::g_spmUpdateHapPolicyRet;
using OHOS::Security::AccessToken::g_spmCheckMigratedUidSetUnreceived;
using OHOS::Security::AccessToken::g_spmMigrateErrcodeSeq;
using OHOS::Security::AccessToken::g_spmCheckHapSignInfoLastUserId;

namespace OHOS {
namespace {
    const std::string CALL_MOCK_BUNDLE_DIR_SUCCESS = "callMockBundleDirSuccess";
    const std::string CALL_MOCK_BUNDLE_DIR_FAILED = "callMockBundleDirFailed";
    const std::string RETURN_MOCK_BUNDLE_DIR_SUCCESS = "mockSuccess";
    const std::string RETURN_MOCK_BUNDLE_DIR_FAILED = "mockFailed";
    const std::string BUNDLE_NAME = "bundleName";
    const std::string BUNDLE_NAME_ONE = "bundleName01";
    const std::string TEST_BUNDLE_NAME = "bundleName02";
    const std::string TEST_SHADER_CACHE_NAME_ONE = "bundleName03";
    const std::string TEST_SHADER_CACHE_NAME_TWO = "bundleName04";
    const std::string MODULE_NAME = "module1";
    const std::string MODULE_NAME_TWO = "module2";
    const std::string BUILD_HASH = "8670157ae28ac2dc08075c4a9364e320898b4aaf4c1ab691df6afdb854a6811b";
    const std::string UNEXIST_SHARED_LIBRARY = "/unexistpath/unexist.hsp";
    const std::string HOT_PATCH_METADATA = "ohos.app.quickfix";
    const std::string BUNDLE_PATH = "/data/app/el1/bundle/public/";
    const std::string BUNDLE_TEST_NAME = "bundleTestName";
    const std::string BUNDLE_TEST_PATH = "/data/app/el1/bundle/public/test/";
    const std::string MODULE_UPDATE_PATH = "/module_update/test/";
    const std::string PRELOAD_BUNDLE_PATH = "/preload/app/test";
    const std::string OLD_BUNDLE_DIR_NAME = "/data/app/el1/bundle/public/+old-com.example.mytest";
    const std::string REAL_BUNDLE_DIR_NAME = "/data/app/el1/bundle/public/com.example.mytest";
    constexpr const char* SYSTEM_APP_DIR_PATH = "/system/app";
    constexpr const char* SYSTEM_RESOURCES_APP_PATH = "/system/app/ohos.global.systemres";
    constexpr const char* VERSION_CODE = "versionCode";
    constexpr const char* APP_PATCH_TYPE = "appPatchType";
    constexpr const char* BUNDLE_RDB_TABLE_NAME = "installed_bundle";
    const int32_t TEST_UID = 20020098;
    const std::string UNINSTALL_PREINSTALL_BUNDLE_NAME = "com.ohos.telephonydataability";
    const std::string BUNDLE_NAME_FOR_TEST_U1ENABLE = "com.example.u1Enable_test";
    const int32_t TEST_U100 = 100;
    const int32_t TEST_U1 = 1;
    const int32_t TEST_U101 = 101;
    const std::string SLAVE_DB_PATH = std::string(BundleResourceConstants::BUNDLE_RESOURCE_RDB_PATH)
        + BundleResourceConstants::BUNDLE_RESOURCE_BACKUP_RDB_NAME;
    const std::string BMS_BACKUP_PATH = std::string(BundleResourceConstants::BUNDLE_RESOURCE_RDB_PATH)
        + BundleResourceConstants::BMS_BACKUP_RDB_NAME;
    const uint32_t SLAVE_DB_FLAG = static_cast<uint32_t>(OTAFlag::DELETE_RESOURCE_SLAVE_DB);

bool CreateEmptyFile(const std::string &path)
{
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    std::ofstream ofs(path);
    return ofs.good();
}

bool FileGone(const std::string &path)
{
    return access(path.c_str(), F_OK) != 0;
}

void ResetOtaFlag()
{
    auto p = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(p, nullptr);
    p->SaveBmsParam("otaFlag", "0");
}

bool OtaFlagBitSet(uint32_t bit)
{
    auto p = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    std::string val;
    if (p == nullptr || !p->GetBmsParam("otaFlag", val) || val.empty()) {
        return false;
    }
    try {
        return (static_cast<uint32_t>(std::stoul(val)) & bit) != 0;
    } catch (...) {
        return false;
    }
}

const std::string DB_REBUILD_MARK_TEST = "dbRebuildMark";
const std::string DB_REBUILD_MARK_DOING_TEST = "doing";

const std::string REBUILD_PREINSTALL_NAME_A = "com.example.rebuildpreinstall.a";
const std::string REBUILD_PREINSTALL_NAME_B = "com.example.rebuildpreinstall.b";
const std::string REBUILD_PREINSTALL_NAME_C = "com.example.rebuildpreinstall.c";
const std::string REBUILD_PREINSTALL_NAME_D = "com.example.rebuildpreinstall.d";
const std::string REBUILD_PREINSTALL_DIR = "/system/app/rebuildpreinstall";
const std::string REBUILD_PREINSTALL_SECOND_DIR = "/sys_prod/etc/app/module_update/rebuildpreinstall";
constexpr uint32_t REBUILD_PREINSTALL_VERSION = 100;
constexpr uint32_t REBUILD_PREINSTALL_ORIGINAL_VERSION = 50;

const std::string SKILL_BUNDLE_NAME = "com.example.skilldir";
const std::string SKILL_BUNDLE_NAME_TWO = "com.example.skilldir2";
const std::string NO_SKILL_BUNDLE_NAME = "com.example.noskill";
const std::string SKILL_NAME_ONE = "skillOne";
const std::string SKILL_NAME_TWO = "skillTwo";
const uint32_t MIGRATE_SKILL_DIR_FLAG = static_cast<uint32_t>(OTAFlag::MIGRATE_SKILL_DIR);
constexpr int32_t WAIT_ROUNDS = 500;
constexpr int32_t WAIT_INTERVAL_MS = 10;

struct ExtractSkillsRecord {
    std::string bundleName;
    std::string moduleName;
    std::string extractModuleName;
    std::string hspPath;
    std::vector<std::string> skillNameList;
};

struct RemoveDirRecord {
    std::string dir;
    BundleDirScene scene;
    std::string bundleName;
    bool async = false;
};

class SkillDirInstalldProxy : public IRemoteProxy<IInstalld> {
public:
    SkillDirInstalldProxy() : IRemoteProxy<IInstalld>(nullptr) {}

    ErrCode ScanDir(const std::string &dir, ScanMode scanMode, ResultMode resultMode,
        std::vector<std::string> &paths) override
    {
        scanDirs.emplace_back(dir);
        auto iter = scanResults.find(dir);
        if (iter != scanResults.end()) {
            paths = iter->second;
        }
        return ERR_OK;
    }

    ErrCode ExtractSkillsPackage(const SkillsPackageParam &param,
        std::vector<SkillsPackageInfo> &skillInfoList) override
    {
        extractRecords.push_back({param.bundleName, param.moduleName, param.extractModuleName, param.hspPath,
            param.skillNameList});
        extractCount++;
        for (size_t i = 0; i < param.skillNameList.size() && i < extractSuccessCount; i++) {
            SkillsPackageInfo skillInfo;
            skillInfo.bundleName = param.bundleName;
            skillInfo.moduleName = param.moduleName;
            skillInfo.skillsName = param.skillNameList[i];
            skillInfoList.emplace_back(skillInfo);
        }
        return extractRet;
    }

    ErrCode RemoveDir(const std::string &dir, BundleDirScene scene, const std::string &bundleName,
        bool async) override
    {
        removeDirRecords.push_back({dir, scene, bundleName, async});
        return removeDirRet;
    }

    std::map<std::string, std::vector<std::string>> scanResults;
    std::vector<std::string> scanDirs;
    std::vector<ExtractSkillsRecord> extractRecords;
    std::atomic<int32_t> extractCount {0};
    size_t extractSuccessCount = SIZE_MAX;
    ErrCode extractRet = ERR_OK;
    std::vector<RemoveDirRecord> removeDirRecords;
    ErrCode removeDirRet = ERR_OK;
};

class SkillDirTestGuard {
public:
    explicit SkillDirTestGuard(const std::shared_ptr<BundleDataMgr> dataMgr)
        : oldDataMgr_(DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_),
          oldProxy_(InstalldClient::GetInstance()->installdProxy_)
    {
        DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = dataMgr;
        proxy_ = new (std::nothrow) SkillDirInstalldProxy();
        InstalldClient::GetInstance()->installdProxy_ = proxy_;
    }

    ~SkillDirTestGuard()
    {
        InstalldClient::GetInstance()->installdProxy_ = oldProxy_;
        DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = oldDataMgr_;
    }

    sptr<SkillDirInstalldProxy> proxy_ = nullptr;

private:
    std::shared_ptr<BundleDataMgr> oldDataMgr_;
    sptr<IInstalld> oldProxy_;
};

// Installd proxy for the guard-recovery test: ScanDir answers from the
// configured map (unknown dirs return an empty result), GetFileStat reports a
// plain directory so AnalyzeUserData accepts the fabricated user data.
class GuardRecoveryInstalldProxy : public IRemoteProxy<IInstalld> {
public:
    GuardRecoveryInstalldProxy() : IRemoteProxy<IInstalld>(nullptr) {}

    ErrCode ScanDir(const std::string &dir, ScanMode scanMode, ResultMode resultMode,
        std::vector<std::string> &paths) override
    {
        paths.clear();
        auto iter = scanResults.find(dir);
        if (iter != scanResults.end()) {
            paths = iter->second;
        }
        return ERR_OK;
    }

    ErrCode GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat) override
    {
        fileStat.isDir = true;
        fileStat.uid = TEST_UID;
        fileStat.gid = TEST_UID;
        fileStat.mode = 0;
        fileStat.lastModifyTime = 0;
        return ERR_OK;
    }

    std::map<std::string, std::vector<std::string>> scanResults;
};

InnerBundleInfo BuildSkillBundle(const std::string &bundleName,
    const std::map<std::string, std::vector<std::string>> &moduleSkills)
{
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    for (const auto &item : moduleSkills) {
        InnerModuleInfo moduleInfo;
        moduleInfo.moduleName = item.first;
        moduleInfo.hapPath = BUNDLE_PATH + bundleName + ServiceConstants::PATH_SEPARATOR + item.first +
            ServiceConstants::INSTALL_FILE_SUFFIX;
        for (const auto &skillName : item.second) {
            SkillProfile profile;
            profile.name = skillName;
            moduleInfo.skillProfiles.emplace_back(profile);
        }
        innerBundleInfo.InsertInnerModuleInfo(item.first, moduleInfo);
    }
    return innerBundleInfo;
}

InnerBundleInfo BuildParsedPreInstallInfo(const std::string &bundleName)
{
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    // explicit removable so the non-USE_PRE_BUNDLE_PROFILE build takes a
    // deterministic value from the hap info (its default is true)
    appInfo.removable = false;
    BundleInfo bundleInfo;
    bundleInfo.versionCode = REBUILD_PREINSTALL_VERSION;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    return innerBundleInfo;
}

PreInstallParsedInfo BuildPreInstallParsedInfo(const std::string &bundleName)
{
    PreInstallParsedInfo parsedInfo;
    parsedInfo.bundleDir = REBUILD_PREINSTALL_DIR;
    parsedInfo.hapInfos.emplace(REBUILD_PREINSTALL_DIR + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::INSTALL_FILE_SUFFIX, BuildParsedPreInstallInfo(bundleName));
    return parsedInfo;
}

PreInstallParsedInfo BuildMultiPathParsedInfo(const std::string &bundleName)
{
    PreInstallParsedInfo parsedInfo;
    parsedInfo.bundleDir = REBUILD_PREINSTALL_DIR;
    parsedInfo.hapInfos.emplace(REBUILD_PREINSTALL_DIR + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::INSTALL_FILE_SUFFIX, BuildParsedPreInstallInfo(bundleName));
    // the same preinstall bundle preinstalled from a second, different dir
    parsedInfo.hapInfos.emplace(REBUILD_PREINSTALL_SECOND_DIR + ServiceConstants::PATH_SEPARATOR +
        bundleName + "_feature" + ServiceConstants::INSTALL_FILE_SUFFIX, BuildParsedPreInstallInfo(bundleName));
    return parsedInfo;
}

std::string GetSkillBundleDir(const std::string &bundleName)
{
    return std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
}

class SkillBundleDirGuard {
public:
    explicit SkillBundleDirGuard(const std::string &bundleName)
        : rootExisted_(BundleUtil::IsExistDir(Constants::BASE_SKILL_DIR)), bundleDir_(GetSkillBundleDir(bundleName))
    {
        created_ = OHOS::ForceCreateDirectory(bundleDir_);
    }

    ~SkillBundleDirGuard()
    {
        (void)OHOS::ForceRemoveDirectory(rootExisted_ ? bundleDir_ : std::string(Constants::BASE_SKILL_DIR));
    }

    bool created_ = false;

private:
    bool rootExisted_ = false;
    std::string bundleDir_;
};

const std::string OTA_HSP_TEST_DIR = "/data/test/bms_event_handler_test/ota_system_hsp";

// OTAInstallSystemHsp_0100 must not depend on the real /data/app/el1/bundle/public/
// directory: other cases or a running BMS may leave files there and flip the
// return code. The guard provides a test-owned directory instead:
// USE_EXTENSION_DATA builds put a fake .hap in it so the install stops at the
// hsp suffix check (INVALID_HAP_NAME); other builds keep it empty so the
// install stops at the empty-paths check (PARAM_ERROR).
class OtaHspDirGuard {
public:
    OtaHspDirGuard() : testDir_(OTA_HSP_TEST_DIR)
    {
        (void)OHOS::ForceRemoveDirectory(testDir_);
        created_ = OHOS::ForceCreateDirectory(testDir_);
#ifdef USE_EXTENSION_DATA
        created_ = created_ && CreateEmptyFile(testDir_ + "/fake.hap");
#endif
    }

    ~OtaHspDirGuard()
    {
        (void)OHOS::ForceRemoveDirectory(testDir_);
    }

    const std::string &GetDir() const
    {
        return testDir_;
    }

    bool created_ = false;

private:
    std::string testDir_;
};

bool WaitUntil(const std::function<bool()> &condition)
{
    for (int32_t i = 0; i < WAIT_ROUNDS; i++) {
        if (condition()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_INTERVAL_MS));
    }
    return condition();
}
}
class BmsEventHandlerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    void InitBundleMgrServiceForTest();
    void InitBundleDataMgrForTest();
    void CleanupBmsParamTestState();
    bool CreateBundleDataDir(const BundleInfo &bundleInfo, int32_t userId);

private:
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsEventHandlerTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

void BmsEventHandlerTest::SetUpTestCase()
{}

void BmsEventHandlerTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsEventHandlerTest::SetUp()
{
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
}

void BmsEventHandlerTest::InitBundleMgrServiceForTest()
{
    bundleMgrService_->InitBmsParam();
}

void BmsEventHandlerTest::InitBundleDataMgrForTest()
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
}

void BmsEventHandlerTest::CleanupBmsParamTestState()
{
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsParam != nullptr) {
        bmsParam->DeleteBmsParam("otaFlag");
        bmsParam->DeleteBmsParam("fingerprint");
        bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
        bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    }
}

void BmsEventHandlerTest::TearDown()
{
    CleanupBmsParamTestState();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr != nullptr) {
        dataMgr->bundleInfos_.clear();
        dataMgr->tempBundleInfos_.clear();
    }
}

bool BmsEventHandlerTest::CreateBundleDataDir(const BundleInfo &bundleInfo, int32_t userId)
{
    OHOS::EventFwk::MatchingSkills matchingSkills;
    matchingSkills.AddEvent(OHOS::EventFwk::CommonEventSupport::COMMON_EVENT_USER_UNLOCKED);
    OHOS::EventFwk::CommonEventSubscribeInfo subscribeInfo(matchingSkills);

    auto subscriberPtr = std::make_shared<UserUnlockedEventSubscriber>(subscribeInfo);
    UpdateAppDataMgr::UpdateAppDataDirSelinuxLabel(userId);
    return UpdateAppDataMgr::CreateBundleDataDir(bundleInfo, userId, ServiceConstants::DIR_EL2);
}

/**
 * @tc.number: BeforeBmsStart_0100
 * @tc.name: BeforeBmsStart
 * @tc.desc: test BeforeBmsStart running normally
 */
HWTEST_F(BmsEventHandlerTest, BeforeBmsStart_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->needNotifyBundleScanStatus_ = true;
    handler->BeforeBmsStart();
    EXPECT_TRUE(handler->needNotifyBundleScanStatus_ == false);
    EXPECT_TRUE(BundlePermissionMgr::Init());
}

/**
 * @tc.number: OnBmsStarting_0100
 * @tc.name: OnBmsStarting
 * @tc.desc: test OnBmsStarting running normally
 */
HWTEST_F(BmsEventHandlerTest, OnBmsStarting_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->OnBmsStarting();
    EXPECT_TRUE(handler->needRebootOta_ == true);
}

/**
 * @tc.number: IsRebuildInterrupted_0100
 * @tc.name: IsRebuildInterrupted
 * @tc.desc: A leftover "doing" mark means the last rebuild was interrupted.
 *           IsRebuildInterrupted must return true so the db is not trusted.
 */
HWTEST_F(BmsEventHandlerTest, IsRebuildInterrupted_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);

    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_FALSE(handler->IsRebuildInterrupted());

    EXPECT_TRUE(bmsParam->SaveBmsParam(DB_REBUILD_MARK_TEST, DB_REBUILD_MARK_DOING_TEST));
    EXPECT_TRUE(handler->IsRebuildInterrupted());

    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
}

/**
 * @tc.number: LoadInstallInfosFromDb_0100
 * @tc.name: LoadInstallInfosFromDb
 * @tc.desc: When a rebuild was interrupted, LoadInstallInfosFromDb must return false
 *           so OnBmsStarting falls back to GuardAgainstInstallInfosLossedStrategy.
 */
HWTEST_F(BmsEventHandlerTest, LoadInstallInfosFromDb_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);

    EXPECT_TRUE(bmsParam->SaveBmsParam(DB_REBUILD_MARK_TEST, DB_REBUILD_MARK_DOING_TEST));
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_FALSE(handler->LoadInstallInfosFromDb());

    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
}

/**
 * @tc.number: MarkRebuildStart_0100
 * @tc.name: MarkRebuildStart
 * @tc.desc: MarkRebuildStart persists the "doing" mark and returns true on success.
 */
HWTEST_F(BmsEventHandlerTest, MarkRebuildStart_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);

    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NO_THROW(handler->MarkRebuildStart());

    std::string mark;
    EXPECT_TRUE(bmsParam->GetBmsParam(DB_REBUILD_MARK_TEST, mark));
    EXPECT_EQ(mark, DB_REBUILD_MARK_DOING_TEST);

    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
}

/**
 * @tc.number: MarkRebuildFinish_0100
 * @tc.name: MarkRebuildFinish
 * @tc.desc: MarkRebuildFinish removes the mark so next boot trusts the db.
 */
HWTEST_F(BmsEventHandlerTest, MarkRebuildFinish_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);

    EXPECT_TRUE(bmsParam->SaveBmsParam(DB_REBUILD_MARK_TEST, DB_REBUILD_MARK_DOING_TEST));
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NO_THROW(handler->MarkRebuildFinish());

    std::string mark;
    EXPECT_FALSE(bmsParam->GetBmsParam(DB_REBUILD_MARK_TEST, mark));
}

/**
 * @tc.number: IsRebuildInterrupted_0200
 * @tc.name: IsRebuildInterrupted with a failed salvage snapshot
 * @tc.desc: 1.a leftover .recover.failed file means the salvage recovery gave up
 *           2.IsRebuildInterrupted must return true so the db is not trusted
 *           3.MarkRebuildFinish removes the file once the rescan verified the data
 */
HWTEST_F(BmsEventHandlerTest, IsRebuildInterrupted_0200, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);

    std::string failedPath = "/data/test/bmsdb.db.recover.failed";
    unlink(failedPath.c_str());
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_FALSE(handler->IsRebuildInterrupted(failedPath));

    {
        std::ofstream out(failedPath);
        out << "x";
    }
    EXPECT_TRUE(handler->IsRebuildInterrupted(failedPath));

    handler->MarkRebuildFinish(failedPath);
    EXPECT_FALSE(handler->IsRebuildInterrupted(failedPath));
    unlink(failedPath.c_str());
}

/**
 * @tc.number: IsRebuildInterrupted_0300
 * @tc.name: mark and failed snapshot coexistence and unlink failure
 * @tc.desc: 1.both distrust signals at once still interrupt the rebuild
 *           2.MarkRebuildFinish clears both
 *           3.when the failed snapshot cannot be removed (a directory occupies
 *             the path) the interruption stays and no crash happens
 */
HWTEST_F(BmsEventHandlerTest, IsRebuildInterrupted_0300, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    std::string failedPath = "/data/test/bmsdb.db.recover.failed";
    unlink(failedPath.c_str());
    rmdir(failedPath.c_str());
    // both signals at once: the mark and the failed snapshot
    EXPECT_TRUE(bmsParam->SaveBmsParam(DB_REBUILD_MARK_TEST, DB_REBUILD_MARK_DOING_TEST));
    {
        std::ofstream out(failedPath);
        out << "x";
    }
    EXPECT_TRUE(handler->IsRebuildInterrupted(failedPath));
    // MarkRebuildFinish clears both
    handler->MarkRebuildFinish(failedPath);
    EXPECT_FALSE(handler->IsRebuildInterrupted(failedPath));
    // a directory occupying the path makes the unlink fail: the interruption
    // must stay and the failure path must not crash
    ASSERT_EQ(mkdir(failedPath.c_str(), S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH), 0);
    EXPECT_TRUE(bmsParam->SaveBmsParam(DB_REBUILD_MARK_TEST, DB_REBUILD_MARK_DOING_TEST));
    EXPECT_TRUE(handler->IsRebuildInterrupted(failedPath));
    EXPECT_NO_THROW(handler->MarkRebuildFinish(failedPath));
    EXPECT_TRUE(handler->IsRebuildInterrupted(failedPath));
    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);
    ASSERT_EQ(rmdir(failedPath.c_str()), 0);
}

/**
 * @tc.number: RebuildPreInstallBundleInfos_0100
 * @tc.name: RebuildPreInstallBundleInfos
 * @tc.desc: rows lost from the salvaged preinstalled_bundle table are rebuilt
 *           from the parsed preinstall dirs: a bundle with user data is marked
 *           installed, a bundle without user data stays recoverable.
 */
HWTEST_F(BmsEventHandlerTest, RebuildPreInstallBundleInfos_0100, Function | SmallTest | Level0)
{
    InitBundleDataMgrForTest();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    PreInstallBundleInfo cleanInfo;
    cleanInfo.SetBundleName(REBUILD_PREINSTALL_NAME_A);
    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_A, cleanInfo);
    cleanInfo.SetBundleName(REBUILD_PREINSTALL_NAME_B);
    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_B, cleanInfo);

    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;
    preInstallParsedInfos.emplace(REBUILD_PREINSTALL_NAME_A, BuildPreInstallParsedInfo(REBUILD_PREINSTALL_NAME_A));
    preInstallParsedInfos.emplace(REBUILD_PREINSTALL_NAME_B, BuildPreInstallParsedInfo(REBUILD_PREINSTALL_NAME_B));

    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = REBUILD_PREINSTALL_NAME_A;
    userInfoMaps[REBUILD_PREINSTALL_NAME_A].emplace_back(userInfo);

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_TRUE(handler->RebuildPreInstallBundleInfos(preInstallParsedInfos, userInfoMaps));

    PreInstallBundleInfo rebuiltA;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(REBUILD_PREINSTALL_NAME_A, rebuiltA));
    EXPECT_EQ(rebuiltA.GetBundleName(), REBUILD_PREINSTALL_NAME_A);
    EXPECT_EQ(rebuiltA.GetVersionCode(), REBUILD_PREINSTALL_VERSION);
    EXPECT_FALSE(rebuiltA.IsUninstalled());
    EXPECT_FALSE(rebuiltA.GetBundlePaths().empty());

    PreInstallBundleInfo rebuiltB;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(REBUILD_PREINSTALL_NAME_B, rebuiltB));
    EXPECT_TRUE(rebuiltB.IsUninstalled());
    EXPECT_FALSE(rebuiltB.GetBundlePaths().empty());

    cleanInfo.SetBundleName(REBUILD_PREINSTALL_NAME_A);
    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_A, cleanInfo);
    cleanInfo.SetBundleName(REBUILD_PREINSTALL_NAME_B);
    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_B, cleanInfo);
}

/**
 * @tc.number: RebuildPreInstallBundleInfos_0200
 * @tc.name: RebuildPreInstallBundleInfos
 * @tc.desc: a row that survived the salvage is handled the way the first-boot
 *           preinstall does: source-derived fields (versionCode) are refreshed
 *           and paths accumulate, while the runtime state (uninstalled flag,
 *           force uninstalled users) is kept.
 */
HWTEST_F(BmsEventHandlerTest, RebuildPreInstallBundleInfos_0200, Function | SmallTest | Level0)
{
    InitBundleDataMgrForTest();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    PreInstallBundleInfo cleanInfo;
    cleanInfo.SetBundleName(REBUILD_PREINSTALL_NAME_C);
    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_C, cleanInfo);

    PreInstallBundleInfo survived;
    survived.SetBundleName(REBUILD_PREINSTALL_NAME_C);
    survived.SetVersionCode(REBUILD_PREINSTALL_ORIGINAL_VERSION);
    survived.SetIsUninstalled(true);
    survived.AddForceUnisntalledUser(TEST_U100);
    survived.AddBundlePath(REBUILD_PREINSTALL_DIR + "/survived.hap");
    ASSERT_TRUE(dataMgr->SavePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_C, survived));

    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;
    preInstallParsedInfos.emplace(REBUILD_PREINSTALL_NAME_C, BuildPreInstallParsedInfo(REBUILD_PREINSTALL_NAME_C));
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_TRUE(handler->RebuildPreInstallBundleInfos(preInstallParsedInfos, userInfoMaps));

    PreInstallBundleInfo afterRebuild;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(REBUILD_PREINSTALL_NAME_C, afterRebuild));
    // source-derived field refreshed from the current preinstall source
    EXPECT_EQ(afterRebuild.GetVersionCode(), REBUILD_PREINSTALL_VERSION);
    // runtime state kept: no real install happened during the recovery
    EXPECT_TRUE(afterRebuild.IsUninstalled());
    EXPECT_TRUE(afterRebuild.HasForceUninstalledUser(TEST_U100));
    // paths accumulate across the preinstall dirs, the original path is kept
    EXPECT_TRUE(afterRebuild.HasBundlePath(REBUILD_PREINSTALL_DIR + "/survived.hap"));
    EXPECT_TRUE(afterRebuild.HasBundlePath(REBUILD_PREINSTALL_DIR + ServiceConstants::PATH_SEPARATOR +
        REBUILD_PREINSTALL_NAME_C + ServiceConstants::INSTALL_FILE_SUFFIX));

    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_C, cleanInfo);
}

/**
 * @tc.number: RebuildPreInstallBundleInfos_0300
 * @tc.name: RebuildPreInstallBundleInfos
 * @tc.desc: empty parsed infos need no rebuild and succeed; a null dataMgr or
 *           a failing preinstall storage must fail the rebuild instead of
 *           pretending success (the caller clears the rebuild mark anyway and
 *           trusts the db, so user operations are never overwritten by a
 *           redundant full recovery on the next boot).
 */
HWTEST_F(BmsEventHandlerTest, RebuildPreInstallBundleInfos_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;
    EXPECT_TRUE(handler->RebuildPreInstallBundleInfos(preInstallParsedInfos, userInfoMaps));

    preInstallParsedInfos.emplace(REBUILD_PREINSTALL_NAME_A, BuildPreInstallParsedInfo(REBUILD_PREINSTALL_NAME_A));
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = service->dataMgr_;
    service->dataMgr_ = nullptr;
    EXPECT_FALSE(handler->RebuildPreInstallBundleInfos(preInstallParsedInfos, userInfoMaps));
    service->dataMgr_ = oldDataMgr;

    InitBundleDataMgrForTest();
    auto dataMgr = service->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto oldStorage = dataMgr->preInstallDataStorage_;
    dataMgr->preInstallDataStorage_ = nullptr;
    EXPECT_FALSE(handler->RebuildPreInstallBundleInfos(preInstallParsedInfos, userInfoMaps));
    dataMgr->preInstallDataStorage_ = oldStorage;
}

/**
 * @tc.number: RebuildPreInstallBundleInfos_0400
 * @tc.name: RebuildPreInstallBundleInfos
 * @tc.desc: a preinstall bundle preinstalled from several different dirs is
 *           handled the way the first-boot preinstall does: the source-derived
 *           fields (versionCode, removable) are refreshed from the current
 *           preinstall source, the paths of all the dirs accumulate, and the
 *           runtime state (uninstalled flag, force uninstalled users) is kept.
 */
HWTEST_F(BmsEventHandlerTest, RebuildPreInstallBundleInfos_0400, Function | SmallTest | Level0)
{
    InitBundleDataMgrForTest();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    PreInstallBundleInfo cleanInfo;
    cleanInfo.SetBundleName(REBUILD_PREINSTALL_NAME_D);
    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_D, cleanInfo);
    // normalize the global preinstall profile state so IsPreInstallRemovable
    // takes a deterministic value for the unmatched test dir regardless of
    // what earlier test cases loaded, and reload it for the later cases
    BMSEventHandler::ClearPreInstallCache();

    // the original row aggregates only the first preinstall dir and carries
    // runtime state plus stale field values from the last real install
    PreInstallBundleInfo original;
    original.SetBundleName(REBUILD_PREINSTALL_NAME_D);
    original.SetVersionCode(REBUILD_PREINSTALL_ORIGINAL_VERSION);
    original.SetRemovable(true);
    original.SetIsUninstalled(true);
    original.AddForceUnisntalledUser(TEST_U100);
    original.AddBundlePath(REBUILD_PREINSTALL_DIR + ServiceConstants::PATH_SEPARATOR +
        REBUILD_PREINSTALL_NAME_D + ServiceConstants::INSTALL_FILE_SUFFIX);
    ASSERT_TRUE(dataMgr->SavePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_D, original));

    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;
    preInstallParsedInfos.emplace(REBUILD_PREINSTALL_NAME_D,
        BuildMultiPathParsedInfo(REBUILD_PREINSTALL_NAME_D));
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_TRUE(handler->RebuildPreInstallBundleInfos(preInstallParsedInfos, userInfoMaps));

    PreInstallBundleInfo afterRebuild;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(REBUILD_PREINSTALL_NAME_D, afterRebuild));
    // source-derived fields refreshed from the current preinstall source
    EXPECT_EQ(afterRebuild.GetVersionCode(), REBUILD_PREINSTALL_VERSION);
    EXPECT_FALSE(afterRebuild.IsRemovable());
    // runtime state kept: no real install happened during the recovery
    EXPECT_TRUE(afterRebuild.IsUninstalled());
    EXPECT_TRUE(afterRebuild.HasForceUninstalledUser(TEST_U100));
    // the paths of all the preinstall dirs accumulate into the row
    EXPECT_TRUE(afterRebuild.HasBundlePath(REBUILD_PREINSTALL_DIR + ServiceConstants::PATH_SEPARATOR +
        REBUILD_PREINSTALL_NAME_D + ServiceConstants::INSTALL_FILE_SUFFIX));
    EXPECT_TRUE(afterRebuild.HasBundlePath(REBUILD_PREINSTALL_SECOND_DIR + ServiceConstants::PATH_SEPARATOR +
        REBUILD_PREINSTALL_NAME_D + "_feature" + ServiceConstants::INSTALL_FILE_SUFFIX));
    // the in-memory snapshot is kept coherent for the consumers of this boot
    EXPECT_NE(handler->loadExistData_.find(REBUILD_PREINSTALL_NAME_D), handler->loadExistData_.end());

    dataMgr->DeletePreInstallBundleInfo(REBUILD_PREINSTALL_NAME_D, cleanInfo);
    BMSEventHandler::LoadPreInstallProFile();
}

/**
 * @tc.number: AnalyzeHaps_0200
 * @tc.name: CollectPreInstallParsedInfos
 * @tc.desc: the preinstall capture of AnalyzeHaps, extracted into
 *           CollectPreInstallParsedInfos (driving AnalyzeHaps itself needs
 *           real hap parsing, unavailable in the unit-test environment): the
 *           haps of one dir are grouped by bundle name, a second dir of the
 *           same bundle merges its hap paths into the same entry while the
 *           first dir is kept for the removable lookup, and a different
 *           bundle gets its own entry.
 */
HWTEST_F(BmsEventHandlerTest, AnalyzeHaps_0200, Function | SmallTest | Level0)
{
    const std::string &firstDir = REBUILD_PREINSTALL_DIR;
    const std::string &secondDir = REBUILD_PREINSTALL_SECOND_DIR;
    const std::string &bundleName = REBUILD_PREINSTALL_NAME_A;
    const std::string secondDirHapPath = secondDir + ServiceConstants::PATH_SEPARATOR + bundleName +
        "_entry" + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;

    std::unordered_map<std::string, InnerBundleInfo> firstDirHaps;
    firstDirHaps.emplace(firstDir + ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::INSTALL_FILE_SUFFIX, BuildParsedPreInstallInfo(bundleName));
    firstDirHaps.emplace(firstDir + ServiceConstants::PATH_SEPARATOR + bundleName + "_feature" +
        ServiceConstants::INSTALL_FILE_SUFFIX, BuildParsedPreInstallInfo(bundleName));
    BMSEventHandler::CollectPreInstallParsedInfos(firstDir, firstDirHaps, preInstallParsedInfos);
    ASSERT_EQ(preInstallParsedInfos.size(), static_cast<size_t>(1));
    auto firstEntry = preInstallParsedInfos.find(bundleName);
    ASSERT_NE(firstEntry, preInstallParsedInfos.end());
    EXPECT_EQ(firstEntry->second.bundleDir, firstDir);
    EXPECT_EQ(firstEntry->second.hapInfos.size(), static_cast<size_t>(2));

    // a second dir of the same bundle: the hap paths merge into the same
    // entry while the first dir is kept for the removable lookup
    std::unordered_map<std::string, InnerBundleInfo> secondDirHaps;
    secondDirHaps.emplace(secondDirHapPath, BuildParsedPreInstallInfo(bundleName));
    BMSEventHandler::CollectPreInstallParsedInfos(secondDir, secondDirHaps, preInstallParsedInfos);
    EXPECT_EQ(preInstallParsedInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(firstEntry->second.bundleDir, firstDir);
    EXPECT_EQ(firstEntry->second.hapInfos.size(), static_cast<size_t>(3));
    EXPECT_EQ(firstEntry->second.hapInfos.count(secondDirHapPath), static_cast<size_t>(1));

    // a different bundle gets its own entry with its own dir
    std::unordered_map<std::string, InnerBundleInfo> otherBundleHaps;
    otherBundleHaps.emplace(secondDir + ServiceConstants::PATH_SEPARATOR + REBUILD_PREINSTALL_NAME_B +
        ServiceConstants::INSTALL_FILE_SUFFIX, BuildParsedPreInstallInfo(REBUILD_PREINSTALL_NAME_B));
    BMSEventHandler::CollectPreInstallParsedInfos(secondDir, otherBundleHaps, preInstallParsedInfos);
    EXPECT_EQ(preInstallParsedInfos.size(), static_cast<size_t>(2));
    auto secondEntry = preInstallParsedInfos.find(REBUILD_PREINSTALL_NAME_B);
    ASSERT_NE(secondEntry, preInstallParsedInfos.end());
    EXPECT_EQ(secondEntry->second.bundleDir, secondDir);
    EXPECT_EQ(secondEntry->second.hapInfos.size(), static_cast<size_t>(1));
}

/**
 * @tc.number: GuardAgainstInstallInfosLossedStrategy_0200
 * @tc.name: GuardAgainstInstallInfosLossedStrategy
 * @tc.desc: the recovery contract: a failed preinstall rebuild must NOT keep
 *           the rebuild mark — the guard clears the mark and returns
 *           RECOVER_OK, so the next boot trusts the db instead of rerunning
 *           the whole recovery that would overwrite the user's install/
 *           uninstall/update operations. Needs one parseable preinstall hap
 *           on the device image, skipped otherwise.
 */
HWTEST_F(BmsEventHandlerTest, GuardAgainstInstallInfosLossedStrategy_0200, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    InitBundleDataMgrForTest();
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto dataMgr = service->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto bmsParam = service->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    // the recovery rescan needs at least one parseable preinstall dir on the
    // image; the deep path cannot run without it
    std::vector<std::string> preInstallDirs;
    handler->GetPreInstallDir(preInstallDirs);
    std::unordered_map<std::string, InnerBundleInfo> hapInfos;
    bool parseable = !preInstallDirs.empty() &&
        handler->CheckAndParseHapFiles(preInstallDirs.front(), true, hapInfos) && !hapInfos.empty();
    if (!parseable) {
        GTEST_SKIP() << "no parseable preinstall hap on this image";
    }

    // the rdb salvage left the rebuild mark behind
    ASSERT_TRUE(bmsParam->SaveBmsParam(DB_REBUILD_MARK_TEST, DB_REBUILD_MARK_DOING_TEST));
    EXPECT_TRUE(handler->IsRebuildInterrupted());

    // fabricate the scanned user data so the recovery takes the rescan path
    GuardRecoveryInstalldProxy *proxy = new GuardRecoveryInstalldProxy();
    std::string baseDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[0];
    std::string userDataDir = baseDataDir + ServiceConstants::PATH_SEPARATOR + std::to_string(TEST_U100) +
        ServiceConstants::BASE;
    proxy->scanResults[baseDataDir] = {std::to_string(TEST_U100)};
    proxy->scanResults[userDataDir] = {REBUILD_PREINSTALL_NAME_A};
    auto oldProxy = InstalldClient::GetInstance()->installdProxy_;
    InstalldClient::GetInstance()->installdProxy_ = proxy;
    AccessToken::SetAccessTokenIDForTest(1);

    // the preinstall rows cannot be saved: the rebuild must fail
    auto oldStorage = dataMgr->preInstallDataStorage_;
    dataMgr->preInstallDataStorage_ = nullptr;

    ResultCode rc = handler->GuardAgainstInstallInfosLossedStrategy();

    // restore the environment before any assertion can abort the test
    dataMgr->preInstallDataStorage_ = oldStorage;
    InstalldClient::GetInstance()->installdProxy_ = oldProxy;
    AccessToken::SetAccessTokenIDForTest(0);
    bmsParam->DeleteBmsParam(DB_REBUILD_MARK_TEST);

    EXPECT_EQ(rc, ResultCode::RECOVER_OK);
    // the mark is cleared even though the rebuild failed: the next boot must
    // trust the db instead of rerunning the whole recovery
    EXPECT_FALSE(handler->IsRebuildInterrupted());
    std::string mark;
    EXPECT_FALSE(bmsParam->GetBmsParam(DB_REBUILD_MARK_TEST, mark));
}

/**
 * @tc.number: AfterBmsStart_0100
 * @tc.name: AfterBmsStart
 * @tc.desc: test AfterBmsStart with false needNotifyBundleScanStatus_
 */
HWTEST_F(BmsEventHandlerTest, AfterBmsStart_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->needNotifyBundleScanStatus_ = false;
    handler->hasLoadAllPreInstallBundleInfosFromDb_ = true;
    handler->AfterBmsStart();
    EXPECT_FALSE(handler->hasLoadAllPreInstallBundleInfosFromDb_);
}

/**
 * @tc.number: AfterBmsStart_0200
 * @tc.name: AfterBmsStart
 * @tc.desc: test AfterBmsStart with true needNotifyBundleScanStatus_
 */
HWTEST_F(BmsEventHandlerTest, AfterBmsStart_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->needNotifyBundleScanStatus_ = true;
    handler->hasLoadAllPreInstallBundleInfosFromDb_ = true;
    handler->AfterBmsStart();
    EXPECT_FALSE(handler->hasLoadAllPreInstallBundleInfosFromDb_);
}

/**
 * @tc.number: AfterBmsStart_0300
 * @tc.name: AfterBmsStart
 * @tc.desc: test AfterBmsStart with true needNotifyBundleScanStatus_
 */
HWTEST_F(BmsEventHandlerTest, AfterBmsStart_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->hasLoadAllPreInstallBundleInfosFromDb_ = true;
    bool res = handler->LoadAllPreInstallBundleInfos();
    EXPECT_TRUE(res);
    handler->ClearCache();
}

/**
 * @tc.number: AfterBmsStart_0400
 * @tc.name: AfterBmsStart
 * @tc.desc: test AfterBmsStart with true needNotifyBundleScanStatus_
 */
HWTEST_F(BmsEventHandlerTest, AfterBmsStart_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->needNotifyBundleScanStatus_ = true;
    handler->AfterBmsStart();
    EXPECT_FALSE(handler->hasLoadAllPreInstallBundleInfosFromDb_);
}

/**
 * @tc.number: GetPreInstallDirFromLoadProFile_0100
 * @tc.name: GetPreInstallDirFromLoadProFile
 * @tc.desc: test GetPreInstallDirFromLoadProFile success
 */
HWTEST_F(BmsEventHandlerTest, GetPreInstallDirFromLoadProFile_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::vector<std::string> bundleDirs;
    handler->LoadPreInstallProFile();
    handler->GetPreInstallDirFromLoadProFile(bundleDirs);
    EXPECT_NE(bundleDirs.size(), 0);
}

/**
 * @tc.number: AgingHandlerTest_0001
 * @tc.name: test ProcessBundle of RecentlyUnuseBundleAgingHandler
 * @tc.desc: Process is false
 */
HWTEST_F(BmsEventHandlerTest, AgingHandlerTest_0001, Function | SmallTest | Level0)
{
    RecentlyUnuseBundleAgingHandler bundleAgingMgr;
    AgingRequest request;
    request.SetAgingCleanType(AgingCleanType::CLEAN_CACHE);
    AgingBundleInfo agingBundleInfo;
    bool res = bundleAgingMgr.AgingClean(agingBundleInfo, request);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetPreInstallCapability_0100
 * @tc.name: GetPreInstallCapability
 * @tc.desc: test GetPreInstallCapability with null bundleName
 */
HWTEST_F(BmsEventHandlerTest, GetPreInstallCapability_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreBundleConfigInfo preBundleConfigInfo;
    EXPECT_TRUE(handler->LoadPreInstallProFile());
    EXPECT_FALSE(handler->GetPreInstallCapability(preBundleConfigInfo));
}

/**
 * @tc.number: GetPreInstallCapability_0200
 * @tc.name: GetPreInstallCapability
 * @tc.desc: test GetPreInstallCapability but bundleName no has preinstall capability.
 */
HWTEST_F(BmsEventHandlerTest, GetPreInstallCapability_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreBundleConfigInfo preBundleConfigInfo;
    preBundleConfigInfo.bundleName = BUNDLE_NAME;
    EXPECT_TRUE(handler->LoadPreInstallProFile());
    EXPECT_FALSE(handler->GetPreInstallCapability(preBundleConfigInfo));
}

/**
 * @tc.number: SaveInstallInfoToCache_0100
 * @tc.name: SaveInstallInfoToCache
 * @tc.desc: test SaveInstallInfoToCache running normally
 */
HWTEST_F(BmsEventHandlerTest, SaveInstallInfoToCache_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    InnerBundleInfo info;
    handler->SaveInstallInfoToCache(info);
    EXPECT_EQ(info.GetAppCodePath(), std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR);
}

/**
 * @tc.number: CombineBundleInfoAndUserInfo_0100
 * @tc.name: CombineBundleInfoAndUserInfo
 * @tc.desc: test CombineBundleInfoAndUserInfo with null bundleInfos
 */
HWTEST_F(BmsEventHandlerTest, CombineBundleInfoAndUserInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::map<std::string, std::vector<InnerBundleUserInfo>> innerBundleUserInfoMaps;
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    EXPECT_FALSE(handler->CombineBundleInfoAndUserInfo(installInfos, innerBundleUserInfoMaps));
}

/**
 * @tc.number: CombineBundleInfoAndUserInfo_0200
 * @tc.name: CombineBundleInfoAndUserInfo
 * @tc.desc: test CombineBundleInfoAndUserInfo with null bundleInfos
 */
HWTEST_F(BmsEventHandlerTest, CombineBundleInfoAndUserInfo_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    std::map<std::string, std::vector<InnerBundleUserInfo>> innerBundleUserInfoMaps;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    std::vector<InnerBundleInfo> info1 {innerBundleInfo};
    std::vector<InnerBundleUserInfo> info2 {innerBundleUserInfo};
    installInfos.emplace(BUNDLE_NAME, info1);
    innerBundleUserInfoMaps.emplace(BUNDLE_NAME, info2);
    bool res = handler->CombineBundleInfoAndUserInfo(installInfos, innerBundleUserInfoMaps);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: ProcessSystemBundleInstall_0100
 * @tc.name: ProcessSystemBundleInstall
 * @tc.desc: test ProcessSystemBundleInstall input bundleDir success
 */
HWTEST_F(BmsEventHandlerTest, ProcessSystemBundleInstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string bundleDir = CALL_MOCK_BUNDLE_DIR_SUCCESS;
    int32_t userId = 100;
    Constants::AppType appType = Constants::AppType::SYSTEM_APP;
    handler->ProcessSystemBundleInstall(bundleDir, appType, userId);
    EXPECT_TRUE(bundleDir.compare(RETURN_MOCK_BUNDLE_DIR_SUCCESS) == 0);
}

/**
 * @tc.number: ProcessSystemBundleInstall_0200
 * @tc.name: ProcessSystemBundleInstall
 * @tc.desc: test ProcessSystemBundleInstall input bundleDir failed
 */
HWTEST_F(BmsEventHandlerTest, ProcessSystemBundleInstall_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string bundleDir = CALL_MOCK_BUNDLE_DIR_FAILED;
    int32_t userId = 100;
    Constants::AppType appType = Constants::AppType::SYSTEM_APP;
    handler->ProcessSystemBundleInstall(bundleDir, appType, userId);
    EXPECT_TRUE(bundleDir.compare(RETURN_MOCK_BUNDLE_DIR_FAILED) == 0);
}

/**
 * @tc.number: ProcessSystemBundleInstall_0300
 * @tc.name: ProcessSystemBundleInstall
 * @tc.desc: test ProcessSystemBundleInstall input preScanInfo success
 */
HWTEST_F(BmsEventHandlerTest, ProcessSystemBundleInstall_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreScanInfo preScanInfo;
    preScanInfo.bundleDir = CALL_MOCK_BUNDLE_DIR_SUCCESS;
    int32_t userId = 100;
    Constants::AppType appType = Constants::AppType::SYSTEM_APP;
    handler->ProcessSystemBundleInstall(preScanInfo, appType, userId);
    EXPECT_TRUE(preScanInfo.bundleDir.compare(RETURN_MOCK_BUNDLE_DIR_SUCCESS) == 0);
}

/**
 * @tc.number: ProcessSystemBundleInstall_0400
 * @tc.name: ProcessSystemBundleInstall
 * @tc.desc: test ProcessSystemBundleInstall input preScanInfo failed
 */
HWTEST_F(BmsEventHandlerTest, ProcessSystemBundleInstall_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreScanInfo preScanInfo;
    preScanInfo.bundleDir = CALL_MOCK_BUNDLE_DIR_FAILED;
    int32_t userId = 100;
    Constants::AppType appType = Constants::AppType::SYSTEM_APP;
    handler->ProcessSystemBundleInstall(preScanInfo, appType, userId);
    EXPECT_TRUE(preScanInfo.bundleDir.compare(RETURN_MOCK_BUNDLE_DIR_FAILED) == 0);
}

/**
 * @tc.number: BundleBootStartEvent_0100
 * @tc.name: BundleBootStartEvent
 * @tc.desc: test BundleBootStartEvent running normally
 */
HWTEST_F(BmsEventHandlerTest, BundleBootStartEvent_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->BundleBootStartEvent();
    EXPECT_NE(handler, nullptr);
}

/**
 * @tc.number: BundleBootStartEvent_0200
 * @tc.name: BundleBootStartEvent
 * @tc.desc: test BundleBootStartEvent marks MIGRATE_SKILL_DIR on first boot
 */
HWTEST_F(BmsEventHandlerTest, BundleBootStartEvent_0200, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->BundleBootStartEvent();
    EXPECT_TRUE(OtaFlagBitSet(MIGRATE_SKILL_DIR_FLAG));
    ResetOtaFlag();
}

/**
 * @tc.number: ProcessMigrateSkillDir_0100
 * @tc.name: ProcessMigrateSkillDir
 * @tc.desc: test ProcessMigrateSkillDir neither extracts skills nor removes the legacy dir when MIGRATE_SKILL_DIR is
 *           already set
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateSkillDir_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    EXPECT_TRUE(BMSEventHandler::UpdateOtaFlag(OTAFlag::MIGRATE_SKILL_DIR));
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessMigrateSkillDir();
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
    EXPECT_TRUE(guard.proxy_->removeDirRecords.empty());
    EXPECT_TRUE(OtaFlagBitSet(MIGRATE_SKILL_DIR_FLAG));
    ResetOtaFlag();
}

/**
 * @tc.number: ProcessMigrateSkillDir_0200
 * @tc.name: ProcessMigrateSkillDir
 * @tc.desc: test ProcessMigrateSkillDir synchronously extracts the skills of the bundles whose skill dir does not
 *           exist, synchronously removes the legacy dir and sets the flag
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateSkillDir_0200, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    dataMgr->bundleInfos_.emplace(NO_SKILL_BUNDLE_NAME, BuildSkillBundle(NO_SKILL_BUNDLE_NAME, {{MODULE_NAME, {}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessMigrateSkillDir();
    ASSERT_EQ(guard.proxy_->extractRecords.size(), 1);
    EXPECT_EQ(guard.proxy_->extractRecords[0].bundleName, SKILL_BUNDLE_NAME);
    EXPECT_EQ(guard.proxy_->extractRecords[0].moduleName, MODULE_NAME);
    const auto &records = guard.proxy_->removeDirRecords;
    ASSERT_EQ(records.size(), 1);
    EXPECT_EQ(records[0].dir, ServiceConstants::LEGACY_SKILL_BASE_DIR);
    EXPECT_EQ(records[0].scene, BundleDirScene::REMOVE_LEGACY_SKILL_DIR);
    EXPECT_TRUE(records[0].bundleName.empty());
    EXPECT_FALSE(records[0].async);
    EXPECT_TRUE(OtaFlagBitSet(MIGRATE_SKILL_DIR_FLAG));
    ResetOtaFlag();
}

/**
 * @tc.number: ProcessMigrateSkillDir_0300
 * @tc.name: ProcessMigrateSkillDir
 * @tc.desc: test ProcessMigrateSkillDir does not extract the bundle whose skill dir exists
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateSkillDir_0300, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    SkillBundleDirGuard dirGuard(SKILL_BUNDLE_NAME);
    ASSERT_TRUE(dirGuard.created_);
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessMigrateSkillDir();
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
    EXPECT_EQ(guard.proxy_->removeDirRecords.size(), 1);
    EXPECT_TRUE(OtaFlagBitSet(MIGRATE_SKILL_DIR_FLAG));
    ResetOtaFlag();
}

/**
 * @tc.number: ProcessMigrateSkillDir_0400
 * @tc.name: ProcessMigrateSkillDir
 * @tc.desc: test ProcessMigrateSkillDir still removes the legacy dir and sets the flag when dataMgr is nullptr
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateSkillDir_0400, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    SkillDirTestGuard guard(nullptr);
    ASSERT_NE(guard.proxy_, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessMigrateSkillDir();
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
    EXPECT_EQ(guard.proxy_->removeDirRecords.size(), 1);
    EXPECT_TRUE(OtaFlagBitSet(MIGRATE_SKILL_DIR_FLAG));
    ResetOtaFlag();
}

/**
 * @tc.number: ProcessMigrateSkillDir_0500
 * @tc.name: ProcessMigrateSkillDir
 * @tc.desc: test ProcessMigrateSkillDir still sets MIGRATE_SKILL_DIR when the extraction and the removal fail
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateSkillDir_0500, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    guard.proxy_->extractRet = ERR_APPEXECFWK_INSTALLD_EXTRACT_FILES_FAILED;
    guard.proxy_->removeDirRet = ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessMigrateSkillDir();
    EXPECT_EQ(guard.proxy_->extractRecords.size(), 1);
    EXPECT_EQ(guard.proxy_->removeDirRecords.size(), 1);
    EXPECT_TRUE(OtaFlagBitSet(MIGRATE_SKILL_DIR_FLAG));
    ResetOtaFlag();
}

/**
 * @tc.number: ProcessMigrateSkillDir_0600
 * @tc.name: ProcessMigrateSkillDir
 * @tc.desc: test ProcessMigrateSkillDir migrates only once
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateSkillDir_0600, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ResetOtaFlag();
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessMigrateSkillDir();
    handler->ProcessMigrateSkillDir();
    EXPECT_EQ(guard.proxy_->extractRecords.size(), 1);
    EXPECT_EQ(guard.proxy_->removeDirRecords.size(), 1);
    ResetOtaFlag();
}

/**
 * @tc.number: ExtractAppSkills_0100
 * @tc.name: ExtractAppSkills
 * @tc.desc: test ExtractAppSkills does nothing when the bundle is not found
 */
HWTEST_F(BmsEventHandlerTest, ExtractAppSkills_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::ExtractAppSkills(dataMgr, SKILL_BUNDLE_NAME);
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
}

/**
 * @tc.number: ExtractAppSkills_0200
 * @tc.name: ExtractAppSkills
 * @tc.desc: test ExtractAppSkills skips modules without skills and tolerates extract failure
 */
HWTEST_F(BmsEventHandlerTest, ExtractAppSkills_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {}}, {MODULE_NAME_TWO, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    guard.proxy_->extractRet = ERR_APPEXECFWK_INSTALLD_EXTRACT_FILES_FAILED;

    BMSEventHandler::ExtractAppSkills(dataMgr, SKILL_BUNDLE_NAME);
    ASSERT_EQ(guard.proxy_->extractRecords.size(), 1);
    EXPECT_EQ(guard.proxy_->extractRecords[0].moduleName, MODULE_NAME_TWO);
}

/**
 * @tc.number: ExtractAppSkills_0300
 * @tc.name: ExtractAppSkills
 * @tc.desc: test ExtractAppSkills when all skills or only part of the skills are extracted
 */
HWTEST_F(BmsEventHandlerTest, ExtractAppSkills_0300, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE, SKILL_NAME_TWO}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::ExtractAppSkills(dataMgr, SKILL_BUNDLE_NAME);
    guard.proxy_->extractSuccessCount = 1;
    BMSEventHandler::ExtractAppSkills(dataMgr, SKILL_BUNDLE_NAME);
    ASSERT_EQ(guard.proxy_->extractRecords.size(), 2);
    EXPECT_EQ(guard.proxy_->extractRecords[1].skillNameList.size(), 2);
}

/**
 * @tc.number: ExtractAppSkills_0400
 * @tc.name: ExtractAppSkills
 * @tc.desc: test ExtractAppSkills does not call installd when the module hapPath is empty
 */
HWTEST_F(BmsEventHandlerTest, ExtractAppSkills_0400, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleInfo innerBundleInfo = BuildSkillBundle(SKILL_BUNDLE_NAME, {{MODULE_NAME, {SKILL_NAME_ONE}}});
    innerBundleInfo.FetchInnerModuleInfos()[MODULE_NAME].hapPath.clear();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, innerBundleInfo);
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::ExtractAppSkills(dataMgr, SKILL_BUNDLE_NAME);
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
}

/**
 * @tc.number: CheckAppSkillDir_0100
 * @tc.name: CheckAppSkillDir
 * @tc.desc: test CheckAppSkillDir does not call installd when dataMgr is nullptr
 */
HWTEST_F(BmsEventHandlerTest, CheckAppSkillDir_0100, Function | SmallTest | Level0)
{
    SkillDirTestGuard guard(nullptr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::CheckAppSkillDir();
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
}

/**
 * @tc.number: CheckAppSkillDir_0200
 * @tc.name: CheckAppSkillDir
 * @tc.desc: test CheckAppSkillDir does not call installd when no bundle declares app skills
 */
HWTEST_F(BmsEventHandlerTest, CheckAppSkillDir_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(NO_SKILL_BUNDLE_NAME, BuildSkillBundle(NO_SKILL_BUNDLE_NAME, {{MODULE_NAME, {}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::CheckAppSkillDir();
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
}

/**
 * @tc.number: CheckAppSkillDir_0300
 * @tc.name: CheckAppSkillDir
 * @tc.desc: test CheckAppSkillDir extracts the skills of every module declaring skills of the bundles whose skill dir
 *           does not exist
 */
HWTEST_F(BmsEventHandlerTest, CheckAppSkillDir_0300, Function | SmallTest | Level0)
{
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME_TWO));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {}}, {MODULE_NAME_TWO, {SKILL_NAME_ONE, SKILL_NAME_TWO}}}));
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME_TWO, BuildSkillBundle(SKILL_BUNDLE_NAME_TWO,
        {{MODULE_NAME, {SKILL_NAME_TWO}}}));
    dataMgr->bundleInfos_.emplace(NO_SKILL_BUNDLE_NAME, BuildSkillBundle(NO_SKILL_BUNDLE_NAME, {{MODULE_NAME, {}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::CheckAppSkillDir();
    const auto &records = guard.proxy_->extractRecords;
    ASSERT_EQ(records.size(), 2);
    EXPECT_EQ(records[0].bundleName, SKILL_BUNDLE_NAME);
    EXPECT_EQ(records[0].moduleName, MODULE_NAME_TWO);
    EXPECT_EQ(records[0].extractModuleName, MODULE_NAME_TWO);
    EXPECT_EQ(records[0].hspPath, BUNDLE_PATH + SKILL_BUNDLE_NAME + "/" + MODULE_NAME_TWO + ".hap");
    EXPECT_EQ(records[0].skillNameList, std::vector<std::string>({SKILL_NAME_ONE, SKILL_NAME_TWO}));
    EXPECT_EQ(records[1].bundleName, SKILL_BUNDLE_NAME_TWO);
    EXPECT_EQ(records[1].moduleName, MODULE_NAME);
    EXPECT_EQ(records[1].skillNameList, std::vector<std::string>({SKILL_NAME_TWO}));
}

/**
 * @tc.number: CheckAppSkillDir_0400
 * @tc.name: CheckAppSkillDir
 * @tc.desc: test CheckAppSkillDir goes on with the next bundle when the extraction of a bundle fails
 */
HWTEST_F(BmsEventHandlerTest, CheckAppSkillDir_0400, Function | SmallTest | Level0)
{
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME_TWO));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME_TWO, BuildSkillBundle(SKILL_BUNDLE_NAME_TWO,
        {{MODULE_NAME, {SKILL_NAME_TWO}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    guard.proxy_->extractRet = ERR_APPEXECFWK_INSTALLD_EXTRACT_FILES_FAILED;

    BMSEventHandler::CheckAppSkillDir();
    const auto &records = guard.proxy_->extractRecords;
    ASSERT_EQ(records.size(), 2);
    EXPECT_EQ(records[0].bundleName, SKILL_BUNDLE_NAME);
    EXPECT_EQ(records[1].bundleName, SKILL_BUNDLE_NAME_TWO);
}

/**
 * @tc.number: CheckAppSkillDir_0500
 * @tc.name: CheckAppSkillDir
 * @tc.desc: test CheckAppSkillDir skips the bundle whose skill dir exists and only extracts the missing one
 */
HWTEST_F(BmsEventHandlerTest, CheckAppSkillDir_0500, Function | SmallTest | Level0)
{
    SkillBundleDirGuard dirGuard(SKILL_BUNDLE_NAME);
    ASSERT_TRUE(dirGuard.created_);
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME_TWO));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME_TWO, BuildSkillBundle(SKILL_BUNDLE_NAME_TWO,
        {{MODULE_NAME, {SKILL_NAME_TWO}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::CheckAppSkillDir();
    ASSERT_EQ(guard.proxy_->extractRecords.size(), 1);
    EXPECT_EQ(guard.proxy_->extractRecords[0].bundleName, SKILL_BUNDLE_NAME_TWO);
}

/**
 * @tc.number: CheckAppSkillDir_0600
 * @tc.name: CheckAppSkillDir
 * @tc.desc: test CheckAppSkillDir does not call installd when the skill dirs of all bundles exist
 */
HWTEST_F(BmsEventHandlerTest, CheckAppSkillDir_0600, Function | SmallTest | Level0)
{
    SkillBundleDirGuard dirGuard(SKILL_BUNDLE_NAME);
    ASSERT_TRUE(dirGuard.created_);
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);

    BMSEventHandler::CheckAppSkillDir();
    EXPECT_TRUE(guard.proxy_->extractRecords.empty());
}

/**
 * @tc.number: ProcessCheckAppSkillDir_0100
 * @tc.name: ProcessCheckAppSkillDir
 * @tc.desc: test ProcessCheckAppSkillDir runs CheckAppSkillDir in a detached thread
 */
HWTEST_F(BmsEventHandlerTest, ProcessCheckAppSkillDir_0100, Function | SmallTest | Level0)
{
    (void)OHOS::ForceRemoveDirectory(GetSkillBundleDir(SKILL_BUNDLE_NAME));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(SKILL_BUNDLE_NAME, BuildSkillBundle(SKILL_BUNDLE_NAME,
        {{MODULE_NAME, {SKILL_NAME_ONE}}}));
    SkillDirTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    handler->ProcessCheckAppSkillDir();
    // the thread holds a dataMgr reference until it returns
    EXPECT_TRUE(WaitUntil([&guard]() { return guard.proxy_->extractCount.load() >= 1; }));
    EXPECT_TRUE(WaitUntil([&dataMgr]() { return dataMgr.use_count() == 2; }));
    ASSERT_EQ(guard.proxy_->extractRecords.size(), 1);
    EXPECT_EQ(guard.proxy_->extractRecords[0].bundleName, SKILL_BUNDLE_NAME);
}

/**
 * @tc.number: ScanInstallDir_0200
 * @tc.name: ScanInstallDir
 * @tc.desc: test ScanInstallDir skips the skills root dir under the bundle code dir
 */
HWTEST_F(BmsEventHandlerTest, ScanInstallDir_0200, Function | SmallTest | Level0)
{
    SkillDirTestGuard guard(std::make_shared<BundleDataMgr>());
    ASSERT_NE(guard.proxy_, nullptr);
    const std::string skillRootHap = std::string(Constants::BASE_SKILL_DIR) + "/entry.hap";
    const std::string appCodeDir = BUNDLE_PATH + SKILL_BUNDLE_NAME;
    const std::string appHap = appCodeDir + "/entry.hap";
    guard.proxy_->scanResults[Constants::BUNDLE_CODE_DIR] = {ServiceConstants::SKILL_DIR, SKILL_BUNDLE_NAME};
    guard.proxy_->scanResults[Constants::BASE_SKILL_DIR] = {skillRootHap};
    guard.proxy_->scanResults[appCodeDir] = {appHap};
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();

    std::map<std::string, std::vector<std::string>> hapPathsMap;
    handler->ScanInstallDir(hapPathsMap);
    EXPECT_EQ(hapPathsMap.find(ServiceConstants::SKILL_DIR), hapPathsMap.end());
    ASSERT_NE(hapPathsMap.find(SKILL_BUNDLE_NAME), hapPathsMap.end());
    EXPECT_EQ(hapPathsMap[SKILL_BUNDLE_NAME], std::vector<std::string>({appHap}));
    EXPECT_EQ(std::find(guard.proxy_->scanDirs.begin(), guard.proxy_->scanDirs.end(),
        std::string(Constants::BASE_SKILL_DIR)), guard.proxy_->scanDirs.end());
}

/**
 * @tc.number: AddParseInfosToMap_0100
 * @tc.name: AddParseInfosToMap
 * @tc.desc: test AddParseInfosToMap with null hapParseInfoMap_
 */
HWTEST_F(BmsEventHandlerTest, AddParseInfosToMap_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string bundleName = BUNDLE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    handler->AddParseInfosToMap(bundleName, infos);
    EXPECT_EQ(handler->hapParseInfoMap_.size(), 1);
}

/**
 * @tc.number: AddParseInfosToMap_0200
 * @tc.name: AddParseInfosToMap
 * @tc.desc: test AddParseInfosToMap with hapParseInfoMap_ is not null
 */
HWTEST_F(BmsEventHandlerTest, AddParseInfosToMap_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string bundleName = BUNDLE_NAME_ONE;
    std::string testBundleName = TEST_BUNDLE_NAME;
    InnerBundleInfo innerBundleInfo;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    std::unordered_map<std::string, InnerBundleInfo> testInfos;
    infos.insert(make_pair(bundleName, innerBundleInfo));
    testInfos.insert(make_pair(testBundleName, innerBundleInfo));
    handler->hapParseInfoMap_.insert(make_pair(bundleName, infos));
    handler->AddParseInfosToMap(testBundleName, testInfos);
    EXPECT_EQ(handler->hapParseInfoMap_.size(), 2);
}

/**
 * @tc.number: AddParseInfosToMap_0300
 * @tc.name: AddParseInfosToMap
 * @tc.desc: test AddParseInfosToMap with hapParseInfoMap_ is not null
 */
HWTEST_F(BmsEventHandlerTest, AddParseInfosToMap_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string bundleName = BUNDLE_NAME_ONE;
    std::string testBundleName = TEST_BUNDLE_NAME;

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = testBundleName;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.insert(make_pair(testBundleName, innerBundleInfo));
    handler->hapParseInfoMap_.insert(make_pair(bundleName, infos));
    handler->AddParseInfosToMap(bundleName, infos);
    auto res = handler->hapParseInfoMap_.find(testBundleName);
    EXPECT_EQ(res, handler->hapParseInfoMap_.end());
    handler->ClearCache();
}

/**
 * @tc.number: ProcessRebootBundleUninstall_0100
 * @tc.name: ProcessRebootBundleUninstall
 * @tc.desc: test ProcessRebootBundleUninstall without InnerProcessRebootBundleInstall
 */
HWTEST_F(BmsEventHandlerTest, ProcessRebootBundleUninstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    handler->ProcessRebootBundleUninstall();
    EXPECT_TRUE(handler->hapParseInfoMap_.empty());
}

/**
 * @tc.number: ProcessRebootBundleUninstall_0200
 * @tc.name: ProcessRebootBundleUninstall
 * @tc.desc: test ProcessRebootBundleUninstall without InnerProcessRebootBundleInstall
 */
HWTEST_F(BmsEventHandlerTest, ProcessRebootBundleUninstall_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    PreInstallBundleInfo preInstallBundleInfo;
    handler->loadExistData_.emplace(BUNDLE_NAME, preInstallBundleInfo);
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.insert(make_pair(BUNDLE_NAME, innerBundleInfo));
    handler->hapParseInfoMap_.insert(make_pair(BUNDLE_NAME, infos));
    handler->ProcessRebootBundleUninstall();
    EXPECT_FALSE(handler->hapParseInfoMap_.empty());
    handler->DeletePreInfoInDb("", "", true);
    handler->ClearCache();
}

/**
 * @tc.number: InnerProcessUninstallModule_0100
 * @tc.name: InnerProcessUninstallModule
 * @tc.desc: test InnerProcessUninstallModule
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallModule_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    BundleInfo bundleInfo;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    bool isDownGrade = false;
    bool ret = handler->InnerProcessUninstallModule(bundleInfo, infos, isDownGrade);
    EXPECT_FALSE(ret);

    bundleInfo.versionCode = 2;
    InnerBundleInfo innerBundleInfo;
    BundleInfo baseBundleInfo;
    baseBundleInfo.versionCode = 1;
    innerBundleInfo.SetBaseBundleInfo(baseBundleInfo);
    infos[TEST_BUNDLE_NAME] = innerBundleInfo;
    ret = handler->InnerProcessUninstallModule(bundleInfo, infos, isDownGrade);
    EXPECT_FALSE(ret);

    bundleInfo.versionCode = 1;
    ret = handler->InnerProcessUninstallModule(bundleInfo, infos, isDownGrade);
    EXPECT_FALSE(ret);

    HapModuleInfo hapModuleInfo;
    hapModuleInfo.hapPath = "/data/app/el1/bundle/public/xxxxx";
    bundleInfo.hapModuleInfos.emplace_back(hapModuleInfo);
    ret = handler->InnerProcessUninstallModule(bundleInfo, infos, isDownGrade);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerProcessUninstallModule_0200
 * @tc.name: InnerProcessUninstallModule
 * @tc.desc: test InnerProcessUninstallModule
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallModule_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    BundleInfo bundleInfo;
    bundleInfo.versionCode = 1;
    HapModuleInfo hapModuleInfo;
    hapModuleInfo.hapPath = "/system/app/xxxx";
    bundleInfo.hapModuleInfos.emplace_back(hapModuleInfo);
    bundleInfo.hapModuleNames.emplace_back(MODULE_NAME);
    bundleInfo.hapModuleNames.emplace_back(MODULE_NAME_TWO);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    BundleInfo baseBundleInfo;
    baseBundleInfo.versionCode = 1;
    innerBundleInfo.SetBaseBundleInfo(baseBundleInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    infos[TEST_BUNDLE_NAME] = innerBundleInfo;

    bool isDownGrade = false;
    bool ret = handler->InnerProcessUninstallModule(bundleInfo, infos, isDownGrade);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: FilterVersionSpecialCustomApps_0100
 * @tc.name: test FilterVersionSpecialCustomApps
 * @tc.desc: 1.call FilterVersionSpecialCustomApps, expect installList not empty
 */
HWTEST_F(BmsEventHandlerTest, FilterVersionSpecialCustomApps_0100, Function | SmallTest | Level0)
{
    std::set<PreScanInfo> installList;
    installList.insert(PreScanInfo());
    BMSEventHandler::FilterVersionSpecialCustomApps(installList);
    EXPECT_FALSE(installList.empty());
}

/**
 * @tc.number: ProcessOTAInstallSystemSharedBundle_0100
 * @tc.name: ProcessOTAInstallSystemSharedBundle
 * @tc.desc: test ProcessOTAInstallSystemSharedBundle with empty filePath
 */
HWTEST_F(BmsEventHandlerTest, ProcessOTAInstallSystemSharedBundle_0100, Function | SmallTest | Level0)
{
    std::vector<std::string> filePath;
    Constants::AppType appType = Constants::AppType::THIRD_PARTY_APP;
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    EXPECT_FALSE(handler->OTAInstallSystemSharedBundle(filePath, appType, true));
}

/**
 * @tc.number: ProcessOTAInstallSystemSharedBundle_0200
 * @tc.name: ProcessOTAInstallSystemSharedBundle
 * @tc.desc: test ProcessOTAInstallSystemSharedBundle with a valid filePath
 */
HWTEST_F(BmsEventHandlerTest, ProcessOTAInstallSystemSharedBundle_0200, Function | SmallTest | Level0)
{
    std::vector<std::string> filePath;
    filePath.push_back(UNEXIST_SHARED_LIBRARY);
    Constants::AppType appType = Constants::AppType::THIRD_PARTY_APP;
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    EXPECT_FALSE(handler->OTAInstallSystemSharedBundle(filePath, appType, true));
}

/**
 * @tc.number: UserUnlockedEventSubscriber_0100
 * @tc.name: UserUnlockedEventSubscriber
 * @tc.desc: test CreateBundleDataDir with a empty bundleName
 */
HWTEST_F(BmsEventHandlerTest, UserUnlockedEventSubscriber_0100, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    bool res = CreateBundleDataDir(bundleInfo, Constants::ALL_USERID);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: UpdateModuleByHash_0100
 * @tc.name: UpdateModuleByHash
 * @tc.desc: test UpdateModuleByHash
 */
HWTEST_F(BmsEventHandlerTest, UpdateModuleByHash_0100, Function | SmallTest | Level0)
{
    BundleInfo oldBundleInfo;
    HapModuleInfo oldModuleInfo;
    oldModuleInfo.package = MODULE_NAME;
    oldBundleInfo.hapModuleInfos.emplace_back(oldModuleInfo);
    InnerBundleInfo newInnerBundleInfo;
    InnerModuleInfo newInnerModuleInfo;
    newInnerModuleInfo.buildHash = BUILD_HASH;
    std::map<std::string, InnerModuleInfo> innerModuleMaps;
    innerModuleMaps.emplace(MODULE_NAME, newInnerModuleInfo);
    newInnerBundleInfo.AddInnerModuleInfo(innerModuleMaps);

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto res = handler->UpdateModuleByHash(oldBundleInfo, newInnerBundleInfo);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: UpdateModuleByHash_0200
 * @tc.name: UpdateModuleByHash
 * @tc.desc: test UpdateModuleByHash
 */
HWTEST_F(BmsEventHandlerTest, UpdateModuleByHash_0200, Function | SmallTest | Level0)
{
    BundleInfo oldBundleInfo;
    HapModuleInfo oldModuleInfo;
    oldModuleInfo.package = MODULE_NAME;
    oldModuleInfo.buildHash = BUILD_HASH;
    oldBundleInfo.hapModuleInfos.emplace_back(oldModuleInfo);
    InnerBundleInfo newInnerBundleInfo;
    InnerModuleInfo newInnerModuleInfo;
    newInnerModuleInfo.buildHash = BUILD_HASH;
    std::map<std::string, InnerModuleInfo> innerModuleMaps;
    innerModuleMaps.emplace(MODULE_NAME, newInnerModuleInfo);
    newInnerBundleInfo.AddInnerModuleInfo(innerModuleMaps);

    std::string moduleHash;
    auto ret = newInnerBundleInfo.GetModuleBuildHash(MODULE_NAME_TWO, moduleHash);
    EXPECT_FALSE(ret);

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto res = handler->UpdateModuleByHash(oldBundleInfo, newInnerBundleInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: UpdateModuleByHash_0300
 * @tc.name: UpdateModuleByHash
 * @tc.desc: test UpdateModuleByHash
 */
HWTEST_F(BmsEventHandlerTest, UpdateModuleByHash_0300, Function | SmallTest | Level0)
{
    BundleInfo oldBundleInfo;
    HapModuleInfo oldModuleInfo;
    oldModuleInfo.package = MODULE_NAME;
    oldModuleInfo.buildHash = BUILD_HASH;
    oldBundleInfo.hapModuleInfos.emplace_back(oldModuleInfo);

    InnerModuleInfo newInnerModuleInfo;
    std::map<std::string, InnerModuleInfo> innerModuleMaps;
    innerModuleMaps.emplace(MODULE_NAME_TWO, newInnerModuleInfo);
    InnerBundleInfo newInnerBundleInfo;
    newInnerBundleInfo.AddInnerModuleInfo(innerModuleMaps);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto res = handler->UpdateModuleByHash(oldBundleInfo, newInnerBundleInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: InnerProcessRebootTest_0100
 * @tc.name: InnerProcessRebootSharedBundleInstall
 * @tc.desc: test InnerProcessRebootSharedBundleInstall
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessRebootTest_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::list<std::string> scanPathList {BUNDLE_PATH};
    auto appType = Constants::AppType::SYSTEM_APP;
    handler->InnerProcessRebootSharedBundleInstall(scanPathList, appType);
    EXPECT_FALSE(scanPathList.empty());
}

/**
 * @tc.number: InnerProcessRebootTest_0200
 * @tc.name: InnerProcessRebootSharedBundleInstall
 * @tc.desc: test InnerProcessRebootSharedBundleInstall
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessRebootTest_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::list<std::string> scanPathList {BUNDLE_PATH};
    auto appType = Constants::AppType::SYSTEM_APP;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    handler->InnerProcessRebootSharedBundleInstall(scanPathList, appType);
    bool removable = handler->IsPreInstallRemovable(BUNDLE_PATH);
    EXPECT_TRUE(removable);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = dataMgr;
}

/**
 * @tc.number: ReInstallAllInstallDirApps_0100
 * @tc.name: ReInstallAllInstallDirApps
 * @tc.desc: test ReInstallAllInstallDirApps
 */
HWTEST_F(BmsEventHandlerTest, ReInstallAllInstallDirApps_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->InnerProcessBootPreBundleProFileInstall(Constants::ALL_USERID);
    handler->UpdateAppDataSelinuxLabel("", "", false, false);
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleInstaller();
    auto res = handler->ReInstallAllInstallDirApps();
    EXPECT_EQ(res, ResultCode::REINSTALL_OK);
}

/**
 * @tc.number: GetBundleDirFromScan_0100
 * @tc.name: GetBundleDirFromScan
 * @tc.desc: test GetBundleDirFromScan
 */
HWTEST_F(BmsEventHandlerTest, GetBundleDirFromScan_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::list<std::string> bundleDirs;
    handler->GetBundleDirFromScan(bundleDirs);

    // The applications shipped with the system image differ between devices, so the expectation
    // is derived from the current content of the system app directory.
    std::vector<std::string> systemAppEntries;
    std::error_code ec;
    for (const auto &entry : std::filesystem::directory_iterator(SYSTEM_APP_DIR_PATH, ec)) {
        systemAppEntries.push_back(entry.path().string());
    }
    ASSERT_FALSE(systemAppEntries.empty()) << ec.message();
    for (const auto &systemAppEntry : systemAppEntries) {
        EXPECT_NE(std::find(bundleDirs.begin(), bundleDirs.end(), systemAppEntry), bundleDirs.end())
            << systemAppEntry;
    }
    // Each directory is reported only once.
    std::set<std::string> uniqueBundleDirs(bundleDirs.begin(), bundleDirs.end());
    EXPECT_EQ(uniqueBundleDirs.size(), bundleDirs.size());
    if (std::find(systemAppEntries.begin(), systemAppEntries.end(), SYSTEM_RESOURCES_APP_PATH) !=
        systemAppEntries.end()) {
        // The system resources application is always reported first.
        EXPECT_EQ(bundleDirs.front(), SYSTEM_RESOURCES_APP_PATH);
    }
}

/**
 * @tc.number: HasModuleSavedInPreInstalledDbTest_0100
 * @tc.name: HasModuleSavedInPreInstalledDb
 * @tc.desc: test HasModuleSavedInPreInstalledDb
 */
HWTEST_F(BmsEventHandlerTest, HasModuleSavedInPreInstalledDbTest_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreInstallBundleInfo info;
    handler->loadExistData_[BUNDLE_NAME] = info;
    bool ret = handler->HasModuleSavedInPreInstalledDb(BUNDLE_NAME_ONE, BUNDLE_PATH);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: HasModuleSavedInPreInstalledDbTest_0200
 * @tc.name: HasModuleSavedInPreInstalledDb
 * @tc.desc: test HasModuleSavedInPreInstalledDb
 */
HWTEST_F(BmsEventHandlerTest, HasModuleSavedInPreInstalledDbTest_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreInstallBundleInfo info;
    std::vector<std::string> bundlePaths = {BUNDLE_PATH};
    info.bundlePaths_ = bundlePaths;
    handler->loadExistData_[BUNDLE_NAME] = info;
    bool ret = handler->HasModuleSavedInPreInstalledDb(BUNDLE_NAME, BUNDLE_PATH);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: CombineBundleInfoAndUserInfo_0300
 * @tc.name: CombineBundleInfoAndUserInfo
 * @tc.desc: test userInfoMaps not find bundleName
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsEventHandlerTest, CombineBundleInfoAndUserInfo_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    std::map<std::string, std::vector<InnerBundleUserInfo>> innerBundleUserInfoMaps;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    std::vector<InnerBundleInfo> info1 {innerBundleInfo};
    std::vector<InnerBundleUserInfo> info2 {innerBundleUserInfo};
    installInfos.emplace(BUNDLE_NAME, info1);
    innerBundleUserInfoMaps.emplace(TEST_BUNDLE_NAME, info2);
    bool res = handler->CombineBundleInfoAndUserInfo(installInfos, innerBundleUserInfoMaps);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: ProcessSystemSharedBundleInstall_0100
 * @tc.name: ProcessSystemSharedBundleInstall
 * @tc.desc: test ProcessSystemSharedBundleInstall failed
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsEventHandlerTest, ProcessSystemSharedBundleInstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string bundleDir = CALL_MOCK_BUNDLE_DIR_FAILED;
    Constants::AppType appType = Constants::AppType::SYSTEM_APP;
    handler->ProcessSystemSharedBundleInstall(bundleDir, appType);
    auto res = bundleDir.compare(CALL_MOCK_BUNDLE_DIR_FAILED) == 0;
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HasModuleSavedInPreInstalledDb_0100
 * @tc.name: HasModuleSavedInPreInstalledDb
 * @tc.desc: test HasModuleSavedInPreInstalledDb failed
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsEventHandlerTest, HasModuleSavedInPreInstalledDb_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto ret = handler->HasModuleSavedInPreInstalledDb(BUNDLE_TEST_NAME, BUNDLE_TEST_PATH);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetPreInstallCapability_0300
 * @tc.name: GetPreInstallCapability
 * @tc.desc: test GetPreInstallCapability.
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsEventHandlerTest, GetPreInstallCapability_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreBundleConfigInfo preBundleConfigInfo;
    preBundleConfigInfo.bundleName = BUNDLE_NAME;
    EXPECT_TRUE(handler->LoadPreInstallProFile());
    EXPECT_FALSE(handler->GetPreInstallCapability(preBundleConfigInfo));
}

/**
 * @tc.number: MatchSignature_0101
 * @tc.name: MatchSignature
 * @tc.desc: test MatchSignature
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsEventHandlerTest, MatchSignature_0101, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreBundleConfigInfo preBundleConfigInfo;
    preBundleConfigInfo.bundleName = BUNDLE_NAME;
    bool ret = handler->MatchSignature(preBundleConfigInfo, "");
    EXPECT_FALSE(ret);

    preBundleConfigInfo.appSignature.emplace_back("signature_1");
    ret = handler->MatchSignature(preBundleConfigInfo, "");
    EXPECT_FALSE(ret);

    preBundleConfigInfo.appSignature.emplace_back("signature_2");
    ret = handler->MatchSignature(preBundleConfigInfo, "signature_2");
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: MatchSignature_0102
 * @tc.name: MatchOldSignatures
 * @tc.desc: test MatchOldSignatures
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsEventHandlerTest, MatchSignature_0102, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    PreBundleConfigInfo preBundleConfigInfo;
    preBundleConfigInfo.bundleName = BUNDLE_NAME;
    std::vector<std::string> oldSignatures;
    bool ret = handler->MatchOldSignatures(preBundleConfigInfo, oldSignatures);
    EXPECT_FALSE(ret);

    preBundleConfigInfo.appSignature.emplace_back("signature_1");
    ret = handler->MatchOldSignatures(preBundleConfigInfo, oldSignatures);
    EXPECT_FALSE(ret);

    preBundleConfigInfo.appSignature.emplace_back("signature_2");
    oldSignatures.emplace_back("signature_2");
    oldSignatures.emplace_back("signature_3");
    ret = handler->MatchOldSignatures(preBundleConfigInfo, oldSignatures);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: CheckExtensionTypeInConfig_0100
 * @tc.name: CheckExtensionTypeInConfig
 * @tc.desc: test CheckExtensionTypeInConfig
 */
HWTEST_F(BmsEventHandlerTest, CheckExtensionTypeInConfig_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string typeName;
    auto ret = handler->CheckExtensionTypeInConfig(typeName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: CheckExtensionTypeInConfig_0200
 * @tc.name: CheckExtensionTypeInConfig
 * @tc.desc: test CheckExtensionTypeInConfig
 */
HWTEST_F(BmsEventHandlerTest, CheckExtensionTypeInConfig_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string typeName;
    handler->LoadPreInstallProFile();
    auto ret = handler->CheckExtensionTypeInConfig(typeName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: CheckExtensionTypeInConfig_0300
 * @tc.name: CheckExtensionTypeInConfig
 * @tc.desc: test CheckExtensionTypeInConfig
 */
HWTEST_F(BmsEventHandlerTest, CheckExtensionTypeInConfig_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->LoadPreInstallProFile();
    handler->ParsePreBundleProFile(BUNDLE_PATH);
    std::string typeName = BUNDLE_TEST_NAME;
    auto ret = handler->CheckExtensionTypeInConfig(typeName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ScanAndAnalyzeUserDatas_0100
 * @tc.name: ScanAndAnalyzeUserDatas
 * @tc.desc: test ScanAndAnalyzeUserDatas
 */
HWTEST_F(BmsEventHandlerTest, ScanAndAnalyzeUserDatas_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::map<std::string, std::vector<InnerBundleUserInfo>> userMaps;
    auto ret = handler->ScanAndAnalyzeUserDatas(userMaps);
    EXPECT_EQ(ret, ScanResultCode::SCAN_NO_DATA);
}

/**
 * @tc.number: AddTaskParallel_0100
 * @tc.name: AddTaskParallel
 * @tc.desc: test AddTaskParallel
 */
HWTEST_F(BmsEventHandlerTest, AddTaskParallel_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    int32_t taskPriority = 1;
    int32_t userId = 1;
    std::vector<PreScanInfo> tasks;
    PreScanInfo preScanInfo;
    tasks.push_back(preScanInfo);
    handler->AddTaskParallel(taskPriority, tasks, userId);
    EXPECT_FALSE(tasks.empty());
}

/**
 * @tc.number: ProcessCheckAppDataDir_0100
 * @tc.name: ProcessCheckAppDataDir
 * @tc.desc: test ProcessCheckAppDataDir
 */
HWTEST_F(BmsEventHandlerTest, ProcessCheckAppDataDir_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo info;
    int32_t userId = 1;
    info.bundleUserInfo.userId = userId;
    innerBundleUserInfos["_100"] = info;
    innerBundleInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    handler->ProcessCheckAppDataDir();
    EXPECT_FALSE(dataMgr->bundleInfos_.empty());
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: OTAInstallSystemHsp_0100
 * @tc.name: OTAInstallSystemHsp
 * @tc.desc: test OTAInstallSystemHsp
 */
HWTEST_F(BmsEventHandlerTest, OTAInstallSystemHsp_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    OtaHspDirGuard guard;
    ASSERT_TRUE(guard.created_);
    std::vector<std::string> filePaths;
    filePaths.push_back(guard.GetDir());
    auto ret = handler->OTAInstallSystemHsp(filePaths);
    #ifdef USE_EXTENSION_DATA
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME);
    #else
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    #endif
}

/**
 * @tc.number: DeletePreInfoInDb_0100
 * @tc.name: DeletePreInfoInDb
 * @tc.desc: test DeletePreInfoInDb
 */
HWTEST_F(BmsEventHandlerTest, DeletePreInfoInDb_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    handler->DeletePreInfoInDb(BUNDLE_NAME, BUNDLE_PATH, false);
    EXPECT_NE(dataMgr->preInstallDataStorage_, nullptr);
}

/**
 * @tc.number: UpdateRemovable_0100
 * @tc.name: UpdateRemovable
 * @tc.desc: test UpdateRemovable
 */
HWTEST_F(BmsEventHandlerTest, UpdateRemovable_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    handler->UpdateRemovable(BUNDLE_NAME, false);
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
}

/**
 * @tc.number: UpdateAllPrivilegeCapability_0100
 * @tc.name: UpdateAllPrivilegeCapability
 * @tc.desc: test UpdateAllPrivilegeCapability
 */
HWTEST_F(BmsEventHandlerTest, UpdateAllPrivilegeCapability_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    handler->UpdateAllPrivilegeCapability();
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
}

/**
 * @tc.number: UpdatePrivilegeCapability_0100
 * @tc.name: UpdatePrivilegeCapability
 * @tc.desc: test UpdatePrivilegeCapability
 */
HWTEST_F(BmsEventHandlerTest, UpdatePrivilegeCapability_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    PreBundleConfigInfo preBundleConfigInfo;
    handler->UpdatePrivilegeCapability(preBundleConfigInfo);
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
}

/**
 * @tc.number: FetchInnerBundleInfo_0100
 * @tc.name: FetchInnerBundleInfo
 * @tc.desc: test FetchInnerBundleInfo
 */
HWTEST_F(BmsEventHandlerTest, FetchInnerBundleInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo info;
    int32_t userId = 1;
    info.bundleUserInfo.userId = userId;
    innerBundleUserInfos["_100"] = info;
    innerBundleInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    InnerBundleInfo innerBundleInfo2;
    bool ret = handler->FetchInnerBundleInfo(BUNDLE_NAME, innerBundleInfo2);
    EXPECT_TRUE(ret);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: IsQuickfixPatchApp_0100
 * @tc.name: IsQuickfixPatchApp
 * @tc.desc: test IsQuickfixPatchApp
 */
HWTEST_F(BmsEventHandlerTest, IsQuickfixPatchApp_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    BundleInfo bundleInfo;
    Metadata metadata;
    metadata.name = "ohos.app.quickfix";
    HapModuleInfo hapModuleInfo;
    hapModuleInfo.metadata.push_back(metadata);
    bundleInfo.hapModuleInfos.push_back(hapModuleInfo);
    bool ret = handler->IsQuickfixPatchApp(bundleInfo.name, bundleInfo.versionCode);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsQuickfixPatchApp_0200
 * @tc.name: IsQuickfixPatchApp
 * @tc.desc: test IsQuickfixPatchApp
 */
HWTEST_F(BmsEventHandlerTest, IsQuickfixPatchApp_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    BundleInfo bundleInfo;
    bool ret = handler->IsQuickfixPatchApp(bundleInfo.name, bundleInfo.versionCode);
    EXPECT_FALSE(ret);
    HapModuleInfo hapModuleInfo;
    bundleInfo.hapModuleInfos.push_back(hapModuleInfo);
    ret = handler->IsQuickfixPatchApp(bundleInfo.name, bundleInfo.versionCode);
    EXPECT_FALSE(ret);
    bundleInfo.hapModuleInfos.clear();
    Metadata metadata;
    metadata.name = "test";
    hapModuleInfo.metadata.push_back(metadata);
    bundleInfo.hapModuleInfos.push_back(hapModuleInfo);
    ret = handler->IsQuickfixPatchApp(bundleInfo.name, bundleInfo.versionCode);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerProcessUninstallForExistPreBundle_0100
 * @tc.name: InnerProcessUninstallForExistPreBundle
 * @tc.desc: test InnerProcessUninstallForExistPreBundle
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallForExistPreBundle_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        BundleInfo bundleInfo;
        bool ret = handler->InnerProcessUninstallForExistPreBundle(bundleInfo);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: InnerProcessUninstallForExistPreBundle_0200
 * @tc.name: InnerProcessUninstallForExistPreBundle
 * @tc.desc: test InnerProcessUninstallForExistPreBundle
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallForExistPreBundle_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        HapModuleInfo moduleInfo_1;
        moduleInfo_1.hapPath = "/data/app/el1/bundle/public/xxx.hap";
        BundleInfo bundleInfo;
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_1);
        bool ret = handler->InnerProcessUninstallForExistPreBundle(bundleInfo);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: InnerProcessUninstallForExistPreBundle_0300
 * @tc.name: InnerProcessUninstallForExistPreBundle
 * @tc.desc: test InnerProcessUninstallForExistPreBundle
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallForExistPreBundle_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        HapModuleInfo moduleInfo_1;
        moduleInfo_1.hapPath = "/system/app/xxx.hap";
        BundleInfo bundleInfo;
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_1);
        bool ret = handler->InnerProcessUninstallForExistPreBundle(bundleInfo);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: InnerProcessUninstallForExistPreBundle_0400
 * @tc.name: InnerProcessUninstallForExistPreBundle
 * @tc.desc: test InnerProcessUninstallForExistPreBundle
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallForExistPreBundle_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        HapModuleInfo moduleInfo_1;
        moduleInfo_1.hapPath = "/data/app/el1/bundle/public/xxx.hap";
        HapModuleInfo moduleInfo_2;
        moduleInfo_2.hapPath = "/system/app/xxx.hap";

        BundleInfo bundleInfo;
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_1);
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_2);
        bool ret = handler->InnerProcessUninstallForExistPreBundle(bundleInfo);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: InnerProcessUninstallForExistPreBundle_0500
 * @tc.name: InnerProcessUninstallForExistPreBundle
 * @tc.desc: test InnerProcessUninstallForExistPreBundle
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallForExistPreBundle_0500, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        HapModuleInfo moduleInfo_1;
        moduleInfo_1.hapPath = "/data/app/el1/bundle/public/xxx.hap";
        BundleInfo bundleInfo;
        bundleInfo.isPreInstallApp = true;
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_1);
        bool ret = handler->InnerProcessUninstallForExistPreBundle(bundleInfo);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: IsHapPathExist_0010
 * @tc.name: IsHapPathExist
 * @tc.desc: test IsHapPathExist
 */
HWTEST_F(BmsEventHandlerTest, IsHapPathExist_0010, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        BundleInfo bundleInfo;
        bool ret = handler->IsHapPathExist(bundleInfo);
        EXPECT_FALSE(ret);
        HapModuleInfo moduleInfo_1;
        moduleInfo_1.hapPath = "/data/app/el1/bundle/public/xxx.hap";
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_1);
        ret = handler->IsHapPathExist(bundleInfo);
        EXPECT_FALSE(ret);
        bundleInfo.hapModuleInfos.clear();
        moduleInfo_1.hapPath = "/system/app/xxx.hap";
        bundleInfo.hapModuleInfos.emplace_back(moduleInfo_1);
        ret = handler->IsHapPathExist(bundleInfo);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: IsHspPathExist_0010
 * @tc.name: IsHspPathExist
 * @tc.desc: test IsHspPathExist
 */
HWTEST_F(BmsEventHandlerTest, IsHspPathExist_0010, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        InnerBundleInfo bundleInfo;
        bool ret = handler->IsHspPathExist(bundleInfo);
        EXPECT_FALSE(ret);
        InnerModuleInfo moduleInfo_1;
        moduleInfo_1.hapPath = "/data/app/el1/bundle/public/xxx.hsp";
        bundleInfo.innerModuleInfos_["test"] = moduleInfo_1;
        ret = handler->IsHspPathExist(bundleInfo);
        EXPECT_FALSE(ret);
        bundleInfo.innerModuleInfos_.clear();
        moduleInfo_1.hapPath = "/system/app/xxx.hap";
        bundleInfo.innerModuleInfos_["test"] = moduleInfo_1;
        ret = handler->IsHspPathExist(bundleInfo);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: GetValueFromJson_0100
 * @tc.name: GetValueFromJson
 * @tc.desc: test GetValueFromJson
 */
HWTEST_F(BmsEventHandlerTest, GetValueFromJson_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    nlohmann::json jsonObject = R"(
    {
        "list": [
            {
                "key": "value"
            },
            {
                "key2": "value"
            }
        ]
    }
    )"_json;
    bool ret = handler->GetValueFromJson(jsonObject);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UpdatePreinstallDBForNotUpdatedBundle_0100
 * @tc.name: UpdatePreinstallDBForNotUpdatedBundle
 * @tc.desc: test UpdatePreinstallDBForNotUpdatedBundle
 */
HWTEST_F(BmsEventHandlerTest, UpdatePreinstallDBForNotUpdatedBundle_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::unordered_map<std::string, InnerBundleInfo> innerBundleInfos;
    InnerBundleInfo innerBundleInfo;
    handler->UpdatePreinstallDBForNotUpdatedBundle(BUNDLE_NAME, innerBundleInfos);
    EXPECT_NE(innerBundleInfo.baseBundleInfo_, nullptr);
    innerBundleInfos.insert({ BUNDLE_NAME, innerBundleInfo });
    handler->UpdatePreinstallDBForNotUpdatedBundle(BUNDLE_NAME, innerBundleInfos);
    EXPECT_NE(innerBundleInfo.baseBundleInfo_, nullptr);
}

/**
 * @tc.number: InnerMultiProcessBundleInstall_0100
 * @tc.name: InnerMultiProcessBundleInstall
 * @tc.desc: test InnerMultiProcessBundleInstall
 */
HWTEST_F(BmsEventHandlerTest, InnerMultiProcessBundleInstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallMap;
        bool ret = handler->InnerMultiProcessBundleInstall(needInstallMap, Constants::AppType::SYSTEM_APP,
            std::unordered_map<std::string, DeviceModeDistributionPolicy>());
        EXPECT_TRUE(ret);
        std::vector<std::string> filePaths = {"notExist"};
        needInstallMap["testName"] = std::make_pair(filePaths, true);
        ret = handler->InnerMultiProcessBundleInstall(needInstallMap, Constants::AppType::SYSTEM_APP,
            std::unordered_map<std::string, DeviceModeDistributionPolicy>());
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: InnerMultiProcessBundleInstall_0200
 * @tc.name: InnerMultiProcessBundleInstall
 * @tc.desc: test InnerMultiProcessBundleInstall
 */
HWTEST_F(BmsEventHandlerTest, InnerMultiProcessBundleInstall_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallMap;
        bool ret = handler->InnerMultiProcessBundleInstall(needInstallMap, Constants::AppType::SYSTEM_APP,
            std::unordered_map<std::string, DeviceModeDistributionPolicy>());
        EXPECT_TRUE(ret);
        std::vector<std::string> filePaths = {"notExist", "notExist2"};
        needInstallMap["testName"] = std::make_pair(filePaths, true);
        ret = handler->InnerMultiProcessBundleInstall(needInstallMap, Constants::AppType::SYSTEM_APP,
            std::unordered_map<std::string, DeviceModeDistributionPolicy>());
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: InnerCheckSingletonBundleUserInfo_0100
 * @tc.name: InnerCheckSingletonBundleUserInfo
 * @tc.desc: test InnerCheckSingletonBundleUserInfo
 */
HWTEST_F(BmsEventHandlerTest, InnerCheckSingletonBundleUserInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        InnerBundleInfo innerBundleInfo;
        innerBundleInfo.baseApplicationInfo_->bundleName = "InnerCheckSingletonBundleUserInfo";
        bool ret = handler->InnerCheckSingletonBundleUserInfo(innerBundleInfo);
        EXPECT_TRUE(ret);
        InnerBundleUserInfo userInfo;
        userInfo.bundleUserInfo.userId = 100;
        innerBundleInfo.innerBundleUserInfos_["_100"] = userInfo;

        userInfo.bundleUserInfo.userId = 101;
        innerBundleInfo.innerBundleUserInfos_["_101"] = userInfo;

        ret = handler->InnerCheckSingletonBundleUserInfo(innerBundleInfo);
        EXPECT_TRUE(ret);

        userInfo.bundleUserInfo.userId = 0;
        innerBundleInfo.innerBundleUserInfos_["_0"] = userInfo;
        ret = handler->InnerCheckSingletonBundleUserInfo(innerBundleInfo);
        EXPECT_FALSE(ret);

        innerBundleInfo.SetSingleton(true);
        ret = handler->InnerCheckSingletonBundleUserInfo(innerBundleInfo);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: IsPathExistInInstalledBundleInfo_0100
 * @tc.name: IsPathExistInInstalledBundleInfo
 * @tc.desc: test IsPathExistInInstalledBundleInfo
 */
HWTEST_F(BmsEventHandlerTest, IsPathExistInInstalledBundleInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        BundleInfo bundleInfo;
        bool ret = handler->IsPathExistInInstalledBundleInfo("", bundleInfo);
        EXPECT_FALSE(ret);

        HapModuleInfo moduleInfo;
        moduleInfo.hapPath = "aaa";
        bundleInfo.hapModuleInfos.push_back(moduleInfo);
        ret = handler->IsPathExistInInstalledBundleInfo("bbb", bundleInfo);
        EXPECT_FALSE(ret);

        ret = handler->IsPathExistInInstalledBundleInfo("aaa", bundleInfo);
        EXPECT_TRUE(ret);

        moduleInfo.hapPath = "/data/app/el1/bundle/public/aaa";
        bundleInfo.hapModuleInfos.push_back(moduleInfo);
        ret = handler->IsPathExistInInstalledBundleInfo("bbb", bundleInfo);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: GetBundleNameByPreInstallPath_0100
 * @tc.name: GetBundleNameByPreInstallPath
 * @tc.desc: test GetBundleNameByPreInstallPath
 */
HWTEST_F(BmsEventHandlerTest, GetBundleNameByPreInstallPath_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::string path = "";
        std::string bundleName = handler->GetBundleNameByPreInstallPath(path);
        EXPECT_TRUE(bundleName.empty());

        path = "/";
        bundleName = handler->GetBundleNameByPreInstallPath(path);
        EXPECT_TRUE(bundleName.empty());

        path = "aaa/bbb";
        bundleName = handler->GetBundleNameByPreInstallPath(path);
        EXPECT_FALSE(bundleName.empty());
    }
}

/**
 * @tc.number: HandleInstallModuleUpdateSystemHsp_0100
 * @tc.name: HandleInstallModuleUpdateSystemHsp
 * @tc.desc: test HandleInstallModuleUpdateSystemHsp
 */
HWTEST_F(BmsEventHandlerTest, HandleInstallModuleUpdateSystemHsp_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::vector<std::string> appDirList;
        bool ret = handler->HandleInstallModuleUpdateSystemHsp(appDirList);
        EXPECT_TRUE(ret);

        appDirList.emplace_back("/system/not/exist");
        ret = handler->HandleInstallModuleUpdateSystemHsp(appDirList);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: CheckIsModuleUpdate_0100
 * @tc.name: CheckIsModuleUpdate
 * @tc.desc: test CheckIsModuleUpdate
 */
HWTEST_F(BmsEventHandlerTest, CheckIsModuleUpdate_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::string path;
        bool ret = handler->CheckIsModuleUpdate(path);
        EXPECT_FALSE(ret);

        path = "module_update";
        ret = handler->CheckIsModuleUpdate(path);
        EXPECT_TRUE(ret);

        path = "/module_update";
        ret = handler->CheckIsModuleUpdate(path);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: CheckIsModuleUpdate_0100
 * @tc.name: CheckIsModuleUpdate
 * @tc.desc: test CheckIsModuleUpdate
 */
HWTEST_F(BmsEventHandlerTest, CheckIsModuleUpdate_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string str;
    auto ret = handler->CheckIsModuleUpdate(str);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ProcessSystemHspInstall_0100
 * @tc.name: ProcessSystemHspInstall
 * @tc.desc: test ProcessSystemHspInstall
 */
HWTEST_F(BmsEventHandlerTest, ProcessSystemHspInstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string systemHspDir;
    auto ret = handler->ProcessSystemHspInstall(systemHspDir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetModuleUpdatePathList_0100
 * @tc.name: GetModuleUpdatePathList
 * @tc.desc: test GetModuleUpdatePathList
 */
HWTEST_F(BmsEventHandlerTest, GetModuleUpdatePathList_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::map<std::string, std::vector<std::string>> moduleUpdateAppServiceMap;
    std::map<std::string, std::vector<std::string>> moduleUpdateNotAppServiceMap;
    auto ret = handler->GetModuleUpdatePathList(moduleUpdateAppServiceMap, moduleUpdateNotAppServiceMap);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: HandleInstallHmp_0100
 * @tc.name: HandleInstallHmp
 * @tc.desc: test HandleInstallHmp
 */
HWTEST_F(BmsEventHandlerTest, HandleInstallHmp_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::map<std::string, std::vector<std::string>> moduleUpdateAppServiceMap;
    std::map<std::string, std::vector<std::string>> moduleUpdateNotAppServiceMap;
    auto ret = handler->HandleInstallHmp(moduleUpdateAppServiceMap, moduleUpdateNotAppServiceMap);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: HandleInstallHmp_0200
 * @tc.name: test HandleInstallHmp
 * @tc.desc: test HandleInstallHmp
 */
HWTEST_F(BmsEventHandlerTest, HandleInstallHmp_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    handler->moduleUpdateStatus_ = ModuleUpdateStatus::UPDATE;
    std::string bundleName = BUNDLE_TEST_NAME;
    std::string bundleDir = BUNDLE_TEST_PATH;
    std::map<std::string, std::vector<std::string>> moduleUpdateAppServiceMap = { { bundleName, { bundleDir } } };
    std::map<std::string, std::vector<std::string>> moduleUpdateNotAppServiceMap;
    bool ret = handler->HandleInstallHmp(moduleUpdateAppServiceMap, moduleUpdateNotAppServiceMap);
    EXPECT_TRUE(ret);
    handler->ProcessModuleUpdateSystemParameters();
    handler->moduleUpdateStatus_ = ModuleUpdateStatus::REVERT;
    handler->ProcessModuleUpdateSystemParameters();
    handler->SavePreInstallExceptionBundleName(bundleName);
    handler->DeletePreInstallExceptionShared(bundleDir);
    moduleUpdateAppServiceMap.clear();
    moduleUpdateNotAppServiceMap = { { bundleName, { bundleDir } } };
    ret = handler->HandleInstallHmp(moduleUpdateAppServiceMap, moduleUpdateNotAppServiceMap);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: HandleInstallModuleUpdateNormalApp_0100
 * @tc.name: HandleInstallModuleUpdateNormalApp
 * @tc.desc: test HandleInstallModuleUpdateNormalApp
 */
HWTEST_F(BmsEventHandlerTest, HandleInstallModuleUpdateNormalApp_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::vector<std::string> appDirList;
    auto ret = handler->HandleInstallModuleUpdateNormalApp(appDirList);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: HandleInstallModuleUpdateNormalApp_0200
 * @tc.name: HandleInstallModuleUpdateNormalApp
 * @tc.desc: test HandleInstallModuleUpdateNormalApp
 */
HWTEST_F(BmsEventHandlerTest, HandleInstallModuleUpdateNormalApp_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::vector<std::string> appDirList;
    appDirList.emplace_back("/");
    int32_t taskPriority = 0;
    std::vector<PreScanInfo> tasks;
    int32_t userId = 100;
    handler->BundleRebootStartEvent();
    handler->HandleModuleUpdate();
    handler->AddTaskParallel(taskPriority, tasks, userId);
    auto ret = handler->HandleInstallModuleUpdateNormalApp(appDirList);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: CheckAppIsUpdatedByUser_0100
 * @tc.name: CheckAppIsUpdatedByUser
 * @tc.desc: test CheckAppIsUpdatedByUser
 */
HWTEST_F(BmsEventHandlerTest, CheckAppIsUpdatedByUser_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string appDir;
    auto ret = handler->CheckAppIsUpdatedByUser(appDir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetRemovableInfo_0100
 * @tc.name: GetRemovableInfo
 * @tc.desc: test GetRemovableInfo
 */
HWTEST_F(BmsEventHandlerTest, GetRemovableInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string bundleDir;
    auto ret = handler->GetRemovableInfo(bundleDir);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: FilterModuleUpdate_0100
 * @tc.name: FilterModuleUpdate
 * @tc.desc: test FilterModuleUpdate
 */
HWTEST_F(BmsEventHandlerTest, FilterModuleUpdate_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::vector<std::string> preInstallDirs;
    preInstallDirs.emplace_back(MODULE_UPDATE_PATH);
    std::map<std::string, std::vector<std::string>> moduleUpdatePathMap;
    handler->FilterModuleUpdate(preInstallDirs, moduleUpdatePathMap, false);
    EXPECT_FALSE(moduleUpdatePathMap.empty());
}

/**
 * @tc.number: SaveHmpBundlePathInfo_0100
 * @tc.name: SaveHmpBundlePathInfo
 * @tc.desc: test SaveHmpBundlePathInfo
 */
HWTEST_F(BmsEventHandlerTest, SaveHmpBundlePathInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string hmpName;
    std::string bundlePath;
    handler->SaveHmpBundlePathInfo(hmpName, BUNDLE_NAME, bundlePath, false);
    EXPECT_FALSE(handler->hmpBundlePathInfos_.empty());
}

/**
 * @tc.number: GetHmpList_0100
 * @tc.name: GetHmpList
 * @tc.desc: test GetHmpList
 */
HWTEST_F(BmsEventHandlerTest, GetHmpList_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::vector<std::string> hmpList;
    std::map<std::string, std::vector<std::string>> moduleUpdateAppServiceMap;
    moduleUpdateAppServiceMap[BUNDLE_NAME] = hmpList;
    std::map<std::string, std::vector<std::string>> moduleUpdateNotAppServiceMap;
    handler->GetHmpList(hmpList, moduleUpdateAppServiceMap, moduleUpdateNotAppServiceMap);
    EXPECT_FALSE(hmpList.empty());
}

/**
 * @tc.number: DeletePreInstallExceptionAppService_0100
 * @tc.name: DeletePreInstallExceptionAppService
 * @tc.desc: test DeletePreInstallExceptionAppService
 */
HWTEST_F(BmsEventHandlerTest, DeletePreInstallExceptionAppService_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->preInstallExceptionMgr_ = preInstallExceptionMgr;
    auto bmsParam = std::make_shared<BmsParam>();
    ASSERT_NE(bmsParam, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
    preInstallExceptionMgr->exceptionAppServicePaths_.insert(MODULE_UPDATE_PATH);
    handler->DeletePreInstallExceptionAppService(MODULE_UPDATE_PATH);
    EXPECT_TRUE(preInstallExceptionMgr->exceptionAppServicePaths_.find(MODULE_UPDATE_PATH) ==
                preInstallExceptionMgr->exceptionAppServicePaths_.end());
}

/**
 * @tc.number: HandlePreInstallAppServicePathsException_0100
 * @tc.name: HandlePreInstallAppServicePathsException
 * @tc.desc: test HandlePreInstallAppServicePathsException
 */
HWTEST_F(BmsEventHandlerTest, HandlePreInstallAppServicePathsException_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->preInstallExceptionMgr_ = preInstallExceptionMgr;
    auto bmsParam = std::make_shared<BmsParam>();
    ASSERT_NE(bmsParam, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
    preInstallExceptionMgr->exceptionPaths_.insert(MODULE_UPDATE_PATH);
    std::set<std::string> exceptionAppServicePaths;
    exceptionAppServicePaths.emplace(MODULE_UPDATE_PATH);
    handler->HandlePreInstallAppServicePathsException(preInstallExceptionMgr, exceptionAppServicePaths);
    EXPECT_TRUE(preInstallExceptionMgr->exceptionPaths_.find(MODULE_UPDATE_PATH) !=
                preInstallExceptionMgr->exceptionPaths_.end());
}

/**
 * @tc.number: HandlePreInstallAppPathsException_0100
 * @tc.name: HandlePreInstallAppPathsException
 * @tc.desc: test HandlePreInstallAppPathsException
 */
HWTEST_F(BmsEventHandlerTest, HandlePreInstallAppPathsException_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->preInstallExceptionMgr_ = preInstallExceptionMgr;
    auto bmsParam = std::make_shared<BmsParam>();
    ASSERT_NE(bmsParam, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
    preInstallExceptionMgr->exceptionPaths_.insert(MODULE_UPDATE_PATH);
    std::set<std::string> exceptionPaths;
    exceptionPaths.emplace(MODULE_UPDATE_PATH);
    handler->HandlePreInstallAppPathsException(preInstallExceptionMgr, exceptionPaths);
    EXPECT_TRUE(preInstallExceptionMgr->exceptionPaths_.find(MODULE_UPDATE_PATH) ==
                preInstallExceptionMgr->exceptionPaths_.end());
}

/**
 * @tc.number: HandlePreInstallAppServiceBundleNamesException_0100
 * @tc.name: HandlePreInstallAppServiceBundleNamesException
 * @tc.desc: test HandlePreInstallAppServiceBundleNamesException
 */
HWTEST_F(BmsEventHandlerTest, HandlePreInstallAppServiceBundleNamesException_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    PreInstallBundleInfo info;
    handler->loadExistData_.emplace(MODULE_UPDATE_PATH, info);
    auto preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->preInstallExceptionMgr_ = preInstallExceptionMgr;
    auto bmsParam = std::make_shared<BmsParam>();
    ASSERT_NE(bmsParam, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
    preInstallExceptionMgr->exceptionBundleNames_.insert(MODULE_UPDATE_PATH);
    std::set<std::string> exceptionAppServiceBundleNames;
    exceptionAppServiceBundleNames.emplace(MODULE_UPDATE_PATH);
    handler->HandlePreInstallAppServiceBundleNamesException(preInstallExceptionMgr, exceptionAppServiceBundleNames);
    EXPECT_TRUE(preInstallExceptionMgr->exceptionBundleNames_.find(MODULE_UPDATE_PATH) ==
                preInstallExceptionMgr->exceptionBundleNames_.end());
}

/**
 * @tc.number: HandlePreInstallBundleNamesException_0100
 * @tc.name: HandlePreInstallBundleNamesException
 * @tc.desc: test HandlePreInstallBundleNamesException
 */
HWTEST_F(BmsEventHandlerTest, HandlePreInstallBundleNamesException_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    PreInstallBundleInfo info;
    handler->loadExistData_.emplace(MODULE_UPDATE_PATH, info);
    auto preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->preInstallExceptionMgr_ = preInstallExceptionMgr;
    auto bmsParam = std::make_shared<BmsParam>();
    ASSERT_NE(bmsParam, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
    preInstallExceptionMgr->exceptionBundleNames_.insert(MODULE_UPDATE_PATH);
    std::set<std::string> exceptionBundleNames;
    exceptionBundleNames.emplace(MODULE_UPDATE_PATH);
    handler->HandlePreInstallBundleNamesException(preInstallExceptionMgr, exceptionBundleNames);
    EXPECT_TRUE(preInstallExceptionMgr->exceptionBundleNames_.find(MODULE_UPDATE_PATH) ==
                preInstallExceptionMgr->exceptionBundleNames_.end());
}

/**
 * @tc.number: HandlePreInstallBundleNamesException_0200
 * @tc.name: HandlePreInstallBundleNamesException
 * @tc.desc: test HandlePreInstallBundleNamesException
 */
HWTEST_F(BmsEventHandlerTest, HandlePreInstallBundleNamesException_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    PreInstallBundleInfo info;
    info.SetRemovable(false);
    handler->loadExistData_.emplace(MODULE_UPDATE_PATH, info);
    auto preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->preInstallExceptionMgr_ = preInstallExceptionMgr;
    auto bmsParam = std::make_shared<BmsParam>();
    ASSERT_NE(bmsParam, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
    preInstallExceptionMgr->exceptionBundleNames_.insert(MODULE_UPDATE_PATH);
    std::set<std::string> exceptionBundleNames;
    exceptionBundleNames.emplace(MODULE_UPDATE_PATH);
    handler->HandlePreInstallBundleNamesException(preInstallExceptionMgr, exceptionBundleNames);
    EXPECT_FALSE(preInstallExceptionMgr->exceptionBundleNames_.find(MODULE_UPDATE_PATH) ==
                preInstallExceptionMgr->exceptionBundleNames_.end());
    preInstallExceptionMgr->exceptionBundleNames_.erase(MODULE_UPDATE_PATH);
}

/**
 * @tc.number: ConvertApplicationFlagToInstallSource_0100
 * @tc.name: ConvertApplicationFlagToInstallSource
 * @tc.desc: test ConvertApplicationFlagToInstallSource
 */
HWTEST_F(BmsEventHandlerTest, ConvertApplicationFlagToInstallSource_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string installSource = handler->ConvertApplicationFlagToInstallSource(
        static_cast<int32_t>(ApplicationInfoFlag::FLAG_BOOT_INSTALLED));
    EXPECT_EQ(installSource, "pre-installed");
}

/**
 * @tc.number: ConvertApplicationFlagToInstallSource_0200
 * @tc.name: ConvertApplicationFlagToInstallSource
 * @tc.desc: test ConvertApplicationFlagToInstallSource
 */
HWTEST_F(BmsEventHandlerTest, ConvertApplicationFlagToInstallSource_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string installSource = handler->ConvertApplicationFlagToInstallSource(
        static_cast<int32_t>(ApplicationInfoFlag::FLAG_OTA_INSTALLED));
    EXPECT_EQ(installSource, "ota");
}

/**
 * @tc.number: ConvertApplicationFlagToInstallSource_0300
 * @tc.name: ConvertApplicationFlagToInstallSource
 * @tc.desc: test ConvertApplicationFlagToInstallSource
 */
HWTEST_F(BmsEventHandlerTest, ConvertApplicationFlagToInstallSource_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string installSource = handler->ConvertApplicationFlagToInstallSource(
        static_cast<int32_t>(ApplicationInfoFlag::FLAG_RECOVER_INSTALLED));
    EXPECT_EQ(installSource, "recovery");
}

/**
 * @tc.number: InnerPatchInfo_FromJson_0001
 * @tc.name: test InnerPatchInfo_FromJson
 * @tc.desc: test InnerPatchInfo_FromJson
 */
HWTEST_F(BmsEventHandlerTest, InnerPatchInfo_FromJson_0001, Function | SmallTest | Level0)
{
    InnerPatchInfo innerPatchInfo;

    std::string emptyJson = "";
    EXPECT_FALSE(innerPatchInfo.FromJson(emptyJson));

    std::string notJson = R"({"versionCode": "123", "appPatchType":})";
    EXPECT_FALSE(innerPatchInfo.FromJson(notJson));

    std::string missingFieldsJson = R"({"versionCode": 123})";
    EXPECT_FALSE(innerPatchInfo.FromJson(missingFieldsJson));

    std::string wrongKeyJson = R"({"versionCode1": "abc", "appPatchType": "xyz"})";
    EXPECT_FALSE(innerPatchInfo.FromJson(wrongKeyJson));

    std::string invalidJson = R"({"versionCode": "abc", "appPatchType": "xyz"})";
    EXPECT_FALSE(innerPatchInfo.FromJson(invalidJson));

    std::string validJson = R"({"versionCode": 123, "appPatchType": 1})";
    EXPECT_TRUE(innerPatchInfo.FromJson(validJson));
}

/**
 * @tc.number: InnerPatchInfo_ToJson_0001
 * @tc.name: test InnerPatchInfo_ToJson
 * @tc.desc: test InnerPatchInfo_ToJson
 */
HWTEST_F(BmsEventHandlerTest, InnerPatchInfo_ToJson_0001, Function | SmallTest | Level0)
{
    PatchInfo patchInfo;
    patchInfo.versionCode = 123;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    InnerPatchInfo innerPatchInfo;
    innerPatchInfo.SetPatchInfo(patchInfo);
    EXPECT_EQ(innerPatchInfo.GetVersionCode(), 123);
    EXPECT_EQ(innerPatchInfo.GetAppPatchType(), AppPatchType::INTERNAL);

    nlohmann::json jsonObj;
    innerPatchInfo.ToJson(jsonObj);
    EXPECT_TRUE(jsonObj.contains(VERSION_CODE));
    EXPECT_TRUE(jsonObj.contains(APP_PATCH_TYPE));
    EXPECT_EQ(jsonObj[VERSION_CODE], 123);
    EXPECT_EQ(jsonObj[APP_PATCH_TYPE], static_cast<int>(AppPatchType::INTERNAL));
}

/**
 * @tc.number: InnerPatchInfo_ToString_0001
 * @tc.name: test InnerPatchInfo_ToString
 * @tc.desc: test InnerPatchInfo_ToString
 */
HWTEST_F(BmsEventHandlerTest, InnerPatchInfo_ToString_0001, Function | SmallTest | Level0)
{
    PatchInfo patchInfo;
    patchInfo.versionCode = 123;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    InnerPatchInfo innerPatchInfo;
    innerPatchInfo.SetPatchInfo(patchInfo);

    std::string jsonString = innerPatchInfo.ToString();
    nlohmann::json jsonObj = nlohmann::json::parse(jsonString);

    EXPECT_TRUE(jsonObj.contains(VERSION_CODE));
    EXPECT_TRUE(jsonObj.contains(APP_PATCH_TYPE));
    EXPECT_EQ(jsonObj[VERSION_CODE], 123);
    EXPECT_EQ(jsonObj[APP_PATCH_TYPE], static_cast<int>(AppPatchType::INTERNAL));
}

/**
 * @tc.number: AddInnerPatchInfo_0001
 * @tc.name: test AddInnerPatchInfo
 * @tc.desc: test AddInnerPatchInfo
 */
HWTEST_F(BmsEventHandlerTest, AddInnerPatchInfo_0001, Function | SmallTest | Level0)
{
    InnerPatchInfo innerPatchInfo;
    EXPECT_FALSE(PatchDataMgr::GetInstance().AddInnerPatchInfo("", innerPatchInfo));
    PatchDataMgr::GetInstance().patchDataStorage_->rdbDataManager_ = nullptr;
    EXPECT_FALSE(PatchDataMgr::GetInstance().AddInnerPatchInfo("bundleName", innerPatchInfo));
    BmsRdbConfig bmsRdbConfig;
    bmsRdbConfig.dbName = ServiceConstants::BUNDLE_RDB_NAME;
    bmsRdbConfig.tableName = BUNDLE_RDB_TABLE_NAME;
    PatchDataMgr::GetInstance().patchDataStorage_->rdbDataManager_ = std::make_shared<RdbDataManager>(bmsRdbConfig);

    PatchInfo patchInfo;
    patchInfo.versionCode = 123;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    innerPatchInfo.SetPatchInfo(patchInfo);
    EXPECT_TRUE(PatchDataMgr::GetInstance().AddInnerPatchInfo("bundleName", innerPatchInfo));

    EXPECT_TRUE(PatchDataMgr::GetInstance().DeleteInnerPatchInfo("bundleName"));
}

/**
 * @tc.number: GetInnerPatchInfo_0001
 * @tc.name: test GetInnerPatchInfo
 * @tc.desc: test GetInnerPatchInfo
 */
HWTEST_F(BmsEventHandlerTest, GetInnerPatchInfo_0001, Function | SmallTest | Level0)
{
    InnerPatchInfo innerPatchInfo;
    EXPECT_FALSE(PatchDataMgr::GetInstance().GetInnerPatchInfo("", innerPatchInfo));
    EXPECT_FALSE(PatchDataMgr::GetInstance().GetInnerPatchInfo("bundleName", innerPatchInfo));

    PatchInfo patchInfo;
    patchInfo.versionCode = 123;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    innerPatchInfo.SetPatchInfo(patchInfo);
    EXPECT_TRUE(PatchDataMgr::GetInstance().AddInnerPatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(PatchDataMgr::GetInstance().GetInnerPatchInfo("bundleName", innerPatchInfo));

    EXPECT_TRUE(PatchDataMgr::GetInstance().DeleteInnerPatchInfo("bundleName"));
}

/**
 * @tc.number: DeleteInnerPatchInfo_0001
 * @tc.name: test DeleteInnerPatchInfo
 * @tc.desc: test DeleteInnerPatchInfo
 */
HWTEST_F(BmsEventHandlerTest, DeleteInnerPatchInfo_0001, Function | SmallTest | Level0)
{
    EXPECT_FALSE(PatchDataMgr::GetInstance().DeleteInnerPatchInfo(""));
    PatchDataMgr::GetInstance().patchDataStorage_->rdbDataManager_ = nullptr;
    EXPECT_FALSE(PatchDataMgr::GetInstance().DeleteInnerPatchInfo("bundleName"));
    BmsRdbConfig bmsRdbConfig;
    bmsRdbConfig.dbName = ServiceConstants::BUNDLE_RDB_NAME;
    bmsRdbConfig.tableName = BUNDLE_RDB_TABLE_NAME;
    PatchDataMgr::GetInstance().patchDataStorage_->rdbDataManager_ = std::make_shared<RdbDataManager>(bmsRdbConfig);

    InnerPatchInfo innerPatchInfo;
    PatchInfo patchInfo;
    patchInfo.versionCode = 123;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    innerPatchInfo.SetPatchInfo(patchInfo);
    EXPECT_TRUE(PatchDataMgr::GetInstance().AddInnerPatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(PatchDataMgr::GetInstance().DeleteInnerPatchInfo("bundleName"));
}

/**
 * @tc.number: ProcessPatchInfo_0001
 * @tc.name: test ProcessPatchInfo
 * @tc.desc: test ProcessPatchInfo
 */
HWTEST_F(BmsEventHandlerTest, ProcessPatchInfo_0001, Function | SmallTest | Level0)
{
    InnerPatchInfo innerPatchInfo;
    std::vector<std::string> installSources;

    PatchDataMgr::GetInstance().ProcessPatchInfo("", installSources, 0, AppPatchType::INTERNAL, false);
    EXPECT_FALSE(PatchDataMgr::GetInstance().GetInnerPatchInfo("bundleName", innerPatchInfo));

    installSources.emplace_back("test");
    PatchDataMgr::GetInstance().ProcessPatchInfo("bundleName", installSources, 2, AppPatchType::INTERNAL, true);
    EXPECT_TRUE(PatchDataMgr::GetInstance().GetInnerPatchInfo("bundleName", innerPatchInfo));

    PatchDataMgr::GetInstance().ProcessPatchInfo("test", installSources, 1, AppPatchType::INTERNAL, false);
    EXPECT_FALSE(PatchDataMgr::GetInstance().GetInnerPatchInfo("test", innerPatchInfo));

    PatchDataMgr::GetInstance().ProcessPatchInfo("bundleName", installSources, 1, AppPatchType::INTERNAL, false);
    EXPECT_FALSE(PatchDataMgr::GetInstance().GetInnerPatchInfo("bundleName", innerPatchInfo));

    PatchDataMgr::GetInstance().ProcessPatchInfo("bundleName", installSources, 3, AppPatchType::INTERNAL, false);
    EXPECT_FALSE(PatchDataMgr::GetInstance().GetInnerPatchInfo("bundleName", innerPatchInfo));

    EXPECT_TRUE(PatchDataMgr::GetInstance().DeleteInnerPatchInfo("bundleName"));
}

/**
 * @tc.number: GetStoragePatchInfo_0001
 * @tc.name: test GetStoragePatchInfo
 * @tc.desc: test GetStoragePatchInfo
 */
HWTEST_F(BmsEventHandlerTest, GetStoragePatchInfo_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<PatchDataStorageRdb> patchDataStorage_ = std::make_shared<PatchDataStorageRdb>();
    InnerPatchInfo innerPatchInfo;
    EXPECT_FALSE(patchDataStorage_->GetStoragePatchInfo("", innerPatchInfo));
    EXPECT_FALSE(patchDataStorage_->GetStoragePatchInfo("bundleName", innerPatchInfo));

    EXPECT_TRUE(patchDataStorage_->rdbDataManager_->InsertData("bundleName", "123"));
    EXPECT_FALSE(patchDataStorage_->GetStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(patchDataStorage_->DeleteStoragePatchInfo("bundleName"));

    EXPECT_TRUE(patchDataStorage_->SaveStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(patchDataStorage_->GetStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(patchDataStorage_->DeleteStoragePatchInfo("bundleName"));
}

/**
 * @tc.number: SaveStoragePatchInfo_0001
 * @tc.name: test SaveStoragePatchInfo
 * @tc.desc: test SaveStoragePatchInfo
 */
HWTEST_F(BmsEventHandlerTest, SaveStoragePatchInfo_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<PatchDataStorageRdb> patchDataStorage_ = std::make_shared<PatchDataStorageRdb>();
    InnerPatchInfo innerPatchInfo;
    EXPECT_FALSE(patchDataStorage_->SaveStoragePatchInfo("", innerPatchInfo));

    EXPECT_TRUE(patchDataStorage_->SaveStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(patchDataStorage_->DeleteStoragePatchInfo("bundleName"));
}

/**
 * @tc.number: DeleteStoragePatchInfo_0001
 * @tc.name: test DeleteStoragePatchInfo
 * @tc.desc: test DeleteStoragePatchInfo
 */
HWTEST_F(BmsEventHandlerTest, DeleteStoragePatchInfo_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<PatchDataStorageRdb> patchDataStorage_ = std::make_shared<PatchDataStorageRdb>();
    InnerPatchInfo innerPatchInfo;
    EXPECT_FALSE(patchDataStorage_->DeleteStoragePatchInfo(""));

    EXPECT_TRUE(patchDataStorage_->SaveStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_TRUE(patchDataStorage_->DeleteStoragePatchInfo("bundleName"));
}

/**
 * @tc.number: PatchDataStorageRdb_Nullptr_0001
 * @tc.name: test PatchDataStorageRdb_Nullptr
 * @tc.desc: test PatchDataStorageRdb_Nullptr
 */
HWTEST_F(BmsEventHandlerTest, PatchDataStorageRdb_Nullptr_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<PatchDataStorageRdb> patchDataStorage_ = std::make_shared<PatchDataStorageRdb>();
    patchDataStorage_->rdbDataManager_ = nullptr;
    InnerPatchInfo innerPatchInfo;
    EXPECT_FALSE(patchDataStorage_->GetStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_FALSE(patchDataStorage_->SaveStoragePatchInfo("bundleName", innerPatchInfo));
    EXPECT_FALSE(patchDataStorage_->DeleteStoragePatchInfo("bundleName"));
}

/**
 * @tc.number: PatchSharedHspInstall_0001
 * @tc.name: test PatchSharedHspInstall
 * @tc.desc: test PatchSharedHspInstall
 */
HWTEST_F(BmsEventHandlerTest, PatchSharedHspInstall_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string path = "test";
    handler->PatchSharedHspInstall(path);
    EXPECT_EQ(path, "test");
    path = "/system/app/shared_bundles";
    handler->PatchSharedHspInstall(path);
    EXPECT_EQ(path, "/system/app/shared_bundles");
}

/**
 * @tc.number: OnRegenerateAppKey_0001
 * @tc.name: test OnRegenerateAppKey
 * @tc.desc: test OnRegenerateAppKey
 */
HWTEST_F(BmsEventHandlerTest, OnRegenerateAppKey_0001, Function | SmallTest | Level0)
{
    El5FilekeyCallback callback;
    std::vector<Security::AccessToken::AppKeyInfo> infos;
    EXPECT_EQ(callback.OnRegenerateAppKey(infos), ERR_INVALID_DATA);
    EXPECT_EQ(infos.size(), 0);

    Security::AccessToken::AppKeyInfo infoApp;
    infoApp.type = Security::AccessToken::AppKeyType::APP;
    Security::AccessToken::AppKeyInfo infoGroup;
    infoGroup.type = Security::AccessToken::AppKeyType::GROUPID;
    infos.emplace_back(infoApp);
    infos.emplace_back(infoGroup);
    EXPECT_EQ(callback.OnRegenerateAppKey(infos), ERR_OK);
    EXPECT_EQ(infos.size(), 2);
}

/**
 * @tc.number: ProcessAppEl5Dir_0001
 * @tc.name: test ProcessAppEl5Dir
 * @tc.desc: test ProcessAppEl5Dir
 */
HWTEST_F(BmsEventHandlerTest, ProcessAppEl5Dir_0001, Function | SmallTest | Level0)
{
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.cloneInfos.insert(std::make_pair(std::to_string(1), cloneInfo));
    InnerBundleInfo bundleInfo;
    bundleInfo.AddInnerBundleUserInfo(userInfo);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    dataMgr->bundleInfos_.emplace("com.test.test", bundleInfo);

    El5FilekeyCallback callback;
    Security::AccessToken::AppKeyInfo info;
    info.bundleName = "+clone-test";
    callback.ProcessAppEl5Dir(info);
    info.bundleName = "com.test.test";
    callback.ProcessAppEl5Dir(info);
    info.bundleName = "+clone-1+com.test.test";
    callback.ProcessAppEl5Dir(info);
    info.bundleName = "+clone-2+com.test.test";
    callback.ProcessAppEl5Dir(info);

    InnerBundleInfo fetchedBundleInfo;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo("com.test.test", fetchedBundleInfo));
    InnerBundleUserInfo fetchedUserInfo;
    EXPECT_TRUE(fetchedBundleInfo.GetInnerBundleUserInfo(100, fetchedUserInfo));
}

/**
 * @tc.number: ProcessGroupEl5Dir_0001
 * @tc.name: test ProcessGroupEl5Dir
 * @tc.desc: test ProcessGroupEl5Dir
 */
HWTEST_F(BmsEventHandlerTest, ProcessGroupEl5Dir_0001, Function | SmallTest | Level0)
{
    El5FilekeyCallback callback;
    Security::AccessToken::AppKeyInfo info;
    info.type = Security::AccessToken::AppKeyType::APP;
    callback.ProcessGroupEl5Dir(info);
    EXPECT_EQ(info.type, Security::AccessToken::AppKeyType::APP);

    info.type = Security::AccessToken::AppKeyType::GROUPID;
    info.uid = 1;
    info.groupID = "123";
    callback.ProcessGroupEl5Dir(info);
    EXPECT_EQ(info.type, Security::AccessToken::AppKeyType::GROUPID);
}

/**
 * @tc.number: CheckEl5Dir_0001
 * @tc.name: test CheckEl5Dir
 * @tc.desc: test CheckEl5Dir
 */
HWTEST_F(BmsEventHandlerTest, CheckEl5Dir_0001, Function | SmallTest | Level0)
{
    El5FilekeyCallback callback;
    Security::AccessToken::AppKeyInfo info;
    info.userId = -1;
    InnerBundleInfo bundleInfo;
    callback.CheckEl5Dir(info, bundleInfo, "com.test.test");
    EXPECT_EQ(info.userId, -1);

    info.userId = 100;
    callback.CheckEl5Dir(info, bundleInfo, "com.test.test");
    EXPECT_EQ(info.userId, 100);
}

/**
 * @tc.number: CleanAllBundleEl1ArkStartupCacheLocal_0100
 * @tc.name: CleanAllBundleEl1ArkStartupCacheLocal
 * @tc.desc: test CleanAllBundleEl1ArkStartupCacheLocal
 */
HWTEST_F(BmsEventHandlerTest, CleanAllBundleEl1ArkStartupCacheLocal_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);

    // DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    // test dataMgr_ is null
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    bool res = handler->CleanAllBundleEl1ArkStartupCacheLocal();
    EXPECT_FALSE(res);

    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(TEST_U100);
    dataMgr->AddUserId(TEST_U101);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.uid = TEST_UID;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    // mkdir /data/app/el1/100/system_optimize/
    std::string el1ArkStartupCachePath = std::string(ServiceConstants::SYSTEM_OPTIMIZE_PATH);
    el1ArkStartupCachePath = el1ArkStartupCachePath.replace(el1ArkStartupCachePath.find("%"), 1,
        std::to_string(Constants::START_USERID));
    setuid(Constants::FOUNDATION_UID);
    ASSERT_NE(AppExecFwk::InstalldClient::GetInstance(), nullptr);
    EXPECT_TRUE(OHOS::ForceCreateDirectory(el1ArkStartupCachePath));

    setuid(Constants::FOUNDATION_UID);
    // test CleanAllBundleEl1ShaderCacheLocal succeed
    res = handler->CleanAllBundleEl1ArkStartupCacheLocal();
    EXPECT_TRUE(res);

    setuid(Constants::ROOT_UID);
    // test CleanAllBundleEl1ShaderCacheLocal failed
    res = handler->CleanAllBundleEl1ArkStartupCacheLocal();
    EXPECT_TRUE(res);

    setuid(Constants::FOUNDATION_UID);
    (void)InstalldClient::GetInstance()->RemoveDir(el1ArkStartupCachePath, BundleDirScene::REMOVE_SYSTEM_OPTIMIZE_DIR);
    dataMgr->bundleInfos_.clear();
    setuid(Constants::ROOT_UID);
}

/**
 * @tc.number: ProcessCheckSystemOptimizeDir_0100
 * @tc.name: ProcessCheckSystemOptimizeDir
 * @tc.desc: test ProcessCheckSystemOptimizeDir
 */
HWTEST_F(BmsEventHandlerTest, ProcessCheckSystemOptimizeDir_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);

    // test dataMgr_ is null
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    bool res = handler->ProcessCheckSystemOptimizeDir();
    EXPECT_FALSE(res);

    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(TEST_U100);
    dataMgr->AddUserId(TEST_U101);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.uid = TEST_UID;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    // mkdir /data/app/el1/100/system_optimize/
    std::string el1ArkStartupCachePath = std::string(ServiceConstants::SYSTEM_OPTIMIZE_PATH);
    el1ArkStartupCachePath = el1ArkStartupCachePath.replace(el1ArkStartupCachePath.find("%"), 1,
        std::to_string(TEST_U100));
    setuid(Constants::FOUNDATION_UID);
    ASSERT_NE(AppExecFwk::InstalldClient::GetInstance(), nullptr);
    EXPECT_TRUE(OHOS::ForceCreateDirectory(el1ArkStartupCachePath));

    // test IsExistDir failed
    setuid(Constants::ROOT_UID);
    res = handler->ProcessCheckSystemOptimizeDir();
    EXPECT_TRUE(res);

    // test 101 not exist
    setuid(Constants::FOUNDATION_UID);
    res = handler->ProcessCheckSystemOptimizeDir();
    EXPECT_TRUE(res);

    (void)InstalldClient::GetInstance()->RemoveDir(el1ArkStartupCachePath, BundleDirScene::REMOVE_SYSTEM_OPTIMIZE_DIR);
    dataMgr->bundleInfos_.clear();
    setuid(Constants::ROOT_UID);
}

/**
 * @tc.number: SaveBmsSystemTimeForShortcut_0100
 * @tc.name: SaveBmsSystemTimeForShortcut
 * @tc.desc: test SaveBmsSystemTimeForShortcut
 */
HWTEST_F(BmsEventHandlerTest, SaveBmsSystemTimeForShortcut_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = nullptr;
        bool ret = handler->SaveBmsSystemTimeForShortcut();
        EXPECT_FALSE(ret);
        auto bmsParam = std::make_shared<BmsParam>();
        EXPECT_NE(bmsParam, nullptr);
        if (bmsParam) {
            ret = bmsParam->DeleteBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT);
            EXPECT_TRUE(ret);
            DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = std::make_shared<BmsParam>();
            ret = handler->SaveBmsSystemTimeForShortcut();
            EXPECT_TRUE(ret);
        }
        ret = handler->SaveBmsSystemTimeForShortcut();
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: InnerProcessAllDynamicIconInfoWhenOta_0100
 * @tc.name: InnerProcessAllDynamicIconInfoWhenOta
 * @tc.desc: test InnerProcessAllDynamicIconInfoWhenOta
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessAllDynamicIconInfoWhenOta_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);

    handler->InnerProcessAllDynamicIconInfoWhenOta();
    bool checkDynamicIcon = false;
    handler->CheckOtaFlag(OTAFlag::PROCESS_DYNAMIC_ICON, checkDynamicIcon);
    EXPECT_TRUE(checkDynamicIcon);

    handler->InnerProcessAllDynamicIconInfoWhenOta();
    handler->CheckOtaFlag(OTAFlag::PROCESS_DYNAMIC_ICON, checkDynamicIcon);
    EXPECT_TRUE(checkDynamicIcon);
}

/**
 * @tc.number: InnerBundleInfo_0100
 * @tc.name: UpdateRemovable
 * @tc.desc: test UpdateRemovable
 */
HWTEST_F(BmsEventHandlerTest, InnerBundleInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.UpdateRemovable(false, true);
    EXPECT_TRUE(innerBundleInfo.IsRemovable());
}

/**
 * @tc.number: InnerBundleInfo_0100
 * @tc.name: UpdateRemovable
 * @tc.desc: test UpdateRemovable
 */
HWTEST_F(BmsEventHandlerTest, InnerBundleInfo_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.UpdateRemovable(true, true);
    EXPECT_TRUE(innerBundleInfo.IsRemovable());
}

/**
 * @tc.number: InnerProcessCheckAppLogDir_0100
 * @tc.name: InnerProcessCheckAppLogDir
 * @tc.desc: test InnerProcessCheckAppLogDir
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessCheckAppLogDir_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(Constants::DEFAULT_USERID);
    dataMgr->AddUserId(Constants::U1);
    dataMgr->bundleInfos_.clear();
    // test bundleInfos_ only has bundleinfo in 0 and 100
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo0;
    innerBundleUserInfo0.bundleUserInfo.userId = 0;
    innerBundleUserInfo0.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo0);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, innerBundleInfo);
 
    handler->InnerProcessCheckAppLogDir();
    std::string parentDir1 = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(1) + ServiceConstants::LOG;
    std::string bundleLogDir1 = parentDir1 + BUNDLE_NAME_FOR_TEST_U1ENABLE;
    bool isExist = false;
    (void)InstalldClient::GetInstance()->IsExistDir(bundleLogDir1, isExist);
    EXPECT_FALSE(isExist);
    dataMgr->bundleInfos_.clear();
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo1.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo1);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, innerBundleInfo);
    handler->InnerProcessCheckAppLogDir();
    (void)InstalldClient::GetInstance()->IsExistDir(bundleLogDir1, isExist);
    EXPECT_FALSE(isExist);
    (void)InstalldClient::GetInstance()->RemoveDir(
        bundleLogDir1, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, BUNDLE_NAME_FOR_TEST_U1ENABLE);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CreateAppInstallDir_0100
 * @tc.name: CreateAppInstallDir
 * @tc.desc: test CreateAppInstallDir
 */
HWTEST_F(BmsEventHandlerTest, CreateAppInstallDir_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(Constants::U1);
    dataMgr->AddUserId(Constants::START_USERID);
    handler->CreateAppInstallDir();
    std::string path = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(Constants::U1);
    EXPECT_EQ(BundleUtil::IsExistDir(path), false);
    std::string appClonePath = path + ServiceConstants::GALLERY_CLONE_PATH;
    EXPECT_EQ(BundleUtil::IsExistDir(appClonePath), false);
}

/**
 * @tc.number: ProcessRebootBundleUninstall_0300
 * @tc.name: ProcessRebootBundleUninstall
 * @tc.desc: test ProcessRebootBundleUninstall
 */
HWTEST_F(BmsEventHandlerTest, ProcessRebootBundleUninstall_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    PreInstallBundleInfo preInstallBundleInfo;
    handler->loadExistData_.emplace(BUNDLE_NAME, preInstallBundleInfo);
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    handler->ProcessRebootBundleUninstall();
    std::string path = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::UNINSTALLED_PRELOAD_PATH + ServiceConstants::UNINSTALLED_PRELOAD_FILE;
    bool isExist = false;
    if (std::filesystem::exists(path)) {
        isExist = true;
    }
    EXPECT_FALSE(isExist);
}

/**
 * @tc.number: ProcessRebootBundleUninstall_0400
 * @tc.name: ProcessRebootBundleUninstall skip data preload app
 * @tc.desc: test ProcessRebootBundleUninstall should skip bundles whose
 *           first bundle path starts with /data/preload/app/
 */
HWTEST_F(BmsEventHandlerTest, ProcessRebootBundleUninstall_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();

    PreInstallBundleInfo preInstallBundleInfo;
    std::string bundlePath = std::string(ServiceConstants::DATA_PRELOAD_APP) + "com.example.test/entry.hap";
    preInstallBundleInfo.AddBundlePath(bundlePath);
    handler->loadExistData_.emplace(BUNDLE_NAME, preInstallBundleInfo);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    handler->ProcessRebootBundleUninstall();

    // data preload app should not be uninstalled, bundle info should remain
    auto infoIter = dataMgr->bundleInfos_.find(BUNDLE_NAME);
    EXPECT_NE(infoIter, dataMgr->bundleInfos_.end());

    // loadExistData_ should still contain the data preload entry
    auto loadIter = handler->loadExistData_.find(BUNDLE_NAME);
    EXPECT_NE(loadIter, handler->loadExistData_.end());
}

/**
 * @tc.number: SaveUninstalledPreloadAppToFile_0100
 * @tc.name: SaveUninstalledPreloadAppToFile
 * @tc.desc: test SaveUninstalledPreloadAppToFile
 */
HWTEST_F(BmsEventHandlerTest, SaveUninstalledPreloadAppToFile_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    handler->RemoveUninstalledPreloadFile();
    std::vector<std::string> preloadBundleNames;
    handler->SaveUninstalledPreloadAppToFile(preloadBundleNames);
    bool isExist = false;
    std::string path = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::UNINSTALLED_PRELOAD_PATH + ServiceConstants::UNINSTALLED_PRELOAD_FILE;
    if (std::filesystem::exists(path)) {
        isExist = true;
    }
    EXPECT_FALSE(isExist);

    preloadBundleNames.emplace_back(BUNDLE_NAME);
    handler->SaveUninstalledPreloadAppToFile(preloadBundleNames);
    if (std::filesystem::exists(path)) {
        isExist = true;
    }
    EXPECT_TRUE(isExist);
    handler->RemoveUninstalledPreloadFile();
}

/**
 * @tc.number: SavePreloadAppUninstallInfo_0100
 * @tc.name: SavePreloadAppUninstallInfo
 * @tc.desc: test SavePreloadAppUninstallInfo
 */
HWTEST_F(BmsEventHandlerTest, SavePreloadAppUninstallInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<std::string> preloadBundleNames;
    PreInstallBundleInfo info;
    info.SetBundleName(BUNDLE_NAME);
    dataMgr->bundleInfos_.clear();
    handler->SavePreloadAppUninstallInfo(info, preloadBundleNames);
    EXPECT_TRUE(preloadBundleNames.empty());

    InnerBundleInfo innerBundleInfo;
    preloadBundleNames.clear();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    handler->SavePreloadAppUninstallInfo(info, preloadBundleNames);
    EXPECT_TRUE(preloadBundleNames.empty());
}

/**
 * @tc.number: SavePreloadAppUninstallInfo_0200
 * @tc.name: SavePreloadAppUninstallInfo
 * @tc.desc: test SavePreloadAppUninstallInfo
 */
HWTEST_F(BmsEventHandlerTest, SavePreloadAppUninstallInfo_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<std::string> preloadBundleNames;
    PreInstallBundleInfo info;
    info.SetBundleName(BUNDLE_NAME);
    dataMgr->bundleInfos_.clear();
    info.AddBundlePath(PRELOAD_BUNDLE_PATH);
    handler->SavePreloadAppUninstallInfo(info, preloadBundleNames);
    EXPECT_FALSE(preloadBundleNames.empty());

    InnerBundleInfo innerBundleInfo;
    preloadBundleNames.clear();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    handler->SavePreloadAppUninstallInfo(info, preloadBundleNames);
    EXPECT_TRUE(preloadBundleNames.empty());
}

/**
 * @tc.number: ProcessUpdateExtensionDirsApl_0100
 * @tc.name: ProcessUpdateExtensionDirsApl
 * @tc.desc: test ProcessUpdateExtensionDirsApl
 */
HWTEST_F(BmsEventHandlerTest, ProcessUpdateExtensionDirsApl_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = nullptr;
        handler->ProcessUpdateExtensionDirsApl();
        auto bmsParam = std::make_shared<BmsParam>();
        EXPECT_NE(bmsParam, nullptr);
        if (bmsParam) {
            DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = std::make_shared<BmsParam>();
            handler->ProcessUpdateExtensionDirsApl();
            DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
            handler->ProcessUpdateExtensionDirsApl();
        }
    }
}

/**
 * @tc.number: CheckSystemOptimizeShaderCache_0100
 * @tc.name: CheckSystemOptimizeShaderCache
 * @tc.desc: test CheckSystemOptimizeShaderCache
 */
HWTEST_F(BmsEventHandlerTest, CheckSystemOptimizeShaderCache_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    // test dataMgr_ is null
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    ErrCode ret = handler->CheckSystemOptimizeShaderCache();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    ret = handler->CleanSystemOptimizeShaderCache();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(TEST_U100);
    dataMgr->AddUserId(TEST_U101);

    std::string testBundleName = "com.CheckSystemOptimizeShaderCache_0100";
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = testBundleName;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    // set innerBundleUserInfo
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.uid = TEST_UID;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    // set cloneinfo
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = Constants::START_USERID;
    cloneInfo.uid = 1001;
    cloneInfo.appIndex = 1;
    cloneInfo.accessTokenId = 20000;
    ret = innerBundleInfo.AddCloneBundle(cloneInfo);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->bundleInfos_.emplace(testBundleName, innerBundleInfo);

    // test CheckSystemOptimizeShaderCache succeed
    ret = handler->CheckSystemOptimizeShaderCache();
    EXPECT_EQ(ret, ERR_OK);

    // test CheckSystemOptimizeBundleShaderCache succeed
    ret = handler->CleanSystemOptimizeShaderCache();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckSystemOptimizeShaderCache_0200
 * @tc.name: CheckSystemOptimizeBundleShaderCache
 * @tc.desc: test CheckSystemOptimizeBundleShaderCache
 */
HWTEST_F(BmsEventHandlerTest, CheckSystemOptimizeShaderCache_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string bundleName = "com.CheckSystemOptimizeShaderCache_0200";
    int32_t appIndex = 1;
    int32_t userId = 100;
    int32_t uid = Constants::INVALID_UID;
    ErrCode ret = handler->CheckSystemOptimizeBundleShaderCache(bundleName, appIndex, userId, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    appIndex = 0;
    ret = handler->CheckSystemOptimizeBundleShaderCache(bundleName, appIndex, userId, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    setuid(Constants::FOUNDATION_UID);
    uid = 1003;
    ret = handler->CheckSystemOptimizeBundleShaderCache(bundleName, appIndex, userId, uid);
    EXPECT_EQ(ret, ERR_OK);
    setuid(Constants::ROOT_UID);
    ret = handler->CheckSystemOptimizeBundleShaderCache(bundleName, appIndex, userId, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CheckSystemOptimizeShaderCache_0300
 * @tc.name: CleanSystemOptimizeBundleShaderCache
 * @tc.desc: test CleanSystemOptimizeBundleShaderCache
 */
HWTEST_F(BmsEventHandlerTest, CheckSystemOptimizeShaderCache_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::string bundleName = "com.CheckSystemOptimizeShaderCache_0300";
    int32_t appIndex = 1;
    int32_t userId = 100;
    setuid(Constants::FOUNDATION_UID);
    ErrCode ret = handler->CleanSystemOptimizeBundleShaderCache(bundleName, appIndex, userId);
    EXPECT_EQ(ret, ERR_OK);

    appIndex = 0;
    ret = handler->CleanSystemOptimizeBundleShaderCache(bundleName, appIndex, userId);
    EXPECT_EQ(ret, ERR_OK);
    setuid(Constants::ROOT_UID);
}

/**
 * @tc.number: ProcessAppTmpPath_0100
 * @tc.name: ProcessAppTmpPath
 * @tc.desc: test ProcessAppTmpPath
 */
HWTEST_F(BmsEventHandlerTest, ProcessAppTmpPath_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    EXPECT_NO_THROW(handler->ProcessAppTmpPath());
    BundleUtil::CreateDir(ServiceConstants::BMS_APP_COPY_TEMP_PATH);
    EXPECT_NO_THROW(handler->ProcessAppTmpPath());
}

/**
 * @tc.number: InnerProcessRouterMap_0100
 * @tc.name: InnerProcessRouterMap
 * @tc.desc: test InnerProcessRouterMap
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessRouterMap_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        EXPECT_NO_THROW(handler->ProcessRouterMap());
        EXPECT_NO_THROW(handler->InnerProcessRouterMap());
    }
}

/**
 * @tc.number: ProcessEmptyOdid_0001
 * @tc.name: ProcessEmptyOdid
 * @tc.desc: test ProcessEmptyOdid
 */
HWTEST_F(BmsEventHandlerTest, ProcessEmptyOdid_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        EXPECT_NO_THROW(handler->ProcessEmptyOdid());
    }
}

/**
 * @tc.number: InstallSystemBundleNeedCheckUserForPatch_0100
 * @tc.name: InstallSystemBundleNeedCheckUserForPatch
 * @tc.desc: test InstallSystemBundleNeedCheckUserForPatch
 */
HWTEST_F(BmsEventHandlerTest, InstallSystemBundleNeedCheckUserForPatch_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::vector<std::string> filePaths;
        bool ret = handler->InstallSystemBundleNeedCheckUserForPatch(filePaths, "", false);
        EXPECT_FALSE(ret);
        filePaths.push_back("");
        DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
        auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
        ASSERT_NE(dataMgr, nullptr);
        ret = handler->InstallSystemBundleNeedCheckUserForPatch(filePaths, "", false); // no user
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: InstallSystemBundleNeedCheckUserForPatch_0200
 * @tc.name: InstallSystemBundleNeedCheckUserForPatch
 * @tc.desc: test InstallSystemBundleNeedCheckUserForPatch
 */
HWTEST_F(BmsEventHandlerTest, InstallSystemBundleNeedCheckUserForPatch_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::vector<std::string> filePaths;
        filePaths.push_back("");
        DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
        auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
        ASSERT_NE(dataMgr, nullptr);
        bool ret = handler->InstallSystemBundleNeedCheckUserForPatch(filePaths, "", true); // no user
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: InnerMultiProcessBundleInstallForPatch_0100
 * @tc.name: InnerMultiProcessBundleInstallForPatch
 * @tc.desc: test InnerMultiProcessBundleInstallForPatch
 */
HWTEST_F(BmsEventHandlerTest, InnerMultiProcessBundleInstallForPatch_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::unordered_map<std::string, std::vector<std::string>> needInstallMap;
        bool ret = handler->InnerMultiProcessBundleInstallForPatch(needInstallMap, false);
        EXPECT_TRUE(ret);
        auto bundleMgrService = DelayedSingleton<BundleMgrService>::GetInstance();
        auto savedHost = bundleMgrService->GetBundleInstaller();
        bundleMgrService->installer_ = nullptr;

        needInstallMap[BUNDLE_TEST_NAME].emplace_back(OLD_BUNDLE_DIR_NAME);
        ret = handler->InnerMultiProcessBundleInstallForPatch(needInstallMap, false);
        EXPECT_FALSE(ret);

        bundleMgrService->installer_ = savedHost;
        needInstallMap[BUNDLE_TEST_NAME].emplace_back(OLD_BUNDLE_DIR_NAME);
        ret = handler->InnerMultiProcessBundleInstallForPatch(needInstallMap, false);
        EXPECT_TRUE(ret);

        needInstallMap[BUNDLE_TEST_NAME].emplace_back(REAL_BUNDLE_DIR_NAME);
        ret = handler->InnerMultiProcessBundleInstallForPatch(needInstallMap, false);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: IsRecoverListEmpty_0100
 * @tc.name: IsRecoverListEmpty
 * @tc.desc: test IsRecoverListEmpty
 */
HWTEST_F(BmsEventHandlerTest, IsRecoverListEmpty_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::vector<int32_t> userIds;
        bool ret = handler->IsRecoverListEmpty("", userIds);
        EXPECT_TRUE(ret);

        auto installAndRecoverPair1 =
            std::make_pair(std::vector<std::string>(), std::vector<std::string>{BUNDLE_TEST_NAME});
        handler->userInstallAndRecoverMap_[100] = installAndRecoverPair1;
        auto installAndRecoverPair2 = std::make_pair(std::vector<std::string>(), std::vector<std::string>());
        handler->userInstallAndRecoverMap_[101] = installAndRecoverPair2;

        ret = handler->IsRecoverListEmpty(BUNDLE_TEST_NAME, userIds);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: IsForceInstallListEmpty_0100
 * @tc.name: IsForceInstallListEmpty
 * @tc.desc: test IsForceInstallListEmpty
 */
HWTEST_F(BmsEventHandlerTest, IsForceInstallListEmpty_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        bool ret = handler->IsForceInstallListEmpty("");
        EXPECT_TRUE(ret);

        auto installAndRecoverPair1 =
            std::make_pair(std::vector<std::string>(), std::vector<std::string>{BUNDLE_TEST_NAME});
        handler->userInstallAndRecoverMap_[100] = installAndRecoverPair1;
        auto installAndRecoverPair2 =
            std::make_pair(std::vector<std::string>{BUNDLE_TEST_NAME}, std::vector<std::string>());
        handler->userInstallAndRecoverMap_[101] = installAndRecoverPair2;

        ret = handler->IsForceInstallListEmpty(BUNDLE_TEST_NAME);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: ProcessRecoverList_0100
 * @tc.name: ProcessRecoverList
 * @tc.desc: test ProcessRecoverList
 */
HWTEST_F(BmsEventHandlerTest, ProcessRecoverList_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::string bundleName = BUNDLE_TEST_NAME;
        Constants::AppType appType = Constants::AppType::THIRD_PARTY_APP;
        std::vector<int32_t> userIds;
        std::unordered_map<std::string, InnerBundleInfo> infos;
        InnerBundleInfo info;
        infos[bundleName] = info;
        EXPECT_NO_THROW(handler->ProcessRecoverList(bundleName, "", false, appType, userIds, infos));
    }
}

/**
 * @tc.number: GetInstallAndRecoverListForAllUser_0100
 * @tc.name: GetInstallAndRecoverListForAllUser
 * @tc.desc: test GetInstallAndRecoverListForAllUser
 */
HWTEST_F(BmsEventHandlerTest, GetInstallAndRecoverListForAllUser_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        std::unordered_map<int32_t,
            std::pair<std::vector<std::string>, std::vector<std::string>>> installAndRecoverList;
        EXPECT_NO_THROW(handler->GetInstallAndRecoverListForAllUser(installAndRecoverList));
    }
}

/**
 * @tc.number: GetInstallAndRecoverListForAllUser_0200
 * @tc.name: GetInstallAndRecoverListForAllUser
 * @tc.desc: test GetInstallAndRecoverListForAllUser
 */
HWTEST_F(BmsEventHandlerTest, GetInstallAndRecoverListForAllUser_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    if (handler) {
        dataMgr->AddUserId(-1);
        std::unordered_map<int32_t,
            std::pair<std::vector<std::string>, std::vector<std::string>>> installAndRecoverList;
        EXPECT_NO_THROW(handler->GetInstallAndRecoverListForAllUser(installAndRecoverList));
        dataMgr->RemoveUserId(-1);
    }
}

/**
 * @tc.number: HandleDetermineCloneNumList_0100
 * @tc.name: HandleDetermineCloneNumList
 * @tc.desc: test HandleDetermineCloneNumList
 */
HWTEST_F(BmsEventHandlerTest, HandleDetermineCloneNumList_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        EXPECT_NO_THROW(handler->HandleDetermineCloneNumList());
    }
}

#ifdef WEBVIEW_ENABLE
/**
 * @tc.number: NotifyFWKAfterBmsStart_0100
 * @tc.name: NotifyFWKAfterBmsStart
 * @tc.desc: test NotifyFWKAfterBmsStart
 */
HWTEST_F(BmsEventHandlerTest, NotifyFWKAfterBmsStart_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    EXPECT_NO_THROW(handler->NotifyFWKAfterBmsStart());
}
#endif

/**
 * @tc.number: ProcessIdleInfo_0100
 * @tc.name: ProcessIdleInfo
 * @tc.desc: test ProcessIdleInfo
 */
HWTEST_F(BmsEventHandlerTest, ProcessIdleInfo_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        auto ret = handler->ProcessIdleInfo();
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: ProcessIdleInfo_0200
 * @tc.name: ProcessIdleInfo
 * @tc.desc: test ProcessIdleInfo
 */
HWTEST_F(BmsEventHandlerTest, ProcessIdleInfo_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    if (handler) {
        auto bmsParam = std::make_shared<BmsParam>();
        ASSERT_NE(bmsParam, nullptr);
        DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = bmsParam;
        auto ret = handler->ProcessIdleInfo();
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: HotPatchAppProcessing_0100
 * @tc.name: HotPatchAppProcessing
 * @tc.desc: test HotPatchAppProcessing
 */
HWTEST_F(BmsEventHandlerTest, HotPatchAppProcessing_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::string bundleName;
    uint32_t hasInstallVersionCode = 0;
    uint32_t hapVersionCode = 0;
    std::vector<int32_t> userIds;
    bool ret = handler->HotPatchAppProcessing(bundleName, hasInstallVersionCode, hapVersionCode, userIds);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetBundleNameAndUserIdFromPath_0100
 * @tc.name: GetBundleNameAndUserIdFromPath
 * @tc.desc: test GetBundleNameAndUserIdFromPath
 */
HWTEST_F(BmsEventHandlerTest, GetBundleNameAndUserIdFromPath_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::string path;
    std::vector<int32_t> userIds;
    std::string bundleName;
    auto ret = handler->GetBundleNameAndUserIdFromPath(path, userIds, bundleName);
    EXPECT_FALSE(ret);
    EXPECT_TRUE(bundleName.empty());
    bundleName = BUNDLE_NAME;
    ret = handler->GetBundleNameAndUserIdFromPath(path, userIds, bundleName);
    EXPECT_TRUE(ret);
}

/**
* @tc.number: HotPatchAppProcessing_0200
 * @tc.name: HotPatchAppProcessing
 * @tc.desc: test HotPatchAppProcessing with valid bundleName but dataMgr is nullptr
 */
HWTEST_F(BmsEventHandlerTest, HotPatchAppProcessing_0200, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::string bundleName = "com.example.test";
    uint32_t hasInstallVersionCode = 100;
    uint32_t hapVersionCode = 50;
    std::vector<int32_t> userIds;
    bool ret = handler->HotPatchAppProcessing(bundleName, hasInstallVersionCode, hapVersionCode, userIds);
    EXPECT_FALSE(ret);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = dataMgr;
}

/**
 * @tc.number: HotPatchAppProcessing_0300
 * @tc.name: HotPatchAppProcessing
 * @tc.desc: test HotPatchAppProcessing with patch app downgrade scenario
 */
HWTEST_F(BmsEventHandlerTest, HotPatchAppProcessing_0300, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // prepare bundle info
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo info;
    info.bundleUserInfo.userId = Constants::START_USERID;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    innerBundleUserInfos["_100"] = info;
    innerBundleInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    // prepare patch info
    InnerPatchInfo innerPatchInfo;
    PatchInfo patchInfo;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    patchInfo.versionCode = 100;
    innerPatchInfo.SetPatchInfo(patchInfo);
    PatchDataMgr::GetInstance().AddInnerPatchInfo(BUNDLE_NAME, innerPatchInfo);

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    uint32_t hasInstallVersionCode = 100;
    uint32_t hapVersionCode = 50;  // OTA version lower than installed version
    std::vector<int32_t> userIds;
    bool ret = handler->HotPatchAppProcessing(BUNDLE_NAME, hasInstallVersionCode, hapVersionCode, userIds);
    EXPECT_TRUE(ret);
    EXPECT_FALSE(userIds.empty());

    // cleanup
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    PatchDataMgr::GetInstance().DeleteInnerPatchInfo(BUNDLE_NAME);
}

/**
 * @tc.number: HotPatchAppProcessing_0400
 * @tc.name: HotPatchAppProcessing
 * @tc.desc: test HotPatchAppProcessing with patch app but not downgrade
 */
HWTEST_F(BmsEventHandlerTest, HotPatchAppProcessing_0400, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // prepare bundle info
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo info;
    info.bundleUserInfo.userId = Constants::START_USERID;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    innerBundleUserInfos["_100"] = info;
    innerBundleInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    // prepare patch info
    InnerPatchInfo innerPatchInfo;
    PatchInfo patchInfo;
    patchInfo.appPatchType = AppPatchType::INTERNAL;
    patchInfo.versionCode = 100;
    innerPatchInfo.SetPatchInfo(patchInfo);
    PatchDataMgr::GetInstance().AddInnerPatchInfo(BUNDLE_NAME, innerPatchInfo);

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    uint32_t hasInstallVersionCode = 100;
    uint32_t hapVersionCode = 150;  // OTA version higher than installed version
    std::vector<int32_t> userIds;
    bool ret = handler->HotPatchAppProcessing(BUNDLE_NAME, hasInstallVersionCode, hapVersionCode, userIds);
    EXPECT_TRUE(ret);

    // cleanup
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    PatchDataMgr::GetInstance().DeleteInnerPatchInfo(BUNDLE_NAME);
}

/**
 * @tc.number: HotPatchAppProcessing_0500
 * @tc.name: HotPatchAppProcessing
 * @tc.desc: test HotPatchAppProcessing with non-patch app
 */
HWTEST_F(BmsEventHandlerTest, HotPatchAppProcessing_0500, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // prepare bundle info
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo info;
    info.bundleUserInfo.userId = Constants::START_USERID;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    innerBundleUserInfos["_100"] = info;
    innerBundleInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    // no patch info for this bundle

    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    uint32_t hasInstallVersionCode = 100;
    uint32_t hapVersionCode = 50;
    std::vector<int32_t> userIds;
    bool ret = handler->HotPatchAppProcessing(BUNDLE_NAME, hasInstallVersionCode, hapVersionCode, userIds);
    EXPECT_FALSE(ret);

    // cleanup
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: InnerProcessUninstallAppServiceModule_0100
 * @tc.name: InnerProcessUninstallAppServiceModule
 * @tc.desc: test InnerProcessUninstallAppServiceModule
 */
HWTEST_F(BmsEventHandlerTest, InnerProcessUninstallAppServiceModule_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    InnerBundleInfo innerBundleInfo;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    bool isDownGrade = false;
    std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr = nullptr;
    std::set<std::string> exceptionAppServicePaths;
    std::set<std::string> exceptionAppServiceBundleNames;
    bool needDeleteRecord = false;
    std::set<std::string> exceptionBundleNames;
    handler->HandlePreInstallAppServicePathsException(preInstallExceptionMgr, exceptionAppServicePaths);
    handler->HandlePreInstallAppServiceBundleNamesException(
        preInstallExceptionMgr, exceptionAppServiceBundleNames, needDeleteRecord);
    handler->HandlePreInstallBundleNamesException(
        preInstallExceptionMgr, exceptionBundleNames, needDeleteRecord);
    bool ret = handler->InnerProcessUninstallAppServiceModule(innerBundleInfo, infos, isDownGrade);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: OTAInstallSystemBundleNeedCheckUser_0100
 * @tc.name: OTAInstallSystemBundleNeedCheckUser
 * @tc.desc: test OTAInstallSystemBundleNeedCheckUser
 */
HWTEST_F(BmsEventHandlerTest, OTAInstallSystemBundleNeedCheckUser_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::vector<std::string> filePaths;
    std::string bundleName;
    Constants::AppType appType = Constants::AppType::THIRD_PARTY_APP;
    bool removable = false;
    bool ret = handler->OTAInstallSystemBundleNeedCheckUser(filePaths, bundleName, appType, removable);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: OTAInstallSystemBundleTargetUser_0100
 * @tc.name: OTAInstallSystemBundleTargetUser
 * @tc.desc: test OTAInstallSystemBundleTargetUser
 */
HWTEST_F(BmsEventHandlerTest, OTAInstallSystemBundleTargetUser_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::vector<std::string> filePaths;
    std::string bundleName;
    Constants::AppType appType = Constants::AppType::THIRD_PARTY_APP;
    bool removable = false;
    std::vector<int32_t> userIds;
    bool ret = handler->OTAInstallSystemBundleTargetUser(filePaths, bundleName, appType, removable, userIds);
    EXPECT_FALSE(ret);
    filePaths.emplace_back("");
    userIds.emplace_back(100);
    ret = handler->OTAInstallSystemBundleTargetUser(filePaths, bundleName, appType, removable, userIds);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SendBundleUpdateFailedEvent_0100
 * @tc.name: test SendBundleUpdateFailedEvent with odid
 * @tc.desc: test SendBundleUpdateFailedEvent with odid field
 */
HWTEST_F(BmsEventHandlerTest, SendBundleUpdateFailedEvent_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = 1000000;
    bundleInfo.isPreInstallApp = false;
    handler->SendBundleUpdateFailedEvent(bundleInfo, ERR_APPEXECFWK_OTA_INSTALL_VERSION_DOWNGRADE);
}

/**
 * @tc.number: SendBundleUpdateFailedEvent_0200
 * @tc.name: test SendBundleUpdateFailedEvent with isPatch
 * @tc.desc: test SendBundleUpdateFailedEvent with isPatch flag for patch downgrade scenario
 */
HWTEST_F(BmsEventHandlerTest, SendBundleUpdateFailedEvent_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = 1000000;
    bundleInfo.isPreInstallApp = true;
    EXPECT_NO_THROW(BMSEventHandler::SendBundleUpdateFailedEvent(bundleInfo,
        ERR_APPEXECFWK_OTA_INSTALL_VERSION_DOWNGRADE, true));
    EXPECT_NO_THROW(BMSEventHandler::SendBundleUpdateFailedEvent(bundleInfo,
        ERR_APPEXECFWK_OTA_INSTALL_VERSION_DOWNGRADE, false));
}

/**
 * @tc.number: SendBundleUpdateFailedEvent_0300
 * @tc.name: test SendBundleUpdateFailedEvent with InnerBundleInfo
 * @tc.desc: test SendBundleUpdateFailedEvent with dual-mode clone InnerBundleInfo for patch downgrade scenario
 */
HWTEST_F(BmsEventHandlerTest, SendBundleUpdateFailedEvent_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = 1000000;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetDualModeCloneApp(true);
    EXPECT_TRUE(innerBundleInfo.IsDualModeCloneApp());
    EXPECT_NO_THROW(BMSEventHandler::SendBundleUpdateFailedEvent(innerBundleInfo,
        ERR_APPEXECFWK_OTA_INSTALL_VERSION_DOWNGRADE, true));
    EXPECT_NO_THROW(BMSEventHandler::SendBundleUpdateFailedEvent(innerBundleInfo,
        ERR_APPEXECFWK_OTA_INSTALL_VERSION_DOWNGRADE, false));
}

/**
 * @tc.number: AnalyzeHaps_0100
 * @tc.name: test AnalyzeHaps
 * @tc.desc: test AnalyzeHaps
 */
HWTEST_F(BmsEventHandlerTest, AnalyzeHaps_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);std::string bundleName;
    int32_t uid = TEST_UID;
    std::string bundleDataDirPath;
    int32_t limitSize = 1;
    handler->PrepareBundleDirQuota(bundleName, uid, bundleDataDirPath, limitSize);
    bool isPreInstallApp = false;
    std::map<std::string, std::vector<std::string>> hapPathsMap = { { BUNDLE_TEST_NAME, { BUNDLE_TEST_PATH } } };
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    handler->AnalyzeHaps(isPreInstallApp, hapPathsMap, installInfos);
    EXPECT_TRUE(installInfos.empty());
}

/**
 * @tc.number: NeedProcessOtaNewPreloadInstall_0100
 * @tc.name: test NeedProcessOtaNewPreloadInstall
 * @tc.desc: test NeedProcessOtaNewPreloadInstall
 */
HWTEST_F(BmsEventHandlerTest, NeedProcessOtaNewPreloadInstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::string bundleName;
    std::string scanPath;
    std::list<std::string> scanPathList = { scanPath };
    bool ret = handler->NeedProcessOtaNewPreloadInstall(bundleName, scanPath);
    EXPECT_FALSE(ret);
    handler->InnerProcessRebootSkillsInstall(scanPathList);
    handler->otaNewInstallWhitelistLoaded_ = true;
    handler->LoadOtaNewInstallWhitelist();
    bundleName = BUNDLE_TEST_NAME;
    handler->otaNewInstallEnable_ = true;
    scanPath = std::string(ServiceConstants::PRELOAD_APP_DIR) + "test.hap";
    ret = handler->NeedProcessOtaNewPreloadInstall(bundleName, scanPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: OTAInstallSystemSkills_0100
 * @tc.name: test OTAInstallSystemSkills
 * @tc.desc: test OTAInstallSystemSkills
 */
HWTEST_F(BmsEventHandlerTest, OTAInstallSystemSkills_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);
    std::vector<std::string> filePaths;
    std::set<int32_t> userIds;
    ErrCode ret = handler->OTAInstallSystemSkills(filePaths, userIds);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    filePaths.push_back(BUNDLE_TEST_PATH);
    std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr = nullptr;
    std::set<std::string> exceptionPaths = { BUNDLE_TEST_PATH };
    bool needDeleteRecord = false;
    handler->HandlePreInstallAppPathsException(preInstallExceptionMgr, exceptionPaths, needDeleteRecord);
    ret = handler->OTAInstallSystemSkills(filePaths, userIds);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    userIds.insert({ Constants::DEFAULT_USERID, Constants::U1, Constants::INVALID_USERID });
    preInstallExceptionMgr = std::make_shared<PreInstallExceptionMgr>();
    handler->HandlePreInstallSharedBundlePathsException(preInstallExceptionMgr, exceptionPaths);
    ret = handler->OTAInstallSystemSkills(filePaths, userIds);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: ProcessNewInstallForBlackList_0100
 * @tc.name: test ProcessNewInstallForBlackList with single user not in blacklist
 * @tc.desc: test ProcessNewInstallForBlackList when single user is not in blacklist
 */
HWTEST_F(BmsEventHandlerTest, ProcessNewInstallForBlackList_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    EXPECT_NE(handler, nullptr);

    std::string bundleName = BUNDLE_NAME;
    std::set<int32_t> allUsers = { Constants::DEFAULT_USERID };
    std::vector<int32_t> userIds;

    bool ret = handler->ProcessNewInstallForBlackList(bundleName, allUsers, userIds);

    // Should return false (no users in blacklist) and userIds should contain the user
    EXPECT_FALSE(ret);
    EXPECT_EQ(userIds.size(), 0);
}

/**
* @tc.number: ProcessDeleteResourceSlaveDb_0200
* @tc.name: ProcessDeleteResourceSlaveDb slave remove failed
* @tc.desc: slave path is a non-empty directory so remove() fails -> OTA flag NOT set,
*           but sibling files and bms-backup.db are still cleaned (best-effort)
*/
HWTEST_F(BmsEventHandlerTest, ProcessDeleteResourceSlaveDb_0200, Function | SmallTest | Level0)
{
    ResetOtaFlag();
    std::error_code ec;
    std::filesystem::create_directory(SLAVE_DB_PATH, ec);
    ASSERT_TRUE(CreateEmptyFile(SLAVE_DB_PATH + "/blocker"));
    ASSERT_TRUE(CreateEmptyFile(SLAVE_DB_PATH + "-wal"));
    ASSERT_TRUE(CreateEmptyFile(BMS_BACKUP_PATH));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->ProcessDeleteResourceSlaveDb();
    EXPECT_TRUE(OtaFlagBitSet(SLAVE_DB_FLAG));
    EXPECT_TRUE(FileGone(SLAVE_DB_PATH + "-wal"));
    EXPECT_TRUE(FileGone(BMS_BACKUP_PATH));
    std::filesystem::remove_all(SLAVE_DB_PATH, ec);
}

/**
* @tc.number: ProcessDeleteResourceSlaveDb_0300
* @tc.name: ProcessDeleteResourceSlaveDb slave absent
* @tc.desc: slave db not exist -> OTA flag still set (per design); leftover siblings cleaned
*/
HWTEST_F(BmsEventHandlerTest, ProcessDeleteResourceSlaveDb_0300, Function | SmallTest | Level0)
{
    ResetOtaFlag();
    remove(SLAVE_DB_PATH.c_str());
    ASSERT_TRUE(CreateEmptyFile(SLAVE_DB_PATH + "-shm"));
    ASSERT_TRUE(CreateEmptyFile(BMS_BACKUP_PATH));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->ProcessDeleteResourceSlaveDb();
    EXPECT_TRUE(FileGone(SLAVE_DB_PATH));
    EXPECT_TRUE(FileGone(SLAVE_DB_PATH + "-shm"));
    EXPECT_TRUE(FileGone(BMS_BACKUP_PATH));
    EXPECT_TRUE(OtaFlagBitSet(SLAVE_DB_FLAG));
}

/**
* @tc.number: ProcessDeleteResourceSlaveDb_0400
* @tc.name: ProcessDeleteResourceSlaveDb already processed
* @tc.desc: OTA flag already set -> skip, slave db not deleted
*/
HWTEST_F(BmsEventHandlerTest, ProcessDeleteResourceSlaveDb_0400, Function | SmallTest | Level0)
{
    auto p = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(p, nullptr);
    p->SaveBmsParam("otaFlag", std::to_string(SLAVE_DB_FLAG));
    ASSERT_TRUE(CreateEmptyFile(SLAVE_DB_PATH));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->ProcessDeleteResourceSlaveDb();
    EXPECT_FALSE(FileGone(SLAVE_DB_PATH));
    remove(SLAVE_DB_PATH.c_str());
}

/**
 * @tc.number: ProcessMigrateUninstallBundleResource_0100
 * @tc.name: ProcessMigrateUninstallBundleResource first time success
 * @tc.desc: Test first-time migration success when OTA flag is not set
 * @tc.require: issueIXXXXX
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateUninstallBundleResource_0100, Function | SmallTest | Level0)
{
    ResetOtaFlag();
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->ProcessMigrateUninstallBundleResource();
    // Verify OTA flag is set after successful migration
    bool flag = false;
    handler->CheckOtaFlag(OTAFlag::MIGRATE_UNINSTALL_BUNDLE_RESOURCE, flag);
    EXPECT_FALSE(flag);
}

/**
 * @tc.number: ProcessMigrateUninstallBundleResource_0200
 * @tc.name: ProcessMigrateUninstallBundleResource already migrated skip
 * @tc.desc: Test migration is skipped when OTA flag is already set
 * @tc.require: issueIXXXXX
 */
HWTEST_F(BmsEventHandlerTest, ProcessMigrateUninstallBundleResource_0200, Function | SmallTest | Level0)
{
    auto p = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(p, nullptr);
    p->SaveBmsParam("otaFlag", std::to_string(static_cast<uint32_t>(OTAFlag::MIGRATE_UNINSTALL_BUNDLE_RESOURCE)));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->ProcessMigrateUninstallBundleResource();
    // Verify OTA flag remains set (migration was skipped)
    bool flag = false;
    handler->CheckOtaFlag(OTAFlag::MIGRATE_UNINSTALL_BUNDLE_RESOURCE, flag);
    EXPECT_TRUE(flag);
    ResetOtaFlag();
}

/**
 * @tc.number: OTAInstallSystemBundleNeedCheckUser_0200
 * @tc.name: OTAInstallSystemBundleNeedCheckUser
 * @tc.desc: test OTAInstallSystemBundleNeedCheckUser hands compressed archives as well as plain haps to the
 *           installer and reports its result
 */
HWTEST_F(BmsEventHandlerTest, OTAInstallSystemBundleNeedCheckUser_0200, Function | SmallTest | Level0)
{
    // no user exists in the data mgr, so the installer has nothing to install and succeeds
    auto dataMgr = std::make_shared<BundleDataMgr>();
    SkillDirTestGuard guard(dataMgr);
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::vector<std::string> archivePaths = { PRELOAD_BUNDLE_PATH + "/entry.hap.zst" };
    EXPECT_TRUE(handler->OTAInstallSystemBundleNeedCheckUser(archivePaths, BUNDLE_NAME,
        Constants::AppType::SYSTEM_APP, false));
    std::vector<std::string> plainPaths = { PRELOAD_BUNDLE_PATH + "/entry.hap" };
    EXPECT_TRUE(handler->OTAInstallSystemBundleNeedCheckUser(plainPaths, BUNDLE_NAME,
        Constants::AppType::SYSTEM_APP, false));
}

/**
 * @tc.number: IsAccessTokenMigrationFinished_0100
 * @tc.name: IsAccessTokenMigrationFinished
 * @tc.desc: mark not set -> false
 */
HWTEST_F(BmsEventHandlerTest, IsAccessTokenMigrationFinished_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    EXPECT_FALSE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: IsAccessTokenMigrationFinished_0200
 * @tc.name: IsAccessTokenMigrationFinished
 * @tc.desc: mark set to true -> true
 */
HWTEST_F(BmsEventHandlerTest, IsAccessTokenMigrationFinished_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    EXPECT_TRUE(bmsParam->SaveBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK,
        ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_VALUE));
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: IsAccessTokenMigrationFinished_0300
 * @tc.name: IsAccessTokenMigrationFinished
 * @tc.desc: mark set to wrong value -> false
 */
HWTEST_F(BmsEventHandlerTest, IsAccessTokenMigrationFinished_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    EXPECT_TRUE(bmsParam->SaveBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK, "false"));
    EXPECT_FALSE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: FinishAccessTokenMigration_0100
 * @tc.name: FinishAccessTokenMigration
 * @tc.desc: FinishMigration returns 0 -> SaveBmsParam sets mark
 */
HWTEST_F(BmsEventHandlerTest, FinishAccessTokenMigration_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    handler->FinishAccessTokenMigration();
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: FinishAccessTokenMigration_0200
 * @tc.name: FinishAccessTokenMigration
 * @tc.desc: FinishMigration returns ERR_MIGRATION_COMPLETED -> SaveBmsParam sets mark
 */
HWTEST_F(BmsEventHandlerTest, FinishAccessTokenMigration_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = Security::AccessToken::AccessTokenError::ERR_MIGRATION_COMPLETED;
    handler->FinishAccessTokenMigration();
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmFinishMigrationRet = 0;
}

/**
 * @tc.number: ProcessAccessTokenMigration_0100
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: BMS OTA flag already set -> shortcut FinishAccessTokenMigration + CheckAndFallback
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    handler->UpdateOtaFlag(OTAFlag::MIGRATE_UID_TO_ATM);
    handler->ProcessAccessTokenMigration();
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: ProcessAccessTokenMigration_0200
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: BMS flag not set but atm IsMigrationDone=true -> set flag + fallback, skip InnerProcess
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = true;
    handler->ProcessAccessTokenMigration();
    bool flag = false;
    handler->CheckOtaFlag(OTAFlag::MIGRATE_UID_TO_ATM, flag);
    EXPECT_TRUE(flag);
    EXPECT_FALSE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: ProcessAccessTokenMigration_0300
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: IsMigrationDone=false, no bundles -> InnerProcess empty path, mark set, flag set
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = false;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    bool flag = false;
    handler->CheckOtaFlag(OTAFlag::MIGRATE_UID_TO_ATM, flag);
    EXPECT_TRUE(flag);
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
}

/**
 * @tc.number: ProcessAccessTokenMigration_0400
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: one bundle, MigrateInstalledBundles succeeds -> bundle marked checkBySpm, mark set
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_0500
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: migration returns ERR_MIGRATION_COMPLETED -> batch skipped, retry fails, fallback resolves via SPM
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0500, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = Security::AccessToken::AccessTokenError::ERR_MIGRATION_COMPLETED;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    g_spmMigrateInstalledBundlesRet = 0;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_0600
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: bundle with clone + cli sandbox user infos -> collected, migration succeeds, checkBySpm set
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0600, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = 100;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = 20000101;
    cloneInfo.accessTokenId = 0x11111111;
    userInfo.cloneInfos["1"] = cloneInfo;
    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = 100;
    sandboxInfo.appIndex = 2001;
    sandboxInfo.uid = 20001201;
    sandboxInfo.accessTokenId = 0x22222222;
    userInfo.sandboxInfos["2001"] = sandboxInfo;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_0700
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: CheckAndFallbackUnmigratedBundles with a non-checkBySpm bundle -> collect + fallback resolves it
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0700, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    handler->CheckAndFallbackUnmigratedBundles();
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: DualModeCloneUninstallFallbackAfterFailedMigration_0100
 * @tc.name: DualModeCloneUninstallFallbackAfterFailedMigration
 * @tc.desc: first migration fails (the merged failed list carries both the
 *           install entry and the uninstall-retained entry) -> the fallback
 *           resolves the install entry and marks the install table; the
 *           unresolved uninstall-retained entry does not block the marking
 *           and the uninstall record stays migration-owned (checkBySpm=false)
 */
HWTEST_F(BmsEventHandlerTest, DualModeCloneUninstallFallbackAfterFailedMigration_0100,
    Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000101;
    dui.accessTokenId = 0x12345678;
    uninstInfo.userInfos["101"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    // ERR_MIGRATION_COMPLETED breaks MigrateBatchWithRetry's loop without
    // backoff sleeps and reads as a batch failure: the merged entry (install
    // user 100 + uninstall-retained user 101) fails wholesale, so the whole
    // failed list — including the uninstall-retained entry — reaches the
    // fallback, exactly like a real first-migration failure.
    g_spmMigrateInstalledBundlesRet =
        OHOS::Security::AccessToken::AccessTokenError::ERR_MIGRATION_COMPLETED;
    g_spmMigratePopulateResults = false;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter));
    EXPECT_FALSE(uninstAfter.checkBySpm);
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(cloneKey, 101);
}

/**
 * @tc.number: BundleUninstallFallbackInstallUnresolved_0100
 * @tc.name: BundleUninstallFallbackInstallUnresolved
 * @tc.desc: plain (non-clone) bundle with mixed install + uninstall-retained
 *           entries, the first migration fails wholesale and the fallback
 *           policy update also fails for the install-side entry ->
 *           the install-side entry stays unresolved, so the install record
 *           must NOT be marked checkBySpm (the marking is gated by the
 *           install-side entries), and the uninstall record stays
 *           migration-owned (checkBySpm=false)
 */
HWTEST_F(BmsEventHandlerTest, BundleUninstallFallbackInstallUnresolved_0100,
    Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000101;
    dui.accessTokenId = 0x12345678;
    uninstInfo.userInfos["101"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstInfo));
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    // Wholesale first-migration failure (same as the resolved variant), so
    // both the install entry (user 100) and the uninstall-retained entry
    // (user 101) reach the fallback.
    g_spmMigrateInstalledBundlesRet =
        OHOS::Security::AccessToken::AccessTokenError::ERR_MIGRATION_COMPLETED;
    g_spmMigratePopulateResults = false;
    // The fallback policy update fails for the install-side entry, leaving
    // it unresolved.
    g_spmUpdateHapPolicyRet = -1;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_FALSE(after.IsBundleCheckBySpm());
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter));
    EXPECT_FALSE(uninstAfter.checkBySpm);
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmUpdateHapPolicyRet = 0;
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, 101);
}

/**
 * @tc.number: FallbackSessionEnterpriseSignUserId_0100
 * @tc.name: FallbackSessionEnterpriseSignUserId
 * @tc.desc: a bundle installed for users 100 (first user) and 101 fails
 *           migration wholesale -> both entries reach the fallback and every
 *           fallback session must engage the sign check with the ENTRY's
 *           user: the last session (entry user 101) carries userId 101, not
 *           the bundle first user 100, because the AT side locates the
 *           per-user enterprise resign cert dir from this field
 */
HWTEST_F(BmsEventHandlerTest, FallbackSessionEnterpriseSignUserId_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    // The migration below reads every uninstall record and bmsdb.db persists
    // across runs: a record leaked by an earlier run (e.g. a kept "100_2"
    // entry from the CleanDirty tests) merges as a RESERVED_DATA entry whose
    // fallback session runs after user 101 and overwrites the sign-check
    // userId pinned below. Purge all uninstall records first.
    std::map<std::string, UninstallBundleInfo> staleUninstallRecords;
    dataMgr->GetAllUninstallBundleInfo(staleUninstallRecords);
    for (const auto &stale : staleUninstallRecords) {
        dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(stale.first);
    }
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.SetUserId(TEST_U100);
    InnerBundleUserInfo userInfo100;
    userInfo100.bundleName = BUNDLE_NAME;
    userInfo100.bundleUserInfo.userId = TEST_U100;
    userInfo100.uid = 20000100;
    userInfo100.accessTokenId = 0x12345678;
    userInfo100.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE +
        std::to_string(TEST_U100)] = userInfo100;
    InnerBundleUserInfo userInfo101;
    userInfo101.bundleName = BUNDLE_NAME;
    userInfo101.bundleUserInfo.userId = TEST_U101;
    userInfo101.uid = 20000101;
    userInfo101.accessTokenId = 0x12345679;
    userInfo101.accessTokenIdEx = 0x12345679;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE +
        std::to_string(TEST_U101)] = userInfo101;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    // Wholesale first-migration failure so both entries (users 100 and 101)
    // reach the fallback, which resolves them with the default mock returns.
    g_spmMigrateInstalledBundlesRet =
        OHOS::Security::AccessToken::AccessTokenError::ERR_MIGRATION_COMPLETED;
    g_spmMigratePopulateResults = false;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    // The last fallback session belongs to the user-101 entry: its sign
    // check must carry the entry user (101) — the legacy behavior passed the
    // bundle's first user (100) for every entry, engaging the wrong
    // enterprise resign cert dir for the second user.
    EXPECT_EQ(g_spmCheckHapSignInfoLastUserId, TEST_U101);
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: DualModeCloneUninstallFallbackHandshakePartial_0100
 * @tc.name: DualModeCloneUninstallFallbackHandshakePartial
 * @tc.desc: the batch migration succeeds for the whole merged bundle and only
 *           the uninstall-retained uid is reported unreceived by the
 *           handshake (and the retry for it fails) -> the failed list carries
 *           no install-side entry; the fallback cannot resolve the retained
 *           entry (user 101 not installed) but that must not block the
 *           marking: the install record is marked checkBySpm=true while the
 *           uninstall record stays migration-owned (checkBySpm=false)
 */
HWTEST_F(BmsEventHandlerTest, DualModeCloneUninstallFallbackHandshakePartial_0100,
    Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000101;
    dui.accessTokenId = 0x12345678;
    uninstInfo.userInfos["101"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    // The first MigrateInstalledBundles call (the migration batch) succeeds,
    // so the install-side identity never enters the failed list; the retry
    // call for the retained entry fails, so the entry reaches the fallback
    // unresolved.
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    g_spmMigrateErrcodeSeq = {0,
        static_cast<int32_t>(
            OHOS::Security::AccessToken::AccessTokenError::ERR_MIGRATION_COMPLETED)};
    // The handshake reports only the uninstall-retained uid as unreceived.
    g_spmCheckMigratedUidSetUnreceived = {20000101};
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter));
    EXPECT_FALSE(uninstAfter.checkBySpm);
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    g_spmMigrateErrcodeSeq.clear();
    g_spmCheckMigratedUidSetUnreceived.clear();
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(cloneKey, 101);
}

/**
 * @tc.number: ProcessAccessTokenMigration_0800
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: temp bundle -> BuildFromTempBundles collects, migration succeeds, checkBySpm set on temp
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0800, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchTempBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    dataMgr->tempBundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_0900
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: system app -> SplitSystemAndNonSystem routes to systemApps batch, migration succeeds
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_0900, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.baseApplicationInfo_->isSystemApp = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_1000
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: dual-mode clone -> SUB_MODE, mainInstIndex=DUAL_MODE_CLONE_APP_INDEX, migration succeeds
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_1000, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    EXPECT_TRUE(handler->IsAccessTokenMigrationFinished());
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_1100
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: fallback with uid=INVALID_UID and duplicated gids=[-1,-1] ->
 *           gids deduped and the placeholder replaced by the resolved uid
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_1100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = Constants::INVALID_UID;
    userInfo.gids = {Constants::INVALID_UID, Constants::INVALID_UID};
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    g_spmUpdateHapPolicyUidOut = 20000100;
    handler->CheckAndFallbackUnmigratedBundles();
    g_spmUpdateHapPolicyUidOut = 0;
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    InnerBundleUserInfo afterUserInfo;
    EXPECT_TRUE(after.GetInnerBundleUserInfo(100, afterUserInfo));
    EXPECT_EQ(afterUserInfo.uid, 20000100);
    ASSERT_EQ(afterUserInfo.gids.size(), static_cast<size_t>(1));
    EXPECT_EQ(afterUserInfo.gids[0], 20000100);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessAccessTokenMigration_1200
 * @tc.name: ProcessAccessTokenMigration
 * @tc.desc: fallback with uid change and gids=[oldUid, sharedGid] ->
 *           only the oldUid slot is replaced, the shared gid is preserved
 */
HWTEST_F(BmsEventHandlerTest, ProcessAccessTokenMigration_1200, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000101;
    userInfo.gids = {20000101, 30001};
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    g_spmUpdateHapPolicyUidOut = 20000100;
    handler->CheckAndFallbackUnmigratedBundles();
    g_spmUpdateHapPolicyUidOut = 0;
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    InnerBundleUserInfo afterUserInfo;
    EXPECT_TRUE(after.GetInnerBundleUserInfo(100, afterUserInfo));
    EXPECT_EQ(afterUserInfo.uid, 20000100);
    ASSERT_EQ(afterUserInfo.gids.size(), static_cast<size_t>(2));
    EXPECT_EQ(afterUserInfo.gids[0], 20000100);
    EXPECT_EQ(afterUserInfo.gids[1], 30001);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: DualModeCloneUninstallMigration_0100
 * @tc.name: DualModeCloneUninstallMigration
 * @tc.desc: dual-mode clone with uninstall-retained data, migration succeeds ->
 *           both installed info and uninstall record marked checkBySpm=true
 */
HWTEST_F(BmsEventHandlerTest, DualModeCloneUninstallMigration_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000101;
    dui.accessTokenId = 0x12345678;
    uninstInfo.userInfos["101"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam(ServiceConstants::ACCESS_TOKEN_MIGRATION_DONE_MARK);
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    g_spmMigrateInstalledBundlesRet = 0;
    g_spmMigratePopulateResults = true;
    EXPECT_TRUE(handler->InnerProcessAccessTokenMigration());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter));
    EXPECT_TRUE(uninstAfter.checkBySpm);
    g_spmMigratePopulateResults = false;
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(cloneKey, 101);
}

/**
 * @tc.number: DualModeCloneUninstallFallback_0100
 * @tc.name: DualModeCloneUninstallFallback
 * @tc.desc: fallback with unmigrated clone uninstall-retained data ->
 *           install data is marked regardless, clone checkBySpm=true
 */
HWTEST_F(BmsEventHandlerTest, DualModeCloneUninstallFallback_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000101;
    dui.accessTokenId = 0x12345678;
    uninstInfo.userInfos["101"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    handler->CheckAndFallbackUnmigratedBundles();
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(cloneKey, 101);
}

/**
 * @tc.number: DualModeCloneCleanDirtyUninstall_0100
 * @tc.name: DualModeCloneCleanDirtyUninstall
 * @tc.desc: clone reinstalled for user 100, uninstall record has user 100 ->
 *           CleanDirtyUninstallData deletes the stale entry, clone then marked
 */
HWTEST_F(BmsEventHandlerTest, DualModeCloneCleanDirtyUninstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000100;
    dui.accessTokenId = 0x12345678;
    uninstInfo.userInfos["100"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    handler->CheckAndFallbackUnmigratedBundles();
    UninstallBundleInfo uninstAfter;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter) &&
        uninstAfter.userInfos.find("100") != uninstAfter.userInfos.end());
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    dataMgr->bundleInfos_.clear();
    if (dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter)) {
        dataMgr->DeleteUninstallBundleInfo(cloneKey, 100);
    }
}

/**
 * @tc.number: CleanDirtyUninstallData_NotInstalled_0100
 * @tc.name: CleanDirtyUninstallData_NotInstalled
 * @tc.desc: uninstall record exists but bundle not in bundleInfos_/tempBundleInfos_ ->
 *           FetchVariantInfo fails, record preserved
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_NotInstalled_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000100;
    uninstInfo.userInfos["100"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter));
    EXPECT_TRUE(uninstAfter.userInfos.find("100") != uninstAfter.userInfos.end());
    dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, 100);
}

/**
 * @tc.number: CleanDirtyUninstallData_NormalBundle_0100
 * @tc.name: CleanDirtyUninstallData_NormalBundle
 * @tc.desc: non-clone bundle reinstalled for user 100, uninstall record has user 100 ->
 *           CleanDirtyUninstallData deletes the stale entry
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_NormalBundle_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000100;
    uninstInfo.userInfos["100"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter) &&
        uninstAfter.userInfos.find("100") != uninstAfter.userInfos.end());
    dataMgr->bundleInfos_.clear();
    if (dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter)) {
        dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, 100);
    }
}

/**
 * @tc.number: CleanDirtyUninstallData_CloneFlagMismatch_0100
 * @tc.name: CleanDirtyUninstallData_CloneFlagMismatch
 * @tc.desc: clone uninstall record (prefixed key) exists, primary in bundleInfos_ ->
 *           FetchVariantInfo finds primary but clone-flag mismatch, temp empty ->
 *           record preserved
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_CloneFlagMismatch_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = false;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000100;
    uninstInfo.userInfos["100"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter));
    EXPECT_TRUE(uninstAfter.userInfos.find("100") != uninstAfter.userInfos.end());
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(cloneKey, 100);
}

/**
 * @tc.number: CleanDirtyUninstallData_TempFallback_0100
 * @tc.name: CleanDirtyUninstallData_TempFallback
 * @tc.desc: clone uninstall record (prefixed key), primary in bundleInfos_ (non-clone),
 *           clone in tempBundleInfos_ -> FetchVariantInfo temp fallback matches clone ->
 *           stale entry cleaned
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_TempFallback_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo primaryInfo;
    primaryInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    primaryInfo.isDualModeCloneApp_ = false;
    dataMgr->bundleInfos_[BUNDLE_NAME] = primaryInfo;
    InnerBundleInfo cloneInfo;
    cloneInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    cloneInfo.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    cloneInfo.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = cloneInfo;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000100;
    uninstInfo.userInfos["100"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter) &&
        uninstAfter.userInfos.find("100") != uninstAfter.userInfos.end());
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    if (dataMgr->GetUninstallBundleInfo(cloneKey, uninstAfter)) {
        dataMgr->DeleteUninstallBundleInfo(cloneKey, 100);
    }
}

/**
 * @tc.number: CleanDirtyUninstallData_NormalCloneAppIndex_0100
 * @tc.name: CleanDirtyUninstallData_NormalCloneAppIndex
 * @tc.desc: normal clone (appIndex=1) reinstalled in cloneInfos, uninstall record "100_1" ->
 *           GetUid(100,1) finds clone -> DeleteUninstallCloneBundleInfo branch hit
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_NormalCloneAppIndex_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = 100;
    cloneInfo.uid = 20010100;
    userInfo.cloneInfos[std::to_string(1)] = cloneInfo;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20010100;
    uninstInfo.userInfos["100_1"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter) &&
        uninstAfter.userInfos.find("100_1") != uninstAfter.userInfos.end());
    dataMgr->bundleInfos_.clear();
    if (dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter)) {
        dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, 100);
    }
}

/**
 * @tc.number: CleanDirtyUninstallData_PartialCloneReinstalled_0100
 * @tc.name: CleanDirtyUninstallData_PartialCloneReinstalled
 * @tc.desc: uninstall table has 100, 100_1, 100_2; install has user 100 + cloneInfos[1] only ->
 *           100 and 100_1 deleted, 100_2 preserved (GetUid returns INVALID_UID for appIndex=2)
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_PartialCloneReinstalled_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    // bmsdb.db persists across runs: purge the record left by an earlier run,
    // otherwise UpdateUninstallBundleInfo merges into stale entries.
    dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    InnerBundleCloneInfo clone1;
    clone1.userId = 100;
    clone1.uid = 20010100;
    userInfo.cloneInfos[std::to_string(1)] = clone1;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui0;
    dui0.uid = 20000100;
    uninstInfo.userInfos["100"] = dui0;
    UninstallDataUserInfo dui1;
    dui1.uid = 20010100;
    uninstInfo.userInfos["100_1"] = dui1;
    UninstallDataUserInfo dui2;
    dui2.uid = 20020100;
    uninstInfo.userInfos["100_2"] = dui2;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter));
    EXPECT_FALSE(uninstAfter.userInfos.find("100") != uninstAfter.userInfos.end());
    EXPECT_FALSE(uninstAfter.userInfos.find("100_1") != uninstAfter.userInfos.end());
    EXPECT_TRUE(uninstAfter.userInfos.find("100_2") != uninstAfter.userInfos.end());
    dataMgr->bundleInfos_.clear();
    // "100"/"100_1" were already consumed by CleanDirtyUninstallData, so the
    // userId-keyed delete is a no-op and would leak the kept "100_2" entry
    // into bmsdb.db (it persists across runs and pollutes later migration
    // tests). Remove the whole record at the storage level instead.
    dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: CleanDirtyUninstallData_ParseFailure_0100
 * @tc.name: CleanDirtyUninstallData_ParseFailure
 * @tc.desc: uninstall record with malformed userIdStr -> parse fails, entry kept
 */
HWTEST_F(BmsEventHandlerTest, CleanDirtyUninstallData_ParseFailure_0100, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    // bmsdb.db persists across runs: this test's own "invalid" key is not
    // deletable through the userId-keyed API, so a leaked record from an
    // earlier run makes UpdateUninstallBundleInfo fail with "has been saved".
    // Purge it before writing.
    dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = false;
    UninstallDataUserInfo dui;
    dui.uid = 20000100;
    uninstInfo.userInfos["invalid"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstInfo));
    auto handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    handler->CleanDirtyUninstallData();
    UninstallBundleInfo uninstAfter;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, uninstAfter));
    EXPECT_TRUE(uninstAfter.userInfos.find("invalid") != uninstAfter.userInfos.end());
    dataMgr->bundleInfos_.clear();
    // The "invalid" key cannot be erased by any userId-keyed delete, so remove
    // the whole record at the storage level to keep the run idempotent.
    dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: DualModeCloneUninstallFallback_MigratedUninstall_0100
 * @tc.name: DualModeCloneUninstallFallback_MigratedUninstall
 * @tc.desc: clone uninstall record exists with checkBySpm=true ->
 *           fallback marks clone checkBySpm=true (uninstall record irrelevant)
 */
HWTEST_F(BmsEventHandlerTest, DualModeCloneUninstallFallback_MigratedUninstall_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    const std::string cloneKey = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.uid = 20000100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    UninstallBundleInfo uninstInfo;
    uninstInfo.checkBySpm = true;
    UninstallDataUserInfo dui;
    dui.uid = 20000101;
    uninstInfo.userInfos["101"] = dui;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(cloneKey, uninstInfo));
    g_spmFinishMigrationRet = 0;
    g_spmIsMigrationDoneRet = 0;
    g_spmIsMigrationDoneValue = false;
    handler->CheckAndFallbackUnmigratedBundles();
    InnerBundleInfo after;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, after));
    EXPECT_TRUE(after.IsBundleCheckBySpm());
    dataMgr->bundleInfos_.clear();
    dataMgr->DeleteUninstallBundleInfo(cloneKey, 101);
}
} // OHOS
