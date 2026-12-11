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

#include <csignal>
#include <dirent.h>
#include <fcntl.h>
#include <future>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "bundle_installer_interface.h"
#include "bundle_mgr_interface.h"
#include "iservice_registry.h"
#include "reconcile_cache_parser.h"
#include "status_receiver_host.h"
#include "system_ability_definition.h"

using namespace testing::ext;

namespace {
const std::string HAP_PATH = "/data/test/bms_bundle/bmsThirdBundle1.hap";
const std::string BUNDLE_NAME = "com.third.hiworld.example1";
// Facts of the install resource (stThirdBundle/bmsThirdBundle1):
// entry module "com.third.hiworld.example.h1", entry ability "bmsThirdBundle_A1".
const std::string MODULE_NAME = "com.third.hiworld.example.h1";
const std::string ABILITY_NAME = "bmsThirdBundle_A1";
const std::string OPERATION_SUCCESS = "Success";
// The raw message the BMS reports back through the status receiver for a
// successful install/uninstall is "[SUCCESS]" — NOT the suite-facing
// OPERATION_SUCCESS string above. StatusReceiverImpl::GetResultMsg() performs
// this normalization (same translation as bms_install_system_test).
const std::string MSG_SUCCESS = "[SUCCESS]";
// Prefix GetResultMsg() reports for a failed (or timed-out) result.
const std::string OPERATION_FAILURE = "Failure";
// Upper bound (seconds) for waiting on the asynchronous OnFinished callback:
// without it a lost callback (e.g. installs killed before the reply) would
// block the suite forever (bms_install_system_test uses the same bound).
const int TIMEOUT = 10;
// Cache layout on device (v11 ADR-14, single shared copy per bundle):
// /data/service/el1/public/bms/bundle_cache/public/<effective bundle name>.cache
const std::string CACHE_ROOT_DIR = "/data/service/el1/public/bms/bundle_cache";
const int32_t USER_ID = 100;
const std::string PUBLIC_DIR = CACHE_ROOT_DIR + "/public";
const std::string CACHE_FILE = PUBLIC_DIR + "/" + BUNDLE_NAME + ".cache";
// Suffix of the intermediate file WriteReconcileCache stages before the
// rename replace; leftover <prefix>*.tmp files are how the tests observe
// interrupted writes.
const std::string TMP_FILE_SUFFIX = ".tmp";
// Timing knobs: delay for the install to reach the installd interaction
// window before the kill, and the wait between recovery retries for the
// on-demand installs process to respawn.
const int KILL_INSTALLS_DELAY_MS = 200;
const int INSTALLS_RESTART_WAIT_S = 2;
const int32_t INSTALL_RETRY_COUNT = 3;
const uint32_t GET_INFO_FLAGS =
    static_cast<uint32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION) |
    static_cast<uint32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
    static_cast<uint32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY);
// Cross-app shared HSP resource staged by the framework test setup (same
// resource family as bms_install_external_hsp_so_test): a single-version
// shared HSP driven through the by-uninstallParam interface.
const std::string HSP_SHARED_DIR = "/data/test/testHspSo/hspASystemtestFeature1/";
const std::string HSP_SHARED_NAME = "com.example.hspsotest";
}  // namespace

namespace OHOS {
namespace AppExecFwk {
class StatusReceiverImpl : public StatusReceiverHost {
public:
    StatusReceiverImpl()
    {
        APP_LOGI("create status receiver instance");
    }
    virtual ~StatusReceiverImpl()
    {
        APP_LOGI("destroy status receiver instance");
    }
    virtual void OnStatusNotify(const int progress) override
    {
        APP_LOGI("OnStatusNotify");
    }
    virtual void OnFinished(const int32_t resultCode, const std::string &resultMsg) override
    {
        APP_LOGD("on finished result is %{public}d, %{public}s", resultCode, resultMsg.c_str());
        resultMsgSignal_.set_value(resultMsg);
    }
    std::string GetResultMsg() const
    {
        auto future = resultMsgSignal_.get_future();
        std::chrono::seconds timeout(TIMEOUT);
        if (future.wait_for(timeout) == std::future_status::timeout) {
            return OPERATION_FAILURE + " timeout";
        }
        std::string resultMsg = future.get();
        if (resultMsg == MSG_SUCCESS) {
            return OPERATION_SUCCESS;
        }
        return OPERATION_FAILURE + resultMsg;
    }

private:
    mutable std::promise<std::string> resultMsgSignal_;

    DISALLOW_COPY_AND_MOVE(StatusReceiverImpl);
};

class BmsCacheFileLifecycleTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static bool InstallBundle(const std::string &hapPath);
    static bool UninstallBundle(const std::string &bundleName);
    static sptr<IBundleMgr> GetBundleMgrProxy();
    static bool GetInfo(const std::string &bundleName, BundleInfo &info);
    static void CheckRecordMatchesBundleInfo(const ReconcileCacheRecord &record, const BundleInfo &info);
    static int CountCacheFilesWithPrefix(const std::string &prefix);
    static int CountTmpFilesWithPrefix(const std::string &prefix);
    static pid_t FindInstallsPid();
    static bool ParseCache(ReconcileCacheRecord &record, std::string &error);
    static bool InstallSharedBundle(const std::string &dir);
    static std::string UninstallSharedByParam(const std::string &bundleName, int32_t versionCode);
    static int CountCacheFilesUnderRoot(const std::string &prefix);
    static bool FindCacheFileUnderRoot(const std::string &bundleName, std::string &path);
    static void CheckRecordMatchesSharedBundle(const ReconcileCacheRecord &record, const BundleInfo &info);

private:
    static sptr<IBundleInstaller> GetInstallerProxy();
};

void BmsCacheFileLifecycleTest::SetUpTestCase() {}

void BmsCacheFileLifecycleTest::TearDownTestCase() {}

void BmsCacheFileLifecycleTest::SetUp()
{
    // Best effort cleanup so every case starts from "not installed"; the
    // result is irrelevant (not installed -> error message, installed -> ok).
    UninstallBundle(BUNDLE_NAME);
}

void BmsCacheFileLifecycleTest::TearDown() {}

sptr<IBundleMgr> BmsCacheFileLifecycleTest::GetBundleMgrProxy()
{
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (!systemAbilityManager) {
        APP_LOGE("fail to get system ability mgr.");
        return nullptr;
    }
    sptr<IRemoteObject> remoteObject = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (!remoteObject) {
        APP_LOGE("fail to get bundle manager proxy.");
        return nullptr;
    }
    return iface_cast<IBundleMgr>(remoteObject);
}

sptr<IBundleInstaller> BmsCacheFileLifecycleTest::GetInstallerProxy()
{
    sptr<IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    if (!bundleMgrProxy) {
        APP_LOGE("bundle mgr proxy is nullptr.");
        return nullptr;
    }
    sptr<IBundleInstaller> installerProxy = bundleMgrProxy->GetBundleInstaller();
    if (!installerProxy) {
        APP_LOGE("fail to get bundle installer proxy");
        return nullptr;
    }
    return installerProxy;
}

bool BmsCacheFileLifecycleTest::InstallBundle(const std::string &hapPath)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("get bundle installer failed.");
        return false;
    }
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = USER_ID;
    sptr<StatusReceiverImpl> statusReceiver = new (std::nothrow) StatusReceiverImpl();
    if (statusReceiver == nullptr) {
        return false;
    }
    installerProxy->Install(hapPath, installParam, statusReceiver);
    return statusReceiver->GetResultMsg() == OPERATION_SUCCESS;
}

bool BmsCacheFileLifecycleTest::UninstallBundle(const std::string &bundleName)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("get bundle installer failed.");
        return false;
    }
    InstallParam installParam;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USER_ID;
    sptr<StatusReceiverImpl> statusReceiver = new (std::nothrow) StatusReceiverImpl();
    if (statusReceiver == nullptr) {
        return false;
    }
    installerProxy->Uninstall(bundleName, installParam, statusReceiver);
    return statusReceiver->GetResultMsg() == OPERATION_SUCCESS;
}

bool BmsCacheFileLifecycleTest::GetInfo(const std::string &bundleName, BundleInfo &info)
{
    sptr<IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    if (!bundleMgrProxy) {
        return false;
    }
    return bundleMgrProxy->GetBundleInfo(bundleName, static_cast<int32_t>(GET_INFO_FLAGS), info, USER_ID);
}

bool BmsCacheFileLifecycleTest::ParseCache(ReconcileCacheRecord &record, std::string &error)
{
    return ParseReconcileCacheFile(CACHE_FILE, record, error);
}

bool BmsCacheFileLifecycleTest::InstallSharedBundle(const std::string &dir)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("get bundle installer failed.");
        return false;
    }
    InstallParam installParam;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USER_ID;
    installParam.sharedBundleDirPaths.emplace_back(dir);
    sptr<StatusReceiverImpl> statusReceiver = new (std::nothrow) StatusReceiverImpl();
    if (statusReceiver == nullptr) {
        return false;
    }
    std::vector<std::string> pathVec;
    ErrCode err = installerProxy->StreamInstall(pathVec, installParam, statusReceiver);
    if (err != ERR_OK) {
        APP_LOGE("stream install shared bundle failed, err: %{public}d", err);
        return false;
    }
    return statusReceiver->GetResultMsg() == OPERATION_SUCCESS;
}

std::string BmsCacheFileLifecycleTest::UninstallSharedByParam(
    const std::string &bundleName, int32_t versionCode)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("get bundle installer failed.");
        return "";
    }
    UninstallParam uninstallParam;
    uninstallParam.bundleName = bundleName;
    uninstallParam.versionCode = versionCode;
    sptr<StatusReceiverImpl> statusReceiver = new (std::nothrow) StatusReceiverImpl();
    if (statusReceiver == nullptr) {
        return "";
    }
    bool dispatched = installerProxy->Uninstall(uninstallParam, statusReceiver);
    if (!dispatched) {
        return "";
    }
    // A rejected uninstall reports a non-success resultCode with an empty
    // result message; the caller compares against OPERATION_SUCCESS.
    return statusReceiver->GetResultMsg();
}

int BmsCacheFileLifecycleTest::CountCacheFilesUnderRoot(const std::string &prefix)
{
    int count = 0;
    std::error_code ec;
    if (!std::filesystem::is_directory(CACHE_ROOT_DIR, ec)) {
        return 0;
    }
    for (const auto &subEntry : std::filesystem::directory_iterator(CACHE_ROOT_DIR, ec)) {
        if (!subEntry.is_directory()) {
            continue;
        }
        std::error_code innerEc;
        for (const auto &entry : std::filesystem::directory_iterator(subEntry.path(), innerEc)) {
            if (entry.is_regular_file() &&
                entry.path().filename().string().compare(0, prefix.size(), prefix) == 0) {
                ++count;
            }
        }
    }
    return count;
}

bool BmsCacheFileLifecycleTest::FindCacheFileUnderRoot(const std::string &bundleName, std::string &path)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(CACHE_ROOT_DIR, ec)) {
        return false;
    }
    const std::string fileName = bundleName + ".cache";
    for (const auto &subEntry : std::filesystem::directory_iterator(CACHE_ROOT_DIR, ec)) {
        if (!subEntry.is_directory()) {
            continue;
        }
        std::error_code innerEc;
        for (const auto &entry : std::filesystem::directory_iterator(subEntry.path(), innerEc)) {
            if (entry.is_regular_file() && entry.path().filename() == fileName) {
                path = entry.path().string();
                return true;
            }
        }
    }
    return false;
}

void BmsCacheFileLifecycleTest::CheckRecordMatchesSharedBundle(
    const ReconcileCacheRecord &record, const BundleInfo &info)
{
    // A shared HSP carries no entry ability: only the fields the shared-bundle
    // install path populates are compared.
    EXPECT_EQ(record.bundleName, info.name);
    EXPECT_EQ(record.versionCode, info.versionCode);
    EXPECT_EQ(record.isSystemApp, info.applicationInfo.isSystemApp);
    EXPECT_EQ(record.bundleType, static_cast<uint32_t>(info.applicationInfo.bundleType));
    ASSERT_EQ(record.modules.size(), info.hapModuleInfos.size());
    for (const auto &module : record.modules) {
        bool moduleFound = false;
        for (const auto &hap : info.hapModuleInfos) {
            if (hap.name == module.moduleName) {
                moduleFound = true;
                break;
            }
        }
        EXPECT_TRUE(moduleFound) << "cached module not in installed modules: " << module.moduleName;
        EXPECT_FALSE(module.hapPath.empty());
    }
}

int BmsCacheFileLifecycleTest::CountCacheFilesWithPrefix(const std::string &prefix)
{
    int count = 0;
    for (const auto &entry : std::filesystem::directory_iterator(PUBLIC_DIR)) {
        if (entry.is_regular_file() &&
            entry.path().filename().string().compare(0, prefix.size(), prefix) == 0) {
            ++count;
        }
    }
    return count;
}

int BmsCacheFileLifecycleTest::CountTmpFilesWithPrefix(const std::string &prefix)
{
    int count = 0;
    for (const auto &entry : std::filesystem::directory_iterator(PUBLIC_DIR)) {
        const auto name = entry.path().filename().string();
        if (name.size() > TMP_FILE_SUFFIX.size() &&
            name.compare(name.size() - TMP_FILE_SUFFIX.size(), TMP_FILE_SUFFIX.size(), TMP_FILE_SUFFIX) == 0 &&
            name.compare(0, prefix.size(), prefix) == 0) {
            ++count;
        }
    }
    return count;
}

pid_t BmsCacheFileLifecycleTest::FindInstallsPid()
{
    std::error_code ec;
    for (const auto &entry : std::filesystem::directory_iterator("/proc", ec)) {
        if (!entry.is_directory(ec)) {
            continue;
        }
        const auto pidName = entry.path().filename().string();
        if (pidName.empty() || !std::all_of(pidName.begin(), pidName.end(), ::isdigit)) {
            continue;
        }
        std::ifstream cmdline(entry.path() / "cmdline");
        std::string content((std::istreambuf_iterator<char>(cmdline)), std::istreambuf_iterator<char>());
        if (content.find("installs") != std::string::npos) {
            return static_cast<pid_t>(std::stoi(pidName));
        }
    }
    return -1;
}

void BmsCacheFileLifecycleTest::CheckRecordMatchesBundleInfo(
    const ReconcileCacheRecord &record, const BundleInfo &info)
{
    EXPECT_EQ(record.bundleName, info.name);
    EXPECT_EQ(record.versionCode, info.versionCode);
    EXPECT_EQ(record.isSystemApp, info.applicationInfo.isSystemApp);
    EXPECT_EQ(record.bundleType, static_cast<uint32_t>(info.applicationInfo.bundleType));
    bool entryFound = false;
    for (const auto &ability : info.abilityInfos) {
        if (ability.moduleName == record.entryModuleName && ability.name == record.entryAbilityName) {
            entryFound = true;
            EXPECT_EQ(record.entryVisible, ability.visible);
            break;
        }
    }
    EXPECT_TRUE(entryFound) << "cached entry ability not found in installed abilities";
    ASSERT_EQ(record.modules.size(), info.hapModuleInfos.size());
    for (const auto &module : record.modules) {
        bool moduleFound = false;
        for (const auto &hap : info.hapModuleInfos) {
            if (hap.name == module.moduleName) {
                moduleFound = true;
                break;
            }
        }
        EXPECT_TRUE(moduleFound) << "cached module not in installed modules: " << module.moduleName;
        EXPECT_FALSE(module.hapPath.empty());
    }
}

/**
 * @tc.number: Lifecycle_Install_0100
 * @tc.name: install creates the cache record with the installed fields (AC-1.1)
 * @tc.desc: 1. install bmsThirdBundle1.hap succeeds
 *           2. the cache file exists at bundle_cache/public/<bundleName>.cache
 *           3. the embedded parser decodes it and every field matches both the
 *              System API BundleInfo and the install resource facts
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Install_0100, Function | MediumTest | Level1)
{
    ASSERT_TRUE(InstallBundle(HAP_PATH));
    EXPECT_TRUE(std::filesystem::exists(CACHE_FILE));

    ReconcileCacheRecord record;
    std::string error;
    ASSERT_TRUE(ParseCache(record, error)) << "parse failed: " << error;

    BundleInfo info;
    ASSERT_TRUE(GetInfo(BUNDLE_NAME, info));
    CheckRecordMatchesBundleInfo(record, info);
    // Install resource facts (stThirdBundle/bmsThirdBundle1).
    EXPECT_EQ(record.bundleName, BUNDLE_NAME);
    EXPECT_EQ(record.entryModuleName, MODULE_NAME);
    EXPECT_EQ(record.entryAbilityName, ABILITY_NAME);
    EXPECT_TRUE(record.entryVisible);
    EXPECT_TRUE(record.isSystemApp);
    EXPECT_EQ(record.bundleType, 0U);
}

/**
 * @tc.number: Lifecycle_Update_0100
 * @tc.name: update replaces the cache record and keeps a single file (AC-2.1)
 * @tc.desc: 1. install twice with REPLACE_EXISTING (update path)
 *           2. the cache file still parses and matches the updated BundleInfo
 *           3. the public cache directory keeps exactly one cache file of the bundle
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Update_0100, Function | MediumTest | Level1)
{
    ASSERT_TRUE(InstallBundle(HAP_PATH));
    ASSERT_TRUE(InstallBundle(HAP_PATH));

    ReconcileCacheRecord record;
    std::string error;
    ASSERT_TRUE(ParseCache(record, error)) << "parse failed: " << error;

    BundleInfo info;
    ASSERT_TRUE(GetInfo(BUNDLE_NAME, info));
    CheckRecordMatchesBundleInfo(record, info);
    EXPECT_EQ(CountCacheFilesWithPrefix(BUNDLE_NAME), 1);
    EXPECT_EQ(CountTmpFilesWithPrefix(BUNDLE_NAME), 0);
}

/**
 * @tc.number: Lifecycle_Uninstall_0100
 * @tc.name: uninstall removes the cache record without residue (AC-3.1)
 * @tc.desc: 1. install then uninstall succeed
 *           2. the cache file no longer exists and no file of the bundle
 *              remains in the public cache directory
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Uninstall_0100, Function | MediumTest | Level1)
{
    ASSERT_TRUE(InstallBundle(HAP_PATH));
    ASSERT_TRUE(std::filesystem::exists(CACHE_FILE));
    ASSERT_TRUE(UninstallBundle(BUNDLE_NAME));

    EXPECT_FALSE(std::filesystem::exists(CACHE_FILE));
    EXPECT_EQ(CountCacheFilesWithPrefix(BUNDLE_NAME), 0);
    EXPECT_EQ(CountTmpFilesWithPrefix(BUNDLE_NAME), 0);
}

/**
 * @tc.number: Lifecycle_OtaWalk_0100
 * @tc.name: every installed bundle has a matching cache record (AC-4.1)
 * @tc.desc: 1. after a boot (fresh boot or post-OTA; the one-shot OTA rebuild
 *              walks every bundle at most once per device (v11: one record
 *              per bundle, no user dimension) — the bms_param otaFlag marks
 *              it done — and the install/update hooks keep records fresh
 *              afterwards) walk all bundles of user 100
 *           2. every bundle has a cache file that parses and matches its
 *              name/versionCode from the System API
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_OtaWalk_0100, Function | MediumTest | Level2)
{
    sptr<IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    std::vector<BundleInfo> infos;
    // Clone/dual-mode bundles cache under the prefixed effective name and are
    // covered by the unit tests; the walk checks the base bundle invariant.
    const int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_CLONE);
    ASSERT_TRUE(bundleMgrProxy->GetBundleInfos(flags, infos, USER_ID));
    ASSERT_FALSE(infos.empty());

    int checked = 0;
    for (const auto &info : infos) {
        const std::string cacheFile = PUBLIC_DIR + "/" + info.name + ".cache";
        ReconcileCacheRecord record;
        std::string error;
        if (!ParseReconcileCacheFile(cacheFile, record, error)) {
            ADD_FAILURE() << "bundle without valid cache: " << info.name << ", reason: " << error;
            continue;
        }
        EXPECT_EQ(record.bundleName, info.name);
        EXPECT_EQ(record.versionCode, info.versionCode);
        ++checked;
    }
    APP_LOGI("OTA walk checked %{public}d bundles", checked);
    EXPECT_GT(checked, 0);
}

/**
 * @tc.number: Lifecycle_Interrupt_0100
 * @tc.name: killing the installs process never leaves a half-written cache (AC-6.1)
 * @tc.desc: 1. baseline install produces a complete cache record
 *           2. the installs process is killed while a replace install runs;
 *              the cache file keeps decoding as a COMPLETE record (the rename
 *              replace point guarantees no half-write is ever visible)
 *           3. a recovery install succeeds, the record matches the BundleInfo
 *              and no .tmp residue of the bundle remains in the directory
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_Interrupt_0100, Function | MediumTest | Level2)
{
    ASSERT_TRUE(InstallBundle(HAP_PATH));
    ReconcileCacheRecord baseline;
    std::string error;
    ASSERT_TRUE(ParseCache(baseline, error)) << "baseline parse failed: " << error;

    pid_t installsPid = FindInstallsPid();
    ASSERT_GT(installsPid, 0) << "installs process not found";
    std::thread installerThread([]() {
        // Result is irrelevant: the kill decides whether this install
        // completes or fails; both are covered by the assertions below.
        InstallBundle(HAP_PATH);
    });
    // Give the install time to reach the installd interaction window, then
    // kill the installs process mid-flow.
    std::this_thread::sleep_for(std::chrono::milliseconds(KILL_INSTALLS_DELAY_MS));
    kill(installsPid, SIGKILL);
    installerThread.join();

    ReconcileCacheRecord afterKill;
    ASSERT_TRUE(ParseCache(afterKill, error)) <<
        "cache record incomplete after killing installs: " << error;
    EXPECT_EQ(afterKill.bundleName, BUNDLE_NAME);

    // installs is an on-demand service: a retry loop absorbs its restart
    // latency before the recovery install.
    bool recovered = false;
    for (int32_t i = 0; i < INSTALL_RETRY_COUNT && !recovered; ++i) {
        recovered = InstallBundle(HAP_PATH);
        if (!recovered) {
            std::this_thread::sleep_for(std::chrono::seconds(INSTALLS_RESTART_WAIT_S));
        }
    }
    ASSERT_TRUE(recovered) << "recovery install failed after killing installs";

    ReconcileCacheRecord recoveredRecord;
    error.clear();
    ASSERT_TRUE(ParseCache(recoveredRecord, error)) << "recovery parse failed: " << error;
    BundleInfo info;
    ASSERT_TRUE(GetInfo(BUNDLE_NAME, info));
    CheckRecordMatchesBundleInfo(recoveredRecord, info);
    EXPECT_EQ(CountTmpFilesWithPrefix(BUNDLE_NAME), 0);
}

/**
 * @tc.number: Lifecycle_ByParamUninstall_0500
 * @tc.name: whole-package by-param uninstall leaves no shared HSP record
 * @tc.desc: 1. install the staged shared HSP through the shared-bundle install path
 *           2. uninstall it through the by-uninstallParam interface with all
 *              versions selected
 *           3. no cache record for the bundle survives in the public cache
 *              directory (judging rule: no record + no residue)
 * @tc.notes: the cross-app shared-bundle install pipeline writes a cache
 *            record since the owner integration commit (shared-pipeline
 *            CreateCache hook), so the post-uninstall no-record assertion
 *            checks the record-to-no-record transition;
 *            field-level rebuild assertions live mock-level UT
 *            cases.
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ByParamUninstall_0500, Function | MediumTest | Level1)
{
    ASSERT_TRUE(InstallSharedBundle(HSP_SHARED_DIR));

    EXPECT_EQ(UninstallSharedByParam(HSP_SHARED_NAME, Constants::ALL_VERSIONCODE), OPERATION_SUCCESS);
    std::string recordPath;
    EXPECT_FALSE(FindCacheFileUnderRoot(HSP_SHARED_NAME, recordPath)) <<
        "cache record survived the whole-package by-param uninstall";
    EXPECT_EQ(CountCacheFilesUnderRoot(HSP_SHARED_NAME + ".cache"), 0);
}

/**
 * @tc.number: Lifecycle_ServiceFwkHsp_0100
 * @tc.name: device system shared HSPs carry cache records
 * @tc.desc: 1. list the shared bundles installed on the device
 *           2. every system shared bundle — the service-framework products
 *              installed by the independent pipeline are a subset — has a
 *              shared cache record that parses and matches its BundleInfo
 *           3. a device without system shared HSPs cannot exercise this
 *              surface (logged and returned, not failed)
 */
HWTEST_F(BmsCacheFileLifecycleTest, Lifecycle_ServiceFwkHsp_0100, Function | MediumTest | Level2)
{
    sptr<IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    std::vector<SharedBundleInfo> sharedBundles;
    ASSERT_EQ(bundleMgrProxy->GetAllSharedBundleInfo(sharedBundles), ERR_OK);
    int32_t checked = 0;
    for (const auto &shared : sharedBundles) {
        BundleInfo info;
        if (!GetInfo(shared.name, info) || !info.applicationInfo.isSystemApp) {
            continue;
        }
        std::string recordPath;
        EXPECT_TRUE(FindCacheFileUnderRoot(shared.name, recordPath)) <<
            "system shared bundle has no cache record: " << shared.name;
        if (recordPath.empty()) {
            continue;
        }
        ReconcileCacheRecord record;
        std::string error;
        EXPECT_TRUE(ParseReconcileCacheFile(recordPath, record, error)) <<
            "parse failed for " << shared.name << ": " << error;
        CheckRecordMatchesSharedBundle(record, info);
        ++checked;
    }
    if (checked == 0) {
        GTEST_LOG_(WARNING) << "no system shared bundle on this device, nothing to check";
    }
}
}  // namespace AppExecFwk
}  // namespace OHOS
