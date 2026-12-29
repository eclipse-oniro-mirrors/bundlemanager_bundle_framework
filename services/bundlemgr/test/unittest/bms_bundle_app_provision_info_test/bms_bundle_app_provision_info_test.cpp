/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include <fstream>
#include <gtest/gtest.h>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#include "app_provision_info.h"
#include "app_provision_info_manager.h"
#include "accesstoken_kit.h"
#include "base_bundle_installer.h"
#include "bundle_constants.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_service_event_handler.h"
#include "bundle_permission_mgr.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "bundle_verify_mgr.h"
#include "directory_ex.h"
#include "file_ex.h"
#include "inner_bundle_info.h"
#include "inner_shared_bundle_installer.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "mock_status_receiver.h"
#include "remote_ability_info.h"
#include "mock_app_provision_info.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::Security;
using namespace OHOS::NativeRdb;

namespace OHOS {
namespace AppExecFwk {
// mock installd client MoveSoToRealPath knobs (test/mock/src/installd_client.cpp)
void ResetMoveSoToRealPathStateForTest();
int32_t GetMoveSoToRealPathCallCountForTest();
void SetMoveSoToRealPathIpcRetForTest(int32_t ipcRet);
}
}

namespace OHOS {
namespace {
const std::string BUNDLE_NAME = "com.example.bmsaccesstoken1";
const std::string HAP_FILE_PATH1 = "/data/test/resource/bms/accesstoken_bundle/bmsAccessTokentest1.hap";
const std::string HAP_FILE_PATH2 = "/data/test/resource/bms/accesstoken_bundle/bmsAccessTokentest2.hap";
const std::string HSP_BUNDLE_NAME = "com.example.liba";
const std::string HSP_FILE_PATH1 = "/data/test/resource/bms/sharelibrary/libA_v10000.hsp";
const std::string TEST_MODULE_NAME = "testModuleName";
const std::string TEST_MODULE_NAME_TMP = "testModuleName_tmp/";
const std::string PATH_SEPARATOR = "/";
const std::string NOT_EXIST_PATH = "notExist";
const std::string EXIST_PATH = "/data/test/resource/bms/quickfix";
const std::string EXIST_PATH2 = "/data/test/resource/bms/accesstoken_bundle";
const int32_t USERID = 100;
constexpr uint32_t TEST_VERSION_CODE = 1;
const std::string MOVE_SO_VERSION_DIR_PREFIX = "v";
const std::string MOVE_SO_BUNDLE_NAME = "com.example.hspmovesotest";
const std::string MOVE_SO_FILE_NAME = "libentry.so";
// The module name is not part of it, as in a real install: the temp so path is {moduleName}_tmp/libs/arm64
const std::string MOVE_SO_NATIVE_LIBRARY_PATH = "libs/arm64";

// Create the temp so dir of a module and write one so file into it
void CreateMoveSoTempDir(const std::string &tempSoDir)
{
    ASSERT_TRUE(OHOS::ForceCreateDirectory(tempSoDir));
    std::ofstream soFile(tempSoDir + PATH_SEPARATOR + MOVE_SO_FILE_NAME);
    soFile << "so";
    soFile.close();
}

const int32_t WAIT_TIME = 2; // init mocked bms

// --- SPM ON install prerequisite -------------------------------------------
// The suite keeps the SPM switch ON (the device default, see
// BundleSpmManager::IsEnabled) and solves the hap sign verification
// positively: the mocked access-token boundary is fed the per-hap data the
// real AT side would return for the installed haps, so every install runs
// the complete SPM ON chain. The provisions must be release profiles: the
// suite asserts the queried appProvisionType back (GetAppProvisionInfo*
// expect "release") and reads a non-empty certificate out of the provision
// (ProcessCertificate_0001). Each provision's bundle-name must stay in sync
// with the hap's package name (CheckBundleName cross-checks them).
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// InitToken rejects a uid outside the installing user's uid segment, so the
// AT-allocated identity must be valid for USERID.
constexpr int32_t TEST_SPM_UID = USERID * Constants::BASE_USER_RANGE + 102;

void SetUpSpmTrustedSignInfoForTest()
{
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("bmsAccessTokentest1.hap",
        Security::AccessToken::MakeSpmReleaseProvisionRawForTest(BUNDLE_NAME, "app_gallery"));
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("bmsAccessTokentest2.hap",
        Security::AccessToken::MakeSpmReleaseProvisionRawForTest(BUNDLE_NAME, "app_gallery"));
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("libA_v10000.hsp",
        // Mirrors sceneProject/signature/com.example.liba.p7b: release /
        // os_integration with the top-level AllowAppShareLibrary privilege —
        // the hsp is a cross-app shared bundle, the privilege is what lets it
        // install (otherwise 8519731 SHARE_APP_LIBRARY_NOT_ALLOWED).
        Security::AccessToken::MakeSpmReleaseProvisionRawForTest(HSP_BUNDLE_NAME,
            "os_integration", true));
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}

// Creates the temp hsp of a module at the place SaveHspToRealInstallationDir reads it after step 2, and
// outputs the module dir to remove afterwards. The module dir has to be under the bundle code dir because
// installd checks the path by scene.
bool PrepareTempHspForTest(const std::string &bundleName, const std::string &moduleName, std::string &moduleDir)
{
    moduleDir = std::string(Constants::BUNDLE_CODE_DIR) + PATH_SEPARATOR + bundleName + PATH_SEPARATOR +
        "bms_test_save_hsp";
    const std::string moduleTempDir = moduleDir + PATH_SEPARATOR + moduleName;
    OHOS::ForceRemoveDirectory(moduleDir);
    if (!OHOS::ForceCreateDirectory(moduleTempDir)) {
        return false;
    }
    return SaveStringToFile(moduleTempDir + PATH_SEPARATOR + moduleName + ServiceConstants::HSP_FILE_SUFFIX,
        moduleName);
}
}  // namespace

namespace AppExecFwk {
// Stub knobs of the installd client mock (test/mock/src/installd_client.cpp). The shared HSP save chain stub
// short-circuits MoveSharedHspToCodeDir and VerifyCodeSignatureForHap; the scene move knobs give the params of
// the last MoveHspToInstallDir call and a return value stub that bypasses the installd chain.
void SetSharedHspSaveStubRetForTest(int32_t stubRet);
void ResetSharedHspSaveStubForTest();
void ResetSceneMoveStateForTest();
bool GetLastMoveHspToInstallDirParamForTest(std::string &bundleName, std::string &moduleName,
    uint32_t &versionCode, bool &isEscape);
void SetMoveHspToInstallDirStubRetForTest(int32_t stubRet);
}  // namespace AppExecFwk

class BmsBundleAppProvisionInfoTest : public testing::Test {
public:
    BmsBundleAppProvisionInfoTest();
    ~BmsBundleAppProvisionInfoTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    ErrCode InstallBundle(const std::string &bundlePath) const;
    ErrCode InstallBundle(const std::vector<std::string> &bundlePath, const InstallParam &installParam) const;
    ErrCode UnInstallBundle(const std::string &bundleName) const;
    ErrCode UninstallSharedBundle(const std::string &bundleName) const;
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    void StartInstalldService() const;
    void StartBundleService();

private:
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundleAppProvisionInfoTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleAppProvisionInfoTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundleAppProvisionInfoTest::BmsBundleAppProvisionInfoTest()
{}

BmsBundleAppProvisionInfoTest::~BmsBundleAppProvisionInfoTest()
{}

void BmsBundleAppProvisionInfoTest::SetUpTestCase()
{
    SetUpSpmTrustedSignInfoForTest();
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
}

void BmsBundleAppProvisionInfoTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsBundleAppProvisionInfoTest::SetUp()
{
    // Isolate every test from the MoveSoToRealPath mock knobs an aborted case may have left behind
    ResetMoveSoToRealPathStateForTest();
    StartInstalldService();
}

void BmsBundleAppProvisionInfoTest::TearDown()
{
    // InnerSharedBundleInstallerTest_1301 and _1302 write into the code directory of their own test bundle.
    // Clean it up here so that nothing is left behind when the test stops at a failed assertion.
    OHOS::ForceRemoveDirectory(std::string(Constants::BUNDLE_CODE_DIR) + PATH_SEPARATOR + MOVE_SO_BUNDLE_NAME);
    // Never leak the so move failure injection (an armed knob would fail every later so move)
    ResetMoveSoToRealPathStateForTest();
}

ErrCode BmsBundleAppProvisionInfoTest::InstallBundle(const std::string &bundlePath) const
{
    if (!bundleMgrService_) {
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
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
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USERID;
    installParam.withCopyHaps = true;
    bool result = installer->Install(bundlePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleAppProvisionInfoTest::InstallBundle(const std::vector<std::string> &bundlePath,
    const InstallParam &installParam) const
{
    if (!bundleMgrService_) {
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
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
    bool result = installer->Install(bundlePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleAppProvisionInfoTest::UnInstallBundle(const std::string &bundleName) const
{
    if (!bundleMgrService_) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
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
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.userId = USERID;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleAppProvisionInfoTest::UninstallSharedBundle(const std::string &bundleName) const
{
    if (!bundleMgrService_) {
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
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

    UninstallParam uninstallParam;
    uninstallParam.bundleName = bundleName;
    bool result = installer->Uninstall(uninstallParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

void BmsBundleAppProvisionInfoTest::StartInstalldService() const
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

void BmsBundleAppProvisionInfoTest::StartBundleService()
{
    if (!bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStart();
        bundleMgrService_->GetDataMgr()->AddUserId(USERID);
        std::this_thread::sleep_for(std::chrono::seconds(WAIT_TIME));
    }
}

const std::shared_ptr<BundleDataMgr> BmsBundleAppProvisionInfoTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0001
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo, bundleName not exist
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AppProvisionInfo appProvisionInfo;
    ErrCode result = dataMgr->GetAppProvisionInfo(BUNDLE_NAME, USERID, appProvisionInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0002
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo, bundleName exist
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0002, Function | SmallTest | Level0)
{
    ErrCode installResult = InstallBundle(HAP_FILE_PATH1);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    AppProvisionInfo appProvisionInfo;
    ErrCode result = dataMgr->GetAppProvisionInfo(BUNDLE_NAME, WAIT_TIME, appProvisionInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(appProvisionInfo.type.empty());

    result = dataMgr->GetAppProvisionInfo(BUNDLE_NAME, USERID, appProvisionInfo);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(appProvisionInfo.type, "release");

    ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
    EXPECT_EQ(unInstallResult, ERR_OK);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0003
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo, bundleName exist, userId not exist
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0003, Function | SmallTest | Level0)
{
    ErrCode installResult = InstallBundle(HAP_FILE_PATH1);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    AppProvisionInfo appProvisionInfo;
    ErrCode result = dataMgr->GetAppProvisionInfo(BUNDLE_NAME, WAIT_TIME, appProvisionInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(appProvisionInfo.type.empty());

    ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
    EXPECT_EQ(unInstallResult, ERR_OK);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0004
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo, bundleName exist, userId exist
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0004, Function | SmallTest | Level0)
{
    ErrCode installResult = InstallBundle(HAP_FILE_PATH1);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    AppProvisionInfo appProvisionInfo;
    ErrCode result = dataMgr->GetAppProvisionInfo(BUNDLE_NAME, USERID, appProvisionInfo);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(appProvisionInfo.type, "release");

    ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
    EXPECT_EQ(unInstallResult, ERR_OK);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0005
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo, bundleName exist, userId exist
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0005, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    appProvisionInfo.type = "debug";
    appProvisionInfo.apl = "system_basic";
    appProvisionInfo.issuer = "OpenHarmony";
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);

    AppProvisionInfo newProvisionInfo;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(appProvisionInfo.type, newProvisionInfo.type);
    EXPECT_EQ(appProvisionInfo.apl, newProvisionInfo.apl);
    EXPECT_EQ(appProvisionInfo.issuer, newProvisionInfo.issuer);

    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);

    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0006
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. AddAppProvisionInfo
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0006, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    appProvisionInfo.type = "debug";
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);
    appProvisionInfo.type = "release";
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);

    AppProvisionInfo newProvisionInfo;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(appProvisionInfo.type, newProvisionInfo.type);

    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0007
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. AddAppProvisionInfo
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0007, Function | SmallTest | Level0)
{
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_FALSE(ret);
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
    std::unordered_set<std::string> bundleNames;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAllAppProvisionInfoBundleName(bundleNames);
    EXPECT_TRUE(ret);
    EXPECT_FALSE(bundleNames.empty());
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0008
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. AddAppProvisionInfo, bundleName empty
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0008, Function | SmallTest | Level0)
{
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo("",
        newProvisionInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0009
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo, bundleName empty
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0009, Function | SmallTest | Level0)
{
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo("");
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0010
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. AddAppProvisionInfo
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0010, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    appProvisionInfo.versionCode = 10;
    appProvisionInfo.versionName = "10.0";
    appProvisionInfo.uuid = "1.2.3";
    appProvisionInfo.type = "release";
    appProvisionInfo.appDistributionType = "none";
    appProvisionInfo.developerId = "123";
    appProvisionInfo.certificate = "certificate";
    appProvisionInfo.apl = "normal";
    appProvisionInfo.issuer = "OpenHarmony";
    appProvisionInfo.validity.notBefore = 90000000000;
    appProvisionInfo.validity.notAfter = 99000000000;
    appProvisionInfo.appServiceCapabilities = "{\"com.example.bms\":{\"name\":\"bms\"},\"com.example.bms\":{}}";

    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);

    AppProvisionInfo newProvisionInfo;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(appProvisionInfo.versionCode, newProvisionInfo.versionCode);
    EXPECT_EQ(appProvisionInfo.versionName, newProvisionInfo.versionName);
    EXPECT_EQ(appProvisionInfo.uuid, newProvisionInfo.uuid);
    EXPECT_EQ(appProvisionInfo.type, newProvisionInfo.type);
    EXPECT_EQ(appProvisionInfo.appDistributionType, newProvisionInfo.appDistributionType);
    EXPECT_EQ(appProvisionInfo.developerId, newProvisionInfo.developerId);
    EXPECT_EQ(appProvisionInfo.certificate, newProvisionInfo.certificate);
    EXPECT_EQ(appProvisionInfo.apl, newProvisionInfo.apl);
    EXPECT_EQ(appProvisionInfo.issuer, newProvisionInfo.issuer);
    EXPECT_EQ(appProvisionInfo.validity.notBefore, newProvisionInfo.validity.notBefore);
    EXPECT_EQ(appProvisionInfo.validity.notAfter, newProvisionInfo.validity.notAfter);
    EXPECT_EQ(appProvisionInfo.appServiceCapabilities, newProvisionInfo.appServiceCapabilities);

    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BmsGetAppProvisionInfoTest_0011
 * Function: GetAppProvisionInfo
 * @tc.name: test GetAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. AddAppProvisionInfo
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, BmsGetAppProvisionInfoTest_0011, Function | SmallTest | Level0)
{
    auto appProvisionInfoManager = std::make_shared<AppProvisionInfoManager>();
    ASSERT_NE(appProvisionInfoManager, nullptr);
    AppProvisionInfo newProvisionInfo;
    BmsRdbConfig bmsRdbConfig;
    appProvisionInfoManager->AppProvisionInfoManagerDb_ = std::make_shared<AppProvisionInfoManagerRdb>();
    appProvisionInfoManager->AppProvisionInfoManagerDb_->rdbDataManager_ =
        std::make_shared<RdbDataManager>(bmsRdbConfig);
    appProvisionInfoManager->AppProvisionInfoManagerDb_->rdbDataManager_->bmsRdbConfig_.tableName = "test";
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ProcessCertificate_0001
 * @tc.name: test ProcessCertificate success
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessCertificate_0001, Function | SmallTest | Level0)
{
    ErrCode installResult = InstallBundle(HAP_FILE_PATH1);
    ASSERT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO);
    dataMgr->ProcessCertificate(bundleInfo, BUNDLE_NAME, flags);
    EXPECT_FALSE(bundleInfo.signatureInfo.certificate.empty());

    ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
    EXPECT_EQ(unInstallResult, ERR_OK);
}

/**
 * @tc.number: AddAppProvisionInfo_0001
 * @tc.name: test the start function of AddAppProvisionInfo
 * @tc.desc: 1. BaseBundleInstaller
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, AddAppProvisionInfo_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::ProvisionInfo appProvisionInfo;
    std::string bundleName = "";
    InstallParam installParam;
    baseBundleInstaller.AddAppProvisionInfo(bundleName, appProvisionInfo, installParam);
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(bundleName,
        newProvisionInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddAppProvisionInfo_0002
 * @tc.name: test the start function of AddAppProvisionInfo
 * @tc.desc: 1. BaseBundleInstaller
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, AddAppProvisionInfo_0002, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::ProvisionInfo appProvisionInfo;
    std::string bundleName = "";
    InstallParam installParam;
    installParam.specifiedDistributionType = "specifiedDistributionType";
    installParam.additionalInfo = "additionalInfo";
    baseBundleInstaller.AddAppProvisionInfo(bundleName, appProvisionInfo, installParam);
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(bundleName,
        newProvisionInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddAppProvisionInfo_0003
 * @tc.name: test the start function of AddAppProvisionInfo and DeleteAppProvisionInfo
 * @tc.desc: 1. BaseBundleInstaller
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, AddAppProvisionInfo_0003, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::ProvisionInfo appProvisionInfo;
    InstallParam installParam;
    installParam.specifiedDistributionType = "specifiedDistributionType";
    baseBundleInstaller.AddAppProvisionInfo(BUNDLE_NAME, appProvisionInfo, installParam);
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_TRUE(ret);
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: AddAppProvisionInfo_0004
 * @tc.name: test the start function of AddAppProvisionInfo
 * @tc.desc: 1. BaseBundleInstaller
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, AddAppProvisionInfo_0004, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::ProvisionInfo appProvisionInfo;
    InstallParam installParam;
    installParam.specifiedDistributionType = "specifiedDistributionType";
    installParam.additionalInfo = "additionalInfo";
    baseBundleInstaller.AddAppProvisionInfo(BUNDLE_NAME, appProvisionInfo, installParam);
    AppProvisionInfo newProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
        newProvisionInfo);
    EXPECT_TRUE(ret);

    std::string specifiedDistributionType;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(BUNDLE_NAME,
        specifiedDistributionType);
    EXPECT_TRUE(ret);
    EXPECT_EQ(installParam.specifiedDistributionType, specifiedDistributionType);

    std::string additionalInfo;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(BUNDLE_NAME,
        additionalInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(installParam.additionalInfo, additionalInfo);

    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SetSpecifiedDistributionType_0001
 * @tc.name: test the start function of SetSpecifiedDistributionType
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetSpecifiedDistributionType_0001, Function | SmallTest | Level0)
{
    std::string specifiedDistributionType = "distributionType";
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetSpecifiedDistributionType("",
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SetSpecifiedDistributionType_0002
 * @tc.name: test the start function of SetSpecifiedDistributionType and GetSpecifiedDistributionType
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetSpecifiedDistributionType_0002, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);
    std::string specifiedDistributionType = "distributionType";
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetSpecifiedDistributionType(BUNDLE_NAME,
        specifiedDistributionType);
    EXPECT_TRUE(ret);
    std::string newSpecifiedDistributionType;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(BUNDLE_NAME,
        newSpecifiedDistributionType);
    EXPECT_TRUE(ret);
    EXPECT_EQ(specifiedDistributionType, newSpecifiedDistributionType);
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SetSpecifiedDistributionType_0003
 * @tc.name: test the start function of SetSpecifiedDistributionType
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetSpecifiedDistributionType_0003, Function | SmallTest | Level0)
{
    std::string specifiedDistributionType = "distributionType";
    auto appProvisionInfoManagerRdb = std::make_shared<AppProvisionInfoManagerRdb>();
    ASSERT_NE(appProvisionInfoManagerRdb, nullptr);
    BmsRdbConfig bmsRdbConfig;
    appProvisionInfoManagerRdb->rdbDataManager_->bmsRdbConfig_.tableName = "test";
    appProvisionInfoManagerRdb->rdbDataManager_->rdbStore_ = std::make_shared<MockAppProvisionInfo>();
    bool ret = appProvisionInfoManagerRdb->SetSpecifiedDistributionType(BUNDLE_NAME, specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetSpecifiedDistributionType_0001
 * @tc.name: test the start function of GetSpecifiedDistributionType
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetSpecifiedDistributionType_0001, Function | SmallTest | Level0)
{
    std::string specifiedDistributionType;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType("",
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetSpecifiedDistributionType_0002
 * @tc.name: test the start function of GetSpecifiedDistributionType
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetSpecifiedDistributionType_0002, Function | SmallTest | Level0)
{
    std::string specifiedDistributionType;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(BUNDLE_NAME,
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetSpecifiedDistributionType_0003
 * @tc.name: test the start function of GetSpecifiedDistributionType
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetSpecifiedDistributionType_0003, Function | SmallTest | Level0)
{
    auto appProvisionInfoManagerRdb = std::make_shared<AppExecFwk::AppProvisionInfoManagerRdb>();
    ASSERT_NE(appProvisionInfoManagerRdb, nullptr);
    std::string specifiedDistributionType = "test";
    BmsRdbConfig bmsRdbConfig;
    appProvisionInfoManagerRdb->rdbDataManager_ = std::make_shared<RdbDataManager>(bmsRdbConfig);
    bool ret = appProvisionInfoManagerRdb->GetSpecifiedDistributionType(BUNDLE_NAME, specifiedDistributionType);
    EXPECT_FALSE(ret);

    appProvisionInfoManagerRdb->rdbDataManager_->bmsRdbConfig_.tableName = "test";
    appProvisionInfoManagerRdb->rdbDataManager_->rdbStore_ = std::make_shared<MockAppProvisionInfo>();
    bool result = appProvisionInfoManagerRdb->GetSpecifiedDistributionType(BUNDLE_NAME, specifiedDistributionType);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: SetAdditionalInfo_0001
 * @tc.name: test the start function of SetAdditionalInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetAdditionalInfo_0001, Function | SmallTest | Level0)
{
    std::string additionalInfo = "additional";
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetAdditionalInfo("",
        additionalInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SetAdditionalInfo_0002
 * @tc.name: test the start function of SetAdditionalInfo and GetAdditionalInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetAdditionalInfo_0002, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);
    std::string additionalInfo = "additional";
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetAdditionalInfo(BUNDLE_NAME,
        additionalInfo);
    EXPECT_TRUE(ret);
    std::string newAdditionalInfo;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(BUNDLE_NAME,
        newAdditionalInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(additionalInfo, newAdditionalInfo);
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SetAdditionalInfo_0003
 * @tc.name: test the start function of SetAdditionalInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetAdditionalInfo_0003, Function | SmallTest | Level0)
{
    std::string additionalInfo = "additional";
    auto appProvisionInfoManagerRdb = std::make_shared<AppExecFwk::AppProvisionInfoManagerRdb>();
    ASSERT_NE(appProvisionInfoManagerRdb, nullptr);
    appProvisionInfoManagerRdb->rdbDataManager_->bmsRdbConfig_.tableName = "app_provision_info";
    appProvisionInfoManagerRdb->rdbDataManager_->rdbStore_ = std::make_shared<MockAppProvisionInfo>();
    bool ret = appProvisionInfoManagerRdb->SetAdditionalInfo(BUNDLE_NAME, additionalInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetAdditionalInfo_0001
 * @tc.name: test the start function of GetAdditionalInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetAdditionalInfo_0001, Function | SmallTest | Level0)
{
    std::string additionalInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo("",
        additionalInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetAdditionalInfo_0002
 * @tc.name: test the start function of GetAdditionalInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetAdditionalInfo_0002, Function | SmallTest | Level0)
{
    std::string additionalInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(BUNDLE_NAME,
        additionalInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetAdditionalInfo_0003
 * @tc.name: test the start function of GetAdditionalInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetAdditionalInfo_0003, Function | SmallTest | Level0)
{
    auto appProvisionInfoManagerRdb = std::make_shared<AppExecFwk::AppProvisionInfoManagerRdb>();
    ASSERT_NE(appProvisionInfoManagerRdb, nullptr);
    std::string additionalInfo = "test";
    BmsRdbConfig bmsRdbConfig;
    appProvisionInfoManagerRdb->rdbDataManager_ = std::make_shared<RdbDataManager>(bmsRdbConfig);
    bool ret = appProvisionInfoManagerRdb->GetAdditionalInfo(additionalInfo, additionalInfo);
    EXPECT_FALSE(ret);

    appProvisionInfoManagerRdb->rdbDataManager_->bmsRdbConfig_.tableName = "app_provision_info";
    appProvisionInfoManagerRdb->rdbDataManager_->rdbStore_ = std::make_shared<MockAppProvisionInfo>();
    bool result = appProvisionInfoManagerRdb->GetAdditionalInfo(additionalInfo, additionalInfo);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: SaveInstallParamInfo_0001
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    installer.SaveInstallParamInfo(BUNDLE_NAME, installParam);
    std::string specifiedDistributionType;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(BUNDLE_NAME,
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SaveInstallParamInfo_0002
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0002, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    installParam.specifiedDistributionType = "specifiedDistributionType";
    installParam.additionalInfo = "additionalInfo";
    installer.SaveInstallParamInfo(BUNDLE_NAME, installParam);
    std::string specifiedDistributionType;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(BUNDLE_NAME,
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SaveInstallParamInfo_0003
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0003, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(BUNDLE_NAME,
        appProvisionInfo);
    EXPECT_TRUE(ret);
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    installParam.specifiedDistributionType = "specifiedDistributionType";
    installParam.additionalInfo = "additionalInfo";
    installer.SaveInstallParamInfo(BUNDLE_NAME, installParam);

    std::string specifiedDistributionType;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(BUNDLE_NAME,
        specifiedDistributionType);
    EXPECT_TRUE(ret);
    EXPECT_EQ(installParam.specifiedDistributionType, specifiedDistributionType);

    std::string additionalInfo;
    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(BUNDLE_NAME,
        additionalInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(installParam.additionalInfo, additionalInfo);

    ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SaveInstallParamInfo_0004
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0004, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    ErrCode ret = installer.Install(installParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SaveInstallParamInfo_0005
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0005, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    ErrCode res = installer.MkdirIfNotExist(BundleDirScene::BUNDLE_CODE_DIR, "test/test");
    installer.RollBack();
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: SaveInstallParamInfo_0006
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0006, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    ErrCode res = installer.CheckAppLabelInfo();
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: SaveInstallParamInfo_0007
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0007, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    installParam.specifiedDistributionType = "specifiedDistributionType";
    installer.SaveInstallParamInfo("", installParam);

    std::string specifiedDistributionType;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType("",
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SaveInstallParamInfo_0008
 * @tc.name: test the start function of SaveInstallParamInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveInstallParamInfo_0008, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    installParam.specifiedDistributionType = "";
    installParam.additionalInfo = "additionalInfo";
    installer.SaveInstallParamInfo("", installParam);

    std::string specifiedDistributionType;
    bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType("",
        specifiedDistributionType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0100
 * @tc.name: test the start function of InnerSharedBundleInstaller
 * @tc.desc: 1.Test CheckBundleTypeWithInstalledVersion
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0100, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleType = BundleType::SHARED;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    installer.oldBundleInfo_ = innerBundleInfo;
    std::unordered_map<std::string, InnerBundleInfo> parsedBundles;
    parsedBundles[HAP_FILE_PATH1] = innerBundleInfo;
    installer.parsedBundles_ = parsedBundles;
    auto ret = installer.CheckBundleTypeWithInstalledVersion();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0200
 * @tc.name: test the start function of InnerSharedBundleInstaller
 * @tc.desc: 1.Test CheckBundleTypeWithInstalledVersion
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0200, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleType = BundleType::SHARED;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    installer.oldBundleInfo_ = innerBundleInfo;
    std::unordered_map<std::string, InnerBundleInfo> parsedBundles;
    parsedBundles[HAP_FILE_PATH1] = innerBundleInfo;
    std::map<std::string, std::vector<InnerModuleInfo>> innerSharedModuleInfos;
    std::vector<InnerModuleInfo> innerModuleInfos;
    innerSharedModuleInfos[HAP_FILE_PATH1] = innerModuleInfos;
    installer.parsedBundles_ = parsedBundles;
    innerBundleInfo.innerSharedModuleInfos_ = innerSharedModuleInfos;
    auto ret = installer.CheckBundleTypeWithInstalledVersion();
    EXPECT_EQ(ret, ERR_OK);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfos.emplace_back(innerModuleInfo);
    innerSharedModuleInfos[HAP_FILE_PATH1] = innerModuleInfos;
    ret = installer.CheckBundleTypeWithInstalledVersion();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0400
 * @tc.name: test the start function of InnerSharedBundleInstaller
 * @tc.desc: 1.Test CheckBundleTypeWithInstalledVersion
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0400, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InnerBundleInfo newInfo;
    auto ret = installer.ExtractSharedBundles("", newInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0500
 * @tc.name: test the start function of CopyHspToSecurityDir
 * @tc.desc: 1.Test CopyHspToSecurityDir
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0500, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<std::string> bundlePaths = {"stream_install"};
    auto ret = installer.CopyHspToSecurityDir(bundlePaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED);

    bundlePaths.clear();
    bundlePaths.emplace_back(HSP_FILE_PATH1);
    ret = installer.CopyHspToSecurityDir(bundlePaths);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0600
 * @tc.name: test the start function of ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0600, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<std::string> inBundlePaths;
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);

    inBundlePaths.emplace_back(HSP_FILE_PATH1);
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0700
 * @tc.name: test the start function of ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath with multiple HSP files
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0700, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<std::string> inBundlePaths = {HSP_FILE_PATH1};
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);

    // Test with 3 HSP files (less than 128 limit)
    inBundlePaths.emplace_back(HSP_FILE_PATH1);
    inBundlePaths.emplace_back(HSP_FILE_PATH1);
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);

    // Test with invalid file type (HAP file)
    inBundlePaths.emplace_back(HAP_FILE_PATH1);
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0800
 * @tc.name: test the start function of ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath with file type validation
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0800, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<std::string> inBundlePaths = {HAP_FILE_PATH1, HAP_FILE_PATH1};
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR);

    // Multiple HSP files are now allowed (up to 128)
    inBundlePaths.clear();
    inBundlePaths = {HSP_FILE_PATH1, HSP_FILE_PATH1};
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);

    // Test with signature file and HSP file
    inBundlePaths[0] = "test.sig";
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0850
 * @tc.name: test the start function of ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath with files exceeding 128 limit
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0850, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<std::string> inBundlePaths;
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;

    // Construct 129 HSP files to exceed MAX_FILE_NUMBER (128)
    for (int32_t i = 0; i < 129; ++i) {
        inBundlePaths.emplace_back(HSP_FILE_PATH1);
    }

    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_NUMBER_EXCEED_MAX_NUMBER_IN_HSP_LIB_PATH);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0870
 * @tc.name: test ObtainHspFileAndSignatureFilePath with .hsp in directory name (substring bypass)
 * @tc.desc: 1.Verify paths with .hsp only in directory name are rejected by EndWith check
 *           2.Verify paths ending with .hsp are still accepted
 *           3.Verify paths ending with .sig are still accepted
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0870, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;

    // Test 1: .hsp in directory name only should be rejected
    std::vector<std::string> inBundlePaths = {"/data/evil.hsp_dir/payload.bin"};
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR);

    // Test 2: .hsp as suffix is still valid
    bundlePaths.clear();
    signatureFilePath.clear();
    inBundlePaths = {HSP_FILE_PATH1};
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(static_cast<int>(bundlePaths.size()), 1);

    // Test 3: .sig as suffix is valid in multi-file path
    bundlePaths.clear();
    signatureFilePath.clear();
    inBundlePaths = {HSP_FILE_PATH1, "test.sig"};
    ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(signatureFilePath, "test.sig");
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_0900
 * @tc.name: test the start function of ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_0900, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    auto ret = installer.ObtainTempSoPath(TEST_MODULE_NAME, "");
    EXPECT_EQ(ret, "");
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1000
 * @tc.name: test the start function of ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1000, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string nativeLibPath = HAP_FILE_PATH1;
    std::string ret = installer.ObtainTempSoPath(TEST_MODULE_NAME, nativeLibPath);
    EXPECT_EQ(ret, TEST_MODULE_NAME_TMP + HAP_FILE_PATH1 + PATH_SEPARATOR);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1100
 * @tc.name: test the start function of ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1100, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string nativeLibPath = "path/testModuleName";
    std::string ret = installer.ObtainTempSoPath(TEST_MODULE_NAME, nativeLibPath);
    EXPECT_EQ(ret, nativeLibPath + "_tmp/");
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1200
 * @tc.name: test the start function of ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1200, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    auto ret = installer.MoveSoToRealPath(TEST_MODULE_NAME, TEST_VERSION_CODE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1300
 * @tc.name: test the start function of ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1300, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    installer.nativeLibraryPath_ = "path/testModuleName";
    auto ret = installer.MoveSoToRealPath(TEST_MODULE_NAME, TEST_VERSION_CODE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1301
 * @tc.name: test MoveSoToRealPath with existing temp so path
 * @tc.desc: 1.Test MoveSoToRealPath when temp so path exists, the so files are moved to the real so path
 *           and the temp so dir is removed
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1301, Function | MediumTest | Level1)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    installer.bundleName_ = MOVE_SO_BUNDLE_NAME;
    installer.nativeLibraryPath_ = MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string bundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) + PATH_SEPARATOR + installer.bundleName_ +
        PATH_SEPARATOR;
    std::string versionDir = bundleCodeDir + MOVE_SO_VERSION_DIR_PREFIX + std::to_string(TEST_VERSION_CODE);
    std::string tempSoPath = versionDir + PATH_SEPARATOR +
        installer.ObtainTempSoPath(TEST_MODULE_NAME, installer.nativeLibraryPath_);
    std::string tempSoFile = tempSoPath + MOVE_SO_FILE_NAME;
    CreateMoveSoTempDir(tempSoPath);

    auto ret = installer.MoveSoToRealPath(TEST_MODULE_NAME, TEST_VERSION_CODE);
    EXPECT_EQ(ret, ERR_OK);
    std::string realSoFile = versionDir + PATH_SEPARATOR + installer.nativeLibraryPath_ + PATH_SEPARATOR +
        MOVE_SO_FILE_NAME;
    EXPECT_TRUE(OHOS::FileExists(realSoFile));
    EXPECT_FALSE(OHOS::FileExists(tempSoFile));
    // the whole temp so dir {moduleName}_tmp is removed after the move
    EXPECT_FALSE(BundleUtil::IsExistDirNoLog(versionDir + PATH_SEPARATOR + TEST_MODULE_NAME +
        ServiceConstants::TMP_SUFFIX));
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1302
 * @tc.name: test MoveSoToRealPath when InstalldClient returns an error
 * @tc.desc: 1.Test MoveSoToRealPath when InstalldClient::MoveModuleSoFilesToRealPath fails
 *           2.ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED is returned and the so file is not moved
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1302, Function | MediumTest | Level1)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    installer.bundleName_ = MOVE_SO_BUNDLE_NAME;
    installer.nativeLibraryPath_ = MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string bundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) + PATH_SEPARATOR + installer.bundleName_ +
        PATH_SEPARATOR;
    std::string versionDir = bundleCodeDir + MOVE_SO_VERSION_DIR_PREFIX + std::to_string(TEST_VERSION_CODE);
    std::string tempSoPath = versionDir + PATH_SEPARATOR +
        installer.ObtainTempSoPath(TEST_MODULE_NAME, installer.nativeLibraryPath_);
    std::string tempSoFile = tempSoPath + MOVE_SO_FILE_NAME;
    CreateMoveSoTempDir(tempSoPath);

    SetMoveSoToRealPathIpcRetForTest(ERR_APPEXECFWK_INSTALLD_SERVICE_DIED);
    auto ret = installer.MoveSoToRealPath(TEST_MODULE_NAME, TEST_VERSION_CODE);
    auto callCount = GetMoveSoToRealPathCallCountForTest();
    ResetMoveSoToRealPathStateForTest();
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    EXPECT_TRUE(OHOS::FileExists(tempSoFile));
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1303
 * @tc.name: test MoveSoToRealPath when the temp so path does not exist
 * @tc.desc: 1.Test MoveSoToRealPath when temp so path does not exist, there is nothing to move
 *           2.ERR_OK is returned and InstalldClient::MoveModuleSoFilesToRealPath is not called
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1303, Function | MediumTest | Level1)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    installer.bundleName_ = MOVE_SO_BUNDLE_NAME;
    installer.nativeLibraryPath_ = MOVE_SO_NATIVE_LIBRARY_PATH;

    auto ret = installer.MoveSoToRealPath(TEST_MODULE_NAME, TEST_VERSION_CODE);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1400
 * @tc.name: test the start function of ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1400, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string versionDir = "data/test";
    InnerBundleInfo newInfo;
    auto ret = installer.ProcessNativeLibrary(
        HAP_FILE_PATH1, TEST_MODULE_NAME, TEST_MODULE_NAME, versionDir, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1500
 * @tc.name: test the start function of ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1500, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string versionDir = "data/test";
    InnerBundleInfo newInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = false;
    innerModuleInfo.nativeLibraryPath = HAP_FILE_PATH1;
    innerModuleInfo.moduleName = TEST_MODULE_NAME;
    newInfo.innerModuleInfos_.emplace(TEST_MODULE_NAME, innerModuleInfo);
    auto ret = installer.ProcessNativeLibrary(
        HAP_FILE_PATH1, TEST_MODULE_NAME, TEST_MODULE_NAME, versionDir, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstallerTest_1600
 * @tc.name: test the start function of ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerSharedBundleInstallerTest_1600, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string versionDir = "data/test";
    InnerBundleInfo newInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = false;
    innerModuleInfo.nativeLibraryPath = HAP_FILE_PATH1;
    newInfo.innerModuleInfos_.emplace(TEST_MODULE_NAME, innerModuleInfo);
    auto ret = installer.ProcessNativeLibrary(
        HAP_FILE_PATH1, TEST_MODULE_NAME, TEST_MODULE_NAME, versionDir, newInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InnerProcessStockBundleProvisionInfo_0001
 * @tc.name: test the start function of InnerProcessStockBundleProvisionInfo
 * @tc.desc: call InnerProcessStockBundleProvisionInfo, no bundleInfos
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, InnerProcessStockBundleProvisionInfo_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    if (!handler) {
        EXPECT_NE(handler, nullptr);
    } else {
        handler->InnerProcessStockBundleProvisionInfo();
        AppProvisionInfo appProvisionInfo;
        bool ret = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(BUNDLE_NAME,
            appProvisionInfo);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: ParseHapFiles_0001
 * @tc.name: test the start function of ParseHapFiles
 * @tc.desc: 1. install hap
 *           2. call ParseHapFiles
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ParseHapFiles_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    std::vector<std::string> bundlePath;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.sharedBundleDirPaths = std::vector<std::string>{HSP_FILE_PATH1};
    ErrCode installResult = InstallBundle(bundlePath, installParam);
    EXPECT_EQ(installResult, ERR_OK);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    auto iter = handler->ParseHapFiles(HSP_FILE_PATH1, infos);
    EXPECT_EQ(iter, true);

    ErrCode unInstallResult = UninstallSharedBundle(HSP_BUNDLE_NAME);
    EXPECT_EQ(unInstallResult, ERR_OK);
}

/**
 * @tc.number: ProcessRebootQuickFixBundleInstall_0001
 * @tc.name: test the start function of ProcessRebootQuickFixBundleInstall
 * @tc.desc: 1. test ProcessRebootQuickFixBundleInstall
 *           2. path not exist, bundle not exist
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessRebootQuickFixBundleInstall_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if ((handler != nullptr) && (dataMgr != nullptr)) {
        handler->ProcessRebootQuickFixBundleInstall(NOT_EXIST_PATH, false);
        BundleInfo info;
        bool result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, info, USERID);
        EXPECT_FALSE(result);

        handler->ProcessRebootQuickFixBundleInstall(EXIST_PATH, false);
        result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, info, USERID);
        EXPECT_FALSE(result);
    }
}

/**
 * @tc.number: ProcessRebootQuickFixBundleInstall_0002
 * @tc.name: test the start function of ProcessRebootQuickFixBundleInstall
 * @tc.desc: 1. test ProcessRebootQuickFixBundleInstall
 *           2. path exist, bundle exist, update success
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessRebootQuickFixBundleInstall_0002, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if ((handler != nullptr) && (dataMgr != nullptr)) {
        ErrCode installResult = InstallBundle(HAP_FILE_PATH1);
        EXPECT_EQ(installResult, ERR_OK);

        BundleInfo info;
        bool result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, info, USERID);
        EXPECT_TRUE(result);
        EXPECT_EQ(info.name, BUNDLE_NAME);

        handler->ProcessRebootQuickFixBundleInstall(EXIST_PATH, false);
        BundleInfo newInfo;
        result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, newInfo, USERID);
        EXPECT_TRUE(result);
        EXPECT_EQ(info.versionCode, newInfo.versionCode); // update failed, keep alive is false
        EXPECT_EQ(info.installTime, newInfo.updateTime);

        ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
        EXPECT_EQ(unInstallResult, ERR_OK);
    }
}

/**
 * @tc.number: ProcessRebootQuickFixBundleInstall_0003
 * @tc.name: test the start function of ProcessRebootQuickFixBundleInstall
 * @tc.desc: 1. test ProcessRebootQuickFixBundleInstall
 *           2. path exist, bundle exist, update failed
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessRebootQuickFixBundleInstall_0003, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if ((handler != nullptr) && (dataMgr != nullptr)) {
        ErrCode installResult = InstallBundle(HAP_FILE_PATH2);
        EXPECT_EQ(installResult, ERR_OK);

        BundleInfo info;
        bool result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, info, USERID);
        EXPECT_TRUE(result);
        EXPECT_EQ(info.name, BUNDLE_NAME);

        handler->ProcessRebootQuickFixBundleInstall(EXIST_PATH, false);
        BundleInfo newInfo;
        result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, newInfo, USERID);
        EXPECT_TRUE(result);
        EXPECT_EQ(info.versionCode, newInfo.versionCode); // update failed, versionCode is same
        EXPECT_EQ(info.installTime, newInfo.updateTime);

        ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
        EXPECT_EQ(unInstallResult, ERR_OK);
    }
}

/**
 * @tc.number: ProcessRebootQuickFixBundleInstall_0004
 * @tc.name: test the start function of ProcessRebootQuickFixBundleInstall
 * @tc.desc: 1. test ProcessRebootQuickFixBundleInstall
 *           2. path exist, bundle not exist, update failed
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessRebootQuickFixBundleInstall_0004, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if ((handler != nullptr) && (dataMgr != nullptr)) {
        handler->ProcessRebootQuickFixBundleInstall(EXIST_PATH, true);
        BundleInfo newInfo;
        bool result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, newInfo, USERID);
        EXPECT_FALSE(result);
    }
}

/**
 * @tc.number: ProcessRebootQuickFixBundleInstall_0005
 * @tc.name: test the start function of ProcessRebootQuickFixBundleInstall
 * @tc.desc: 1. test ProcessRebootQuickFixBundleInstall
 *           2. path exist, parse filed
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessRebootQuickFixBundleInstall_0005, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if ((handler != nullptr) && (dataMgr != nullptr)) {
        handler->ProcessRebootQuickFixBundleInstall(EXIST_PATH2, false);
        BundleInfo newInfo;
        bool result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, newInfo, USERID);
        EXPECT_FALSE(result);
    }
}

/**
 * @tc.number: ProcessRebootQuickFixUnInstallAndRecover_0001
 * @tc.name: test the start function of ProcessRebootQuickFixUnInstallAndRecover
 * @tc.desc: 1. test ProcessRebootQuickFixUnInstallAndRecover
 *           2. path not exist, result filed
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, ProcessRebootQuickFixUnInstallAndRecover_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    ASSERT_NE(handler, nullptr);
    ErrCode installResult = InstallBundle(HAP_FILE_PATH1);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if ((handler != nullptr) && (dataMgr != nullptr)) {
        BundleInfo oldInfo;
        bool result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, oldInfo, USERID);
        EXPECT_TRUE(result);
        uint32_t oldVersionCode = oldInfo.versionCode;
        handler->ProcessRebootQuickFixUnInstallAndRecover(NOT_EXIST_PATH);
        BundleInfo newInfo;
        result = dataMgr->GetBundleInfo(BUNDLE_NAME, 0, newInfo, USERID);
        EXPECT_TRUE(result);
        EXPECT_EQ(oldVersionCode, newInfo.versionCode);
    }
    ErrCode unInstallResult = UnInstallBundle(BUNDLE_NAME);
    EXPECT_EQ(unInstallResult, ERR_OK);
}

/**
 * @tc.number: ParseFiles_0001
 * @tc.name: test the start function of ParseFiles
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, ParseFiles_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallCheckParam checkParam;
    ErrCode ret = installer.ParseFiles(checkParam);
    EXPECT_NE(ret, ERR_OK);
    checkParam.isPreInstallApp = true;
    EXPECT_NE(ERR_OK, installer.ParseFiles(checkParam));
    EXPECT_EQ(0, installer.GetBundleName().size());
}
/**
 * @tc.number: CheckDependency_0001
 * @tc.name: test the start function of CheckDependency
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, CheckDependency_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    Dependency dependency;
    bool ret = installer.CheckDependency(dependency);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SetCheckResultMsg_0001
 * @tc.name: test the start function of SetCheckResultMsg
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SetCheckResultMsg_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    string checkResultMsg;
    installer.SetCheckResultMsg(checkResultMsg);
    EXPECT_EQ(installer.bundleInstallChecker_->GetCheckResultMsg(), checkResultMsg);
}

/**
 * @tc.number: SendBundleSystemEvent_0001
 * @tc.name: test the start function of SendBundleSystemEvent
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, SendBundleSystemEvent_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    EventInfo eventTemplate;
    installer.SendBundleSystemEvent(eventTemplate);
    ASSERT_FALSE(installer.isBundleExist_);
}

/**
 * @tc.number: SendBundleSystemEvent_0002
 * @tc.name: test SendBundleSystemEvent with odid
 * @tc.desc: test SendBundleSystemEvent with odid field of InnerSharedBundleInstaller
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, SendBundleSystemEvent_0002, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    EventInfo eventTemplate;
    eventTemplate.bundleName = "test.bundle";
    installer.SendBundleSystemEvent(eventTemplate);
    ASSERT_TRUE(eventTemplate.odid.empty());
}

/**
 * @tc.number: SendStartSharedBundleInstallNotify_0001
 * @tc.name: test the start function of sendStartSharedBundleInstallNotify
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SendStartSharedBundleInstallNotify_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallCheckParam installCheckParam;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    installer.sendStartSharedBundleInstallNotify(installCheckParam, infos);
    ASSERT_TRUE(true);

    installCheckParam.needSendEvent = false;
    installer.sendStartSharedBundleInstallNotify(installCheckParam, infos);

    ASSERT_TRUE(true);
}

/**
 * @tc.number: NotifyBundleStatusOfShared_0001
 * @tc.name: test the start function of NotifyBundleStatusOfShared
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, NotifyBundleStatusOfShared_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    NotifyBundleEvents installRes;
    ErrCode ret ;
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(std::make_shared<BundleDataMgr>());
    ret = installer.NotifyBundleStatusOfShared(installRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: Install_0001
 * @tc.name: test the start function of Install
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, Install_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    std::unordered_map<std::string, InnerBundleInfo> parsedBundles_;
    ErrCode ret = installer.Install(installParam);
    auto reseult = parsedBundles_.empty();
    ASSERT_TRUE(reseult);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0001
 * @tc.name: test the start function of DeliveryProfileToCodeSign
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, DeliveryProfileToCodeSign_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    ErrCode ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);

    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.profileBlockLength = 0 ;
    installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0002
 * @tc.name: test the start function of DeliveryProfileToCodeSign
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, DeliveryProfileToCodeSign_0002, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.profileBlockLength = 0;
    provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);

    ErrCode ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0003
 * @tc.name: test the start function of DeliveryProfileToCodeSign
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, DeliveryProfileToCodeSign_0003, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.profileBlockLength = 1;
    provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_NORMAL;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);

    ErrCode ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: MergeBundleInfos_0001
 * @tc.name: test the start function of MergeBundleInfos
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, MergeBundleInfos_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    installer.parsedBundles_["test"] = InnerBundleInfo();
    installer.MergeBundleInfos();
    ASSERT_TRUE(installer.newBundleInfo_.baseApplicationInfo_->hideDesktopIcon);
}

/**
 * @tc.number: SavePreInstallInfo_0001
 * @tc.name: test the start function of SavePreInstallInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SavePreInstallInfo_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    InstallParam installParam;
    installer.SavePreInstallInfo(installParam);
    installParam.needSavePreInstallInfo = true;
    ErrCode ret;
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_.reset();
    ret = installer.SavePreInstallInfo(installParam);
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(std::make_shared<BundleDataMgr>());
    ret = installer.SavePreInstallInfo(installParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SaveBundleInfoToStorage_0001
 * @tc.name: test the start function of SaveBundleInfoToStorage
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveBundleInfoToStorage_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    ErrCode ret = installer.SaveBundleInfoToStorage();
    installer.isBundleExist_ = true;
    installer.SaveBundleInfoToStorage();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_.reset();
    installer.SaveBundleInfoToStorage();
    ASSERT_FALSE(installer.newBundleInfo_.baseApplicationInfo_->hideDesktopIcon);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetInstallEventInfo_0001
 * @tc.name: test the start function of GetInstallEventInfo
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, GetInstallEventInfo_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    EventInfo eventInfo;
    installer.GetInstallEventInfo(eventInfo);
    ASSERT_EQ(eventInfo.appDistributionType, Constants::APP_DISTRIBUTION_TYPE_NONE);
    ASSERT_TRUE(eventInfo.hideDesktopIcon);
}

/**
 * @tc.number: SaveHspToRealInstallationDir_0001
 * @tc.name: test the start function of SaveHspToRealInstallationDir
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveHspToRealInstallationDir_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string bundlePath;
    std::string moduleDir;
    std::string moduleName;
    bool isEscape = false;
    std::string signatureFileDir_;
    uint32_t versionCode = 1;

    signatureFileDir_ = "test_signature_file_dir";
    ErrCode ret = installer.SaveHspToRealInstallationDir(bundlePath, moduleDir, moduleName, isEscape, versionCode);

    signatureFileDir_ = " ";
    installer.SaveHspToRealInstallationDir(bundlePath, moduleDir, moduleName, isEscape, versionCode);

    isEscape = true;
    ErrCode result = installer.SaveHspToRealInstallationDir(bundlePath, moduleDir, moduleName, isEscape, versionCode);
    ASSERT_NE(ret, ERR_OK);
    ASSERT_NE(result, ERR_OK);
}

/**
 * @tc.number: SaveHspToRealInstallationDir_0002
 * @tc.name: test the start function of SaveHspToRealInstallationDir
 * @tc.desc: 1.Test SaveHspToRealInstallationDir when the hsp is saved to the real installation dir
 *           2.check the fragments passed to installd and the return value
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveHspToRealInstallationDir_0002, Function | MediumTest | Level1)
{
    const std::string moduleName = "libA";
    std::string moduleDir;
    ASSERT_TRUE(PrepareTempHspForTest(HSP_BUNDLE_NAME, moduleName, moduleDir));

    InnerSharedBundleInstaller installer(HSP_FILE_PATH1);
    installer.bundleName_ = HSP_BUNDLE_NAME;
    const uint32_t versionCode = 10000;
    bool isEscape = true;
    // an unsigned fixture cannot pass the signature step, so the save chain before the move is stubbed
    SetSharedHspSaveStubRetForTest(ERR_OK);
    ResetSceneMoveStateForTest();
    SetMoveHspToInstallDirStubRetForTest(ERR_OK);
    ErrCode ret = installer.SaveHspToRealInstallationDir(HSP_FILE_PATH1, moduleDir, moduleName, isEscape,
        versionCode);
    std::string paramBundleName;
    std::string paramModuleName;
    uint32_t paramVersionCode = 0;
    bool paramIsEscape = false;
    // read the captured params before the knobs are reset
    bool captured = GetLastMoveHspToInstallDirParamForTest(paramBundleName, paramModuleName, paramVersionCode,
        paramIsEscape);
    ResetSharedHspSaveStubForTest();
    ResetSceneMoveStateForTest();
    OHOS::ForceRemoveDirectory(moduleDir);

    ASSERT_TRUE(captured);
    EXPECT_EQ(paramBundleName, HSP_BUNDLE_NAME);
    EXPECT_EQ(paramModuleName, moduleName);
    EXPECT_EQ(paramVersionCode, versionCode);
    EXPECT_TRUE(paramIsEscape);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SaveHspToRealInstallationDir_0003
 * @tc.name: test the start function of SaveHspToRealInstallationDir
 * @tc.desc: 1.Test SaveHspToRealInstallationDir when installd fails to move the hsp
 *           2.check the fragments passed to installd and the return value
 */
HWTEST_F(BmsBundleAppProvisionInfoTest, SaveHspToRealInstallationDir_0003, Function | MediumTest | Level1)
{
    const std::string moduleName = "libB";
    std::string moduleDir;
    ASSERT_TRUE(PrepareTempHspForTest(HSP_BUNDLE_NAME, moduleName, moduleDir));

    InnerSharedBundleInstaller installer(HSP_FILE_PATH1);
    installer.bundleName_ = HSP_BUNDLE_NAME;
    const uint32_t versionCode = 20000;
    bool isEscape = false;
    SetSharedHspSaveStubRetForTest(ERR_OK);
    ResetSceneMoveStateForTest();
    SetMoveHspToInstallDirStubRetForTest(ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ErrCode ret = installer.SaveHspToRealInstallationDir(HSP_FILE_PATH1, moduleDir, moduleName, isEscape,
        versionCode);
    std::string paramBundleName;
    std::string paramModuleName;
    uint32_t paramVersionCode = 0;
    bool paramIsEscape = true;
    bool captured = GetLastMoveHspToInstallDirParamForTest(paramBundleName, paramModuleName, paramVersionCode,
        paramIsEscape);
    ResetSharedHspSaveStubForTest();
    ResetSceneMoveStateForTest();
    OHOS::ForceRemoveDirectory(moduleDir);

    ASSERT_TRUE(captured);
    EXPECT_EQ(paramBundleName, HSP_BUNDLE_NAME);
    EXPECT_EQ(paramModuleName, moduleName);
    EXPECT_EQ(paramVersionCode, versionCode);
    EXPECT_FALSE(paramIsEscape);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
}

/**
 * @tc.number: VerifyCodeSignatureForNativeFiles_0001
 * @tc.name: test the start function of VerifyCodeSignatureForNativeFiles
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, VerifyCodeSignatureForNativeFiles_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string bundlePath;
    std::string cpuAbi;
    std::string targetSoPath;
    std::string signatureFileDir;
    bool isPreInstalledBundle = false;
    ErrCode ret = installer.VerifyCodeSignatureForNativeFiles(bundlePath,
    cpuAbi, targetSoPath, signatureFileDir, isPreInstalledBundle);

    isPreInstalledBundle = true;
    installer.VerifyCodeSignatureForNativeFiles(bundlePath,
    cpuAbi, targetSoPath, signatureFileDir, isPreInstalledBundle);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: VerifyCodeSignatureForHsp_0001
 * @tc.name: test the start function of VerifyCodeSignatureForHsp
*/
HWTEST_F(BmsBundleAppProvisionInfoTest, VerifyCodeSignatureForHsp_0001, Function | SmallTest | Level0)
{
    InnerSharedBundleInstaller installer(HAP_FILE_PATH1);
    std::string tempHspPath;
    std::string appIdentifier;
    bool isEnterpriseBundle = false;
    bool isCompileSdkOpenHarmony = false;
    std::string bundleName;
    ErrCode ret = installer.VerifyCodeSignatureForHsp(tempHspPath, appIdentifier,
    isEnterpriseBundle, isCompileSdkOpenHarmony, bundleName);
    EXPECT_NE(ret, ERR_OK);
}
} // OHOS