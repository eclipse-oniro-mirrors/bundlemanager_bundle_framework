/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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
#define protected public
#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "app_service_fwk/app_service_fwk_installer.h"
#include "accesstoken_kit.h"
#include "bundle_constants.h"
#include "bundle_mgr_service.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "directory_ex.h"
#include "file_ex.h"
#include "install_param.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "mock_status_receiver.h"
#include "scope_guard.h"
#include "shared/shared_bundle_installer.h"
#include "system_bundle_installer.h"

namespace OHOS {
namespace AppExecFwk {
    std::string ObtainTempSoPath(const std::string &moduleName, const std::string &nativeLibPath);
    // mock installd client LinkDedupedSo knobs (test/mock/src/installd_client.cpp)
    void ResetLinkDedupedSoStateForTest();
    int32_t GetLinkDedupedSoCallCountForTest();
    // mock installd client MoveSoToRealPath knobs (test/mock/src/installd_client.cpp)
    void ResetMoveSoToRealPathStateForTest();
    int32_t GetMoveSoToRealPathCallCountForTest();
    void SetMoveSoToRealPathIpcRetForTest(int32_t ipcRet);
}
}

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS::AppExecFwk;
using OHOS::DelayedSingleton;

namespace OHOS {
namespace {
const int32_t DEFAULT_USERID = 0;
const int32_t USERID = 100;
const int32_t VERSION_LOW = 0;
const int32_t VERSION = 1000000;
const int32_t WAIT_TIME = 2; // init mocked bms
const int32_t VERSION_HIGH = INT32_MAX;
const std::string BUNDLE_NAME = "com.example.appService";
const std::string BUNDLE_NAME_WRONG = "com.example.appService.wrong";
const std::string BUNDLE_NAME_TEST = "com.example.l3jsdemo";
const std::string MODULE_NAME_TEST = "moduleName";
const std::string MODULE_NAME_LIBRARY_ONE = "library_one";
constexpr uint32_t MOVE_SO_VERSION_CODE = 1;
const std::string MOVE_SO_VERSION_DIR_PREFIX = "v";
const std::string MOVE_SO_FILE_NAME = "libentry.so";
const std::string MOVE_SO_NATIVE_LIBRARY_PATH = "libs/arm64";
const std::string INVALID_NATIVE_LIBRARY_PATH = "../invalid";
const std::string EMPTY_STRING = "";
const std::string STRING = "string";
const std::string HAP_PATH_TEST = "/data/test/resource/bms/app_service_test/right.hap";
const std::string VERSION_ONE_LIBRARY_ONE_PATH = "/data/test/resource/bms/app_service_test/appService_v1_library1.hsp";
const std::string VERSION_ONE_LIBRARY_TWO_PATH = "/data/test/resource/bms/app_service_test/appService_v1_library2.hsp";
// the dedup manifest fixture container of the shared parse_bundle resource
const std::string DEDUP_VALID_HAP_PATH = "/data/test/resource/bms/parse_bundle/dedup_so/dedup_valid.hap";
const std::string BUNDLE_DATA_DIR = "/data/app/el2/100/base/com.example.l3jsdemo";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const std::string BUNDLE_LIBRARY_PATH_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo/libs/arm";
const std::string TEST_CREATE_FILE_PATH = "/data/test/resource/bms/app_service_test/test_create_dir/test.hap";
const std::string BUILD_HASH = "8670157ae28ac2dc08075c4a9364e320898b4aaf4c1ab691df6afdb854a6811b";
const std::string SHARED_MODULE_TYPE = "shared";

// Create the temp so dir of a module and write one so file into it
void CreateMoveSoTempDir(const std::string &tempSoDir)
{
    ASSERT_TRUE(OHOS::ForceCreateDirectory(tempSoDir));
    std::ofstream soFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME);
    soFile << "so";
    soFile.close();
}

// --- SPM ON install prerequisite -------------------------------------------
// The suite keeps the SPM switch ON (the device default, see
// BundleSpmManager::IsEnabled) and solves the hsp sign verification
// positively: the mocked access-token boundary is fed the per-hap data the
// real AT side would return for the installed hsps, so every install runs
// the complete SPM ON chain. The provisions are minimal valid debug
// provisions; their bundle-name must stay in sync with BUNDLE_NAME
// (CheckBundleName cross-checks the provision against the hsp's package
// name).
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
constexpr int32_t TEST_SPM_UID = 100 * Constants::BASE_USER_RANGE + 102;

void SetUpSpmTrustedSignInfoForTest()
{
    // The hsp files' real package name is "com.example.appservice" (all
    // lowercase, see the sceneProject bundle_app_service AppScope/app.json5).
    // BundleInstallChecker::CheckBundleName compares the provision's
    // bundle-name with the hap's parsed package name case-sensitively, so the
    // provision must use the hap's real name — not this suite's BUNDLE_NAME
    // constant, which only differs in case ("com.example.appService").
    // The provision type mirrors the profile the hsps are actually signed
    // with (signature/com.example.appservice.p7b: "type": "release",
    // "app-distribution-type": "os_integration"): a release/os_integration
    // provision skips AppServiceFwkInstaller::DeliveryProfileToCodeSign's
    // debug/enterprise branch, which would otherwise require the AT-side
    // signed profile block, exactly like the SPM OFF installs of these hsps.
    const std::string provision = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        "com.example.appservice", "os_integration");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("appService_v1_library1.hsp", provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("appService_v1_library2.hsp", provision);
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}
}  // namespace

class BmsBundleAppServiceFwkInstallerTest : public testing::Test {
public:
    BmsBundleAppServiceFwkInstallerTest();
    ~BmsBundleAppServiceFwkInstallerTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    ErrCode InstallSystemBundle(const std::string &filePath, int32_t userId) const;
    ErrCode UnInstallBundle(const std::string &bundleName, int32_t userId) const;
    ErrCode InstallSystemHsp(const std::string &filePath);
    ErrCode UninstallSystemHsp(const std::string &bundleName);
    bool DeletePreBundleInfo(const std::string &bundleName);
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    const std::shared_ptr<BundleInstallerManager> GetBundleInstallerManager() const;
    void AddBundleInfo(const std::string &bundleName, const InnerBundleInfo& info);
    void DeleteBundleInfo(const std::string &bundleName);
    void StopInstalldService() const;
    void StopBundleService();
    void CreateInstallerManager();
    void ClearBundleInfo(const std::string &bundleName);
    void ClearDataMgr();
    void ResetDataMgr();
    void InitAppServiceFwkInstaller(AppServiceFwkInstaller &appServiceFwkInstaller);

private:
    std::shared_ptr<BundleInstallerManager> manager_ = nullptr;
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundleAppServiceFwkInstallerTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleAppServiceFwkInstallerTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundleAppServiceFwkInstallerTest::BmsBundleAppServiceFwkInstallerTest()
{}

BmsBundleAppServiceFwkInstallerTest::~BmsBundleAppServiceFwkInstallerTest()
{}

ErrCode BmsBundleAppServiceFwkInstallerTest::InstallSystemHsp(const std::string &filePath)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.removable = false;
    std::vector<std::string> hspPaths{ filePath };
    return appServiceFwkInstaller.Install(hspPaths, installParam);
}

ErrCode BmsBundleAppServiceFwkInstallerTest::UninstallSystemHsp(const std::string &bundleName)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    return appServiceFwkInstaller.UnInstall(bundleName, false);
}

ErrCode BmsBundleAppServiceFwkInstallerTest::InstallSystemBundle(const std::string &filePath, int32_t userId) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    InstallParam installParam;
    installParam.userId = userId;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.copyHapToInstallPath = false;
    return installer->InstallSystemBundle(
        filePath, installParam, Constants::AppType::SYSTEM_APP);
}

ErrCode BmsBundleAppServiceFwkInstallerTest::UnInstallBundle(const std::string &bundleName, int32_t userId) const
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
    installParam.userId = userId;
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

void BmsBundleAppServiceFwkInstallerTest::SetUpTestCase()
{
    SetUpSpmTrustedSignInfoForTest();
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
}

void BmsBundleAppServiceFwkInstallerTest::InitAppServiceFwkInstaller(AppServiceFwkInstaller &appServiceFwkInstaller)
{
    std::vector<std::string> hspPaths;
    hspPaths.push_back(VERSION_ONE_LIBRARY_ONE_PATH);
    InstallParam installParam;
    installParam.isPreInstallApp = true;

    appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    appServiceFwkInstaller.versionUpgrade_ = false;
    appServiceFwkInstaller.moduleUpdate_ = false;
}

void BmsBundleAppServiceFwkInstallerTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsBundleAppServiceFwkInstallerTest::SetUp()
{
    // Isolate every test from the MoveSoToRealPath mock knobs an aborted case may have left behind
    ResetMoveSoToRealPathStateForTest();
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

void BmsBundleAppServiceFwkInstallerTest::TearDown()
{
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_LIBRARY_PATH_DIR);
    // MoveSoFilesToRealPath_0002 writes into the +new- directory of the test bundle
    OHOS::ForceRemoveDirectory(std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::BUNDLE_NEW_CODE_DIR + BUNDLE_NAME_TEST);
    // Never leak the so move failure injection (an armed knob would fail every later so move)
    ResetMoveSoToRealPathStateForTest();
}

const std::shared_ptr<BundleDataMgr> BmsBundleAppServiceFwkInstallerTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

const std::shared_ptr<BundleInstallerManager> BmsBundleAppServiceFwkInstallerTest::GetBundleInstallerManager() const
{
    return manager_;
}

void BmsBundleAppServiceFwkInstallerTest::ClearDataMgr()
{
    bundleMgrService_->dataMgr_ = nullptr;
}

void BmsBundleAppServiceFwkInstallerTest::ResetDataMgr()
{
    bundleMgrService_->dataMgr_ = std::make_shared<BundleDataMgr>();
    EXPECT_NE(bundleMgrService_->dataMgr_, nullptr);
}

void BmsBundleAppServiceFwkInstallerTest::StopInstalldService() const
{
    if (installdService_->IsServiceReady()) {
        installdService_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

void BmsBundleAppServiceFwkInstallerTest::StopBundleService()
{
    if (bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStop();
        bundleMgrService_.reset();
    }
}

void BmsBundleAppServiceFwkInstallerTest::CreateInstallerManager()
{
    if (manager_ != nullptr) {
        return;
    }
    manager_ = std::make_shared<BundleInstallerManager>();
    EXPECT_NE(nullptr, manager_);
}

void BmsBundleAppServiceFwkInstallerTest::ClearBundleInfo(const std::string &bundleName)
{
    if (bundleMgrService_ == nullptr) {
        return;
    }
    auto dataMgr = bundleMgrService_->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    auto dataStorage = dataMgr->GetDataStorage();
    if (dataStorage == nullptr) {
        return;
    }

    // clear innerBundleInfo from data manager
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    // clear innerBundleInfo from data storage
    bool result = dataStorage->DeleteStorageBundleInfo(innerBundleInfo);
    EXPECT_TRUE(result) << "the bundle info in db clear fail: " << bundleName;
}

void BmsBundleAppServiceFwkInstallerTest::AddBundleInfo(const std::string &bundleName, const InnerBundleInfo& info)
{
    if (bundleMgrService_ == nullptr) {
        return;
    }
    auto dataMgr = bundleMgrService_->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }

    dataMgr->bundleInfos_[bundleName] = info;
}

void BmsBundleAppServiceFwkInstallerTest::DeleteBundleInfo(const std::string &bundleName)
{
    if (bundleMgrService_ == nullptr) {
        return;
    }
    auto dataMgr = bundleMgrService_->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }

    dataMgr->bundleInfos_.erase(bundleName);
}

bool BmsBundleAppServiceFwkInstallerTest::DeletePreBundleInfo(const std::string &bundleName)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    if (dataMgr == nullptr) {
        return false;
    }

    PreInstallBundleInfo preInstallBundleInfo;
    bool getRes = dataMgr->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo);
    if (!getRes) {
        return false;
    }
    return dataMgr->DeletePreInstallBundleInfo(bundleName, preInstallBundleInfo);
}

/**
 * @tc.number: BeforeInstall_0100
 * @tc.name: test BeforeInstall
 * @tc.desc: 1.Test the BeforeInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, BeforeInstall_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::vector<std::string> hspPaths;
    hspPaths.push_back(TEST_CREATE_FILE_PATH);
    InstallParam installParam;
    installParam.isPreInstallApp = false;

    auto res1 = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res1, ERR_OK);

    installParam.isPreInstallApp = true;
    auto res2 = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res2, ERR_OK);

    ClearDataMgr();
    auto res3 = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res3, ERR_APPEXECFWK_NULL_PTR);

    std::vector<std::string> emptyVector;
    auto res4 = appServiceFwkInstaller.BeforeInstall(emptyVector, installParam);
    EXPECT_EQ(res4, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    ResetDataMgr();
}

/**
 * @tc.number: CheckFileType_0100
 * @tc.name: test CheckFileType
 * @tc.desc: 1.Test the CheckFileType
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckFileType_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::vector<std::string> hspPaths;
    auto res = appServiceFwkInstaller.CheckFileType(hspPaths);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    hspPaths.push_back(TEST_CREATE_FILE_PATH);
    res = appServiceFwkInstaller.CheckFileType(hspPaths);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME);
}

/**
 * @tc.number: CheckAppLabelInfo_0100
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test the CheckAppLabelInfo
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckAppLabelInfo_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.emplace(TEST_CREATE_FILE_PATH, innerBundleInfo);
    auto res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_APP_SERVICE_FWK_INSTALL_TYPE_FAILED);

    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;
    res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_OK);

    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_TEST, innerModuleInfo);
    res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_OK);

    innerModuleInfo.bundleType = BundleType::SHARED;
    res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CheckAppLabelInfo_0100
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test the CheckAppLabelInfo
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckAppLabelInfo_0200, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.bundleType = BundleType::APP;
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_TEST, innerModuleInfo);
    infos.emplace(TEST_CREATE_FILE_PATH, innerBundleInfo);

    auto res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_APP_SERVICE_FWK_INSTALL_TYPE_FAILED);
}

/**
 * @tc.number: CheckNeedInstall_0100
 * @tc.name: test CheckNeedInstall
 * @tc.desc: 1.Test the CheckNeedInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedInstall_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo oldInfo;
    bool isDowngrade = false;
    bool result = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CheckNeedInstall_0200
 * @tc.name: test CheckNeedInstall
 * @tc.desc: 1.Test the CheckNeedInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedInstall_0200, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo oldInfo;

    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME_WRONG;
    infos[VERSION_ONE_LIBRARY_ONE_PATH] = oldInfo;
    bool isDowngrade = false;
    bool result = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: CheckNeedInstall_0400
 * @tc.name: test CheckNeedInstall
 * @tc.desc: 1.Test the CheckNeedInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedInstall_0400, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo newInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    newInfo.SetBaseApplicationInfo(applicationInfo);
    AddBundleInfo(BUNDLE_NAME, newInfo);

    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;
    appServiceFwkInstaller.versionCode_ = VERSION_LOW;
    infos[VERSION_ONE_LIBRARY_ONE_PATH] = newInfo;

    InnerBundleInfo oldInfo;
    bool isDowngrade = false;
    bool result = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);
    EXPECT_FALSE(result);

    DeleteBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: CheckNeedInstall_0500
 * @tc.name: test CheckNeedInstall
 * @tc.desc: 1.Test the CheckNeedInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedInstall_0500, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::unordered_map<std::string, InnerBundleInfo> infos;

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.baseBundleInfo_->versionCode = VERSION;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    AddBundleInfo(BUNDLE_NAME, innerBundleInfo);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);


    InnerBundleInfo newInfo;
    bool getRes = dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, newInfo);
    EXPECT_TRUE(getRes);

    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;
    appServiceFwkInstaller.versionCode_ = newInfo.GetVersionCode();
    infos[VERSION_ONE_LIBRARY_ONE_PATH] = newInfo;

    InnerBundleInfo oldInfo;
    bool isDowngrade = false;
    bool result = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);
    EXPECT_FALSE(result);

    DeleteBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: CheckNeedInstall_0600
 * @tc.name: test CheckNeedInstall
 * @tc.desc: 1.Test the CheckNeedInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedInstall_0600, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::unordered_map<std::string, InnerBundleInfo> infos;

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.baseBundleInfo_->versionCode = VERSION_LOW;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    AddBundleInfo(BUNDLE_NAME, innerBundleInfo);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo newInfo;
    bool getRes = dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, newInfo);
    EXPECT_TRUE(getRes);

    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;
    appServiceFwkInstaller.versionCode_ = newInfo.GetVersionCode();
    infos[VERSION_ONE_LIBRARY_ONE_PATH] = newInfo;

    InnerBundleInfo oldInfo;
    oldInfo.baseBundleInfo_->versionCode = VERSION;
    bool isDowngrade = false;
    bool result = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);

    EXPECT_FALSE(result);
    DeleteBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: GetInnerBundleInfo_0010
 * @tc.name: test GetInnerBundleInfo
 * @tc.desc: 1.Test the GetInnerBundleInfo
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, GetInnerBundleInfo_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    InnerBundleInfo info;
    bool isAppExist;
    auto res = appServiceFwkInstaller.FetchInnerBundleInfo(info, isAppExist);
    EXPECT_FALSE(isAppExist);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: UninstallLowerVersion_0010
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    std::vector<std::string> moduleNameList;
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
}

/**
 * @tc.number: UninstallLowerVersion_0020
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0020, Function | SmallTest | Level0)
{
    auto installRes = InstallSystemHsp(VERSION_ONE_LIBRARY_ONE_PATH);
    ASSERT_EQ(installRes, ERR_OK);

    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    std::vector<std::string> moduleNameList;
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    UninstallSystemHsp(BUNDLE_NAME);
}
#endif

/**
 * @tc.number: UninstallLowerVersion_0030
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0030, Function | SmallTest | Level0)
{
    auto installRes = InstallSystemHsp(VERSION_ONE_LIBRARY_ONE_PATH);
    ASSERT_EQ(installRes, ERR_OK);

    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    std::vector<std::string> moduleNameList;
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
    UninstallSystemHsp(BUNDLE_NAME);
}
#endif

/**
 * @tc.number: UninstallLowerVersion_0040
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0040, Function | SmallTest | Level0)
{
    auto installRes = InstallSystemHsp(VERSION_ONE_LIBRARY_ONE_PATH);
    ASSERT_EQ(installRes, ERR_OK);

    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    std::vector<std::string> moduleNameList { MODULE_NAME_TEST };
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
    UninstallSystemHsp(BUNDLE_NAME);
}
#endif

/**
 * @tc.number: UninstallLowerVersion_0050
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0050, Function | SmallTest | Level0)
{
    auto installRes = InstallSystemHsp(VERSION_ONE_LIBRARY_ONE_PATH);
    ASSERT_EQ(installRes, ERR_OK);

    auto installRes2 = InstallSystemHsp(VERSION_ONE_LIBRARY_TWO_PATH);
    ASSERT_EQ(installRes2, ERR_OK);

    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    std::vector<std::string> moduleNameList { MODULE_NAME_LIBRARY_ONE };
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
    UninstallSystemHsp(BUNDLE_NAME);
}
#endif

/**
 * @tc.number: UninstallLowerVersion_0060
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0060, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, info);

    std::vector<std::string> moduleNameList;
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_OK);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: UninstallLowerVersion_0080
 * @tc.name: test UninstallLowerVersion
 * @tc.desc: 1.Test the UninstallLowerVersion
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UninstallLowerVersion_0080, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;
    if (appServiceFwkInstaller.dataMgr_ == nullptr)
    {
        appServiceFwkInstaller.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_LIBRARY_ONE;
    info.innerModuleInfos_.emplace(MODULE_NAME_LIBRARY_ONE, innerModuleInfo);
    appServiceFwkInstaller.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, info);

    std::vector<std::string> moduleNameList{MODULE_NAME_LIBRARY_ONE};
    auto res = appServiceFwkInstaller.UninstallLowerVersion(moduleNameList);
    EXPECT_EQ(res, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: ProcessInstall_0010
 * @tc.name: test ProcessInstall
 * @tc.desc: 1.Test the ProcessInstall
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessInstall_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    std::vector<std::string> hspPaths;
    hspPaths.push_back(VERSION_ONE_LIBRARY_ONE_PATH);
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.specifiedDistributionType = BUNDLE_NAME;
    installParam.additionalInfo = BUNDLE_NAME;
    installParam.needSavePreInstallInfo = true;

    std::unordered_map<std::string, InnerBundleInfo> infos;
    appServiceFwkInstaller.SavePreInstallBundleInfo(ERR_APPEXECFWK_INSTALL_PARAM_ERROR, infos, installParam);

    auto res = appServiceFwkInstaller.ProcessInstall(hspPaths, installParam);
    appServiceFwkInstaller.SavePreInstallBundleInfo(res, infos, installParam);
    EXPECT_EQ(res, ERR_OK);

    Security::Verify::ProvisionInfo provisionInfo;
    appServiceFwkInstaller.AddAppProvisionInfo(BUNDLE_NAME, provisionInfo, installParam);
}
#endif

/**
 * @tc.number: ProcessInstall_0020
 * @tc.name: test ProcessInstall
 * @tc.desc: 1.Test the ProcessInstall
 */
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessInstall_0020, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    std::vector<std::string> hspPaths;
    hspPaths.push_back(VERSION_ONE_LIBRARY_ONE_PATH);
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.specifiedDistributionType = BUNDLE_NAME;
    installParam.additionalInfo = BUNDLE_NAME;

    auto res = appServiceFwkInstaller.ProcessInstall(hspPaths, installParam);
    appServiceFwkInstaller.deleteBundlePath_.push_back(VERSION_ONE_LIBRARY_ONE_PATH);
    std::unordered_map<std::string, InnerBundleInfo> infos;
    appServiceFwkInstaller.SavePreInstallBundleInfo(res, infos, installParam);
    EXPECT_EQ(res, ERR_OK);
    appServiceFwkInstaller.deleteBundlePath_.clear();
}
#endif

/**
 * @tc.number: ProcessInstall_0010
 * @tc.name: test ProcessInstall
 * @tc.desc: 1.Test the ProcessInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MkdirIfNotExist_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    Security::Verify::ProvisionInfo provisionInfo;
    InstallParam installParam;
    appServiceFwkInstaller.AddAppProvisionInfo(BUNDLE_NAME, provisionInfo, installParam);
    installParam.specifiedDistributionType = BUNDLE_NAME;
    installParam.additionalInfo = BUNDLE_NAME;
    appServiceFwkInstaller.AddAppProvisionInfo(BUNDLE_NAME, provisionInfo, installParam);

    auto res = appServiceFwkInstaller.MkdirIfNotExist(BundleDirScene::BUNDLE_CODE_DIR, VERSION_ONE_LIBRARY_ONE_PATH);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InnerProcessInstall_0010
 * @tc.name: test InnerProcessInstall
 * @tc.desc: 1.Test the InnerProcessInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, InnerProcessInstall_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    InstallParam installParam;
    installParam.copyHapToInstallPath = false;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    infos.emplace(TEST_CREATE_FILE_PATH, innerBundleInfo);

    auto res = appServiceFwkInstaller.InnerProcessInstall(infos, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessNativeLibrary_0010
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test the ProcessNativeLibrary
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessNativeLibrary_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    appServiceFwkInstaller.MergeBundleInfos(innerBundleInfo);
    appServiceFwkInstaller.newInnerBundleInfo_.baseBundleInfo_->name = BUNDLE_NAME;
    appServiceFwkInstaller.MergeBundleInfos(innerBundleInfo);

    auto res = appServiceFwkInstaller.ProcessNativeLibrary(
        VERSION_ONE_LIBRARY_ONE_PATH, BUNDLE_DATA_DIR, MODULE_NAME_TEST, BUNDLE_DATA_DIR, innerBundleInfo);
    EXPECT_EQ(res, ERR_OK);

    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.nativeLibraryPath = BUNDLE_DATA_DIR;
    innerModuleInfo.compressNativeLibs = false;
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_TEST, innerModuleInfo);

    res = appServiceFwkInstaller.ProcessNativeLibrary(
        VERSION_ONE_LIBRARY_ONE_PATH, BUNDLE_DATA_DIR, MODULE_NAME_TEST, BUNDLE_DATA_DIR, innerBundleInfo);
    EXPECT_EQ(res, ERR_OK);

    res = appServiceFwkInstaller.SaveBundleInfoToStorage();
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_STATE_ERROR);
}

/**
 * @tc.number: ProcessNativeLibrary_0020
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test the ProcessNativeLibrary
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessNativeLibrary_0020, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = true;
    innerModuleInfo.nativeLibraryPath = "";
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_TEST, innerModuleInfo);

    auto res = appServiceFwkInstaller.ProcessNativeLibrary(
        VERSION_ONE_LIBRARY_ONE_PATH, BUNDLE_DATA_DIR, MODULE_NAME_TEST, BUNDLE_DATA_DIR, innerBundleInfo);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: ProcessNativeLibrary_0030
 * @tc.name: test ProcessNativeLibrary fails closed on a dedup manifest with no so path
 * @tc.desc: 1. a new-version module with an empty native library path (the
 *              abi derivation fallback) installed from a hap carrying a
 *              non-empty dedupfiles.json
 *           2. verify the fetch-failure early-exit still runs the dedup
 *              processing: it fails closed with 8519951 and no LinkDedupedSo IPC
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessNativeLibrary_0030, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetIsNewVersion(true);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = true;
    innerModuleInfo.nativeLibraryPath = "";
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_TEST, innerModuleInfo);

    // one arm64 entry with an empty derived target so path: fail the install closed
    ResetLinkDedupedSoStateForTest();
    auto res = appServiceFwkInstaller.ProcessNativeLibrary(
        DEDUP_VALID_HAP_PATH, BUNDLE_DATA_DIR, MODULE_NAME_TEST, BUNDLE_DATA_DIR, innerBundleInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_DEDUP_SO_LINK_FAILED);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 0);
}

/**
 * @tc.number: SaveBundleInfoToStorage_0010
 * @tc.name: test SaveBundleInfoToStorage
 * @tc.desc: 1.Test the SaveBundleInfoToStorage
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, SaveBundleInfoToStorage_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller installer;
    InitAppServiceFwkInstaller(installer);

    installer.bundleName_ = BUNDLE_NAME;
    installer.dataMgr_->installStates_.clear();
    InnerBundleInfo info;
    info.currentPackage_ = MODULE_NAME_TEST;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, info);

    auto res = installer.SaveBundleInfoToStorage();
    EXPECT_EQ(res, ERR_APPEXECFWK_ADD_BUNDLE_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: MoveSoToRealPath_0010
 * @tc.name: test MoveSoToRealPath
 * @tc.desc: 1.Test the MoveSoToRealPath
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoToRealPath_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    auto res = appServiceFwkInstaller.MoveSoToRealPath(
        MODULE_NAME_LIBRARY_ONE, MOVE_SO_VERSION_CODE, INVALID_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    InstallParam installParam;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    infos.emplace(TEST_CREATE_FILE_PATH, innerBundleInfo);
    res = appServiceFwkInstaller.UpdateAppService(innerBundleInfo, infos, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_STATE_ERROR);
}

/**
 * @tc.number: MoveSoToRealPath_0020
 * @tc.name: test MoveSoToRealPath
 * @tc.desc: 1.Test the MoveSoToRealPath
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoToRealPath_0020, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    auto res = appServiceFwkInstaller.MoveSoToRealPath(
        MODULE_NAME_LIBRARY_ONE, MOVE_SO_VERSION_CODE, INVALID_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    InstallParam installParam;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo info;
    info.baseBundleInfo_->versionCode = VERSION_LOW;
    appServiceFwkInstaller.versionCode_ = VERSION;
    appServiceFwkInstaller.uninstallModuleVec_.emplace_back(MODULE_NAME_TEST);
    res = appServiceFwkInstaller.UpdateAppService(info, infos, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    appServiceFwkInstaller.uninstallModuleVec_.clear();
}

/**
 * @tc.number: ProcessBundleUpdateStatus_0010
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessBundleUpdateStatus_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    InstallParam installParam;
    installParam.copyHapToInstallPath = false;
    auto res = appServiceFwkInstaller.ProcessBundleUpdateStatus(
        oldInfo, newInfo, VERSION_ONE_LIBRARY_ONE_PATH, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    newInfo.currentPackage_ = MODULE_NAME_TEST;
    res = appServiceFwkInstaller.ProcessBundleUpdateStatus(
        oldInfo, newInfo, VERSION_ONE_LIBRARY_ONE_PATH, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_STATE_ERROR);

    appServiceFwkInstaller.versionUpgrade_ = true;
    res = appServiceFwkInstaller.ProcessBundleUpdateStatus(
        oldInfo, newInfo, VERSION_ONE_LIBRARY_ONE_PATH, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_STATE_ERROR);
}

/**
 * @tc.number: GetInnerBundleInfo_0020
 * @tc.name: test GetInnerBundleInfo
 * @tc.desc: 1.Test the GetInnerBundleInfo
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, GetInnerBundleInfo_0020, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    ClearDataMgr();
    InnerBundleInfo info;
    bool isAppExist;
    auto res = appServiceFwkInstaller.FetchInnerBundleInfo(info, isAppExist);
    EXPECT_TRUE(res);
    ResetDataMgr();
}

/**
 * @tc.number: CheckNeedInstall_0010
 * @tc.name: test CheckNeedInstall
 * @tc.desc: 1.Test the CheckNeedInstall
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedInstall_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo oldInfo;
    bool isDowngrade = false;
    auto res = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);
    EXPECT_FALSE(res);

    InnerBundleInfo info;
    infos.emplace(TEST_CREATE_FILE_PATH, info);
    res = appServiceFwkInstaller.CheckNeedInstall(infos, oldInfo, isDowngrade);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: RemoveLowerVersionSoDir_0010
 * @tc.name: test RemoveLowerVersionSoDir
 * @tc.desc: 1.Test the RemoveLowerVersionSoDir
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, RemoveLowerVersionSoDir_0010, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    auto res = appServiceFwkInstaller.RemoveLowerVersionSoDir(VERSION_LOW);
    EXPECT_EQ(res, ERR_OK);

    appServiceFwkInstaller.versionUpgrade_ = true;
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;
    res = appServiceFwkInstaller.RemoveLowerVersionSoDir(VERSION_LOW);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: MoveFiles_0100
 * @tc.name: test function of MoveFiles
 * @tc.desc: calling MoveFiles of InstalldOperator
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveFiles_0100, Function | SmallTest | Level1)
{
    InstalldOperator installdOperator;
    bool ret = installdOperator.MoveFiles(TEST_CREATE_FILE_PATH, TEST_CREATE_FILE_PATH, true);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ExtractModule_0100
 * @tc.name: test function of ExtractModule
 * @tc.desc: 1. calling ExtractModule of AppServiceFwkInstaller
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ExtractModule_0100, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    std::string bundlePath;
    auto ret = installer.ExtractModule(oldInfo, newInfo, bundlePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractModule_0200
 * @tc.name: test function of ExtractModule
 * @tc.desc: 1. calling ExtractModule of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ExtractModule_0200, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InitAppServiceFwkInstaller(installer);
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    std::string bundlePath;
    auto ret = installer.ExtractModule(oldInfo, newInfo, bundlePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: MoveSoToRealPath_0100
 * @tc.name: test function of MoveSoToRealPath
 * @tc.desc: calling MoveSoToRealPath of AppServiceFwkInstaller
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoToRealPath_0100, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    auto ret2 = installer.MoveSoToRealPath(STRING, MOVE_SO_VERSION_CODE, "");
    EXPECT_EQ(ret2, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    installer.bundleName_ = BUNDLE_NAME_TEST;
    auto ret1 = installer.MoveSoToRealPath("", MOVE_SO_VERSION_CODE, "");
    EXPECT_EQ(ret1, ERR_OK);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: MoveSoToRealPath_0110
 * @tc.name: test MoveSoToRealPath when InstalldClient returns an error
 * @tc.desc: 1.the temp so path exists and InstalldClient::MoveModuleSoFilesToRealPath fails
 *           2.ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED is returned and the so file is not moved
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoToRealPath_0110, Function | MediumTest | Level1)
{
    AppServiceFwkInstaller installer;
    installer.bundleName_ = BUNDLE_NAME_TEST;
    std::string versionDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + MOVE_SO_VERSION_DIR_PREFIX +
        std::to_string(MOVE_SO_VERSION_CODE);
    std::string tempSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + MODULE_NAME_LIBRARY_ONE +
        ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string tempSoFile = tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME;
    CreateMoveSoTempDir(tempSoDir);

    SetMoveSoToRealPathIpcRetForTest(ERR_APPEXECFWK_INSTALLD_SERVICE_DIED);
    auto ret = installer.MoveSoToRealPath(MODULE_NAME_LIBRARY_ONE, MOVE_SO_VERSION_CODE, MOVE_SO_NATIVE_LIBRARY_PATH);
    auto callCount = GetMoveSoToRealPathCallCountForTest();
    ResetMoveSoToRealPathStateForTest();
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    EXPECT_TRUE(OHOS::FileExists(tempSoFile));
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: MoveSoToRealPath_0120
 * @tc.name: test MoveSoToRealPath when the so files are moved to the real so path
 * @tc.desc: 1.the temp so path exists and InstalldClient::MoveModuleSoFilesToRealPath succeeds
 *           2.ERR_OK is returned and the so file is moved to the real so path
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoToRealPath_0120, Function | MediumTest | Level1)
{
    AppServiceFwkInstaller installer;
    installer.bundleName_ = BUNDLE_NAME_TEST;
    std::string versionDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + MOVE_SO_VERSION_DIR_PREFIX +
        std::to_string(MOVE_SO_VERSION_CODE);
    std::string tempSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + MODULE_NAME_LIBRARY_ONE +
        ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(tempSoDir);

    auto ret = installer.MoveSoToRealPath(MODULE_NAME_LIBRARY_ONE, MOVE_SO_VERSION_CODE, MOVE_SO_NATIVE_LIBRARY_PATH);
    auto callCount = GetMoveSoToRealPathCallCountForTest();
    ResetMoveSoToRealPathStateForTest();
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(OHOS::FileExists(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(OHOS::FileExists(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    // the whole temp so dir {moduleName}_tmp is removed after the move
    EXPECT_FALSE(BundleUtil::IsExistDirNoLog(versionDir + ServiceConstants::PATH_SEPARATOR + MODULE_NAME_LIBRARY_ONE +
        ServiceConstants::TMP_SUFFIX));
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: MoveSoToRealPath_0130
 * @tc.name: test MoveSoToRealPath when the temp so dir does not exist
 * @tc.desc: 1.the temp so dir of the module does not exist, there is nothing to move
 *           2.ERR_OK is returned and InstalldClient::MoveModuleSoFilesToRealPath is not called
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoToRealPath_0130, Function | MediumTest | Level1)
{
    AppServiceFwkInstaller installer;
    installer.bundleName_ = BUNDLE_NAME_TEST;

    auto ret = installer.MoveSoToRealPath(MODULE_NAME_LIBRARY_ONE, MOVE_SO_VERSION_CODE, MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0100
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0100, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    if (installer.dataMgr_ == nullptr) {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0200
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0200, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    provisionInfo.profileBlockLength = 0;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0300
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0300, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::ENTERPRISE_NORMAL;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    provisionInfo.profileBlock = nullptr;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0400
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0400, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::ENTERPRISE_MDM;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    provisionInfo.profileBlock = nullptr;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0500
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0500, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    provisionInfo.profileBlockLength = 0;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0600
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0600, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    provisionInfo.profileBlockLength = 0;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0700
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0700, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    provisionInfo.profileBlockLength = 1;
    provisionInfo.bundleInfo.bundleName = BUNDLE_NAME;
    provisionInfo.profileBlock = std::make_unique<unsigned char[]>(provisionInfo.profileBlockLength);

    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_0800
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_0800, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    installer.bundleName_ = BUNDLE_NAME;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, info);

    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_1000
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_1000, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    hapVerifyResults.clear();
    installer.bundleName_ = "";
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: DeliveryProfileToCodeSign_1100
 * @tc.name: test function of DeliveryProfileToCodeSign
 * @tc.desc: calling DeliveryProfileToCodeSign of AppServiceFwkInstaller
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeliveryProfileToCodeSign_1100, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    provisionInfo.profileBlockLength = 1;
    provisionInfo.bundleInfo.bundleName = BUNDLE_NAME;
    provisionInfo.profileBlock = std::make_unique<unsigned char[]>(provisionInfo.profileBlockLength);

    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(hapVerifyResult);
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_CODE_SIGNATURE_DELIVERY_FILE_FAILED);
}

/**
 * @tc.number: CreateSignatureFileStream_0100
 * @tc.name: test function of CreateSignatureFileStream
 * @tc.desc: calling CreateSignatureFileStream of BundleStreamInstallerHostImpl
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CreateSignatureFileStream_0100, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    auto ret1 = impl.CreateSignatureFileStream("", STRING);
    EXPECT_EQ(ret1, Constants::DEFAULT_STREAM_FD);

    auto ret2 = impl.CreateSignatureFileStream(STRING, "");
    EXPECT_EQ(ret2, Constants::DEFAULT_STREAM_FD);

    auto ret3 = impl.CreateSignatureFileStream("", "");
    EXPECT_EQ(ret3, Constants::DEFAULT_STREAM_FD);

    auto ret4 = impl.CreateSignatureFileStream(STRING, STRING);
    EXPECT_EQ(ret4, Constants::DEFAULT_STREAM_FD);
}

/**
 * @tc.number: GetAllBundleInfoByDeveloperId_0100
 * @tc.name: test function of GetAllBundleInfoByDeveloperId
 * @tc.desc: calling GetAllBundleInfoByDeveloperId of BundleDataMgr
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, GetAllBundleInfoByDeveloperId_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<BundleInfo> bundleInfos;
    auto ret1 = dataMgr->GetAllBundleInfoByDeveloperId(STRING, bundleInfos, Constants::INVALID_USERID);
    EXPECT_EQ(ret1, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    auto ret2 = dataMgr->GetAllBundleInfoByDeveloperId(STRING, bundleInfos, Constants::ANY_USERID);
    EXPECT_EQ(ret2, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    std::map<std::string, InnerBundleInfo> map;
    InnerBundleInfo info;
    info.SetApplicationBundleType(BundleType::SHARED);
    map.try_emplace(BUNDLE_NAME, info);
    info.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    map.try_emplace(BUNDLE_NAME_TEST, info);
    dataMgr->bundleInfos_ = map;
    auto ret3 = dataMgr->GetAllBundleInfoByDeveloperId(STRING, bundleInfos, Constants::ANY_USERID);
    EXPECT_NE(ret3, ERR_OK);
}

/**
 * @tc.number: VerifyCodeSignatureForNativeFiles_0010
 * @tc.name: test VerifyCodeSignatureForNativeFiles
 * @tc.desc: 1.verify the code signature of the local file
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, VerifyCodeSignatureForNativeFiles_0010, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    std::string bundlePath;
    std::string cpuAbi;
    std::string targetSoPath;
    auto res = appServiceFwkInstaller.VerifyCodeSignatureForNativeFiles(bundlePath, cpuAbi, targetSoPath);
    EXPECT_NE(res, ERR_OK);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: RollBack_0010
 * @tc.name: test RollBack
 * @tc.desc: 1.test roll back
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, RollBack_0010, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    appServiceFwkInstaller.RollBack();
    appServiceFwkInstaller.RemoveInfo(EMPTY_STRING);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: RollBack_0020
 * @tc.name: test RollBack
 * @tc.desc: 1.test roll back
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, RollBack_0020, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    InstallState state;
    appServiceFwkInstaller.dataMgr_->installStates_.emplace(BUNDLE_NAME, state);

    appServiceFwkInstaller.newInnerBundleInfo_.baseBundleInfo_->isPreInstallApp = true;
    appServiceFwkInstaller.RollBack();
    auto item = appServiceFwkInstaller.dataMgr_->installStates_.find(BUNDLE_NAME);
    auto res = item == appServiceFwkInstaller.dataMgr_->installStates_.end();
    EXPECT_FALSE(res);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: ProcessModuleUpdate_0010
 * @tc.name: test ProcessModuleUpdate
 * @tc.desc: 1.test process module update
*/
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, ProcessModuleUpdate_0010, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    appServiceFwkInstaller.bundleName_ = BUNDLE_NAME;

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;

    InnerBundleInfo newInfo;
    InnerBundleInfo oldInfo;
    std::string hspPath;
    InstallParam installParam;
    installParam.copyHapToInstallPath = false;
    auto res = appServiceFwkInstaller.ProcessModuleUpdate(newInfo, oldInfo, hspPath, installParam);
    EXPECT_NE(res, ERR_OK);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: UnInstall_0010
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0010, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    std::string bundleName = "";
    auto res = installer.UnInstall(bundleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: UnInstall_0020
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0020, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;

    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    auto res = installer.UnInstall(BUNDLE_NAME);
    EXPECT_EQ(res, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: UnInstall_0030
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0030, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;

    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    installer.dataMgr_->transferStates_.emplace(InstallState::UNINSTALL_START, InstallState::UNINSTALL_START);

    auto res = installer.UnInstall(BUNDLE_NAME);
    EXPECT_EQ(res, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);

    installer.dataMgr_->transferStates_.clear();
    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: UnInstall_0040
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0040, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    std::string bundleName = "";
    std::string moduleName = MODULE_NAME_TEST;
    auto res = installer.UnInstall(bundleName, moduleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: UnInstall_0050
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0050, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = "";
    auto res = installer.UnInstall(bundleName, moduleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: UnInstall_0060
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0060, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    auto res = installer.UnInstall(BUNDLE_NAME, MODULE_NAME_TEST);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: UnInstall_0070
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0070, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;

    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    auto res = installer.UnInstall(BUNDLE_NAME, MODULE_NAME_TEST);
    EXPECT_EQ(res, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: UnInstall_0080
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0080, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.distro.moduleType = SHARED_MODULE_TYPE;
    innerModuleInfo.moduleName = MODULE_NAME_LIBRARY_ONE;
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_LIBRARY_ONE, innerModuleInfo);

    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    auto res = installer.UnInstall(BUNDLE_NAME, MODULE_NAME_TEST);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: UnInstall_0090
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0090, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    InnerBundleInfo innerBundleInfo;
    auto res = installer.UnInstall(BUNDLE_NAME, MODULE_NAME_TEST, innerBundleInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_RMV_MODULE_ERROR);
}

/**
 * @tc.number: UnInstall_0100
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UnInstall_0100, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo innerBundleInfo;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    installer.dataMgr_->installStates_.emplace(BUNDLE_NAME, InstallState::INSTALL_START);

    auto res = installer.UnInstall(BUNDLE_NAME, MODULE_NAME_TEST, innerBundleInfo);
    EXPECT_EQ(res, ERR_OK);

    installer.dataMgr_->installStates_.clear();
    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: BeforeUninstall_0010
 * @tc.name: test BeforeUninstall
 * @tc.desc: 1.test BeforeUninstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, BeforeUninstall_0010, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    std::string bundleName = "";
    auto res = installer.BeforeUninstall(bundleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: BeforeUninstall_0020
 * @tc.name: test BeforeUninstall
 * @tc.desc: 1.test BeforeUninstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, BeforeUninstall_0020, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.clear();
    auto res = installer.BeforeUninstall(BUNDLE_NAME);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: BeforeUninstall_0030
 * @tc.name: test BeforeUninstall
 * @tc.desc: 1.test BeforeUninstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, BeforeUninstall_0030, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;

    if (installer.dataMgr_ == nullptr)
    {
        installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    }
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    auto res = installer.BeforeUninstall(BUNDLE_NAME);
    EXPECT_EQ(res, ERR_OK);

    DeleteBundleInfo(BUNDLE_NAME);
    DeletePreBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: CheckAndParseFiles_0010
 * @tc.name: test CheckAndParseFiles
 * @tc.desc: 1.test CheckAndParseFiles
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckAndParseFiles_0010, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<std::string> hspPaths;
    InstallParam installParam;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;

    auto res = installer.CheckAndParseFiles(hspPaths, installParam, newInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);
}

/**
 * @tc.number: AppServiceFwkInstallerTest_0001
 * @tc.name: test ObtainTempSoPath
 * @tc.desc: 1.test ObtainTempSoPath
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, AppServiceFwkInstallerTest_0001, Function | SmallTest | Level1)
{
    std::string moduleName;
    std::string nativeLibPath;
    std::string res = ObtainTempSoPath(moduleName, nativeLibPath);
    EXPECT_EQ(res, "");
}

/**
 * @tc.number: AppServiceFwkInstallerTest_0002
 * @tc.name: test ObtainTempSoPath
 * @tc.desc: 1.test ObtainTempSoPath
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, AppServiceFwkInstallerTest_0002, Function | SmallTest | Level1)
{
    std::string moduleName = "entry";
    std::string nativeLibPath = "data/entry";
    std::string res = ObtainTempSoPath(moduleName, nativeLibPath);
    EXPECT_NE(res, "");
}

/**
 * @tc.number: AppServiceFwkInstallerTest_0003
 * @tc.name: test ObtainTempSoPath
 * @tc.desc: 1.test ObtainTempSoPath
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, AppServiceFwkInstallerTest_0003, Function | SmallTest | Level1)
{
    std::string moduleName = "entry";
    std::string nativeLibPath = "data/feature";
    std::string res = ObtainTempSoPath(moduleName, nativeLibPath);
    EXPECT_NE(res, "");
}

/**
 * @tc.number: AppServiceFwkInstallerTest_0004
 * @tc.name: test Install
 * @tc.desc: 1.test Install
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, AppServiceFwkInstallerTest_0004, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller installer;
    installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();

    std::vector<std::string> hspPaths;
    hspPaths.emplace_back("data/test.hsp");
    InstallParam installParam;
    installParam.copyHapToInstallPath = true;

    auto res = installer.Install(hspPaths, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_BUNDLE_MGR_SERVICE_ERROR);
}

/**
 * @tc.number: AppServiceFwkInstallerTest_0005
 * @tc.name: test Install
 * @tc.desc: 1.test Install
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, AppServiceFwkInstallerTest_0005, Function | SmallTest | Level1)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AppServiceFwkInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = "test";
    PreInstallBundleInfo preInstallBundleInfo;
    std::string bundleName = "test";
    auto saveRes = dataMgr->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);


    std::vector<std::string> hspPaths;
    hspPaths.emplace_back("data/test.hsp");
    InstallParam installParam;
    installParam.copyHapToInstallPath = true;

    auto res = installer.Install(hspPaths, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_BUNDLE_MGR_SERVICE_ERROR);
}

/**
 * @tc.number: CheckAndParseFiles_0020
 * @tc.name: test CheckAndParseFiles
 * @tc.desc: 1.test CheckAndParseFiles
 */
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckAndParseFiles_0020, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.removable = false;
    std::vector<std::string> hspPaths{ VERSION_ONE_LIBRARY_ONE_PATH };
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    auto res = appServiceFwkInstaller.CheckAndParseFiles(hspPaths, installParam, newInfos);
    EXPECT_EQ(res, ERR_OK);
}
#endif

/**
 * @tc.number: Uninstall_0001
 * @tc.name: test UnInstall
 * @tc.desc: 1.test UnInstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, Uninstall_0001, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::string bundleName;
    std::string moduleName;
    auto res = appServiceFwkInstaller.UnInstall(bundleName, moduleName);
    EXPECT_NE(res, ERR_OK);

    bundleName = "testBundle";
    auto res2 = appServiceFwkInstaller.UnInstall(bundleName, moduleName);
    EXPECT_NE(res2, ERR_OK);

    moduleName = "testModule";
    auto res3 = appServiceFwkInstaller.UnInstall(bundleName, moduleName);
    EXPECT_NE(res3, ERR_OK);

    InnerBundleInfo oldInfo;
    appServiceFwkInstaller.RemoveModuleDataDir(bundleName, moduleName, oldInfo);
    auto res4 = appServiceFwkInstaller.UnInstall(bundleName, moduleName, oldInfo);
    EXPECT_NE(res4, ERR_OK);
}

/**
 * @tc.number: CheckNeedUninstallBundle_0001
 * @tc.name: test CheckNeedUninstallBundle
 * @tc.desc: 1.test CheckNeedUninstallBundle
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CheckNeedUninstallBundle_0001, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::string moduleName = "testModule";
    InnerBundleInfo info;
    auto res = appServiceFwkInstaller.CheckNeedUninstallBundle(moduleName, info);
    EXPECT_TRUE(res);
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.moduleName = "testModule";
    innerModuleInfo1.distro.moduleType = SHARED_MODULE_TYPE;
    info.innerModuleInfos_.emplace(innerModuleInfo1.moduleName, innerModuleInfo1);
    auto res1 = appServiceFwkInstaller.CheckNeedUninstallBundle(moduleName, info);
    EXPECT_TRUE(res1);

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "entry";
    innerModuleInfo.distro.moduleType = SHARED_MODULE_TYPE;
    info.innerModuleInfos_.emplace(innerModuleInfo.moduleName, innerModuleInfo);
    auto res2 = appServiceFwkInstaller.CheckNeedUninstallBundle(moduleName, info);
    EXPECT_FALSE(res2);
}

/**
 * @tc.number: BeforeUninstall_0001
 * @tc.name: test BeforeUninstall
 * @tc.desc: 1.test BeforeUninstall
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, BeforeUninstall_0001, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);
    std::string bundleName = "testBundle";
    auto res = appServiceFwkInstaller.BeforeUninstall(bundleName);
    EXPECT_NE(res, ERR_OK);

    std::string bundleName2 = "ohos.global.systemres";
    auto res2 = appServiceFwkInstaller.BeforeUninstall(bundleName2);
    EXPECT_NE(res2, ERR_OK);
}

/**
 * @tc.number: UpdateDeveloperId_0001
 * @tc.name: test UpdateDeveloperId
 * @tc.desc: 1.test UpdateDeveloperId
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, UpdateDeveloperId_0001, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.emplace(BUNDLE_NAME, InnerBundleInfo());
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyRes.emplace_back(hapVerifyResult);
    EXPECT_NO_THROW(appServiceFwkInstaller.UpdateDeveloperId(infos, hapVerifyRes));
}

/**
 * @tc.number: MarkInstallFinish_0001
 * @tc.name: test MarkInstallFinish
 * @tc.desc: 1.test MarkInstallFinish
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MarkInstallFinish_0001, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    EXPECT_NE(appServiceFwkInstaller.MarkInstallFinish(), ERR_OK);
    InitAppServiceFwkInstaller(appServiceFwkInstaller);

    appServiceFwkInstaller.bundleName_ = "wrongBundleName";
    EXPECT_NE(appServiceFwkInstaller.MarkInstallFinish(), ERR_OK);

    appServiceFwkInstaller.bundleName_ = "ohos.global.systemres";
    EXPECT_NO_THROW(appServiceFwkInstaller.MarkInstallFinish());
}

/**
 * @tc.number: CleanBundleDataDirByName_0001
 * @tc.name: test CleanBundleDataDirByName
 * @tc.desc: 1.test InstalldClient CleanBundleDataDirByName
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CleanBundleDataDirByName_0001, Function | SmallTest | Level1)
{
    std::string bundleName;
    int userid = Constants::INVALID_USERID;
    int appIndex = 0;
    auto ret1 = InstalldClient::GetInstance()->CleanBundleDataDirByName(bundleName, userid, appIndex, false);
    EXPECT_NE(ret1, ERR_OK);

    bundleName = "testBundle";
    auto ret2 = InstalldClient::GetInstance()->CleanBundleDataDirByName(bundleName, userid, appIndex, false);
    EXPECT_NE(ret2, ERR_OK);

    userid = 100;
    appIndex = -1;
    auto ret3 = InstalldClient::GetInstance()->CleanBundleDataDirByName(bundleName, userid, appIndex, false);
    EXPECT_NE(ret3, ERR_OK);

    appIndex = 99999;
    auto ret4 = InstalldClient::GetInstance()->CleanBundleDataDirByName(bundleName, userid, appIndex, false);
    EXPECT_NE(ret4, ERR_OK);

    appIndex = 1;
    EXPECT_NO_THROW(InstalldClient::GetInstance()->CleanBundleDataDirByName(bundleName, userid, appIndex, false));
}

/**
 * @tc.number: MoveSoFilesToRealPath_0001
 * @tc.name: test moving so files to the real so path through InstalldClient to the installd implementation
 * @tc.desc: 1.test InstalldClient MoveModuleSoFilesToRealPath and MoveHapSoFilesToRealPath with empty param
 *           2.move so files to the real so path through InstalldClient and check the result
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoFilesToRealPath_0001, Function | MediumTest | Level1)
{
    std::string bundleName = EMPTY_STRING;
    std::string moduleName = EMPTY_STRING;
    auto ret1 = InstalldClient::GetInstance()->MoveModuleSoFilesToRealPath(
        bundleName, MOVE_SO_VERSION_CODE, MODULE_NAME_LIBRARY_ONE, MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret1, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    bundleName = BUNDLE_NAME_TEST;
    auto ret2 = InstalldClient::GetInstance()->MoveModuleSoFilesToRealPath(
        bundleName, MOVE_SO_VERSION_CODE, moduleName, MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret2, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // The module name is not part of the native library path, so the temp so path is
    // {bundleCodeDir}/v{versionCode}/{moduleName}_tmp/{nativeLibraryPath}
    // and the so files are moved to {bundleCodeDir}/v{versionCode}/{nativeLibraryPath}
    moduleName = MODULE_NAME_LIBRARY_ONE;
    std::string versionDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + MOVE_SO_VERSION_DIR_PREFIX +
        std::to_string(MOVE_SO_VERSION_CODE);
    std::string moduleTempSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string moduleRealSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(moduleTempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(moduleRealSoDir));

    auto ret3 = InstalldClient::GetInstance()->MoveModuleSoFilesToRealPath(
        bundleName, MOVE_SO_VERSION_CODE, moduleName, MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret3, ERR_OK);
    EXPECT_TRUE(OHOS::FileExists(moduleRealSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(OHOS::FileExists(moduleTempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));

    auto ret4 = InstalldClient::GetInstance()->MoveHapSoFilesToRealPath(
        EMPTY_STRING, moduleName, MOVE_SO_NATIVE_LIBRARY_PATH, false, false);
    EXPECT_EQ(ret4, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // hap so files are moved from {bundleCodeDir}/{moduleName}_tmp/{nativeLibraryPath}
    // to {bundleCodeDir}/{nativeLibraryPath}
    std::string hapTempSoDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string hapRealSoDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(hapTempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(hapRealSoDir));

    auto ret5 = InstalldClient::GetInstance()->MoveHapSoFilesToRealPath(
        bundleName, moduleName, MOVE_SO_NATIVE_LIBRARY_PATH, false, false);
    EXPECT_EQ(ret5, ERR_OK);
    EXPECT_TRUE(OHOS::FileExists(hapRealSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(OHOS::FileExists(hapTempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: MoveSoFilesToRealPath_0002
 * @tc.name: test moving so files to the real so path through InstalldClient when the bundle is updating
 * @tc.desc: 1.both flags are passed to the installd implementation through the parcel
 *           2.move so files from +new-{bundleName}/{moduleName}_tmp/{nativeLibraryPath}
 *           to +new-{bundleName}/libs+tmp
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveSoFilesToRealPath_0002, Function | MediumTest | Level1)
{
    std::string newBundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::BUNDLE_NEW_CODE_DIR + BUNDLE_NAME_TEST + ServiceConstants::PATH_SEPARATOR;
    std::string tempSoDir = newBundleCodeDir + MODULE_NAME_LIBRARY_ONE + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = newBundleCodeDir + ServiceConstants::LIBS_TMP_DIR;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = InstalldClient::GetInstance()->MoveHapSoFilesToRealPath(
        BUNDLE_NAME_TEST, MODULE_NAME_LIBRARY_ONE, MOVE_SO_NATIVE_LIBRARY_PATH, true, true);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(OHOS::FileExists(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(OHOS::FileExists(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(newBundleCodeDir);
}

/**
 * @tc.number: SetEncryptionPolicy_0001
 * @tc.name: test SetEncryptionPolicy
 * @tc.desc: 1.test InstalldClient SetEncryptionPolicy & DeleteEncryptionKeyId
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, SetEncryptionPolicy_0001, Function | SmallTest | Level1)
{
    EncryptionParam encryptionParam;
    std::string keyId;
    auto ret1 = InstalldClient::GetInstance()->SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_NE(ret1, ERR_OK);

    encryptionParam.bundleName = "testBundle";
    EXPECT_NO_THROW(InstalldClient::GetInstance()->SetEncryptionPolicy(encryptionParam, keyId));
    EXPECT_NO_THROW(InstalldClient::GetInstance()->DeleteEncryptionKeyId(encryptionParam));
}

/**
 * @tc.number: MoveHapToCodeDir_0001
 * @tc.name: test MoveHapToCodeDir
 * @tc.desc: 1.test InstalldClient MoveHapToCodeDir
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, MoveHapToCodeDir_0001, Function | SmallTest | Level1)
{
    std::string originPath;
    std::string targetPath;
    auto ret1 = InstalldClient::GetInstance()->MoveHapToCodeDir(originPath, targetPath);
    EXPECT_NE(ret1, ERR_OK);

    originPath = "testOriginPath";
    auto ret2 = InstalldClient::GetInstance()->MoveHapToCodeDir(originPath, targetPath);
    EXPECT_NE(ret2, ERR_OK);

    targetPath = "testTargetPath";
    EXPECT_NO_THROW(InstalldClient::GetInstance()->MoveHapToCodeDir(originPath, targetPath));
}

/**
 * @tc.number: CreateDataGroupDirs_0001
 * @tc.name: test CreateDataGroupDirs
 * @tc.desc: 1.test InstalldClient CreateDataGroupDirs
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, CreateDataGroupDirs_0001, Function | SmallTest | Level1)
{
    std::vector<CreateDirParam> params;
    auto ret1 = InstalldClient::GetInstance()->CreateDataGroupDirs(params);
    EXPECT_NE(ret1, ERR_OK);
}

/**
 * @tc.number: DeleteDataGroupDirs_0001
 * @tc.name: test DeleteDataGroupDirs
 * @tc.desc: 1.test InstalldClient DeleteDataGroupDirs
 */
HWTEST_F(BmsBundleAppServiceFwkInstallerTest, DeleteDataGroupDirs_0001, Function | SmallTest | Level1)
{
    std::vector<std::string> uuidList;
    int32_t userId = Constants::INVALID_USERID;
    auto ret1 = InstalldClient::GetInstance()->DeleteDataGroupDirs(uuidList, userId);
    EXPECT_NE(ret1, ERR_OK);

    uuidList.push_back("testUuid");
    auto ret2 = InstalldClient::GetInstance()->DeleteDataGroupDirs(uuidList, userId);
    EXPECT_NE(ret2, ERR_OK);

    userId = 100;
    EXPECT_NO_THROW(InstalldClient::GetInstance()->DeleteDataGroupDirs(uuidList, userId));
}
}
