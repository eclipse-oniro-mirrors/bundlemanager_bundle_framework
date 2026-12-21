/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include <chrono>
#include <cstring>
#include <fstream>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "accesstoken_kit.h"
#include "appexecfwk_errors.h"
#include "bms_extension_data_mgr.h"
#include "bundle_constants.h"
#include "bundle_info.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_ext.h"
#include "bundle_mgr_ext_register.h"
#include "bundle_mgr_service.h"
#include "bundle_service_constants.h"
#include "directory_ex.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "install_param.h"
#include "mock_status_receiver.h"
#include "parameter.h"
#include "system_bundle_installer.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
const std::string BUNDLE_NAME = "com.example.l3jsdemo";
const std::string MODULE_PACKAGE = "com.example.l3jsdemo";
const std::string MODULE_PACKAGE1 = "l2jsdemo";
const std::string ERROR_BUNDLE_NAME = "com.example.bundle.uninstall.error";
const std::string ERROR_MODULE_PACKAGE_NAME = "com.example.module.uninstall.error";
const std::string BUNDLE_FILE_PATH = "/data/test/resource/bms/uninstall_bundle/right.hap";
const std::string BUNDLE_FILE_PATH1 = "/data/test/resource/bms/uninstall_bundle/right1.hap";
const std::string BUNDLE_DATA_DIR1 = "/data/app/el1/100/base/com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR2 = "/data/app/el1/100/database/com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR3 = "/data/app/el2/100/base/com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR4 = "/data/app/el2/100/database/com.example.l3jsdemo";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const std::string RESOURCE_TEST_PATH = "/data/test/resource/bms/install_bundle/test/";
const std::string DB_FILE_PATH = "/data/bundlemgr";
const int32_t INVALID_USERID = 0;
const int32_t USERID = 100;
const int32_t WAIT_TIME = 2;  // init mocked bms

// SPM ON prerequisite: the mocked access-token boundary is fed the trusted
// per-hap sign answer for the haps this suite installs, so the installs pass
// the real SPM verification chain (CheckSignAndInitSession) instead of
// failing closed on the empty default mock (0 entries -> 8519752). The
// provision mirrors the REAL profile the haps are signed with
// (com.example.l3jsdemo.p7b — release / os_integration / system_core /
// hos_system_app / no app-identifier), like bms_multiple_installer_test.
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// InitToken rejects a uid outside the installing user's uid segment, so the
// AT-allocated identity must be valid for USERID.
constexpr int32_t TEST_SPM_UID = USERID * Constants::BASE_USER_RANGE + 102;

void SetUpSpmTrustedSignInfoForTest()
{
    const std::string provision = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        BUNDLE_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("first_right.hap", provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("second_right.hap", provision);
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}

// Leftover persistent state of this suite's bundle must be wiped before the
// first install (records persisted by earlier runs store the app id the REAL
// signature derived — a mocked provision deriving a different one fails the
// keep-data / app-identifier comparisons with INCONSISTENT_SIGNATURE).
void ClearSpmLeftoverUninstallRecordsForTest()
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    InnerBundleInfo leftoverInfo;
    if (dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, leftoverInfo)) {
        dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
        dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
        dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
    }
    dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, USERID);
}
}  // namespace

class BmsBundleUninstallerTest : public testing::Test {
public:
    BmsBundleUninstallerTest();
    ~BmsBundleUninstallerTest();

    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    ErrCode InstallMultipleBundles(const std::vector<std::string> &filePaths, bool &&flag) const;
    ErrCode UninstallBundle(const std::string &bundleName, int32_t userId) const;
    ErrCode UninstallModule(const std::string &bundleName, const std::string &modulePackage, int32_t userId) const;
    void CheckFileExist() const;
    void CheckFileNonExist() const;
    void CheckModuleFileNonExist(const std::string&codePath) const;
    void StopInstalldService() const;
    void StartInstalldService() const;
    void StartBundleService();
    void StopBundleService();
    void CheckBundleInfoExist() const;
    void CheckBundleInfoNonExist() const;
    const std::shared_ptr<BundleMgrService> GetBundleMgrService() const;
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    void ClearBundleInfo(const std::string &bundleName) const;

private:
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundleUninstallerTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleUninstallerTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundleUninstallerTest::BmsBundleUninstallerTest()
{}

BmsBundleUninstallerTest::~BmsBundleUninstallerTest()
{}

void BmsBundleUninstallerTest::SetUpTestCase()
{
    // SPM stays ON (its device default): feed the mocked access-token
    // boundary with the trusted sign answer for the haps this suite
    // installs, so the installs pass the real SPM verification chain
    // instead of failing closed on the empty default mock. Must run before
    // the first install — nothing in this binary resets the mock control
    // variables afterwards.
    SetUpSpmTrustedSignInfoForTest();
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    // Drop the leftover keep-data uninstall record / stale installed row of
    // this suite's bundle before the first install (the persisted data is
    // loaded above).
    ClearSpmLeftoverUninstallRecordsForTest();
}

void BmsBundleUninstallerTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsBundleUninstallerTest::SetUp()
{
    StartInstalldService();
}

void BmsBundleUninstallerTest::TearDown()
{
}

ErrCode BmsBundleUninstallerTest::UninstallBundle(const std::string &bundleName, int32_t userId) const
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
    installParam.userId = userId;
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleUninstallerTest::UninstallModule(const std::string &bundleName, const std::string &modulePackage,
    int32_t userId) const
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
    installParam.userId = userId;
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Uninstall(bundleName, modulePackage, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

void BmsBundleUninstallerTest::CheckFileExist() const
{
    int bundleDataExist = access(BUNDLE_DATA_DIR1.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0);

    bundleDataExist = access(BUNDLE_DATA_DIR2.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0);

    bundleDataExist = access(BUNDLE_DATA_DIR3.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0);

    bundleDataExist = access(BUNDLE_DATA_DIR4.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0);

    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleCodeExist, 0);
}

void BmsBundleUninstallerTest::CheckFileNonExist() const
{
    int bundleDataExist = access(BUNDLE_DATA_DIR1.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0);

    bundleDataExist = access(BUNDLE_DATA_DIR2.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0);

    bundleDataExist = access(BUNDLE_DATA_DIR3.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0);

    bundleDataExist = access(BUNDLE_DATA_DIR4.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0);

    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_NE(bundleCodeExist, 0);
}

void BmsBundleUninstallerTest::CheckModuleFileNonExist(const std::string&codePath) const
{
    int moduleCodeExist = access(codePath.c_str(), F_OK);
    EXPECT_NE(moduleCodeExist, 0);
}

void BmsBundleUninstallerTest::StopInstalldService() const
{
    if (installdService_->IsServiceReady()) {
        installdService_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

void BmsBundleUninstallerTest::StartInstalldService() const
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

void BmsBundleUninstallerTest::StartBundleService()
{
    if (!bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStart();
        std::this_thread::sleep_for(std::chrono::seconds(WAIT_TIME));
    }
}

void BmsBundleUninstallerTest::StopBundleService()
{
    if (bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStop();
        bundleMgrService_ = nullptr;
    }
}

void BmsBundleUninstallerTest::ClearBundleInfo(const std::string &bundleName) const
{
    if (bundleMgrService_ == nullptr) {
        return;
    }
    auto dataMgt = bundleMgrService_->GetDataMgr();
    if (dataMgt == nullptr) {
        return;
    }
    auto dataStorage = dataMgt->GetDataStorage();
    if (dataStorage == nullptr) {
        return;
    }

    // clear innerBundleInfo from data manager
    dataMgt->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
    dataMgt->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    // clear innerBundleInfo from data storage
    bool result = dataStorage->DeleteStorageBundleInfo(innerBundleInfo);
    EXPECT_TRUE(result) << "the bundle info in db clear fail: " << bundleName;
}

void BmsBundleUninstallerTest::CheckBundleInfoExist() const
{
    EXPECT_NE(bundleMgrService_, nullptr);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    BundleInfo info;
    bool isBundleExist = dataMgr->GetBundleInfo(BUNDLE_NAME, BundleFlag::GET_BUNDLE_DEFAULT, info);
    EXPECT_TRUE(isBundleExist);
}

void BmsBundleUninstallerTest::CheckBundleInfoNonExist() const
{
    EXPECT_NE(bundleMgrService_, nullptr);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    BundleInfo info;
    bool isBundleExist = dataMgr->GetBundleInfo(BUNDLE_NAME, BundleFlag::GET_BUNDLE_DEFAULT, info);
    EXPECT_FALSE(isBundleExist);
}

const std::shared_ptr<BundleMgrService> BmsBundleUninstallerTest::GetBundleMgrService() const
{
    return bundleMgrService_;
}

const std::shared_ptr<BundleDataMgr> BmsBundleUninstallerTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

ErrCode BmsBundleUninstallerTest::InstallMultipleBundles(const std::vector<std::string> &filePaths,
    bool &&flag) const
{
    auto installer = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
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
    installParam.userId = USERID;
    installParam.installFlag = flag ? InstallFlag::NORMAL : InstallFlag::REPLACE_EXISTING;
    installParam.withCopyHaps = true;
    bool result = installer->Install(filePaths, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

/**
 * @tc.number: Bundle_Uninstall_0100
 * @tc.name: test the empty bundle name will return fail
 * @tc.desc: 1. the bundle name is empty
 *           2. the empty bundle name will return fail
 */
HWTEST_F(BmsBundleUninstallerTest, Bundle_Uninstall_0100, Function | SmallTest | Level0)
{
    ErrCode result = UninstallBundle("", USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);
}

/**
 * @tc.number: Bundle_Uninstall_0200
 * @tc.name: test the error bundle name will return fail
 * @tc.desc: 1. the bundle name is error
 *           2. the error bundle name will return fail
 */
HWTEST_F(BmsBundleUninstallerTest, Bundle_Uninstall_0200, Function | SmallTest | Level0)
{
    ErrCode result = UninstallBundle(ERROR_BUNDLE_NAME, USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

/**
 * @tc.number: UninstallBundle_ResetUninstallEventFields_001
 * @tc.name: test UninstallBundle resets the uninstall event fields on entry
 * @tc.desc: 1.event fields left over by a previous bundle in the same batch-uninstall session
 *           are cleared before this bundle is processed
 */
HWTEST_F(BmsBundleUninstallerTest, UninstallBundle_ResetUninstallEventFields_001,
    Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    // Residue from an earlier bundle in the same batch uninstall session.
    installer.uninstallBundleOldAppIds_ = {"staleOldAppId"};
    installer.uninstallBundleAppId_ = "staleBundleAppId";
    installer.appIdentifier_ = "staleAppIdentifier";
    ErrCode result = installer.UninstallBundle(ERROR_BUNDLE_NAME, InstallParam());
    EXPECT_NE(result, ERR_OK);
    EXPECT_TRUE(installer.uninstallBundleOldAppIds_.empty());
    EXPECT_TRUE(installer.uninstallBundleAppId_.empty());
    EXPECT_TRUE(installer.appIdentifier_.empty());
}

/**
 * @tc.number: ResetInstallProperties_ClearUninstallFields_001
 * @tc.name: test ResetInstallProperties clears the uninstall event fields
 * @tc.desc: 1.the uninstall event fields are cleared together with the install state
 */
HWTEST_F(BmsBundleUninstallerTest, ResetInstallProperties_ClearUninstallFields_001,
    Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.uninstallBundleOldAppIds_ = {"staleOldAppId"};
    installer.uninstallBundleAppId_ = "staleBundleAppId";
    installer.appIdentifier_ = "staleAppIdentifier";
    installer.ResetInstallProperties();
    EXPECT_TRUE(installer.uninstallBundleOldAppIds_.empty());
    EXPECT_TRUE(installer.uninstallBundleAppId_.empty());
    EXPECT_TRUE(installer.appIdentifier_.empty());
}

/**
 * @tc.number: Bundle_Uninstall_0300
 * @tc.name: test the uninstall installed bundle with incorrect userId
 * @tc.desc: 1. the bundle name is correct
 *           2. the bundle will be uninstalled failed
 */
HWTEST_F(BmsBundleUninstallerTest, Bundle_Uninstall_0300, Function | SmallTest | Level0)
{
    std::vector<std::string> filePaths;
    filePaths.emplace_back(RESOURCE_TEST_PATH);
    ErrCode installRes = InstallMultipleBundles(filePaths, true);
    EXPECT_EQ(installRes, ERR_OK);
    CheckFileExist();

    ErrCode result = UninstallBundle(BUNDLE_NAME, INVALID_USERID);
    EXPECT_NE(result, ERR_OK);

    ClearBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: Bundle_Uninstall_0400
 * @tc.name: test the uninstall installed bundle with correct userId
 * @tc.desc: 1. the bundle name is correct
 *           2. the bundle will be uninstalled successfully
 */
HWTEST_F(BmsBundleUninstallerTest, Bundle_Uninstall_0400, Function | SmallTest | Level0)
{
    std::vector<std::string> filePaths;
    filePaths.emplace_back(RESOURCE_TEST_PATH);
    ErrCode installRes = InstallMultipleBundles(filePaths, true);
    EXPECT_EQ(installRes, ERR_OK);
    CheckFileExist();

    ErrCode result = UninstallBundle(BUNDLE_NAME, USERID);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: Module_Uninstall_0100
 * @tc.name: test the installed Module can be uninstalled
 * @tc.desc: 1. the bundle name is empty
 *           2. the empty bundle name will return fail
 */
HWTEST_F(BmsBundleUninstallerTest, Module_Uninstall_0100, Function | SmallTest | Level0)
{
    ErrCode result = UninstallModule("", MODULE_PACKAGE1, USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);
}

/**
 * @tc.number: Module_Uninstall_0200
 * @tc.name: test the installed Module can be uninstalled
 * @tc.desc: 1. the bundle name is error name
 *           2. the error bundle name will return fail
 */
HWTEST_F(BmsBundleUninstallerTest, Module_Uninstall_0200, Function | SmallTest | Level0)
{
    ErrCode result = UninstallModule(ERROR_BUNDLE_NAME, MODULE_PACKAGE1, USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

/**
 * @tc.number: Module_Uninstall_0300
 * @tc.name: test the installed Module can be uninstalled
 * @tc.desc: 1. the Module name is empty
 *           2. the empty Module name will return fail
 */
HWTEST_F(BmsBundleUninstallerTest, Module_Uninstall_0300, Function | SmallTest | Level0)
{
    ErrCode result = UninstallModule(BUNDLE_NAME, "", USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);
}

/**
 * @tc.number: Module_Uninstall_0400
 * @tc.name: test the error Module name will return fail.
 * @tc.desc: 1. the Module name is error.
 *           2. the error Module name will return fail.
 */
HWTEST_F(BmsBundleUninstallerTest, Module_Uninstall_0400, Function | SmallTest | Level0)
{
    ErrCode result = UninstallModule(BUNDLE_NAME, ERROR_MODULE_PACKAGE_NAME, USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

/**
 * @tc.number: Module_Uninstall_0500
 * @tc.name: test the uninstall module with correct bundle name, module name and invalid userId
 * @tc.desc: 1. the bundl name and module name are corrct and userId is invalid.
 *           2. the uninstallation will be sfailed
 */
HWTEST_F(BmsBundleUninstallerTest, Module_Uninstall_0500, Function | SmallTest | Level0)
{
    ErrCode result = UninstallModule(BUNDLE_NAME, MODULE_PACKAGE1, INVALID_USERID);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: Module_Uninstall_0600
 * @tc.name: test the correct Module name will be uninstalled successfully.
 * @tc.desc: 1. the Module name is com.example.l2jsdemo.
 *           2. the correct Module will be uninstalled successfully.
 */
HWTEST_F(BmsBundleUninstallerTest, Module_Uninstall_0600, Function | SmallTest | Level0)
{
    std::vector<std::string> filePaths;
    filePaths.emplace_back(RESOURCE_TEST_PATH);
    ErrCode installRes = InstallMultipleBundles(filePaths, true);
    EXPECT_EQ(installRes, ERR_OK);
    CheckFileExist();

    installRes = UninstallModule(BUNDLE_NAME, MODULE_PACKAGE1, USERID);
    EXPECT_EQ(installRes, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    ApplicationInfo info;
    bool result = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);

    ClearBundleInfo(BUNDLE_NAME);
}

class MockBundleMgrExtForAppStatus : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo& bundleInfo) override
    {
        return true;
    }
    ErrCode NotifyHapInstalled(const BundleInfo &bundleInfo, int32_t userId) override
    {
        lastInstalledBundleName = bundleInfo.name;
        lastInstalledUserId = userId;
        installedCallCount++;
        return ERR_OK;
    }
    ErrCode NotifyHapUninstalled(const std::string &bundleName, int32_t userId) override
    {
        lastUninstalledBundleName = bundleName;
        lastUninstalledUserId = userId;
        uninstalledCallCount++;
        return ERR_OK;
    }
    ErrCode Uninstall(const std::string &bundleName) override
    {
        return ERR_OK;
    }

    static void ResetCallCount()
    {
        installedCallCount = 0;
        uninstalledCallCount = 0;
    }

    static int32_t installedCallCount;
    static int32_t uninstalledCallCount;
    static std::string lastInstalledBundleName;
    static int32_t lastInstalledUserId;
    static std::string lastUninstalledBundleName;
    static int32_t lastUninstalledUserId;
};
int32_t MockBundleMgrExtForAppStatus::installedCallCount = 0;
int32_t MockBundleMgrExtForAppStatus::uninstalledCallCount = 0;
std::string MockBundleMgrExtForAppStatus::lastInstalledBundleName = "";
int32_t MockBundleMgrExtForAppStatus::lastInstalledUserId = Constants::INVALID_USERID;
std::string MockBundleMgrExtForAppStatus::lastUninstalledBundleName = "";
int32_t MockBundleMgrExtForAppStatus::lastUninstalledUserId = Constants::INVALID_USERID;

const std::string APP_STATUS_EXT_NAME = "test_appstatus_ext_uninst";

/**
 * @tc.number: NotifyAppStatus_ModuleUninstall_0100
 * @tc.name: module uninstall does not notify extension AppUninstalled
 * @tc.desc: 1.install multi-module bundle successfully;
 *           2.uninstall one module successfully (application still installed);
 *           3.AppUninstalled is NOT sent to the extension
*/
HWTEST_F(BmsBundleUninstallerTest, NotifyAppStatus_ModuleUninstall_0100, Function | SmallTest | Level0)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(APP_STATUS_EXT_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockBundleMgrExtForAppStatus>();
        });
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    std::vector<std::string> filePaths;
    filePaths.emplace_back(RESOURCE_TEST_PATH);
    ErrCode installRes = InstallMultipleBundles(filePaths, true);
    EXPECT_EQ(installRes, ERR_OK);
    EXPECT_GE(MockBundleMgrExtForAppStatus::installedCallCount, 1);

    // Module uninstall must not trigger an AppUninstalled notification.
    ErrCode uninstallRes = UninstallModule(BUNDLE_NAME, MODULE_PACKAGE1, USERID);
    EXPECT_EQ(uninstallRes, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;

    ClearBundleInfo(BUNDLE_NAME);
}

/**
 * @tc.number: NotifyAppStatus_ExtUninstallNoLoop_0100
 * @tc.name: extension-side uninstall does not notify local extension again
 * @tc.desc: 1.broker enabled + extension Uninstall returns success; 2.uninstall a locally missing bundle;
 *           3.NotifyHapUninstalled is NOT sent (anti-loop), including module-level uninstall
*/
HWTEST_F(BmsBundleUninstallerTest, NotifyAppStatus_ExtUninstallNoLoop_0100, Function | SmallTest | Level0)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(APP_STATUS_EXT_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockBundleMgrExtForAppStatus>();
        });
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    bool wasEnabled = false;
    char prevValue[PARAM_VALUE_LEN_MAX] = {0};
    EXPECT_EQ(GetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false",
        prevValue, sizeof(prevValue)), static_cast<uint32_t>(strlen(prevValue)));
    wasEnabled = (strcmp(prevValue, "true") == 0);
    if (!wasEnabled) {
        EXPECT_EQ(SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true"), 0);
    }
    // The bundle does not exist locally: the uninstall falls back to the extension side (which
    // reports success), so the local NotifyHapUninstalled must be suppressed to avoid a loop.
    ErrCode result = UninstallBundle(ERROR_BUNDLE_NAME, USERID);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);
    // Module-level uninstall from the extension side must also be suppressed (anti-loop).
    ErrCode moduleResult = UninstallModule(ERROR_BUNDLE_NAME, MODULE_PACKAGE1, USERID);
    EXPECT_EQ(moduleResult, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);
    if (!wasEnabled) {
        EXPECT_EQ(SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false"), 0);
    }

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}
} // OHOS