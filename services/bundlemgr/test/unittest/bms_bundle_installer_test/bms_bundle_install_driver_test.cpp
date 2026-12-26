/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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

#include <chrono>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "accesstoken_kit.h"
#include "bundle_constants.h"
#include "bundle_info.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_service.h"
#include "driver_installer.h"
#include "driver_install_ext.h"
#include "directory_ex.h"
#include "install_param.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "mock_print_driver_check.h"
#include "mock_status_receiver.h"
#include "parameters.h"
#include "system_bundle_installer.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS::AppExecFwk;
using namespace OHOS;
using OHOS::DelayedSingleton;

namespace OHOS {
namespace AppExecFwk {
    // mock installd client RenameDriverSoFile knobs (test/mock/src/installd_client.cpp)
    void ResetRenameDriverSoFileStateForTest();
    int32_t GetRenameDriverSoFileCallCountForTest();
    bool GetLastRenameDriverSoFileParamForTest(std::string &moduleName, std::string &fileName,
        std::string &driverDir);
}

namespace {
const std::string BUNDLE_NAME = "com.example.driverTest";
const std::string RESOURCE_ROOT_PATH = "/data/test/resource/bms/driver_test/";
const std::string NON_DRIVER_ENTRY_BUNDLE = "non_driver_entry_hap.hap";
const std::string DRIVER_FEATURE_BUNDLE = "driver_feature_hap.hap";
const std::string DRIVER_FEATURE1_BUNDLE = "driver_feature1_hap.hap";
const std::string DRIVER_FEATURE2_BUNDLE = "driver_feature2_hap.hap";
const std::string DRIVER_FEATURE3_BUNDLE = "driver_feature3_hap.hap";
const std::string DRIVER_FEATURE4_BUNDLE = "driver_feature4_hap.hap";
const std::string DRIVER_FEATURE5_BUNDLE = "driver_feature5_hap.hap";
const std::string DRIVER_FEATURE6_BUNDLE = "driver_feature6_hap.hap";
const std::string DRIVER_FEATURE7_BUNDLE = "driver_feature7_hap.hap";
const std::string DRIVER_FEATURE8_BUNDLE = "driver_feature8_hap.hap";
const std::string DRIVER_FEATURE9_BUNDLE = "driver_feature9_hap.hap";
const std::string DRIVER_FEATURE10_BUNDLE = "driver_feature10_hap.hap";
const std::string DRIVER_FEATURE15_BUNDLE = "driver_feature15_hap.hap";
const std::string DRIVER_FEATURE16_BUNDLE = "driver_feature16_hap.hap";
const std::string DRIVER_FEATURE17_BUNDLE = "driver_feature17_hap.hap";
const std::string DRIVER_FEATURE18_BUNDLE = "driver_feature18_hap.hap";
const std::string NON_DRIVER_ENTRY1_BUNDLE = "non_driver_entry1_hap.hap";
const std::string HIGHER_VERSION_NON_DRIVER_FEATURE11_BUNDLE = "high_version_non_driver_feature11_hap.hap";
const std::string LOWER_VERSION_NON_DRIVER_FEATURE12_BUNDLE = "lower_version_non_driver_feature12_hap.hap";
const std::string HIGHER_VERSION_DRIVER_FEATURE13_BUNDLE = "high_version_driver_feature13_hap.hap";
const std::string LOWER_VERSION_DRIVER_FEATURE14_BUNDLE = "lower_version_driver_feature14_hap.hap";
const std::string BUNDLE_DATA_DIR = "/data/app/el2/100/base/com.example.driverTest";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.driverTest";
const std::string PACKAGE_NAME_FIRST = "com.example.driverTest";
const std::string DRIVER_FILE_DIR = "/data/service/el1/public/print_service/cups/datadir/model/";
const std::string DRIVER_FILE_NAME = "libpng.z.so";
constexpr const char* LIB64_DRIVER_INSTALL_EXT_SO_PATH = "system/lib64/libdriver_install_ext.z.so";
const std::string PARAM_EXT_SPACE = "persist.space_mgr_service.enterprise_space_enable";
const std::string EXT_SPACE_ENABLE = "true";
const std::string EXT_SPACE_DISABLE = "false";
const std::string PRINT_DRIVER_PATH = "/print_service/cups/datadir/model/";
const std::string MODULE_NAME_FEATURE6 = "feature6";
const std::string MODULE_NAME_FEATURE10 = "feature10";
const std::string MODULE_NAME_FEATURE13 = "feature13";
const std::string MODULE_NAME_FEATURE15 = "feature15";
const std::string MODULE_NAME_FEATURE16 = "feature16";
const std::string MODULE_NAME_FEATURE17 = "feature17";
const std::string MODULE_NAME_FEATURE18 = "feature18";
const std::string PATH_UNDERLIND = "_";
const std::string DEVICE_TYPE_OF_DEFAULT = "default";
const std::string TEMP_PREFIX = "temp_";
const std::string EMPTY_STRING = "";
const int32_t USERID = 100;
const int32_t ADD_NEW_USERID = 200;
const int32_t WAIT_TIME = 2; // init mocked bms
const std::vector<std::string> BUNDLE_DATA_DIR_PAGENAME = {
    "cache",
    "files",
    "temp",
    "preferences",
    "haps",
};

// SPM ON prerequisite: feed the mocked access-token boundary the trusted
// per-hap sign info; all haps share one release/os_integration provision.
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// The AT-allocated uid must fall inside USERID's uid segment.
constexpr int32_t TEST_SPM_UID = USERID * Constants::BASE_USER_RANGE + 102;

void SetUpSpmTrustedSignInfoForTest()
{
    const std::string provision =
        Security::AccessToken::MakeSpmReleaseProvisionRawForTest(BUNDLE_NAME, "os_integration");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(NON_DRIVER_ENTRY_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(NON_DRIVER_ENTRY1_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE1_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE2_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE3_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE4_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE5_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE6_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE7_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE8_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE9_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE10_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE15_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE16_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE17_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(DRIVER_FEATURE18_BUNDLE, provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(HIGHER_VERSION_NON_DRIVER_FEATURE11_BUNDLE,
        provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(LOWER_VERSION_NON_DRIVER_FEATURE12_BUNDLE,
        provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(HIGHER_VERSION_DRIVER_FEATURE13_BUNDLE,
        provision);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(LOWER_VERSION_DRIVER_FEATURE14_BUNDLE,
        provision);
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}
}  // namespace

extern char *g_testDeviceType;

class BmsDriverInstallerTest : public testing::Test {
public:
    BmsDriverInstallerTest();
    ~BmsDriverInstallerTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    ErrCode InstallBundle(const std::vector<std::string> &bundlePaths);
    ErrCode UninstallBundle(const std::string &bundleName) const;
    void CheckBundleDirExist() const;
    void CheckBundleDirNonExist() const;
    bool IsDriverDirEmpty() const;
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    void RemoveStaleBundleInfo() const;
    void StopInstalldService() const;
    void StopBundleService();
    void CheckModuleDirExist() const;
    void CheckModuleDirNonExist(const std::string &packageName) const;
    bool IsFileExisted(const std::string &filePath) const;

private:
    bool IsDriverFileNotExisted() const;
    static bool isDriverDirNeedRemoved_;
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsDriverInstallerTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsDriverInstallerTest::installdService_ =
    std::make_shared<InstalldService>();

bool BmsDriverInstallerTest::isDriverDirNeedRemoved_ = false;

BmsDriverInstallerTest::BmsDriverInstallerTest()
{}

BmsDriverInstallerTest::~BmsDriverInstallerTest()
{}

ErrCode BmsDriverInstallerTest::InstallBundle(const std::vector<std::string> &bundlePaths)
{
    g_testDeviceType = const_cast<char *>(DEVICE_TYPE_OF_DEFAULT.c_str());
    if (bundleMgrService_ == nullptr) {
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
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.withCopyHaps = true;
    auto result = installer->Install(bundlePaths, installParam, receiver);
    return receiver->GetResultCode();
}

ErrCode BmsDriverInstallerTest::UninstallBundle(const std::string &bundleName) const
{
    if (bundleMgrService_ == nullptr) {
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
    installParam.userId = USERID;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

void BmsDriverInstallerTest::SetUpTestCase()
{
    SetUpSpmTrustedSignInfoForTest();
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    if (access(DRIVER_FILE_DIR.c_str(), F_OK) == 0) {
        return;
    }
    if (OHOS::ForceCreateDirectory(DRIVER_FILE_DIR)) {
        isDriverDirNeedRemoved_ = true;
    }
}

void BmsDriverInstallerTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsDriverInstallerTest::SetUp()
{}

void BmsDriverInstallerTest::TearDown()
{
    OHOS::AppExecFwk::PrintDriverCheckMock::Reset();
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
    if (isDriverDirNeedRemoved_) {
        OHOS::ForceRemoveDirectory(DRIVER_FILE_DIR);
        isDriverDirNeedRemoved_ = false;
    }
}

void BmsDriverInstallerTest::CheckBundleDirExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleCodeExist, 0) << "the bundle code dir does not exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0) << "the bundle data dir does not exists: " << BUNDLE_DATA_DIR;
}

void BmsDriverInstallerTest::CheckBundleDirNonExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_NE(bundleCodeExist, 0) << "the bundle code dir exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0) << "the bundle data dir exists: " << BUNDLE_DATA_DIR;
}

bool BmsDriverInstallerTest::IsDriverDirEmpty() const
{
    return OHOS::IsEmptyFolder(DRIVER_FILE_DIR);
}

void BmsDriverInstallerTest::CheckModuleDirExist() const
{
    for (unsigned long i = 0; i < BUNDLE_DATA_DIR_PAGENAME.size(); i++) {
        auto moduleDataExist = access((BUNDLE_DATA_DIR + "/" + BUNDLE_DATA_DIR_PAGENAME[i]).c_str(), F_OK);
        EXPECT_EQ(moduleDataExist, 0);
    }
    int codeDirExist = access((BUNDLE_CODE_DIR).c_str(), F_OK);
    EXPECT_EQ(codeDirExist, 0);
}

void BmsDriverInstallerTest::CheckModuleDirNonExist(const std::string &packageName) const
{
    int moduleCodeExist = access((BUNDLE_CODE_DIR + "/" + packageName).c_str(), F_OK);
    int moduleDataExist = access((BUNDLE_DATA_DIR + "/" + packageName).c_str(), F_OK);
    EXPECT_NE(moduleCodeExist, 0);
    EXPECT_NE(moduleDataExist, 0);
}

bool BmsDriverInstallerTest::IsFileExisted(const std::string &filePath) const
{
    return access(filePath.c_str(), F_OK) == 0;
}

bool BmsDriverInstallerTest::IsDriverFileNotExisted() const
{
    if (IsDriverDirEmpty()) {
        return true;
    }
    std::error_code ec;
    std::filesystem::directory_iterator it(DRIVER_FILE_DIR, ec);
    if (ec) {
        return true;
    }
    for (const auto& entry : it) {
        if (ec) {
            return true;
        }

        bool is_file = entry.is_regular_file(ec);
        if (ec) {
            std::cerr << "Error checking file type: " << ec.message() << std::endl;
            ec.clear();
            continue;
        }

        if (is_file) {
            std::string filename = entry.path().filename().string();
            if (filename.find(BUNDLE_NAME) == 0) {
                return false;
            }
        }
    }
    return true;
}

const std::shared_ptr<BundleDataMgr> BmsDriverInstallerTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

void BmsDriverInstallerTest::RemoveStaleBundleInfo() const
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    dataMgr->installStates_.erase(BUNDLE_NAME);
}

void BmsDriverInstallerTest::StopInstalldService() const
{
    if (installdService_->IsServiceReady()) {
        installdService_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

void BmsDriverInstallerTest::StopBundleService()
{
    if (bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStop();
        bundleMgrService_.reset();
    }
}

/**
 * @tc.number: InstallDriverTest_0100
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of non-driver type.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0100, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_0200
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type, but without metadata
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0200, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_0300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type with metadata, but name of metadata does not satisify the rule
                to copy file.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_0400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type, the resource path is not existed
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_0500
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type, the prefix of the resource path does not contain "/resources/rawfile/"
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0500, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_0600
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type, the target dir is not existed
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0600, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_0700
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type, the prefix of the target dir does not contain
                "/print_service".
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0700, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_0800
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install bundle of driver type, the resource dir and target dir are valid.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0800, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();

    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_0900
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install multi-bundles of non-driver type.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_0900, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY1_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_1000
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and without metadata.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1000, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_1100
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and name of metadata does not satisify the rule
                to copy file.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1100, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_1200
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and the resource path is not existed.
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1200, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_1300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and the prefix of the resource path does not
                contain "/resources/rawfile/".
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_1400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and the target dir is not existed.
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_1500
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and the prefix of the target dir does not contain
                "/print_service".
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1500, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_1600
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, part of them are driver type and the resource dir and target dir are valid.
 *           2. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1600, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_1700
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and without metdata.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1700, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE7_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_1800
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and part of them contain metdata.
 *           2. name of the metadata is not satisified the rule to copy driver files.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1800, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_1900
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and part of them contain metdata.
 *           2. name of the metadata is satisified the rule to copy driver files, but resources path is not existed.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_1900, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2000
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and part of them contain metdata.
 *           2. name of the metadata is satisified the rule to copy driver files, but resource path does not
 *              contain "/resources/rawfile/".
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2000, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2100
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and part of them contain metdata.
 *           2. name of the metadata is satisified the rule to copy driver files, but the target dir is not existed.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2100, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2200
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and part of them contain metdata.
 *           2. name of the metadata is satisified the rule to copy driver files, but target dir does not contain
 *              "/print_service".
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2200, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and part of them contain metdata.
 *           2. name of the metadata is satisified the rule to copy driver files and resource dir and target dir
 *              are valid.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. names of the metadata are not satisified the rule to copy driver files.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE8_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_2500
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. partial names of the metadata is satisified the rule to copy driver files, but resources path is
                not existed.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2500, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2600
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. partial names of the metadata is satisified the rule to copy driver files, but resource path does not
 *              contain "/resources/rawfile/".
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2600, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2700
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. partial names of the metadata is satisified the rule to copy driver files, but the target dir is
                not existed.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2700, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2800
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. partial names of the metadata is satisified the rule to copy driver files, but target dir does not
 *              contain "/print_service".
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2800, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_2900
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. partial names of the metadata is satisified the rule to copy driver files and resource dir and target
 *              dir are valid.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_2900, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_linbpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3000
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and resource dirs are invalid.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3000, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE9_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3100
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and resource dirs are invalid.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3100, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE9_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3200
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and target dirs are invalid.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3200, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE9_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and target dirs are invalid.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE9_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and partial resource dirs are
 *              not existed.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3500
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and partial resource dirs do not
 *              contain "/resources/rawfile/".
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3500, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3600
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and partial target dirs are
 *              not existed.
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3600, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3700
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and partial target dirs do not
 *              contain "/print_service".
 *           3. install failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3700, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_3800
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install some haps, all of them are driver type and all contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and all dirs are valid.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_3800, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE,
        RESOURCE_ROOT_PATH + DRIVER_FEATURE10_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE10 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_4300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, all of them are non-driver type.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY1_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_4400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial of them are driver type, but without metadata.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_4500
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial of them are driver type with metadata, but name of metadata does not
 *              satisify the rule to copy file.
 *           2. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4500, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE1_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_4600
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial haps are driver type and contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and resource dirs are
 *              not existed.
 *           3. update failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4600, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE2_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_4700
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial haps are driver type and contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and prefix of partial resource dirs
 *              are not "/resources/rawfile/".
 *           3. update failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4700, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE3_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_4800
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial haps are driver type and contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and partial target dirs are
 *              not existed.
 *           3. update failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4800, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE4_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_4900
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial haps are driver type and contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and prefix of partial target dirs are
 *              not "/print_service".
 *           3. update failed.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_4900, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
}

/**
 * @tc.number: InstallDriverTest_5000
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps, partial haps are driver type and contain metadata.
 *           2. name of the metadata is satisified the rule to copy driver files and resource and target dirs are
 *              valid.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5000, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5100
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. update some haps which are driver type with metadata.
 *           2. update successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5100, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5200
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature6_hap.hap which is driver type with driver file copied to the target dir.
 *           2. install non-driver hap driver_feature11_hap.hap which has higher version code than
 *              driver_feature6_hap.hap.
 *           3. update successfully and driver_feature6_hap.hap was uninstalled.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5200, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + HIGHER_VERSION_NON_DRIVER_FEATURE11_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);

    // to check if the fetaure6 has been uninstalled
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        InnerBundleInfo bundleInfo;
        bool ret = dataMgr->QueryInnerBundleInfo(BUNDLE_NAME, bundleInfo);
        EXPECT_TRUE(ret);
        ret = bundleInfo.FindModule(MODULE_NAME_FEATURE6);
        EXPECT_FALSE(ret);
    }

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature6_hap.hap which is driver type with driver file copied to the target dir.
 *           2. install non-driver hap driver_feature12_hap.hap which has lower version code than
 *              driver_feature6_hap.hap.
 *           3. update successfully and driver_feature6_hap.hap was uninstalled.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + LOWER_VERSION_NON_DRIVER_FEATURE12_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature6_hap.hap which is driver type with driver file copied to the target dir.
 *           2. install non-driver hap non_driver_entry_hap.hap which has same version code as
 *              driver_feature6_hap.hap.
 *           3. update successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + NON_DRIVER_ENTRY_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5500
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature6_hap.hap which is driver type with driver file copied to the target dir.
 *           2. install driver hap driver_feature13_hap.hap which has higher version code than
 *              driver_feature6_hap.hap.
 *           3. update successfully and driver_feature6_hap.hap was uninstalled.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5500, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + HIGHER_VERSION_DRIVER_FEATURE13_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_FALSE(fileExisted);

    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature13_libpng.z.so
    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE13 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5600
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature6_hap.hap which is driver type with driver file copied to the target dir.
 *           2. install driver hap driver_feature14_hap.hap which has lower version code than
 *              driver_feature6_hap.hap.
 *           3. update successfully and driver_feature6_hap.hap was uninstalled.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5600, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + LOWER_VERSION_DRIVER_FEATURE14_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_5700
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature6_hap.hap which is driver type with driver file copied to the target dir.
 *           2. install driver hap driver_feature10_hap.hap which has same version code as
 *              driver_feature6_hap.hap.
 *           3. update successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_5700, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE10_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature10_libpng.z.so
    filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE10 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_6000
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature15_hap.hap which is driver type with metadata name is cupsBackend.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6000, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE15_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature15_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE15 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_6100
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature16_hap.hap which is driver type with metadata name is cupsPpd.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6100, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE16_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature16_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE16 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_6200
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature17_hap.hap which is driver type with metadata name is saneConfig.
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6200, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE17_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature17_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE17 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_6300
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature18_hap.hap which is driver type with metadata name is saneBackend
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE18_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature18_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE18 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_6400
 * @tc.name: test the installation of driver bundle
 * @tc.desc: 1. install driver_feature18_hap.hap which is driver type with metadata name is saneBackend
 *           3. install successfully.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6400, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE);
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    // /data/service/el1/public/print_service/cups/datadir/model/temp_com.example.driverTest_feature6_libpng.z.so
    std::string tempFilePath = DRIVER_FILE_DIR + TEMP_PREFIX + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 +
        PATH_UNDERLIND + DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(tempFilePath);
    EXPECT_FALSE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_6500
 * @tc.name: test the FilterDriverSoFile of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test FilterDriverSoFile
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6500, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    InnerBundleInfo info;
    Metadata meta;
    std::unordered_multimap<std::string, std::string> dirMap;

    meta.name = "xcupsFilter";
    ErrCode res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_TRUE(dirMap.empty());
}

/**
 * @tc.number: InstallDriverTest_6600
 * @tc.name: test the FilterDriverSoFile of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test FilterDriverSoFile
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6600, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    InnerBundleInfo info;
    Metadata meta;
    std::unordered_multimap<std::string, std::string> dirMap;

    meta.name = "file";
    ErrCode res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(res, ERR_OK);

    meta.name = "cupsFilter";
    meta.resource = "../test";
    meta.value = "./test";
    res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
    EXPECT_TRUE(dirMap.empty());

    meta.resource = "./test";
    meta.value = "../test";
    res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
    EXPECT_TRUE(dirMap.empty());

    meta.resource = "../test";
    meta.value = "../test";
    res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
    EXPECT_TRUE(dirMap.empty());

    meta.resource = "/";
    meta.value = "/data";
    res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
    EXPECT_TRUE(dirMap.empty());
}

/**
 * @tc.number: InstallDriverTest_6700
 * @tc.name: test the FilterDriverSoFile of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test FilterDriverSoFile
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6700, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.moduleName = MODULE_NAME_FEATURE6;
    info.baseExtensionInfos_.emplace("1", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, MODULE_NAME_FEATURE10, false);

    info.baseExtensionInfos_.emplace("2", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, MODULE_NAME_FEATURE6, false);
    driverInstaller->RemoveDriverSoFile(info, EMPTY_STRING, false);

    innerExtensionInfo.moduleName = EMPTY_STRING;
    info.baseExtensionInfos_.emplace("3", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, EMPTY_STRING, false);

    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    info.baseExtensionInfos_.emplace("4", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, EMPTY_STRING, false);

    innerExtensionInfo.moduleName = MODULE_NAME_FEATURE6;
    info.baseExtensionInfos_.emplace("5", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, MODULE_NAME_FEATURE10, false);
    driverInstaller->RemoveDriverSoFile(info, MODULE_NAME_FEATURE6, false);
    driverInstaller->RemoveDriverSoFile(info, EMPTY_STRING, false);

    Metadata meta;
    std::unordered_multimap<std::string, std::string> dirMap;
    bool isModuleExisted = false;

    meta.name = "cupsFilter";
    meta.resource = "./";
    meta.value = "./";
    ErrCode res = driverInstaller->FilterDriverSoFile(info, meta, dirMap, isModuleExisted);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_FALSE(dirMap.empty());
}

/**
 * @tc.number: InstallDriverTest_6800
 * @tc.name: test the CreateDriverSoDestinedDir of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6800, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.moduleName = MODULE_NAME_FEATURE6;
    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    info.baseExtensionInfos_.emplace("1", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, MODULE_NAME_FEATURE10, false);
    driverInstaller->RenameDriverFile(info);

    Metadata metadata;
    metadata.name = "file";
    innerExtensionInfo.metadata.push_back(metadata);
    info.baseExtensionInfos_.emplace("2", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, MODULE_NAME_FEATURE6, false);
    driverInstaller->RenameDriverFile(info);

    metadata.name = "cupsFilter";
    metadata.resource = "/";
    innerExtensionInfo.metadata.push_back(metadata);
    info.baseExtensionInfos_.emplace("3", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, EMPTY_STRING, false);
    driverInstaller->RenameDriverFile(info);

    metadata.name = "cupsFilter";
    metadata.resource = "../test";
    innerExtensionInfo.metadata.push_back(metadata);
    innerExtensionInfo.moduleName = EMPTY_STRING;
    info.baseExtensionInfos_.emplace("4", innerExtensionInfo);
    driverInstaller->RemoveDriverSoFile(info, EMPTY_STRING, false);
    driverInstaller->RenameDriverFile(info);

    auto res1 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, DRIVER_FEATURE_BUNDLE, BUNDLE_DATA_DIR, false);
    EXPECT_FALSE(res1.empty());

    auto res2 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, RESOURCE_ROOT_PATH, BUNDLE_DATA_DIR, false);
    EXPECT_FALSE(res2.empty());

    auto res3 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, RESOURCE_ROOT_PATH, BUNDLE_DATA_DIR, true);
    EXPECT_FALSE(res3.empty());
}

/**
 * @tc.number: InstallDriverTest_6900
 * @tc.name: test the CreateDriverSoDestinedDir of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_6900, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    auto res1 = driverInstaller->CreateDriverSoDestinedDir(EMPTY_STRING,
        EMPTY_STRING, EMPTY_STRING, EMPTY_STRING, false);
    EXPECT_TRUE(res1.empty());

    auto res2 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        EMPTY_STRING, EMPTY_STRING, EMPTY_STRING, false);
    EXPECT_TRUE(res2.empty());

    auto res3 = driverInstaller->CreateDriverSoDestinedDir(EMPTY_STRING,
        MODULE_NAME_FEATURE6, EMPTY_STRING, EMPTY_STRING, false);
    EXPECT_TRUE(res3.empty());
}

/**
 * @tc.number: InstallDriverTest_7000
 * @tc.name: test the CreateDriverSoDestinedDir of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7000, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    auto res1 = driverInstaller->CreateDriverSoDestinedDir(EMPTY_STRING,
        EMPTY_STRING, DRIVER_FEATURE_BUNDLE, EMPTY_STRING, false);
    EXPECT_TRUE(res1.empty());

    auto res2 = driverInstaller->CreateDriverSoDestinedDir(EMPTY_STRING,
        EMPTY_STRING, EMPTY_STRING, BUNDLE_DATA_DIR, false);
    EXPECT_TRUE(res2.empty());

    auto res3 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, EMPTY_STRING, EMPTY_STRING, false);
    EXPECT_TRUE(res3.empty());
}

/**
 * @tc.number: InstallDriverTest_7100
 * @tc.name: test the CreateDriverSoDestinedDir of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7100, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    auto res1 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        EMPTY_STRING, DRIVER_FEATURE_BUNDLE, EMPTY_STRING, false);
    EXPECT_TRUE(res1.empty());

    auto res2 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        EMPTY_STRING, EMPTY_STRING, BUNDLE_DATA_DIR, false);
    EXPECT_TRUE(res2.empty());

    auto res3 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, DRIVER_FEATURE_BUNDLE, EMPTY_STRING, false);
    EXPECT_TRUE(res3.empty());

    auto res4 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, EMPTY_STRING, BUNDLE_DATA_DIR, false);
    EXPECT_TRUE(res4.empty());
}

/**
 * @tc.number: InstallDriverTest_7200
 * @tc.name: test the CreateDriverSoDestinedDir of driver bundle
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7200, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    Metadata metadata;
    metadata.name = "cupsFilter";
    metadata.resource = "./";
    metadata.value = "./";
    innerExtensionInfo.metadata.push_back(metadata);
    innerExtensionInfo.moduleName = MODULE_NAME_FEATURE6;

    info.baseExtensionInfos_.insert(std::make_pair("1", innerExtensionInfo));
    auto res = driverInstaller->CopyDriverSoFile(info, RESOURCE_ROOT_PATH, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstallDriverTest_7300
 * @tc.name: test the CreateDriverSoDestinedDir of print driver bundle with ext space enable
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7300, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    OHOS::system::SetParameter(PARAM_EXT_SPACE, EXT_SPACE_ENABLE);
    std::string res1 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, DRIVER_FEATURE_BUNDLE, PRINT_DRIVER_PATH, false);
    std::string res2 = "";
    res2.append(PRINT_DRIVER_PATH).append(BUNDLE_NAME).append(Constants::FILE_UNDERLINE)
        .append(MODULE_NAME_FEATURE6).append(Constants::FILE_UNDERLINE).append(DRIVER_FEATURE_BUNDLE);
    void *driverInstallerHandle = dlopen(LIB64_DRIVER_INSTALL_EXT_SO_PATH, RTLD_NOW);
    if (driverInstallerHandle != nullptr) {
        EXPECT_NE(res1, res2);
        dlclose(driverInstallerHandle);
    } else {
        EXPECT_EQ(res1, res2);
    }
}

/**
 * @tc.number: InstallDriverTest_7400
 * @tc.name: test the CreateDriverSoDestinedDir of print driver bundle with ext space disable
 * @tc.desc: 1. system running normally
 *           2. test CreateDriverSoDestinedDir
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7400, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    OHOS::system::SetParameter(PARAM_EXT_SPACE, EXT_SPACE_DISABLE);
    std::string res1 = driverInstaller->CreateDriverSoDestinedDir(BUNDLE_NAME,
        MODULE_NAME_FEATURE6, DRIVER_FEATURE_BUNDLE, PRINT_DRIVER_PATH, false);
    std::string res2 = "";
    res2.append(PRINT_DRIVER_PATH).append(BUNDLE_NAME).append(Constants::FILE_UNDERLINE)
        .append(MODULE_NAME_FEATURE6).append(Constants::FILE_UNDERLINE).append(DRIVER_FEATURE_BUNDLE);
    EXPECT_EQ(res1, res2);
}

/**
 * @tc.number: InstallDriverTest_7500
 * @tc.name: test the RedirectDriverInstallExtPath is not null
 * @tc.desc: 1. system running normally
 *           2. test RedirectDriverInstallExtPath
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7500, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(PARAM_EXT_SPACE, EXT_SPACE_ENABLE);
    std::shared_ptr<DriverInstallExtHandler> driverExtHander = std::make_shared<DriverInstallExtHandler>();
    std::vector<std::string> vec1 = {"/path"};
    driverExtHander->getDriverExecuteExtPathsFunc_ = [](std::vector<std::string>& vec) -> void {
        vec = std::vector<std::string>{"/path"};
    };
    std::vector<std::string> vec2;
    driverExtHander->GetDriverExecuteExtPaths(vec2);
    EXPECT_EQ(vec2, vec1);
}
 
/**
 * @tc.number: InstallDriverTest_7600
 * @tc.name: test the RedirectDriverInstallExtPath is not null
 * @tc.desc: 1. system running normally
 *           2. test RedirectDriverInstallExtPath
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7600, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(PARAM_EXT_SPACE, EXT_SPACE_DISABLE);
    std::shared_ptr<DriverInstallExtHandler> driverExtHander = std::make_shared<DriverInstallExtHandler>();
    std::string str1 = "/path";
    driverExtHander->redirectDriverInstallExtPath_ = [](std::string& str) -> void {
        str = "/path";
    };
    std::string str2;
    driverExtHander->RedirectDriverInstallExtPath(str2);
    EXPECT_EQ(str2, str1);
}

/**
 * @tc.number: InstallDriverTest_7700
 * @tc.name: test the ProcessBundleUninstall
 * @tc.desc: 1.IS_DRIVER_FOR_ALL_USERS is true
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7700, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS, "true");
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = ADD_NEW_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    dataMgr->AddInnerBundleUserInfo(BUNDLE_NAME, innerBundleUserInfo);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    int32_t uid = USERID;
    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    OHOS::system::RemoveParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS);
}

/**
 * @tc.number: InstallDriverTest_7800
 * @tc.name: test the ProcessBundleUninstall
 * @tc.desc: 1.IS_DRIVER_FOR_ALL_USERS is false
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7800, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS, "false");
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = ADD_NEW_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    dataMgr->AddInnerBundleUserInfo(BUNDLE_NAME, innerBundleUserInfo);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    int32_t uid = USERID;
    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    OHOS::system::RemoveParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS);
}

/**
 * @tc.number: InstallDriverTest_7900
 * @tc.name: test the ProcessBundleUninstall
 * @tc.desc: 1.IS_DRIVER_FOR_ALL_USERS is false
 *           2.ENTERPRISE_SPACE_ENABLE is true
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_7900, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS, "false");
    OHOS::system::SetParameter(ServiceConstants::ENTERPRISE_SPACE_ENABLE, "true");
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = ADD_NEW_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    dataMgr->AddInnerBundleUserInfo(BUNDLE_NAME, innerBundleUserInfo);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    int32_t uid = USERID;
    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    OHOS::system::RemoveParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS);
    OHOS::system::RemoveParameter(ServiceConstants::ENTERPRISE_SPACE_ENABLE);
}

/**
 * @tc.number: InstallDriverTest_8000
 * @tc.name: test the installation of driver bundle denied by the print check
 * @tc.desc: 1. install a valid print driver bundle while the mocked print-side install
 *           check returns denied.
 *           2. install failed with the print check error and no driver file copied.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_8000, Function | SmallTest | Level0)
{
    RemoveStaleBundleInfo();
    OHOS::AppExecFwk::PrintDriverCheckMock::SetMockResult(-1);
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    // prove the failure went through the print check instead of a same-error-code producer
    EXPECT_GE(OHOS::AppExecFwk::PrintDriverCheckMock::GetCheckCallCount(), 1);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_8100
 * @tc.name: test the installation of driver bundle when the print check library is unavailable
 * @tc.desc: 1. install a valid print driver bundle while the print-side install check
 *           library cannot be loaded.
 *           2. install succeeded as the check allows by default and the driver file is copied.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_8100, Function | SmallTest | Level0)
{
    RemoveStaleBundleInfo();
    OHOS::AppExecFwk::PrintDriverCheckMock::SetDlMode(OHOS::AppExecFwk::PrintDriverCheckMock::DlMode::FAIL);
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    // prove the check was actually attempted, not skipped by the print-driver gate
    EXPECT_GE(OHOS::AppExecFwk::PrintDriverCheckMock::GetDlopenCount(), 1);
    CheckBundleDirExist();
    CheckModuleDirExist();
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_FALSE(isDirEmpty);
    // /data/service/el1/public/print_service/cups/datadir/model/com.example.driverTest_feature6_libpng.z.so
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_8200
 * @tc.name: test the update of driver bundle denied by the print check
 * @tc.desc: 1. install a print driver bundle with the check allowed, then update its
 *           module while the mocked print-side install check returns denied.
 *           2. update failed with the print check error, the previously installed driver
 *           file is kept and no temp file is left.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_8200, Function | SmallTest | Level0)
{
    RemoveStaleBundleInfo();
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirExist();
    CheckModuleDirExist();
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);
    // baseline after the allowed first install: the update must go through the check again
    int32_t checkCountBefore = OHOS::AppExecFwk::PrintDriverCheckMock::GetCheckCallCount();

    OHOS::AppExecFwk::PrintDriverCheckMock::SetMockResult(-1);
    bundleFileVec.clear();
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE);
    bundleFileVec.emplace_back(RESOURCE_ROOT_PATH + DRIVER_FEATURE5_BUNDLE);
    result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    // prove the denied update went through the print check, not a same-error-code producer
    EXPECT_GT(OHOS::AppExecFwk::PrintDriverCheckMock::GetCheckCallCount(), checkCountBefore);
    fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);
    std::string tempFilePath = DRIVER_FILE_DIR + TEMP_PREFIX + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 +
        PATH_UNDERLIND + DRIVER_FILE_NAME;
    fileExisted = IsFileExisted(tempFilePath);
    EXPECT_FALSE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_8300
 * @tc.name: test the installation of driver bundle when the print check symbol is missing
 * @tc.desc: 1. install a valid print driver bundle while the print-side install check
 *           library loads without the check symbol.
 *           2. install succeeded as the check allows by default and the driver file is copied.
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_8300, Function | SmallTest | Level0)
{
    RemoveStaleBundleInfo();
    OHOS::AppExecFwk::PrintDriverCheckMock::SetDlMode(OHOS::AppExecFwk::PrintDriverCheckMock::DlMode::MISSING_SYMBOL);
    std::vector<std::string> bundleFileVec = { RESOURCE_ROOT_PATH + DRIVER_FEATURE6_BUNDLE };
    ErrCode result = InstallBundle(bundleFileVec);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_GE(OHOS::AppExecFwk::PrintDriverCheckMock::GetDlopenCount(), 1);
    EXPECT_EQ(OHOS::AppExecFwk::PrintDriverCheckMock::GetCheckCallCount(), 0);
    CheckBundleDirExist();
    CheckModuleDirExist();
    std::string filePath = DRIVER_FILE_DIR + BUNDLE_NAME + PATH_UNDERLIND + MODULE_NAME_FEATURE6 + PATH_UNDERLIND +
        DRIVER_FILE_NAME;
    bool fileExisted = IsFileExisted(filePath);
    EXPECT_TRUE(fileExisted);

    result = UninstallBundle(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_OK);
    CheckBundleDirNonExist();
    CheckModuleDirNonExist(BUNDLE_NAME);
    bool isDirEmpty = IsDriverFileNotExisted();
    EXPECT_TRUE(isDirEmpty);
}

/**
 * @tc.number: InstallDriverTest_8400
 * @tc.name: test RenameDriverFile does not request the rename of the driver so file with the invalid metadata
 *           value
 * @tc.desc: 1. the metadata value is checked before it is redirected by the driver install ext handler,
 *              as CreateDriverSoDestinedDir did before the refactoring
 *           2. the rename of the driver so file with the invalid metadata value is not requested
 *           3. the driver so file with the valid metadata value is renamed with the parsed file name
 */
HWTEST_F(BmsDriverInstallerTest, InstallDriverTest_8400, Function | SmallTest | Level0)
{
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    EXPECT_FALSE(driverInstaller->IsValidDriverDestinedDir(EMPTY_STRING));
    EXPECT_FALSE(driverInstaller->IsValidDriverDestinedDir("../"));
    EXPECT_FALSE(driverInstaller->IsValidDriverDestinedDir("/a/../b/"));
    EXPECT_TRUE(driverInstaller->IsValidDriverDestinedDir("/"));
    EXPECT_TRUE(driverInstaller->IsValidDriverDestinedDir("/print_service/"));
    EXPECT_TRUE(driverInstaller->IsValidDriverDestinedDir("print_service"));

    ResetRenameDriverSoFileStateForTest();
    // the bundle name of the info is passed to installd and cannot be empty
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(applicationInfo);
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.moduleName = MODULE_NAME_FEATURE6;
    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    Metadata metadata;
    metadata.name = "cupsFilter";
    metadata.resource = "/libs/a.so";
    metadata.value = EMPTY_STRING;
    innerExtensionInfo.metadata.push_back(metadata);
    info.baseExtensionInfos_.emplace("1", innerExtensionInfo);
    // the empty metadata value is invalid, the rename of the driver so file is not requested
    driverInstaller->RenameDriverFile(info);
    EXPECT_EQ(GetRenameDriverSoFileCallCountForTest(), 0);

    innerExtensionInfo.metadata.clear();
    metadata.value = "/a/../b/";
    innerExtensionInfo.metadata.push_back(metadata);
    info.baseExtensionInfos_.emplace("2", innerExtensionInfo);
    // the metadata value containing .. is invalid, the rename of the driver so file is not requested
    driverInstaller->RenameDriverFile(info);
    EXPECT_EQ(GetRenameDriverSoFileCallCountForTest(), 0);

    // the metadata value is valid, the rename of the driver so file is requested with the parsed file name
    innerExtensionInfo.metadata.clear();
    metadata.value = "/print_service/";
    innerExtensionInfo.metadata.push_back(metadata);
    info.baseExtensionInfos_.emplace("3", innerExtensionInfo);
    driverInstaller->RenameDriverFile(info);
    EXPECT_EQ(GetRenameDriverSoFileCallCountForTest(), 1);
    std::string moduleName;
    std::string fileName;
    std::string driverDir;
    ASSERT_TRUE(GetLastRenameDriverSoFileParamForTest(moduleName, fileName, driverDir));
    EXPECT_EQ(moduleName, MODULE_NAME_FEATURE6);
    EXPECT_EQ(fileName, "a.so");
    EXPECT_EQ(driverDir, "/print_service/");
}

/**
 * @tc.number: DriverInstallExt_IsExtSpaceEnable_0100
 * @tc.name: test IsExtSpaceEnable when ext space is disabled
 * @tc.desc: 1. enterprise space parameter is not true
 *           2. IsExtSpaceEnable returns false
 */
HWTEST_F(BmsDriverInstallerTest, DriverInstallExt_IsExtSpaceEnable_0100, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(PARAM_EXT_SPACE, EXT_SPACE_DISABLE);
    DriverInstallExtHandler handler;
    EXPECT_FALSE(handler.IsExtSpaceEnable());
    EXPECT_FALSE(handler.OpenDriverInstallHandler());
}

/**
 * @tc.number: DriverInstallExt_GetDriverExecuteExtPaths_0100
 * @tc.name: test GetDriverExecuteExtPaths when function pointer is null
 * @tc.desc: 1. getDriverExecuteExtPathsFunc_ is nullptr
 *           2. paths remains empty without crash
 */
HWTEST_F(BmsDriverInstallerTest, DriverInstallExt_GetDriverExecuteExtPaths_0100, Function | SmallTest | Level0)
{
    DriverInstallExtHandler handler;
    handler.getDriverExecuteExtPathsFunc_ = nullptr;
    std::vector<std::string> paths;
    handler.GetDriverExecuteExtPaths(paths);
    EXPECT_TRUE(paths.empty());
}
} // OHOS