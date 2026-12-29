/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#include <string>
#include <vector>

#include <chrono>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
#include "app_control_manager_host_impl.h"
#include "app_control_constants.h"
#endif
#ifdef APP_DOMAIN_VERIFY_ENABLED
#include "app_domain_verify_mgr_client.h"
#endif
#include "app_provision_info_manager.h"
#include "app_service_fwk/app_service_fwk_installer.h"
#include "bundle_clone_installer.h"
#include "bundle_info.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_service.h"
#include "bundle_multiuser_installer.h"
#include "bundle_sandbox_data_mgr.h"
#include "bundle_sandbox_installer.h"
#include "directory_ex.h"
#include "install_param.h"
#include "bundle_constants.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "mock_status_receiver.h"
#include "scope_guard.h"
#include "shared/shared_bundle_installer.h"
#include "system_bundle_installer.h"
#include "want.h"
#include "file_ex.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS::AppExecFwk;
using OHOS::DelayedSingleton;

void SetSystemAppForTest(bool value);
void SetVerifyCallingPermissionForTestFalse(bool value);
void SetVerifyCallingPermissionForTest(bool value);
void SetPermissionResultForTest(const std::string &permissionName, bool granted);

// Session-policy knob defined in test/mock/src/accesstoken_kit.cpp (see
// SetUpTestCase): the granted list InstallSession::VerifyPermission matches
// the mid-install permission gates against.
namespace OHOS {
namespace Security {
namespace AccessToken {
extern std::vector<std::string> g_spmCachePolicyReqPermissions;
}
}
}

namespace OHOS {
namespace {
const std::string BUNDLE_NAME = "com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR = "/data/app/el2/100/base/com.example.l3jsdemo";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const int32_t USERID = 100;
const int32_t WAIT_TIME = 2; // init mocked bms
const std::string BUNDLE_LIBRARY_PATH_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo/libs/arm";
}  // namespace
extern int32_t g_testVerifyPermission;

class BmsBundleInstallerPermissionTest : public testing::Test {
public:
    BmsBundleInstallerPermissionTest();
    ~BmsBundleInstallerPermissionTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    bool InstallSystemBundle(const std::string &filePath) const;
    bool OTAInstallSystemBundle(const std::string &filePath) const;
    void CheckFileExist() const;
    void CheckFileNonExist() const;
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    const std::shared_ptr<BundleInstallerManager> GetBundleInstallerManager() const;
    void StopInstalldService() const;
    void StopBundleService();
    ErrCode InstallThirdPartyBundle(const std::string &filePath) const;
    ErrCode UpdateThirdPartyBundle(const std::string &filePath) const;
    ErrCode UnInstallBundle(const std::string &bundleName, bool keepData = false) const;
    void CreateInstallerManager();
    void ClearBundleInfo();
    void ClearDataMgr();
    void ResetDataMgr();
    bool WriteToConfigFile(const std::string &bundleName) const;
    void GetExistedEntries(const std::string &filename,
        std::set<std::string> &existingEntries,
        std::vector<std::string> &allLines) const;

private:
    std::shared_ptr<BundleInstallerManager> manager_ = nullptr;
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundleInstallerPermissionTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleInstallerPermissionTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundleInstallerPermissionTest::BmsBundleInstallerPermissionTest()
{}

BmsBundleInstallerPermissionTest::~BmsBundleInstallerPermissionTest()
{}

bool BmsBundleInstallerPermissionTest::InstallSystemBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.copyHapToInstallPath = false;
    return installer->InstallSystemBundle(
        filePath, installParam, Constants::AppType::SYSTEM_APP) == ERR_OK;
}

bool BmsBundleInstallerPermissionTest::OTAInstallSystemBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    std::vector<std::string> filePaths;
    filePaths.push_back(filePath);
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.copyHapToInstallPath = false;
    return installer->OTAInstallSystemBundle(
        filePaths, installParam, Constants::AppType::SYSTEM_APP) == ERR_OK;
}

ErrCode BmsBundleInstallerPermissionTest::InstallThirdPartyBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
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
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Install(filePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerPermissionTest::UpdateThirdPartyBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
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
    bool result = installer->Install(filePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerPermissionTest::UnInstallBundle(const std::string &bundleName, bool keepData) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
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
    installParam.isKeepData = keepData;
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

void BmsBundleInstallerPermissionTest::SetUpTestCase()
{
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    // SPM ON: grant the mid-install permission gates' permissions in the
    // session policy — the legacy mock's VerifyAccessToken grants unknown
    // permissions by default, so the gates passed before the session-policy
    // switch; an empty policy would flip them to the deny path (e.g.
    // ParseSizeFromProvision keeps the caller's quota instead of applying
    // the provisioned storageSize).
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = {
        "ohos.permission.atomicService.MANAGE_AGING",
        "ohos.permission.atomicService.MANAGE_STORAGE",
        "ohos.permission.SUPPORT_NP_PLUGIN_FOR_WEB",
    };
}

void BmsBundleInstallerPermissionTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsBundleInstallerPermissionTest::SetUp()
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

void BmsBundleInstallerPermissionTest::TearDown()
{
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_LIBRARY_PATH_DIR);
}

void BmsBundleInstallerPermissionTest::CheckFileExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleCodeExist, 0) << "the bundle code dir does not exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0) << "the bundle data dir does not exists: " << BUNDLE_DATA_DIR;
}

void BmsBundleInstallerPermissionTest::CheckFileNonExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_NE(bundleCodeExist, 0) << "the bundle code dir exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0) << "the bundle data dir exists: " << BUNDLE_DATA_DIR;
}

const std::shared_ptr<BundleDataMgr> BmsBundleInstallerPermissionTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

const std::shared_ptr<BundleInstallerManager> BmsBundleInstallerPermissionTest::GetBundleInstallerManager() const
{
    return manager_;
}

void BmsBundleInstallerPermissionTest::ClearDataMgr()
{
    bundleMgrService_->dataMgr_ = nullptr;
}

void BmsBundleInstallerPermissionTest::ResetDataMgr()
{
    bundleMgrService_->dataMgr_ = std::make_shared<BundleDataMgr>();
    EXPECT_NE(bundleMgrService_->dataMgr_, nullptr);
}

void BmsBundleInstallerPermissionTest::StopInstalldService() const
{
    if (installdService_->IsServiceReady()) {
        installdService_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

void BmsBundleInstallerPermissionTest::StopBundleService()
{
    if (bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStop();
        bundleMgrService_.reset();
    }
}

void BmsBundleInstallerPermissionTest::CreateInstallerManager()
{
    if (manager_ != nullptr) {
        return;
    }
    manager_ = std::make_shared<BundleInstallerManager>();
    EXPECT_NE(nullptr, manager_);
}

void BmsBundleInstallerPermissionTest::ClearBundleInfo()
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
    dataMgt->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgt->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    // clear innerBundleInfo from data storage
    bool result = dataStorage->DeleteStorageBundleInfo(innerBundleInfo);
    EXPECT_TRUE(result) << "the bundle info in db clear fail: " << BUNDLE_NAME;
}

void BmsBundleInstallerPermissionTest::GetExistedEntries(const std::string &filename,
    std::set<std::string> &existingEntries, std::vector<std::string> &allLines) const
{
    bool fileExists = std::filesystem::exists(filename);
    std::ifstream inFile(filename);
    if (inFile.is_open()) {
        std::string line;
        while (std::getline(inFile, line)) {
            allLines.push_back(line);
            if (line.empty() || line[0] == '#') {
                continue;
            }
            size_t endPos = line.find_first_of(":# \t");
            if (endPos == std::string::npos) {
                endPos = line.length();
            }
            
            std::string bundleName = line.substr(0, endPos);
            if (!bundleName.empty()) {
                existingEntries.insert(bundleName);
            }
        }
        inFile.close();
    }
}

bool BmsBundleInstallerPermissionTest::WriteToConfigFile(const std::string &bundleName) const
{
    const std::string filename = ServiceConstants::APP_STARTUP_CACHE_CONG;
    nlohmann::json jsonObject;
    std::ifstream inFile(filename);
    if (inFile.is_open()) {
        try {
            inFile >> jsonObject;
        } catch (const nlohmann::json::parse_error& e) {
            APP_LOGW("JSON parse failed for empty file or invalid format, err: %{public}s", e.what());
            jsonObject = nlohmann::json::object();
        }
        inFile.close();
    } else {
        APP_LOGI("create new fike: %{public}s", filename.c_str());
        jsonObject = nlohmann::json::object();
    }
    if (!jsonObject.contains("ark_startup_snapshot_list") || !jsonObject["ark_startup_snapshot_list"].is_array()) {
        jsonObject["ark_startup_snapshot_list"] = nlohmann::json::array();
    }

    auto& snapshotList = jsonObject["ark_startup_snapshot_list"];
    if (std::find(snapshotList.begin(), snapshotList.end(), bundleName) == snapshotList.end()) {
        snapshotList.push_back(bundleName);
    } else {
        APP_LOGI("bundlename already existed: %{public}s", bundleName.c_str());
    }

    const std::string tempFile = filename + ".tmp";
    std::ofstream outFile(tempFile);
    if (!outFile) {
        APP_LOGE("create file failed: %{public}s, err: %{public}d", tempFile.c_str(), errno);
        return false;
    }
    outFile << std::setw(Constants::DUMP_INDENT) << jsonObject;
    outFile.close();

    if (std::rename(tempFile.c_str(), filename.c_str())) {
        APP_LOGE("rename file failed: %{public}s, err: %{public}d", tempFile.c_str(), errno);
        std::remove(tempFile.c_str());
        return false;
    }
    return true;
}

/**
 * @tc.number: ProcessBundleInstallNative_0100
 * @tc.name: test ProcessBundleInstallNative_0100
 * @tc.desc: 1.Test the ProcessBundleInstallNative of InstalldHostImpl without permission
 */
HWTEST_F(BmsBundleInstallerPermissionTest, ProcessBundleInstallNative_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    
    InstallHnpParam param;
    param.userId = std::to_string(USERID);
    param.cpuAbi = "arm64";
    param.packageName = "com.example.test";
    param.hnpRootPath = "/data/app/el1/bundle/public/com.example.test/entry_tmp/hnp_tmp_extract_dir/";
    param.hapPath = "/system/app/module01/module01.hap";
    auto ret = installdHostImpl.ProcessBundleInstallNative(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ProcessBundleUnInstallNative_0100
 * @tc.name: test ProcessBundleUnInstallNative
 * @tc.desc: 1.Test the ProcessBundleUnInstallNative of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ProcessBundleUnInstallNative_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string userId = std::to_string(USERID);
    std::string packageName = "com.example.test";
    auto ret = installdHostImpl.ProcessBundleUnInstallNative(userId, packageName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: PendSignAOT_0100
 * @tc.name: test PendSignAOT
 * @tc.desc: 1.Test the PendSignAOT of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, PendSignAOT_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string anFileName;
    std::vector<uint8_t> signData;
    auto ret = installdHostImpl.PendSignAOT(anFileName, signData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = installdHostImpl.StopAOT();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreateBundleDataDirWithVector_0100
 * @tc.name: test CreateBundleDataDirWithVector
 * @tc.desc: test CreateBundleDataDirWithVector of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CreateBundleDataDirWithVector_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::vector<CreateDirParam> createDirParams;
    auto ret = installdHostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);

    CreateDirParam createDirParam;
    createDirParams.push_back(createDirParam);
    ret = installdHostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetBundleCachePath_0100
 * @tc.name: test GetBundleCachePath
 * @tc.desc: 1.Test the GetBundleCachePath of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, GetBundleCachePath_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string dir;
    std::vector<std::string> cachePath;
    auto ret = installdHostImpl.GetBundleCachePath(dir, cachePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreateExtensionDataDir_0100
 * @tc.name: test CreateExtensionDataDir
 * @tc.desc: 1.Test the CreateExtensionDataDir of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CreateExtensionDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    CreateDirParam createDirParam;
    auto ret = installdHostImpl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetFileStat_0100
 * @tc.name: test GetFileStat
 * @tc.desc: test GetFileStat of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, GetFileStat_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string file = "test.file";
    FileStat fileStat;
    ErrCode ret = installdHostImpl.GetFileStat(file, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ChangeFileStat_0100
 * @tc.name: test ChangeFileStat
 * @tc.desc: test ChangeFileStat of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ChangeFileStat_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string file = "test.file";
    FileStat fileStat;
    ErrCode ret = installdHostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: VerifyCodeSignature_0100
 * @tc.name: test VerifyCodeSignature
 * @tc.desc: 1.Test the VerifyCodeSignature of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, VerifyCodeSignature_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = "";
    ErrCode ret = installdHostImpl.VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetNativeLibraryFileNames_0100
 * @tc.name: test GetNativeLibraryFileNames
 * @tc.desc: 1.Test the GetNativeLibraryFileNames of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, GetNativeLibraryFileNames_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::vector<std::string> fileNames;
    std::string filePath = "/data/test/xxx.hap";
    std::string cpuAbi = "libs/arm";

    ErrCode ret = installdHostImpl.GetNativeLibraryFileNames(filePath, cpuAbi, fileNames);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CheckEncryption_0100
 * @tc.name: test CheckEncryption
 * @tc.desc: 1.Test the CheckEncryption of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CheckEncryption_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = "";
    bool isEncrypted = false;
    ErrCode ret = installdHostImpl.CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractDriverSoFiles_0100
 * @tc.name: test ExtractDriverSoFiles
 * @tc.desc: 1.Test the ExtractDriverSoFiles of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ExtractDriverSoFiles_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::unordered_multimap<std::string, std::string> dirMap;
    std::string srcPath = "test.src.psth";
    ErrCode ret = installdHostImpl.ExtractDriverSoFiles(srcPath, dirMap);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractDiffFiles_0100
 * @tc.name: test ExtractDiffFiles
 * @tc.desc: test ExtractDiffFiles of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ExtractDiffFiles_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string filePath;
    std::string targetPath = "test.target.path";
    std::string cpuAbi;
    ErrCode ret = installdHostImpl.ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    filePath = "test.permission.path";
    ret = installdHostImpl.ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ApplyDiffPatch_0100
 * @tc.name: test ApplyDiffPatch
 * @tc.desc: test ApplyDiffPatch of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ApplyDiffPatch_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string oldSoPath = "test.old.so.path";
    std::string diffFilePath;
    std::string newSoPath = "new.so.path";
    int32_t uid = -1;
    ErrCode ret = installdHostImpl.ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    oldSoPath = ServiceConstants::HAP_COPY_PATH;
    diffFilePath = ServiceConstants::HAP_COPY_PATH;
    newSoPath =
        std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + ServiceConstants::HOT_RELOAD_PATH;
    ret = installdHostImpl.ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetDiskUsageFromPath_0100
 * @tc.name: test GetDiskUsageFromPath
 * @tc.desc: 1.Test the GetDiskUsageFromPath of InstalldHostImpl without permission
 */
HWTEST_F(BmsBundleInstallerPermissionTest, GetDiskUsageFromPath_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::vector<std::string> path;
    int64_t statSize = 0;
    ErrCode ret =
        installdHostImpl.GetDiskUsageFromPath(path, BUNDLE_NAME, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetBundleInodeCount_0100
 * @tc.name: test GetBundleInodeCount
 * @tc.desc: 1.Test the GetBundleInodeCount of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, GetBundleInodeCount_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    int32_t uid = -1;
    uint64_t inodeCount = 0;
    ErrCode ret = installdHostImpl.GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CleanBundleDataDirByName_0100
 * @tc.name: test CleanBundleDataDirByName
 * @tc.desc: 1.Test the CleanBundleDataDirByName of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CleanBundleDataDirByName_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    int userId = 100;
    int appIndex = 1;
    ErrCode result = installdHostImpl.CleanBundleDataDirByName(BUNDLE_NAME, userId, appIndex, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetAllBundleStats_0100
 * @tc.name: test GetAllBundleStats
 * @tc.desc: 1.Test the GetAllBundleStats of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, GetAllBundleStats_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::vector<int64_t> bundleStats = { 0 };
    std::vector<int32_t> uids;
    auto ret = hostImpl.GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: RemoveExtensionDir_0100
 * @tc.name: test RemoveExtensionDir
 * @tc.desc: 1.Test the RemoveExtensionDir of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, RemoveExtensionDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int userId = 100;
    std::vector<std::string> extensionBundleDirs;
    auto ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: IsExistExtensionDir_0100
 * @tc.name: test IsExistExtensionDir
 * @tc.desc: 1.Test the IsExistExtensionDir of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, IsExistExtensionDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::string extensionBundleDir;
    bool isExist = false;
    auto ret = hostImpl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetExtensionSandboxTypeList_0100
 * @tc.name: test GetExtensionSandboxTypeList
 * @tc.desc: 1.Test the GetExtensionSandboxTypeList of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, GetExtensionSandboxTypeList_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::vector<std::string> typeList;
    ErrCode ret = installdHostImpl.GetExtensionSandboxTypeList(typeList);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: DeleteEncryptionKeyId_0100
 * @tc.name: test DeleteEncryptionKeyId
 * @tc.desc: 1.Test the DeleteEncryptionKeyId of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, DeleteEncryptionKeyId_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    std::string bundleName = "com.example.testbundle";
    int32_t userId = USERID;
    EncryptionParam encryptionParam(bundleName, "", 0, userId, EncryptionDirType::APP);
    ErrCode ret = installdHostImpl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyFiles_0100
 * @tc.name: test CopyFiles
 * @tc.desc: 1.Test the CopyFiles of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CopyFiles_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string sourceDir = "test.source.dir";
    std::string destinationDir = "test.destination.dir";
    ErrCode ret = hostImpl.CopyFiles(sourceDir, destinationDir, BUNDLE_NAME, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ObtainQuickFixFileDir_0100
 * @tc.name: test ObtainQuickFixFileDir
 * @tc.desc: 1.Test the ObtainQuickFixFileDir of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ObtainQuickFixFileDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string dir = "test.dir";
    std::vector<std::string> dirVec;
    ErrCode ret = hostImpl.ObtainQuickFixFileDir(dir, dirVec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: MoveFiles_0100
 * @tc.name: test MoveFiles
 * @tc.desc: 1.Test the MoveFiles of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, MoveFiles_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string srcDir = "test.src.dir";
    std::string desDir = "test.des.dir";
    ErrCode ret = hostImpl.MoveFiles(srcDir, desDir, BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: MoveModuleSoFilesToRealPath_1100
 * @tc.name: test MoveModuleSoFilesToRealPath
 * @tc.desc: 1.Test the MoveModuleSoFilesToRealPath of InstalldHostImpl without permission
 */
HWTEST_F(BmsBundleInstallerPermissionTest, MoveModuleSoFilesToRealPath_1100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.MoveModuleSoFilesToRealPath(BUNDLE_NAME, 1, "entry", "libs/arm64");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: MoveHapSoFilesToRealPath_1100
 * @tc.name: test MoveHapSoFilesToRealPath
 * @tc.desc: 1.Test the MoveHapSoFilesToRealPath of InstalldHostImpl without permission
 */
HWTEST_F(BmsBundleInstallerPermissionTest, MoveHapSoFilesToRealPath_1100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.MoveHapSoFilesToRealPath(BUNDLE_NAME, "entry", "libs/arm64", false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: SetEncryptionPolicy_0100
 * @tc.name: test SetEncryptionPolicy
 * @tc.desc: 1.Test the SetEncryptionPolicy of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, SetEncryptionPolicy_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleName = "com.example.testbundle";
    int32_t userId = USERID;
    std::string keyId;
    int32_t uid = -1;
    EncryptionParam encryptionParam(bundleName, "", uid, userId, EncryptionDirType::APP);
    ErrCode ret = hostImpl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InnerProcessBundleInstall_0100
 * @tc.name: InnerProcessBundleInstall
 * @tc.desc: test InnerProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerPermissionTest, InnerProcessBundleInstall_0100, TestSize.Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetSingleton(false);
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("com.example.testbundle", innerBundleInfo));
    int32_t uid = 3057;
    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.needSavePreInstallInfo = false;
    installer.isAppExist_ = true;
    installer.userId_ = 2;
    auto res = installer.InnerProcessBundleInstall(newInfos, oldInfo, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
}

/**
 * @tc.number: InnerProcessBundleInstall_0200
 * @tc.name: InnerProcessBundleInstall
 * @tc.desc: test InnerProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerPermissionTest, InnerProcessBundleInstall_0200, TestSize.Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetSingleton(false);
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("com.example.testbundle", innerBundleInfo));
    int32_t uid = 3057;
    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.needSavePreInstallInfo = false;
    installer.isAppExist_ = true;
    installer.userId_ = 1;
    auto res = installer.InnerProcessBundleInstall(newInfos, oldInfo, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_U1ENABLE_CAN_ONLY_INSTALL_IN_U1_WITH_NOT_SINGLETON);
}

/**
 * @tc.number: InnerProcessInstallByPreInstallInfo_0100
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.Test the InnerProcessInstallByPreInstallInfo of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, InnerProcessInstallByPreInstallInfo_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo innerBundleInfo;
    int32_t uid = 0;
    InstallParam installParam;
    installParam.userId = 100;
    installer.dataMgr_->AddUserId(100);
    installer.dataMgr_->bundleInfos_.try_emplace("com.example.testbundle", innerBundleInfo);
    installer.isAppExist_ = true;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(
        "com.example.testbundle", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
}

/**
 * @tc.number: ProcessBundleInstallStatus_0100
 * @tc.name: test ProcessBundleInstallStatus
 * @tc.desc: 1.Test the ProcessBundleInstallStatus of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ProcessBundleInstallStatus_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo innerBundleInfo;
    int32_t uid = 0;
    InstallParam installParam;
    installer.isAppExist_ = true;
    installer.userId_ = 1;
    installer.bundleName_ = "com.example.testbundle";

    ErrCode ret = installer.ProcessBundleInstallStatus(innerBundleInfo, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
}

/**
 * @tc.number: UpdateHapToken_0100
 * @tc.name: test UpdateHapToken
 * @tc.desc: test UpdateHapToken of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, UpdateHapToken_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo newInfo;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo info;
    info.accessTokenId = -1;
    info.bundleUserInfo.userId = 1;
    innerBundleUserInfos.try_emplace(BUNDLE_NAME, info);
    newInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    BaseBundleInstaller installer;
    installer.InitDataMgr();

    ErrCode ret = installer.UpdateHapToken(false, newInfo);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the token update runs through the SPM session against the
        // mocked AT boundary — the OFF-mode local permission failure does not
        // apply (the enforcement moved to the AT-side CheckHapPermissionInfo).
        EXPECT_EQ(ret, ERR_OK);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    }
}

/**
 * @tc.number: BaseBundleInstaller_0001
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: test InnerProcessInstallByPreInstallInfo of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BaseBundleInstaller_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(101);

    std::string bundleName = Constants::SCENE_BOARD_BUNDLE_NAME;
    InstallParam installParam;
    installParam.userId = 101;
    int32_t uid = -1;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(bundleName, installParam, uid);
    if (ret != ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED) {
        bundleName = ServiceConstants::LAUNCHER_BUNDLE_NAME;
        ErrCode ret2 = installer.InnerProcessInstallByPreInstallInfo(bundleName, installParam, uid);
        EXPECT_EQ(ret2, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    }
    bundleMgrService_->GetDataMgr()->RemoveUserId(101);
}

/**
 * @tc.number: BaseBundleInstaller_0002
 * @tc.name: test UpdateHapToken
 * @tc.desc: test UpdateHapToken of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BaseBundleInstaller_0002, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.bundleName_ = "test";

    InnerBundleInfo info;
    int32_t uid = -1;
    ErrCode ret = installer.ProcessBundleInstallStatus(info, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
}

/**
 * @tc.number: BaseBundleInstaller_0003
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BaseBundleInstaller_0003, Function | SmallTest | Level0)
{
    std::string bundleName = "test";
    auto dataMgr = bundleMgrService_->GetDataMgr();
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    uninstallBundleInfo.userInfos["100"] = uninstallDataUserInfo;
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo));

    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.bundleName_ = bundleName;

    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 100;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    oldInnerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;

    auto ret = installer.RecoverHapToken(bundleName, 100, accessTokenIdEx, oldInnerBundleInfo);
    EXPECT_EQ(ret, false);
    EXPECT_TRUE(dataMgr->DeleteUninstallBundleInfo(bundleName, 100));
}

/**
 * @tc.number: BundleMultiUserInstaller_0001
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BundleMultiUserInstaller_0001, Function | SmallTest | Level0)
{
    std::string bundleName = "test";
    auto dataMgr = bundleMgrService_->GetDataMgr();
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    uninstallBundleInfo.userInfos["100"] = uninstallDataUserInfo;
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo));

    BundleMultiUserInstaller installer;
    EXPECT_EQ(installer.GetDataMgr(), ERR_OK);

    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 100;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    oldInnerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    auto ret = installer.RecoverHapToken(bundleName, 100, accessTokenIdEx, oldInnerBundleInfo);
    EXPECT_EQ(ret, false);
    EXPECT_TRUE(dataMgr->DeleteUninstallBundleInfo(bundleName, 100));
}

/**
 * @tc.number: BundleMultiUserInstaller_0002
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BundleMultiUserInstaller_0002, Function | SmallTest | Level0)
{
    std::string bundleName = "test";
    auto dataMgr = bundleMgrService_->GetDataMgr();
    UninstallBundleInfo uninstallBundleInfo;
    EXPECT_TRUE(dataMgr->uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo));

    BundleMultiUserInstaller installer;
    EXPECT_EQ(installer.GetDataMgr(), ERR_OK);

    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 100;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    oldInnerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    auto ret = installer.RecoverHapToken(bundleName, 100, accessTokenIdEx, oldInnerBundleInfo);
    EXPECT_EQ(ret, false);
    EXPECT_TRUE(dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName));
}

/**
 * @tc.number: BundleSandboxInstaller_0001
 * @tc.name: test InstallSandboxApp
 * @tc.desc: test InstallSandboxApp of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BundleSandboxInstaller_0001, Function | SmallTest | Level0)
{
    std::string bundleName = Constants::SCENE_BOARD_BUNDLE_NAME;
    auto dataMgr = bundleMgrService_->GetDataMgr();

    BundleSandboxInstaller installer;
    installer.dataMgr_ = bundleMgrService_->GetDataMgr();
    int32_t appIndex = 0;

    auto ret = installer.InstallSandboxApp(bundleName, 1, 100, appIndex);
    if (ret != ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED) {
        bundleName = ServiceConstants::LAUNCHER_BUNDLE_NAME;
        ErrCode ret2 = installer.InstallSandboxApp(bundleName, 1, 100, appIndex);
        EXPECT_EQ(ret2, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    }
}

/**
 * @tc.number: BundleSandboxInstaller_0002
 * @tc.name: test InstallSandboxApp
 * @tc.desc: test InstallSandboxApp of BaseBundleInstaller without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, BundleSandboxInstaller_0002, Function | SmallTest | Level0)
{
    std::string bundleName = Constants::SCENE_BOARD_BUNDLE_NAME;
    auto dataMgr = bundleMgrService_->GetDataMgr();
    AppProvisionInfo appProvisionInfo;
    auto result = dataMgr->GetAppProvisionInfo(bundleName, 100, appProvisionInfo);
    if (result != ERR_OK) {
        bundleName = ServiceConstants::LAUNCHER_BUNDLE_NAME;
        auto result2 = dataMgr->GetAppProvisionInfo(bundleName, 100, appProvisionInfo);
        EXPECT_EQ(result2, ERR_OK);
    }
    auto deleteRes = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(bundleName);
    EXPECT_TRUE(deleteRes);

    BundleSandboxInstaller installer;
    installer.dataMgr_ = bundleMgrService_->GetDataMgr();
    int32_t appIndex = 0;

    auto ret = installer.InstallSandboxApp(bundleName, 1, 100, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);

    auto addRes = DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(
        bundleName, appProvisionInfo);
    EXPECT_TRUE(addRes);
}

/**
 * @tc.number: BundleMgrHostImpl_0001
 * @tc.name: BundleMgrHostImpl_0001
 * @tc.desc: GetAllBundleLabel no longer requires system app; non-system caller
 *           reaches the resource-not-support branch and gets the hint
 */
HWTEST_F(BmsBundleInstallerPermissionTest, BundleMgrHostImpl_0001, Function | SmallTest | Level1)
{
    SetSystemAppForTest(false);
    ScopeGuard guard([] { SetSystemAppForTest(true); });

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    int32_t userId = USERID;
    std::string labels;
    bool ret = localBundleMgrHostImpl->GetAllBundleLabel(userId, labels);

    EXPECT_TRUE(ret);
    EXPECT_FALSE(labels.empty());
}

/**
 * @tc.number: BundleMgrHostImpl_0002
 * @tc.name: BundleMgrHostImpl_0002
 * @tc.desc: GetLabelByBundleName no longer requires system app; non-system caller
 *           reaches the resource-not-support branch and gets the hint
 */
HWTEST_F(BmsBundleInstallerPermissionTest, BundleMgrHostImpl_0002, Function | SmallTest | Level1)
{
    SetSystemAppForTest(false);
    ScopeGuard guard([] { SetSystemAppForTest(true); });

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    std::string bundleName = BUNDLE_NAME;
    int32_t userId = USERID;
    std::string result;
    bool ret = localBundleMgrHostImpl->GetLabelByBundleName(bundleName, userId, result);

    EXPECT_TRUE(ret);
    EXPECT_FALSE(result.empty());
}
 
/**
 * @tc.number: DeleteArkStartupCache_0010
 * @tc.name: test DeleteArkStartupCache
 * @tc.desc: 1.Test the DeleteArkStartupCache of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerPermissionTest, DeleteArkStartupCache_0010, Function | SmallTest | Level0)
{
    // test no FOUNDATION_UID
    std::string cacheDir = ServiceConstants::SYSTEM_OPTIMIZE_PATH;
    std::string bundleName = "test1";
    BaseBundleInstaller installer;
    ErrCode ret = installer.DeleteArkStartupCache(cacheDir, bundleName, 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}
 
/**
 * @tc.number: CreateArkStartupCache_0030
 * @tc.name: test CreateArkStartupCache
 * @tc.desc: 1.Test the CreateArkStartupCache of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CreateArkStartupCache_0030, Function | SmallTest | Level0)
{
    ArkStartupCache ceateArk;
    ceateArk.bundleName = "com.test";
    ceateArk.bundleType = BundleType::APP;
    ceateArk.cacheDir = "com.test";
    ceateArk.mode = ServiceConstants::SYSTEM_OPTIMIZE_MODE;
    ceateArk.uid = 0;
    ceateArk.gid = 0;
    WriteToConfigFile("com.test");
 
    // test bundlename in white list
    BaseBundleInstaller installer3;
    ErrCode ret = installer3.CreateArkStartupCache(ceateArk);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}
 
/**
 * @tc.number: SetArkStartupCacheApl_0100
 * @tc.name: test SetArkStartupCacheApl
 * @tc.desc: 1.Test the SetArkStartupCacheApl
*/
HWTEST_F(BmsBundleInstallerPermissionTest, SetArkStartupCacheApl_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.SetArkStartupCacheApl("", "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: HashSoFile_0010
 * @tc.name: test HashSoFile
 * @tc.desc: 1.Test the HashSoFile of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerPermissionTest, HashSoFile_0010, Function | SmallTest | Level0)
{
    // test no FOUNDATION_UID
    InstalldHostImpl installdHostImpl;
    uint32_t catchSoNum = 10;
    uint64_t catchSoMaxSize = 1024;
    std::string soPath = "/data/app/el1/";
    std::vector<std::string> soName;
    std::vector<std::string> soHash;
    auto ret = installdHostImpl.HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: HashFiles_0010
 * @tc.name: test HashFiles
 * @tc.desc: 1.Test the HashFiles of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerPermissionTest, HashFiles_0010, Function | SmallTest | Level0)
{
    // test no FOUNDATION_UID
    InstalldHostImpl installdHostImpl;
    std::vector<std::string> files;
    std::vector<std::string> filesHash;
    auto ret = installdHostImpl.HashFiles(files, filesHash);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
* @tc.number: ParseSizeFromProvision_0010
* @tc.name: test arseSizeFromProvision
* @tc.desc: 1.Test arseSizeFromProvision
*/
HWTEST_F(BmsBundleInstallerPermissionTest, ParseSizeFromProvision_0010, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    int32_t sizeMb = 200;
    std::string bundleName = "test";
    int32_t uid = 20020000;
    Security::Verify::ProvisionInfo provisionInfo;

    provisionInfo.appServiceCapabilities = "";
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.ParseSizeFromProvision(bundleName, uid, sizeMb);
    EXPECT_EQ(sizeMb, 200);

    provisionInfo.appServiceCapabilities =
        "{\"ohos.permission.TEST\":{\"storageSize\": 1024}}";
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.ParseSizeFromProvision(bundleName, uid, sizeMb);
    EXPECT_EQ(sizeMb, 200);

    provisionInfo.appServiceCapabilities =
        "{\"ohos.permission.atomicService.MANAGE_STORAGE\":{\"test\": 1024}}";
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.ParseSizeFromProvision(bundleName, uid, sizeMb);
    EXPECT_EQ(sizeMb, 200);

    provisionInfo.appServiceCapabilities =
        "{\"ohos.permission.atomicService.MANAGE_STORAGE\":{\"storageSize\": 100}}";
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.ParseSizeFromProvision(bundleName, uid, sizeMb);
    EXPECT_EQ(sizeMb, 200);

    provisionInfo.appServiceCapabilities =
        "{\"ohos.permission.atomicService.MANAGE_STORAGE\":{\"storageSize\": 1024}}";
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.ParseSizeFromProvision(bundleName, uid, sizeMb);
    EXPECT_EQ(sizeMb, 1024);
}

/**
 * @tc.number: CopyPluginDirWhenUpdate_0100
 * @tc.name: test CopyPluginDirWhenUpdate
 * @tc.desc: 1.Test the CopyPluginDirWhenUpdate of InstalldHostImpl without permission
*/
HWTEST_F(BmsBundleInstallerPermissionTest, CopyPluginDirWhenUpdate_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.CopyPluginDirWhenUpdate(BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: VerifyDelayedAging_0100
 * @tc.name: test VerifyDelayedAging
 * @tc.desc: test the VerifyDelayedAging success
 */
HWTEST_F(BmsBundleInstallerPermissionTest, VerifyDelayedAging_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo bundleInfo;
    int32_t uid = -1;
    int32_t testUid = bundleInfo.GetUid(uid);
    installer.VerifyDelayedAging(bundleInfo, testUid);
    EXPECT_EQ(bundleInfo.GetDelayedAging(), true);
}

/**
 * @tc.number: VerifyDelayedAging_0200
 * @tc.name: test VerifyDelayedAging
 * @tc.desc: test the VerifyDelayedAging fail
 */
HWTEST_F(BmsBundleInstallerPermissionTest, VerifyDelayedAging_0200, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo bundleInfo;
    int32_t uid = -1;
    int32_t testUid = bundleInfo.GetUid(uid);
    int32_t testNum1 = 1;
    int32_t testNum2 = 0;
    g_testVerifyPermission = testNum1;
    // SPM ON: the gate reads the session policy, not the legacy verify knob —
    // locally override the suite-level grant with an empty policy so the deny
    // path is exercised in both modes; restore the suite seed afterwards.
    auto savedPolicy = OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions;
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions.clear();
    installer.VerifyDelayedAging(bundleInfo, testUid);
    OHOS::Security::AccessToken::g_spmCachePolicyReqPermissions = savedPolicy;
    g_testVerifyPermission = testNum2;
    EXPECT_EQ(bundleInfo.GetDelayedAging(), false);
}

/**
 * @tc.number: InnerBundleInfo_0100
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.Test the InnerBundleInfo assignment operator
*/
HWTEST_F(BmsBundleInstallerPermissionTest, InnerBundleInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo1;
    InnerBundleInfo innerBundleInfo2;
    bool isDelayAging = true;
    innerBundleInfo2.SetDelayedAging(isDelayAging);
    innerBundleInfo1 = innerBundleInfo2;
    EXPECT_TRUE(innerBundleInfo1.GetDelayedAging());
}

/**
 * @tc.number: UninstallNewPreinstalledAppsHost_0100
 * @tc.name: test UninstallNewPreinstalledApps of BundleInstallerHost
 * @tc.desc: 1. bundleNames size exceeds MAX_UNINSTALL_PREINSTALLED_APP_NUM
 *           2. return ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR
 */
HWTEST_F(BmsBundleInstallerPermissionTest, UninstallNewPreinstalledAppsHost_0100, Function | SmallTest | Level0)
{
    BundleInstallerHost installerHost;
    std::vector<std::string> bundleNames(Constants::MAX_UNINSTALL_PREINSTALLED_APP_NUM + 1, "com.example.test");
    SetSystemAppForTest(true);
    SetVerifyCallingPermissionForTestFalse(true);
    ErrCode ret = installerHost.UninstallNewPreinstalledApps(bundleNames);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: UninstallNewPreinstalledAppsHost_0200
 * @tc.name: test UninstallNewPreinstalledApps of BundleInstallerHost
 * @tc.desc: 1. non-system app calling system api
 *           2. return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED
 */
HWTEST_F(BmsBundleInstallerPermissionTest, UninstallNewPreinstalledAppsHost_0200, Function | SmallTest | Level0)
{
    BundleInstallerHost installerHost;
    std::vector<std::string> bundleNames = {"com.example.test"};
    SetSystemAppForTest(false);
    ErrCode ret = installerHost.UninstallNewPreinstalledApps(bundleNames);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: UninstallCloneApp_AcrossUserDenied_0100
 * @tc.name: test UninstallCloneApp across user permission denied
 * @tc.desc: 1. system app with UNINSTALL_CLONE_BUNDLE granted, but cross-account denied
 *           2. VerifyAcrossUserPermission returns false, expect ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsBundleInstallerPermissionTest, UninstallCloneApp_AcrossUserDenied_0100,
    Function | SmallTest | Level1)
{
    BundleInstallerHost installerHost;
    SetSystemAppForTest(true);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(Constants::PERMISSION_UNINSTALL_CLONE_BUNDLE, true);
    ScopeGuard guard([] {
        SetVerifyCallingPermissionForTest(true);
        SetSystemAppForTest(true);
    });
    DestroyAppCloneParam param;
    ErrCode ret = installerHost.UninstallCloneApp(BUNDLE_NAME, USERID + 1, 1, param);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: InstallExisted_AcrossUserDenied_0100
 * @tc.name: test InstallExisted across user permission denied
 * @tc.desc: 1. system app with INSTALL_BUNDLE granted, but cross-account denied
 *           2. VerifyAcrossUserPermission returns false, expect ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsBundleInstallerPermissionTest, InstallExisted_AcrossUserDenied_0100,
    Function | SmallTest | Level1)
{
    BundleInstallerHost installerHost;
    SetSystemAppForTest(true);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(Constants::PERMISSION_INSTALL_BUNDLE, true);
    ScopeGuard guard([] {
        SetVerifyCallingPermissionForTest(true);
        SetSystemAppForTest(true);
    });
    ErrCode ret = installerHost.InstallExisted(BUNDLE_NAME, USERID + 1);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}
} // OHOS
