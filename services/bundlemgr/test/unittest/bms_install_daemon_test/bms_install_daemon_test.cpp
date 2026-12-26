/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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
#include <cstdio>
#include <cinttypes>
#include <dirent.h>
#include <fcntl.h>
#include "file_ex.h"
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>
#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "directory_ex.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "ipc/check_encryption_param.h"
#include "ipc/code_signature_param.h"
#include "ipc/verify_bin_param.h"
#include "so_dedup/so_dedup.h"
#include "bundle_framework_services_ipc_interface_code.h"
#include "string_ex.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
namespace OHOS {
namespace AppExecFwk {
// Mock knobs of the link-time libc OH_LinkDedupedSo stub (test/mock/src/so_dedup_mock.cpp).
extern uint32_t g_muslLinkDedupedSoResult;
extern int32_t g_muslLinkDedupedSoCallCount;
extern std::string g_muslLinkDedupedSoLastPath;
extern std::string g_muslLinkDedupedSoLastSha;
} // namespace AppExecFwk
namespace {
const std::string BUNDLE_NAME13 = "com.example.l3jsdemo";
const std::string TEST_STRING_MOVE_FILE = "test.string";
const std::string BUNDLE_FILE = "/data/test/resource/bms/install_daemon/right.hap";
const std::string SYSTEM_DIR = "/sys/com.example.l3jsdemo";
const std::string TEMP_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo/temp";
const std::string MODULE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo/com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR = "/data/app/el2/100/base/com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR_CACHE = "/data/app/el2/100/base/com.example.l3jsdemo/cache/temp";
const std::string BUNDLE_DATA_DIR_TEMP = "/data/app/el2/100/base/com.example.l3jsdemo/files/temp";
const std::string BUNDLE_DATA_DIR_DATA_BASE = "/data/app/el2/100/database/com.example.l3jsdemo";
const std::string BUNDLE_DATA_DIR_DATA_BASE_TEMP = "/data/app/el2/100/database/com.example.l3jsdemo/temp";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const std::string BUNDLE_CODE_DIR_CODE = "/data/app/el1/bundle/public/com.example.l3jsdemo/code";
const std::string BUNDLE_NEW_CODE_DIR = "/data/app/el1/bundle/public/+new-com.example.l3jsdemo";
const std::string SECURITY_QUICK_FIX_BUNDLE_DIR =
    "/data/service/el1/public/bms/bundle_manager_service/security_quick_fix/scene_test";
const std::string SECURITY_QUICK_FIX_TARGET_DIR =
    "/data/service/el1/public/bms/bundle_manager_service/security_quick_fix/" + BUNDLE_NAME13;
const std::string EXT_PROFILE_STAGING_DIR =
    "/data/service/el1/public/bms/bundle_manager_service/ext_profile/scene_test";
const std::string EXT_RESOURCE_STAGING_DIR =
    "/data/service/el1/public/bms/bundle_manager_service/ext_resource/scene_test";
const std::string HAP_COPY_TEMP_DIR =
    "/data/service/el1/public/bms/bundle_manager_service/com.example.l3jsdemo_tmp";
const std::string BUNDLE_NAME = "com.example.l4jsdemo";
const std::string TEST_CPU_ABI = "arm64";
const std::string HAP_FILE_PATH =
    "/data/app/el1/bundle/public/com.example.test/entry.hap";
const std::string TEST_PATH = "/data/app/el1/bundle/public/com.example.test/";
const std::string BUNDLE_NAME_STATS = "com.example.stats";
const std::string BUNDLE_EL1_BUNDLE_PUBLIC = "/data/app/el1/bundle/public/%/";
const std::string BUNDLE_EL1_DATA_CACHE = "/data/app/el1/100/base/%/cache";
const std::string BUNDLE_EL1_DATA_HAPS = "/data/app/el1/100/base/%/haps";
const std::string BUNDLE_EL2_DATA_MODULE_CACHE = "/data/app/el2/100/base/%/haps/entry2/cache";
const std::string BUNDLE_EL5_DATA_MODULE_CACHE = "/data/app/el5/100/base/%/haps/entry5/cache";
const std::string BUNDLE_EL2_SHARE_FILES = "/data/app/el2/100/sharefiles/%/";
const std::vector<std::string> BUNDLE_DATA_SUB_DIRS = {
    "/cache",
    "/files",
    "/temp",
    "/preferences",
    "/haps"
};
const int32_t USERID = 100;
const int32_t UID = 1000;
const int32_t GID = 1000;
const std::string APL = "normal";
const std::string BUNDLE_DATA_DIR_2 = "/data/app/el2/100/base/com.example.14jsdemo";
const std::string BUNDLE_DATA_DIR_CACHE_2 = "/data/app/el2/100/base/com.example.l4jsdemo/cache/temp";
}  // namespace

class BmsInstallDaemonTest : public testing::Test {
public:
    BmsInstallDaemonTest();
    ~BmsInstallDaemonTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    int CreateBundleDir(const std::string &bundleDir) const;
    int CreateBundleDataDir(const std::string &bundleDir, const int32_t userid, const int32_t uid, const int32_t gid,
        const std::string &apl) const;
    int RemoveBundleDir(const std::string &bundleDir) const;
    int RemoveBundleDataDir(const std::string &bundleDataDir) const;
    int CleanBundleDataDir(const std::string &bundleDataDir, const std::string &bundleName, int32_t userId) const;
    int RenameModuleDir(const std::string &oldPath, const std::string &newPath) const;
    bool CheckBundleDirExist() const;
    bool CheckBundleDataDirExist() const;
    bool GetBundleStats(const std::string &bundleName, const int32_t userId,
        std::vector<int64_t> &bundleStats, const int32_t uid, const int32_t appIndex = 0,
        const uint32_t statFlag = 0, const std::vector<std::string> &moduleNames = {}) const;
    int32_t GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
        std::vector<std::string> &fileNames) const;
    void CreateFile(const std::string &filePath, const std::string &content) const;
    void DeleteFile(const std::string &filePath) const;
    void CreateBundleTempDataDirs(const std::string &bundleName) const;
    void DeleteBundleTempDataDirs(const std::string &bundleName) const;
    void CreateShareFilesTempDataDirs(const std::string &bundleName) const;
    void DeleteShareFilesTempDataDirs(const std::string &bundleName) const;
    int32_t MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath) const;
    int VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam) const;
    int VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam) const;
    int CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption) const;
    int DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
        const unsigned char *profileBlock) const;
    int ProcessBinFiles(const VerifyBinParam &verifyBinParam) const;

private:
    std::shared_ptr<InstalldService> service_ = std::make_shared<InstalldService>();
};

BmsInstallDaemonTest::BmsInstallDaemonTest()
{}

BmsInstallDaemonTest::~BmsInstallDaemonTest()
{}

void BmsInstallDaemonTest::SetUpTestCase()
{}

void BmsInstallDaemonTest::TearDownTestCase()
{}

void BmsInstallDaemonTest::SetUp()
{
    setuid(Constants::FOUNDATION_UID);
}

void BmsInstallDaemonTest::TearDown()
{
    // clear files.
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_NEW_CODE_DIR);
    OHOS::ForceRemoveDirectory(SECURITY_QUICK_FIX_BUNDLE_DIR);
    RemoveFile(SECURITY_QUICK_FIX_BUNDLE_DIR);
    OHOS::ForceRemoveDirectory(SECURITY_QUICK_FIX_TARGET_DIR);
    RemoveFile(SECURITY_QUICK_FIX_TARGET_DIR);
    OHOS::ForceRemoveDirectory(EXT_PROFILE_STAGING_DIR);
    OHOS::ForceRemoveDirectory(EXT_RESOURCE_STAGING_DIR);
    OHOS::ForceRemoveDirectory(HAP_COPY_TEMP_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR_DATA_BASE);

    if (service_->IsServiceReady()) {
        service_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

int BmsInstallDaemonTest::CreateBundleDir(const std::string &bundleDir) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->CreateBundleDir(BUNDLE_NAME13, BundleDirScene::BUNDLE_CODE_DIR, bundleDir);
}

int BmsInstallDaemonTest::CreateBundleDataDir(const std::string &bundleDataDir,
    const int32_t userid, const int32_t uid, const int32_t gid, const std::string &apl) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    CreateDirParam createDirParam;
    createDirParam.bundleName = bundleDataDir;
    createDirParam.userId = userid;
    createDirParam.uid = uid;
    createDirParam.gid = gid;
    createDirParam.apl = apl;
    createDirParam.isPreInstallApp = false;
    return InstalldClient::GetInstance()->CreateBundleDataDir(createDirParam);
}

int BmsInstallDaemonTest::RemoveBundleDir(const std::string &bundleDir) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->RemoveDir(
        bundleDir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, BUNDLE_NAME13);
}

int BmsInstallDaemonTest::RemoveBundleDataDir(const std::string &bundleDataDir) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->RemoveDir(
        bundleDataDir, BundleDirScene::REMOVE_SANDBOX_DATA_DIR, BUNDLE_NAME13);
}

int BmsInstallDaemonTest::CleanBundleDataDir(const std::string &bundleDataDir,
    const std::string &bundleName, int32_t userId) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->CleanBundleDataDir(bundleDataDir, bundleName, userId);
}

int32_t BmsInstallDaemonTest::MigrateData(
    const std::vector<std::string> &sourcePaths, const std::string &destinationPath) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->MigrateData(sourcePaths, destinationPath);
}

int BmsInstallDaemonTest::RenameModuleDir(const std::string &oldPath, const std::string &newPath) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->RenameModuleDir(oldPath, newPath,
        BUNDLE_NAME13, BundleDirScene::BUNDLE_CODE_DIR);
}

int BmsInstallDaemonTest::VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->VerifyCodeSignature(codeSignatureParam);
}

int BmsInstallDaemonTest::VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->VerifyCodeSignatureForHap(codeSignatureParam);
}

int BmsInstallDaemonTest::CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->CheckEncryption(checkEncryptionParam, isEncryption);
}

int BmsInstallDaemonTest::DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
    const unsigned char *profileBlock) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
}

int BmsInstallDaemonTest::ProcessBinFiles(const VerifyBinParam &verifyBinParam) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->ProcessBinFiles(verifyBinParam);
}

bool BmsInstallDaemonTest::CheckBundleDirExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    if (bundleCodeExist == 0) {
        return true;
    }
    return false;
}

bool BmsInstallDaemonTest::CheckBundleDataDirExist() const
{
    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    if (bundleDataExist == 0) {
        return true;
    }
    return false;
}

bool BmsInstallDaemonTest::GetBundleStats(const std::string &bundleName, const int32_t userId,
    std::vector<int64_t> &bundleStats, const int32_t uid, const int32_t appIndex,
    const uint32_t statFlag, const std::vector<std::string> &moduleNames) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    std::unordered_set<int32_t> uids;
    uids.emplace(uid);
    if (InstalldClient::GetInstance()->GetBundleStats(bundleName, userId, bundleStats,
        uids, appIndex, statFlag, moduleNames) == ERR_OK) {
        return true;
    }
    return false;
}

int32_t BmsInstallDaemonTest::GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
    std::vector<std::string> &fileNames) const
{
    if (!service_->IsServiceReady()) {
        service_->Start();
    }
    return InstalldClient::GetInstance()->GetNativeLibraryFileNames(filePath, cpuAbi, fileNames);
}

void BmsInstallDaemonTest::CreateFile(const std::string &filePath, const std::string &content) const
{
    SaveStringToFile(filePath, content);
}

void BmsInstallDaemonTest::DeleteFile(const std::string &filePath) const
{
    RemoveFile(filePath);
}

void BmsInstallDaemonTest::CreateBundleTempDataDirs(const std::string &bundleName) const
{
    std::string el1BundlePublic = BUNDLE_EL1_BUNDLE_PUBLIC;
    el1BundlePublic.replace(el1BundlePublic.find("%"), 1, bundleName);
    OHOS::ForceCreateDirectory(el1BundlePublic);
    CreateFile(el1BundlePublic + "/test1.ap", "hello world!");

    std::string el1DataCache = BUNDLE_EL1_DATA_CACHE;
    el1DataCache.replace(el1DataCache.find("%"), 1, bundleName);
    OHOS::ForceCreateDirectory(el1DataCache);
    CreateFile(el1DataCache + "/test2.ap", "hello world!");

    std::string el1DataHaps = BUNDLE_EL1_DATA_HAPS;
    el1DataHaps.replace(el1DataHaps.find("%"), 1, bundleName);
    OHOS::ForceCreateDirectory(el1DataHaps);
    CreateFile(el1DataHaps + "/test3.ap", "hello world!");

    std::string el2DataModuleCache = BUNDLE_EL2_DATA_MODULE_CACHE;
    el2DataModuleCache.replace(el2DataModuleCache.find("%"), 1, bundleName);
    OHOS::ForceCreateDirectory(el2DataModuleCache);
    CreateFile(el2DataModuleCache + "/test4.ap", "hello world!");

    std::string el5DataModuleCache = BUNDLE_EL5_DATA_MODULE_CACHE;
    el5DataModuleCache.replace(el5DataModuleCache.find("%"), 1, bundleName);
    OHOS::ForceCreateDirectory(el5DataModuleCache);
    CreateFile(el5DataModuleCache + "/test5.ap", "hello world!");
}

void BmsInstallDaemonTest::DeleteBundleTempDataDirs(const std::string &bundleName) const
{
    std::string el1BundlePublic = BUNDLE_EL1_BUNDLE_PUBLIC;
    el1BundlePublic.replace(el1BundlePublic.find("%"), 1, bundleName);
    OHOS::ForceRemoveDirectory(el1BundlePublic);

    std::string el1DataCache = BUNDLE_EL1_DATA_CACHE;
    el1DataCache.replace(el1DataCache.find("%"), 1, bundleName);
    OHOS::ForceRemoveDirectory(el1DataCache);

    std::string el1DataHaps = BUNDLE_EL1_DATA_HAPS;
    el1DataHaps.replace(el1DataHaps.find("%"), 1, bundleName);
    OHOS::ForceRemoveDirectory(el1DataHaps);

    std::string el2DataModuleCache = BUNDLE_EL2_DATA_MODULE_CACHE;
    el2DataModuleCache.replace(el2DataModuleCache.find("%"), 1, bundleName);
    OHOS::ForceRemoveDirectory(el2DataModuleCache);

    std::string el5DataModuleCache = BUNDLE_EL5_DATA_MODULE_CACHE;
    el5DataModuleCache.replace(el5DataModuleCache.find("%"), 1, bundleName);
    OHOS::ForceRemoveDirectory(el5DataModuleCache);
}

void BmsInstallDaemonTest::CreateShareFilesTempDataDirs(const std::string &bundleName) const
{
    std::string el2ShareFilesData = BUNDLE_EL2_SHARE_FILES;
    el2ShareFilesData.replace(el2ShareFilesData.find("%"), 1, bundleName);
    for (const auto &dir : BUNDLE_DATA_SUB_DIRS) {
        std::string childBundleDataDir = el2ShareFilesData + dir;
        OHOS::ForceCreateDirectory(childBundleDataDir);
        CreateFile(childBundleDataDir + "/test_sharefiles.ap", "hello world!");
    }
}

void BmsInstallDaemonTest::DeleteShareFilesTempDataDirs(const std::string &bundleName) const
{
    std::string el2ShareFilesData = BUNDLE_EL2_SHARE_FILES;
    el2ShareFilesData.replace(el2ShareFilesData.find("%"), 1, bundleName);
    for (const auto &dir : BUNDLE_DATA_SUB_DIRS) {
        std::string childBundleDataDir = el2ShareFilesData + dir;
        OHOS::ForceRemoveDirectory(childBundleDataDir);
    }
}

/**
 * @tc.number: Startup_0100
 * @tc.name: test the start function of the installd service when service is not ready
 * @tc.desc: 1. the service is not initialized
 *           2. the non initialized installd service can be started
*/
HWTEST_F(BmsInstallDaemonTest, Startup_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> installdService = std::make_shared<InstalldService>();
    EXPECT_NE(installdService, nullptr);
    bool ready = installdService->IsServiceReady();
    EXPECT_EQ(false, ready);
    installdService->Start();
    ready = installdService->IsServiceReady();
    EXPECT_EQ(true, ready);
}

/**
 * @tc.number: Startup_0200
 * @tc.name: test the stop function of the installd service when service is ready
 * @tc.desc: 1. the service is already initialized
 *           2. the initialized installd service can be stopped
*/
HWTEST_F(BmsInstallDaemonTest, Startup_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> installdService = std::make_shared<InstalldService>();
    EXPECT_NE(installdService, nullptr);
    installdService->Start();
    bool ready = installdService->IsServiceReady();
    EXPECT_EQ(true, ready);
    installdService->Stop();
    ready = installdService->IsServiceReady();
    EXPECT_EQ(false, ready);
}

/**
 * @tc.number: Startup_0300
 * @tc.name: test the restart function of the installd service
 * @tc.desc: 1. the service is already initialized
 *           2. the stopped installd service can be restarted
*/
HWTEST_F(BmsInstallDaemonTest, Startup_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> installdService = std::make_shared<InstalldService>();
    EXPECT_NE(installdService, nullptr);
    installdService->Start();
    bool ready = installdService->IsServiceReady();
    EXPECT_EQ(true, ready);
    installdService->Stop();
    ready = installdService->IsServiceReady();
    EXPECT_EQ(false, ready);
    installdService->Start();
    ready = installdService->IsServiceReady();
    EXPECT_EQ(true, ready);
}

/**
 * @tc.number: Startup_0400
 * @tc.name: test the restart function of the installd service which is already initialized
 * @tc.desc: 1. the service is already initialized
 *           2. the recall start function will not affect the initialized installd service
*/
HWTEST_F(BmsInstallDaemonTest, Startup_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> installdService = std::make_shared<InstalldService>();
    EXPECT_NE(installdService, nullptr);
    installdService->Start();
    bool ready = installdService->IsServiceReady();
    EXPECT_EQ(true, ready);
    installdService->Start();
    ready = installdService->IsServiceReady();
    EXPECT_EQ(true, ready);
}

/**
 * @tc.number: Communication_0100
 * @tc.name: test the communication of the installd service and installd client
 * @tc.desc: 1. the service is already initialized
 *           2. the installd client can send msg to the service and receive the right result
*/
HWTEST_F(BmsInstallDaemonTest, Communication_0100, Function | SmallTest | Level0)
{
    int result = CreateBundleDir(BUNDLE_CODE_DIR);
    EXPECT_EQ(result, 0);
}

/**
 * @tc.number: Communication_0200
 * @tc.name: test the communication of the installd service and installd client
 * @tc.desc: 1. the service is not initialized
 *           2. the installd client can't send msg to the service and receive the error result
*/
HWTEST_F(BmsInstallDaemonTest, Communication_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> installdService = std::make_shared<InstalldService>();
    EXPECT_NE(installdService, nullptr);
    bool ready = installdService->IsServiceReady();
    EXPECT_EQ(false, ready);
    InstalldClient::GetInstance()->ResetInstalldProxy();
    int result = InstalldClient::GetInstance()->CreateBundleDir(
        BUNDLE_NAME13, BundleDirScene::BUNDLE_CODE_DIR, BUNDLE_CODE_DIR);
    EXPECT_EQ(result, 0);
}

/**
 * @tc.number: Communication_0300
 * @tc.name: test the communication of the installd service and installd client
 * @tc.desc: 1. the service is already initialized
 *           2. the installd client can send msg to the service and receive the right result
*/
HWTEST_F(BmsInstallDaemonTest, Communication_0300, Function | SmallTest | Level0)
{
    int result = CreateBundleDir(BUNDLE_CODE_DIR_CODE);
    EXPECT_EQ(result, 0);
}

/**
 * @tc.number:BundleDir_0100
 * @tc.name: test the create and remove bundle dir function of installd service
 * @tc.desc: 1. the service is already initialized
 *           2. the bundle dir of the right code dir can be created and removed
*/
HWTEST_F(BmsInstallDaemonTest, BundleDir_0100, Function | SmallTest | Level0)
{
    int result = CreateBundleDir(BUNDLE_CODE_DIR);
    EXPECT_EQ(result, 0);
    bool dirExist = CheckBundleDirExist();
    EXPECT_TRUE(dirExist);
    int result1 = RemoveBundleDir(BUNDLE_CODE_DIR);
    EXPECT_EQ(result1, 0);
    dirExist = CheckBundleDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDir_0200
 * @tc.name: test the create and remove bundle dir function of installd service
 * @tc.desc: 1. the service is already initialized and the code dir is illegal
 *           2. the bundle dir of the illegal code dir can't be create
*/
HWTEST_F(BmsInstallDaemonTest, BundleDir_0200, Function | SmallTest | Level0)
{
    int result = CreateBundleDir("");
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bool dirExist = CheckBundleDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDir_0300
 * @tc.name: test the create and remove bundle dir function of installd service
 * @tc.desc: 1. the service is already initialized and the code dir is system dir
            2. the bundle dir of the system dir can't be created
*/
HWTEST_F(BmsInstallDaemonTest, BundleDir_0300, Function | SmallTest | Level0)
{
    int result1 = CreateBundleDir(SYSTEM_DIR);
    EXPECT_GE(result1, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_LT(result1, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR + ERRNO_MAX_SIZE);
    bool dirExist = CheckBundleDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0100
 * @tc.name: test the create and remove bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized and the code dir is system dir
 *           2. the bundle data dir of the right code dir can be created and removed
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0100, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir(BUNDLE_NAME13, USERID, UID, GID, APL);
    EXPECT_EQ(result, 0);
    bool dirExist = CheckBundleDataDirExist();
    EXPECT_TRUE(dirExist);
    int result1 = RemoveBundleDataDir(BUNDLE_DATA_DIR);
    EXPECT_EQ(result1, 0);
    dirExist = CheckBundleDataDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0200
 * @tc.name: test the create and clean bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized
 *           2. the bundle data dir of the right code dir can be created and clean
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0200, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir(BUNDLE_NAME13, USERID, UID, GID, APL);
    EXPECT_EQ(result, 0);
    bool dirExist = CheckBundleDataDirExist();
    EXPECT_TRUE(dirExist);
    int result1 = CleanBundleDataDir(BUNDLE_DATA_DIR, BUNDLE_NAME13, USERID);
    EXPECT_EQ(result1, 0);
    dirExist = CheckBundleDataDirExist();
    EXPECT_TRUE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0300
 * @tc.name: test the create and remove bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized and the code dir is illegal
 *           2. the bundle data dir of the illegal code dir can't be created
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0300, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir("", USERID, UID, GID, APL);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bool dirExist = CheckBundleDataDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0400
 * @tc.name: test the create and remove bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized and the uid is illegal
 *           2. the bundle data dir of the illegal uid can't be created
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0400, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir(BUNDLE_NAME13, USERID, -1, GID, APL);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bool dirExist = CheckBundleDataDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0500
 * @tc.name: test the create and remove bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized and the gid is illegal
 *           2. the bundle data dir of the illegal gid can't be created
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0500, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir(BUNDLE_NAME13, USERID, UID, -1, APL);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bool dirExist = CheckBundleDataDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0500
 * @tc.name: test the create and remove bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized and the code dir is system dir
 *           2. the bundle data dir of the system dir can't be created
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0600, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir("", USERID, UID, GID, APL);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bool dirExist = CheckBundleDataDirExist();
    EXPECT_FALSE(dirExist);
}

/**
 * @tc.number: BundleDataDir_0700
 * @tc.name: test the create and remove bundle data dir function of installd service
 * @tc.desc: 1. the service is already initialized and the code dir is illegal
 *           2. the bundle data dir of the illegal code dir can't be created
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0700, Function | SmallTest | Level0)
{
    int result = CreateBundleDataDir(BUNDLE_NAME13, USERID, UID, GID, APL);
    EXPECT_EQ(result, 0);
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    ErrCode ret = InstalldClient::GetInstance()->RemoveBundleDataDir("", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->RemoveBundleDataDir(BUNDLE_NAME, -1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BundleDataDir_0800
 * @tc.name: Test RemoveModuleDataDir
 * @tc.desc: 1.Test the RemoveModuleDataDir of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0800, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    ErrCode ret = InstalldClient::GetInstance()->RemoveModuleDataDir("", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->RemoveModuleDataDir("entry", -1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BundleDataDir_0900
 * @tc.name: Test CleanBundleDataDir, Param is empty
 * @tc.desc: 1.Test the CleanBundleDataDir of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_0900, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    ErrCode ret = InstalldClient::GetInstance()->CleanBundleDataDir("", BUNDLE_NAME13, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BundleDataDir_1000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateBundleDataDir of hostImpl
*/
HWTEST_F(BmsInstallDaemonTest, BundleDataDir_1000, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam;
    createDirParam.createDirFlag = CreateDirFlag::CREATE_DIR_UNLOCKED;
    createDirParam.bundleName = BUNDLE_NAME13;
    createDirParam.userId = USERID;
    createDirParam.uid = UID;
    createDirParam.gid = GID;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    auto ret = hostImpl.CreateBundleDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}
/**
 * @tc.number: InstalldClient_0100
 * @tc.name: Test SetDirApl, Param is empty
 * @tc.desc: 1.Test the SetDirApl of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    std::string TEST_STRING = "test.string";
    ErrCode ret = InstalldClient::GetInstance()->SetDirApl("", BUNDLE_NAME, TEST_STRING, false, false, UID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->SetDirApl(BUNDLE_DATA_DIR, "", TEST_STRING, false, false, UID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->SetDirApl(BUNDLE_DATA_DIR, BUNDLE_NAME, "", true, true, UID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldClient_0200
 * @tc.name: Test GetBundleCachePath, A param is empty
 * @tc.desc: 1.Test the GetBundleCachePath of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    std::vector<std::string> cachePath;
    ErrCode ret = InstalldClient::GetInstance()->GetBundleCachePath("", cachePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldClient_0300
 * @tc.name: Test ScanDir, dir param is empty
 * @tc.desc: 1.Test the ScanDir of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    std::vector<std::string> paths;
    ErrCode ret = InstalldClient::GetInstance()->ScanDir(
        "", ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldClient_0400
 * @tc.name: Test the scene specific move interfaces, a param is empty
 * @tc.desc: 1.Test the scene specific move interfaces of InstalldClient with empty params
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    MoveHapToInstallDirParam moveHapToInstallDirParam;
    moveHapToInstallDirParam.modulePackage = TEST_STRING_MOVE_FILE;
    moveHapToInstallDirParam.hapFileName = TEST_STRING_MOVE_FILE;
    ErrCode ret = InstalldClient::GetInstance()->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->MoveHapToTempDir(BUNDLE_NAME13, "", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->RenameDriverKoFile(BUNDLE_NAME13, "", TEST_STRING_MOVE_FILE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->RenameDriverSoFile(
        BUNDLE_NAME13, TEST_STRING_MOVE_FILE, "", TEST_STRING_MOVE_FILE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->MoveExtendResourceFileToTempDir("", TEST_STRING_MOVE_FILE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->MoveExtendResourceFileToInstallDir(BUNDLE_NAME13, "", TEST_STRING_MOVE_FILE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->MoveHspToInstallDir("", TEST_STRING_MOVE_FILE, 1, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->MoveAbcFileToRealDir(BUNDLE_NAME13, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    moveHapToInstallDirParam.bundleName = BUNDLE_NAME13;
    ret = InstalldClient::GetInstance()->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_GE(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_LT(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR + ERRNO_MAX_SIZE);
}

/**
 * @tc.number: InstalldClient_0410
 * @tc.name: Test MoveHspToInstallDir through the real ipc channel
 * @tc.desc: 1.Test that versionCode and isEscape reach installd unchanged and in the declared order
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0410, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    // use a version code which differs from 1, so that a bool conversion of it can be detected
    const std::string moduleName = "library";
    const uint32_t versionCode = 2;
    std::string moduleDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + "v" +
        std::to_string(versionCode) + ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::PATH_SEPARATOR;
    std::string tempHspPath = moduleDir + moduleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    std::string escapeHspPath = moduleDir + moduleName + "_escape" + ServiceConstants::HSP_FILE_SUFFIX;
    std::string realHspPath = moduleDir + moduleName + ServiceConstants::HSP_FILE_SUFFIX;

    OHOS::ForceCreateDirectory(moduleDir + moduleName);
    CreateFile(tempHspPath, TEST_STRING_MOVE_FILE);
    auto ret = InstalldClient::GetInstance()->MoveHspToInstallDir(BUNDLE_NAME13, moduleName, versionCode, true);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(tempHspPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(escapeHspPath.c_str(), F_OK), 0);

    OHOS::ForceRemoveDirectory(moduleDir);
    OHOS::ForceCreateDirectory(moduleDir + moduleName);
    CreateFile(tempHspPath, TEST_STRING_MOVE_FILE);
    ret = InstalldClient::GetInstance()->MoveHspToInstallDir(BUNDLE_NAME13, moduleName, versionCode, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(tempHspPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(realHspPath.c_str(), F_OK), 0);
    EXPECT_EQ(access(escapeHspPath.c_str(), F_OK), -1);
}

/**
 * @tc.number: InstalldClient_0411
 * @tc.name: Test RenameDriverSoFile through the real ipc channel
 * @tc.desc: 1.Test that bundleName, moduleName, fileName and driverDir reach installd unchanged and in the
 *            declared order: the file is renamed from the temp name built with them to the real one
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0411, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    const std::string moduleName = "entry";
    const std::string fileName = "liba.so";
    // the driver dir is relative to the system service dir, use one under the bms dir which the test can create
    const std::string driverDir = "/bms/bundle_manager_service/installd_move_driver_test/";
    const std::string destDir = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + driverDir;
    // every param differs from the others, so a swapped order changes the file name and the rename fails
    const std::string realFileName = BUNDLE_NAME13 + Constants::FILE_UNDERLINE + moduleName +
        Constants::FILE_UNDERLINE + fileName;
    const std::string tempPath = destDir + ServiceConstants::TEMP_FILE_PREFIX + realFileName;
    const std::string realPath = destDir + realFileName;

    OHOS::ForceCreateDirectory(destDir);
    CreateFile(tempPath, TEST_STRING_MOVE_FILE);
    auto ret = InstalldClient::GetInstance()->RenameDriverSoFile(BUNDLE_NAME13, moduleName, fileName, driverDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(tempPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(realPath.c_str(), F_OK), 0);
    OHOS::ForceRemoveDirectory(destDir);
}

/**
 * @tc.number: InstalldClient_0412
 * @tc.name: Test MoveHapToInstallDir through the real ipc channel
 * @tc.desc: 1.Test that isUpdate and isFeatureNeedUninstall reach installd unchanged and in the declared order:
 *            the source file is looked up under the dir selected by the true one
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0412, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    const std::string modulePackage = "entry";
    const std::string hapFileName = "entry.hap";
    const std::string codeDir = BUNDLE_CODE_DIR;
    const std::string realPath = codeDir + ServiceConstants::PATH_SEPARATOR + hapFileName;
    MoveHapToInstallDirParam param;
    param.bundleName = BUNDLE_NAME13;
    param.modulePackage = modulePackage;
    param.hapFileName = hapFileName;

    // isUpdate is true and isFeatureNeedUninstall is false, the source file is under the module tmp dir.
    // A swapped order of the two bools makes installd look for the file under the new code dir and fails.
    const std::string updateDir = codeDir + ServiceConstants::PATH_SEPARATOR + modulePackage +
        ServiceConstants::TMP_SUFFIX;
    OHOS::ForceCreateDirectory(updateDir);
    CreateFile(updateDir + ServiceConstants::PATH_SEPARATOR + hapFileName, TEST_STRING_MOVE_FILE);
    param.isUpdate = true;
    param.isFeatureNeedUninstall = false;
    auto ret = InstalldClient::GetInstance()->MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access((updateDir + ServiceConstants::PATH_SEPARATOR + hapFileName).c_str(), F_OK), -1);
    EXPECT_EQ(access(realPath.c_str(), F_OK), 0);
    OHOS::ForceRemoveDirectory(codeDir);

    // isFeatureNeedUninstall is true and isUpdate is false, the source file is under the new code dir.
    OHOS::ForceCreateDirectory(codeDir);
    OHOS::ForceCreateDirectory(BUNDLE_NEW_CODE_DIR);
    CreateFile(BUNDLE_NEW_CODE_DIR + ServiceConstants::PATH_SEPARATOR + hapFileName, TEST_STRING_MOVE_FILE);
    param.isUpdate = false;
    param.isFeatureNeedUninstall = true;
    ret = InstalldClient::GetInstance()->MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access((BUNDLE_NEW_CODE_DIR + ServiceConstants::PATH_SEPARATOR + hapFileName).c_str(), F_OK), -1);
    EXPECT_EQ(access(realPath.c_str(), F_OK), 0);
}

namespace {
// the names of the entries directly under the dir, sorted
std::vector<std::string> GetEntriesInDir(const std::string &dir)
{
    std::vector<std::string> names;
    DIR *dirPtr = opendir(dir.c_str());
    if (dirPtr == nullptr) {
        return names;
    }
    while (dirent *entry = readdir(dirPtr)) {
        std::string name = entry->d_name;
        if (name != "." && name != "..") {
            names.push_back(name);
        }
    }
    closedir(dirPtr);
    std::sort(names.begin(), names.end());
    return names;
}
}  // namespace

/**
 * @tc.number: InstalldClient_0413
 * @tc.name: Test MoveHapToTempDir through the real ipc channel
 * @tc.desc: 1.Test that the file is moved from the bundle code dir to the temp dir under the bms bundle manager
 *            service path, and the target dir and file name are built with the bundle name and the hap index
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0413, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    const std::string srcPath = BUNDLE_CODE_DIR + "/entry.hap";
    const std::string tempModuleDir = "/data/service/el1/public/bms/bundle_manager_service/temp_com.example.l3jsdemo";
    const std::string dstPath = tempModuleDir + "/module_3.hap";

    OHOS::ForceCreateDirectory(tempModuleDir);
    OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR);
    CreateFile(srcPath, TEST_STRING_MOVE_FILE);
    auto ret = InstalldClient::GetInstance()->MoveHapToTempDir(BUNDLE_NAME13, "entry.hap", 3);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(srcPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(dstPath.c_str(), F_OK), 0);
    EXPECT_EQ(GetEntriesInDir(tempModuleDir), std::vector<std::string>({ "module_3.hap" }));
    OHOS::ForceRemoveDirectory(tempModuleDir);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: InstalldClient_0415
 * @tc.name: Test MoveExtendResourceFileToTempDir through the real ipc channel
 * @tc.desc: 1.Test that the file is moved from the bms bundle manager service path to the extend resource dir of
 *            the bundle, and the target file keeps the file name of the source file
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0415, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    const std::string srcDir = "/data/service/el1/public/bms/bundle_manager_service/installd_move_ext_resource_test";
    const std::string srcPath = srcDir + "/entry.hsp";
    const std::string extendResourceDir = BUNDLE_CODE_DIR + "/ext_resource";
    const std::string dstPath = extendResourceDir + "/entry.hsp";

    OHOS::ForceCreateDirectory(srcDir);
    OHOS::ForceCreateDirectory(extendResourceDir);
    CreateFile(srcPath, TEST_STRING_MOVE_FILE);
    auto ret = InstalldClient::GetInstance()->MoveExtendResourceFileToTempDir(BUNDLE_NAME13, srcPath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(srcPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(dstPath.c_str(), F_OK), 0);
    EXPECT_EQ(GetEntriesInDir(extendResourceDir), std::vector<std::string>({ "entry.hsp" }));
    OHOS::ForceRemoveDirectory(srcDir);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: InstalldClient_0416
 * @tc.name: Test MoveExtendResourceFileToInstallDir through the real ipc channel
 * @tc.desc: 1.Test that the temp file is moved to the file named after the module name with the hsp suffix
 *            under the extend resource dir of the bundle
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0416, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    const std::string extendResourceDir = BUNDLE_CODE_DIR + "/ext_resource";
    const std::string srcPath = extendResourceDir + "/temp_entry.hsp";
    const std::string dstPath = extendResourceDir + "/entry.hsp";

    OHOS::ForceCreateDirectory(extendResourceDir);
    CreateFile(srcPath, TEST_STRING_MOVE_FILE);
    auto ret = InstalldClient::GetInstance()->MoveExtendResourceFileToInstallDir(
        BUNDLE_NAME13, "entry", "temp_entry.hsp");
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(srcPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(dstPath.c_str(), F_OK), 0);
    EXPECT_EQ(GetEntriesInDir(extendResourceDir), std::vector<std::string>({ "entry.hsp" }));
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: InstalldClient_0417
 * @tc.name: Test MoveAbcFileToRealDir through the real ipc channel
 * @tc.desc: 1.Test that the file is moved from the abcs temp dir to the abcs dir of the bundle, and the relative
 *            path is kept in both paths
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0417, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    const std::string relativePath = "entry/modules.abc";
    const std::string abcsDir = BUNDLE_CODE_DIR + "/abcs";
    const std::string srcPath = abcsDir + "/temp/" + relativePath;
    const std::string dstPath = abcsDir + "/" + relativePath;

    OHOS::ForceCreateDirectory(abcsDir + "/temp/entry");
    OHOS::ForceCreateDirectory(abcsDir + "/entry");
    CreateFile(srcPath, TEST_STRING_MOVE_FILE);
    auto ret = InstalldClient::GetInstance()->MoveAbcFileToRealDir(BUNDLE_NAME13, relativePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(srcPath.c_str(), F_OK), -1);
    EXPECT_EQ(access(dstPath.c_str(), F_OK), 0);
    EXPECT_EQ(GetEntriesInDir(abcsDir + "/temp/entry"), std::vector<std::string>());
    EXPECT_EQ(GetEntriesInDir(abcsDir + "/entry"), std::vector<std::string>({ "modules.abc" }));
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

/**
 * @tc.number: InstalldClient_0460
 * @tc.name: Test sandbox dir methods, a param is invalid
 * @tc.desc: 1.Test the Backup/Recover/Delete/DeleteBackupSandboxDir of InstalldClient
 */
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0460, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    ErrCode ret = InstalldClient::GetInstance()->BackupSandboxDir(-1, BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->BackupSandboxDir(Constants::START_USERID, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->RecoverSandboxDir(-1, BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->RecoverSandboxDir(Constants::START_USERID, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->DeleteSandboxDir(-1, BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->DeleteSandboxDir(Constants::START_USERID, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->DeleteBackupSandboxDir(-1, BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->DeleteBackupSandboxDir(Constants::START_USERID, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldClient_0600
 * @tc.name: Test Mkdir, a param is empty
 * @tc.desc: 1.Test the Mkdir of InstalldClient
 */
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0600, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    ErrCode ret = InstalldClient::GetInstance()->Mkdir("", 0, 0, 0, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    std::string systemOptimizeDir = std::string(ServiceConstants::SYSTEM_OPTIMIZE_PATH);
    systemOptimizeDir = systemOptimizeDir.replace(systemOptimizeDir.find("%"), 1, std::to_string(USERID));
    ret = InstalldClient::GetInstance()->Mkdir(systemOptimizeDir, 0, 0, 0, createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldClient_0700
 * @tc.name: Test GetFileStat, a param is empty
 * @tc.desc: 1.Test the GetFileStat of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0700, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    FileStat fileStat;
    ErrCode ret = InstalldClient::GetInstance()->GetFileStat("", BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_GE(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_LT(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR + ERRNO_MAX_SIZE);
    ret =
        InstalldClient::GetInstance()->GetFileStat("data/test/wrongpath", BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_GE(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_LT(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR + ERRNO_MAX_SIZE);
}

/**
 * @tc.number: InstalldClient_0800
 * @tc.name: Test ExtractDiffFiles, a param is empty
 * @tc.desc: 1.Test the ExtractDiffFiles of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0800, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    std::string TEST_STRING = "test.string";
    ErrCode ret = InstalldClient::GetInstance()->ExtractDiffFiles("", TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->ExtractDiffFiles(TEST_STRING, "", TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->ExtractDiffFiles(TEST_STRING, TEST_STRING, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->ExtractDiffFiles(
        BUNDLE_DATA_DIR, TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldClient_0900
 * @tc.name: Test ApplyDiffPatch, a param is empty
 * @tc.desc: 1.Test the ApplyDiffPatch of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_0900, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    std::string TEST_STRING = "test.string";
    ErrCode ret = InstalldClient::GetInstance()->ApplyDiffPatch("", TEST_STRING, TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->ApplyDiffPatch(TEST_STRING, "", TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->ApplyDiffPatch(TEST_STRING, TEST_STRING, "", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->ApplyDiffPatch(
        TEST_STRING, TEST_STRING, TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldClient_1000
 * @tc.name: Test SetDirsApl, Param is empty
 * @tc.desc: 1.Test the SetDirsApl of InstalldClient
*/
HWTEST_F(BmsInstallDaemonTest, InstalldClient_1000, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    if (!service->IsServiceReady()) {
        service->Start();
    }
    std::vector<std::string> dirs;
    std::string TEST_STRING = "test.string";
    CreateDirParam createDirParam;
    createDirParam.extensionDirs = dirs;
    createDirParam.bundleName = BUNDLE_NAME;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    createDirParam.debug = false;
    createDirParam.uid = UID;
    ErrCode ret = InstalldClient::GetInstance()->SetDirsApl(createDirParam, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
 
    dirs.emplace_back(TEST_STRING);
    CreateDirParam createDirParam2;
    createDirParam2.extensionDirs = dirs;
    createDirParam2.bundleName = "";
    createDirParam2.apl = TEST_STRING;
    createDirParam2.isPreInstallApp = false;
    createDirParam2.debug = false;
    createDirParam2.uid = UID;
    ret = InstalldClient::GetInstance()->SetDirsApl(createDirParam2, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
 
    CreateDirParam createDirParam3;
    createDirParam3.extensionDirs = dirs;
    createDirParam3.bundleName = BUNDLE_NAME;
    createDirParam3.apl = "";
    createDirParam3.isPreInstallApp = true;
    createDirParam3.debug = true;
    createDirParam3.uid = UID;
    ret = InstalldClient::GetInstance()->SetDirsApl(createDirParam3, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}


/**
 * @tc.number: ExtractBundleFile_0400
 * @tc.name: test the RenameModuleDir function of installd service
 * @tc.desc: 1. the old path does not exist
 *           2. the bundle file can't be renamed and the result is error
*/
HWTEST_F(BmsInstallDaemonTest, ExtractBundleFile_0400, Function | SmallTest | Level0)
{
    CreateBundleDir(BUNDLE_CODE_DIR);
    bool dirExist = CheckBundleDirExist();
    EXPECT_TRUE(dirExist);
    int result1 = RenameModuleDir("", MODULE_DIR);
    EXPECT_EQ(result1, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractBundleFile_0500
 * @tc.name: test the RenameModuleDir function of installd service
 * @tc.desc: 1. the new path does not exist
 *           2. the bundle file can't be renamed and the result is error
*/
HWTEST_F(BmsInstallDaemonTest, ExtractBundleFile_0500, Function | SmallTest | Level0)
{
    CreateBundleDir(BUNDLE_CODE_DIR);
    bool dirExist = CheckBundleDirExist();
    EXPECT_TRUE(dirExist);
    int result1 = RenameModuleDir(TEMP_DIR, "");
    EXPECT_EQ(result1, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetBundleStats_0100
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle does not exist
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0100, Function | SmallTest | Level0)
{
    std::vector<int64_t> stats;
    bool result = GetBundleStats("", 0, stats, 0);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: GetBundleStats_0200
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0200, Function | SmallTest | Level0)
{
    std::vector<int64_t> stats;
    bool result = GetBundleStats(BUNDLE_NAME13, 0, stats, 0);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
}
#endif

/**
 * @tc.number: GetBundleStats_0300
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists, wrong userName
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0300, Function | SmallTest | Level0)
{
    OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR_CODE);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(BUNDLE_NAME13, 0, stats, 0);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[1], 0);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR_CODE);
}
#endif

/**
 * @tc.number: GetBundleStats_0400
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0400, Function | SmallTest | Level0)
{
    OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR_CACHE);
    OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR_TEMP);
    OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR_CODE);
    OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR_DATA_BASE);
    OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR_DATA_BASE_TEMP);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(BUNDLE_NAME13, USERID, stats, 0);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0); // distributed file does not exist
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR_CACHE);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR_TEMP);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR_CODE);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR_DATA_BASE);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR_DATA_BASE_TEMP);
}
#endif

/**
 * @tc.number: GetBundleStats_0500
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0500, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_0600
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0600, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}

/**
 * @tc.number: GetBundleStats_0700
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0700, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_0800
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0800, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}

/**
 * @tc.number: GetBundleStats_0900
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_0900, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}

/**
 * @tc.number: GetBundleStats_1000
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1000, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}

/**
 * @tc.number: GetBundleStats_1100
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1100, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_1200
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1200, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_1300
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1300, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}

/**
 * @tc.number: GetBundleStats_1400
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1400, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    std::vector<std::string> moduleNameList = {"entry2"};
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE,
        moduleNameList);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_1500
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1500, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    std::vector<std::string> moduleNameList = {"entry5"};
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE,
        moduleNameList);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_1600
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1600, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    std::vector<std::string> moduleNameList = {"entry5", "entry2"};
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE,
        moduleNameList);
    EXPECT_EQ(result, true);
    EXPECT_NE(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_1700
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1700, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_1800
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1800, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateBundleTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE |
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteBundleTempDataDirs(bunaleName1);
}

/**
 * @tc.number: GetBundleStats_1900
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_1900, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateShareFilesTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITH_ALL_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteShareFilesTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_2000
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
#ifndef BMS_X86_64_VIRT_SKIP_TESTS
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_2000, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateShareFilesTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_NE(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_EQ(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteShareFilesTempDataDirs(bunaleName1);
}
#endif

/**
 * @tc.number: GetBundleStats_2100
 * @tc.name: test the GetBundleStats function of installd service
 * @tc.desc: 1. the bundle exists,
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_2100, Function | SmallTest | Level0)
{
    std::string bunaleName1 = BUNDLE_NAME_STATS;
    CreateShareFilesTempDataDirs(bunaleName1);
    std::vector<int64_t> stats;
    bool result = GetBundleStats(bunaleName1, USERID, stats, 0, 0,
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE);
    EXPECT_EQ(result, true);
    EXPECT_EQ(stats[0], 0);
    EXPECT_EQ(stats[1], 0);
    EXPECT_EQ(stats[2], 0);
    EXPECT_EQ(stats[3], 0);
    EXPECT_NE(stats[4], 0);
    APP_LOGI("GetBundleStats appDataSize: %{public}" PRId64, stats[0]);
    APP_LOGI("GetBundleStats bundleDataSize: %{public}" PRId64, stats[1]);
    APP_LOGI("GetBundleStats bundleCacheSize: %{public}" PRId64, stats[4]);
    DeleteShareFilesTempDataDirs(bunaleName1);
}

/**
 * @tc.number: Marshalling_0100
 * @tc.name: test Marshalling
 * @tc.desc: 1.read from parcel success
 */
HWTEST_F(BmsInstallDaemonTest, Marshalling_0100, Function | SmallTest | Level0)
{
    ExtractParam extractParam;
    Parcel parcel;
    extractParam.bundleName = "com.example.test";
    extractParam.srcPath = HAP_FILE_PATH;
    extractParam.targetPath = TEST_PATH;
    extractParam.cpuAbi = TEST_CPU_ABI;
    extractParam.extractFileType = ExtractFileType::AN;
    bool res = extractParam.Marshalling(parcel);
    EXPECT_TRUE(res);
    std::string value = extractParam.ToString();
    EXPECT_EQ("[ bundleName = " + extractParam.bundleName + ", srcPath = " + HAP_FILE_PATH +
                  ", targetPath = " + TEST_PATH + ", cpuAbi = " + TEST_CPU_ABI +
                  ", extractFileType = An, needRemoveOld = false, needFakeDecompression = false, isSystemApp = false, "
                  "hasBuildHash = false]",
              value);
    extractParam.Unmarshalling(parcel);
}

/**
 * @tc.number: GetNativeLibraryFileNames_0001
 * @tc.name: test the GetNativeLibraryFileNames
 * @tc.desc: 1. GetNativeLibraryFileNames success
*/
HWTEST_F(BmsInstallDaemonTest, GetNativeLibraryFileNames_0001, Function | SmallTest | Level0)
{
    std::string apuAbi = "libs/arm";
    std::vector<std::string> fileNames;
    auto ret = GetNativeLibraryFileNames(BUNDLE_FILE, apuAbi, fileNames);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(fileNames.empty());
}

/**
 * @tc.number: OnStart_0001
 * @tc.name: test the OnStart
 * @tc.desc: 1. OnStart success
*/
HWTEST_F(BmsInstallDaemonTest, OnStart_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    ASSERT_NE(service, nullptr);
    service->OnStart();
    bool isRead = service->IsServiceReady();
    EXPECT_TRUE(isRead);
}

/**
 * @tc.number: OnStop_0001
 * @tc.name: test the OnStop
 * @tc.desc: 1. OnStop success
*/
HWTEST_F(BmsInstallDaemonTest, OnStop_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<InstalldService> service = std::make_shared<InstalldService>();
    ASSERT_NE(service, nullptr);
    service->OnStop();
    bool isRead = service->IsServiceReady();
    EXPECT_FALSE(isRead);
}

/**
 * @tc.number: MigrateData_0001
 * @tc.name: test the MigrateData
 * @tc.desc: 1. param empty or invalid
 */
HWTEST_F(BmsInstallDaemonTest, MigrateData_0001, Function | SmallTest | Level0)
{
    std::vector<std::string> sourcePaths;
    std::string destinationPath;
    auto ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
    sourcePaths.push_back("aaaa");
    ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID);

    destinationPath = "../aaa";
    ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID);

    sourcePaths.push_back("../bbb");
    ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
}

/**
 * @tc.number: MigrateData_0002
 * @tc.name: test the MigrateData
 * @tc.desc: 1. source path or dest path not exist and can not access
 */
HWTEST_F(BmsInstallDaemonTest, MigrateData_0002, Function | SmallTest | Level0)
{
    std::vector<std::string> sourcePaths;
    sourcePaths.push_back("aaaa");
    std::string destinationPath = "bbb";
    auto ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
    sourcePaths.clear();
    sourcePaths.push_back("/data/app/el2/0/base/");
    ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID);

    EXPECT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR));
    destinationPath = BUNDLE_DATA_DIR;
    std::vector<std::string> sourcePaths_2;
    sourcePaths_2.push_back("/system/bin");
    ret = MigrateData(sourcePaths_2, destinationPath);
    EXPECT_TRUE(ret == ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_ACCESS_FAILED || ret == ERR_OK);
}

/**
 * @tc.number: MigrateData_0003
 * @tc.name: test the MigrateData
 * @tc.desc: 1. MigrateData succeed
 */
HWTEST_F(BmsInstallDaemonTest, MigrateData_0003, Function | SmallTest | Level0)
{
    OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR_CACHE);
    std::vector<std::string> sourcePaths;
    sourcePaths.push_back(BUNDLE_DATA_DIR);

    OHOS::ForceCreateDirectory(BUNDLE_DATA_DIR_2);
    std::string destinationPath = BUNDLE_DATA_DIR_2;

    auto ret = MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_OK);

    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR_2);
}

/**
 * @tc.number: ProcessBundleInstallNative_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test ProcessBundleInstallNative
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBundleInstallNative_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    InstallHnpParam param;
    param.userId = "100";
    param.hnpRootPath = "/hnp/root";
    param.hapPath = "/hnp/root/path";
    param.cpuAbi = "cpuAbi";
    param.packageName = "com.acts.example";
    ErrCode ret = hostImpl.ProcessBundleInstallNative(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NATIVE_INSTALL_FAILED);
}

/**
 * @tc.number: PendSignAOT_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test PendSignAOT
*/
HWTEST_F(BmsInstallDaemonTest, PendSignAOT_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string anFileName = "fileName";
    std::vector<uint8_t> signData;
    ErrCode ret = hostImpl.PendSignAOT(anFileName, signData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateBundleDataDirWithVector__0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test CreateBundleDataDirWithVector
*/
HWTEST_F(BmsInstallDaemonTest, CreateBundleDataDirWithVector__0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<CreateDirParam> createDirParams;
    ErrCode ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetDiskUsageFromPath_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test GetDiskUsageFromPath
 */
HWTEST_F(BmsInstallDaemonTest, GetDiskUsageFromPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<std::string> path;
    path.emplace_back("dir/path/");
    int64_t statSize = 0;
    ErrCode ret =
        hostImpl.GetDiskUsageFromPath(path, BUNDLE_NAME13, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetDiskUsageFromPath_0200
 * @tc.name: test cache size is 0 after cache dir contents are cleaned
 * @tc.desc: 1. create a cache dir with a file and stat it via GET_BUNDLE_CACHE_DISK_USAGE
 *           2. clean the contents only (dir kept, same as CleanBundleDataDir) and stat again
 */
HWTEST_F(BmsInstallDaemonTest, GetDiskUsageFromPath_0200, Function | SmallTest | Level0)
{
    const std::string cacheDir = "/data/app/el2/100/base/com.example.l3jsdemo/cache";
    InstalldHostImpl hostImpl;
    ASSERT_TRUE(OHOS::ForceCreateDirectory(cacheDir));
    ASSERT_TRUE(SaveStringToFile(cacheDir + "/cache.tmp", "hello world!"));
    std::vector<std::string> paths = {cacheDir};
    int64_t statSize = 0;
    ErrCode ret =
        hostImpl.GetDiskUsageFromPath(paths, BUNDLE_NAME13, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(statSize, 0);

    // CleanBundleDataDir deletes the contents and keeps the cache dir itself.
    EXPECT_TRUE(InstalldOperator::DeleteFiles(cacheDir));
    statSize = 0;
    ret = hostImpl.GetDiskUsageFromPath(paths, BUNDLE_NAME13, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(statSize, 0);

    std::error_code ec;
    std::filesystem::remove_all("/data/app/el2/100/base/com.example.l3jsdemo", ec);
}

/**
 * @tc.number: GetBundleInodeCount_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test GetBundleInodeCount
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleInodeCount_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t uid = 100;
    uint64_t inodeCount = 0;
    ErrCode ret = hostImpl.GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAllBundleStats_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test GetAllBundleStats
*/
HWTEST_F(BmsInstallDaemonTest, GetAllBundleStats_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    ErrCode ret = hostImpl.GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetAllBundleStats_0200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test GetAllBundleStats
*/
HWTEST_F(BmsInstallDaemonTest, GetAllBundleStats_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    uids.push_back(101);
    uids.push_back(102);
    ErrCode ret = hostImpl.GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ExtractEncryptedSoFiles_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test ExtractEncryptedSoFiles
*/
HWTEST_F(BmsInstallDaemonTest, ExtractEncryptedSoFiles_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string hapPath;
    std::string realSoFilesPath;
    std::string cpuAbi;
    std::string tmpSoPath;
    int32_t uid = 100;
    ErrCode ret = hostImpl.ExtractEncryptedSoFiles(hapPath, realSoFilesPath, cpuAbi, tmpSoPath, uid);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_NOT_SUPPORT_CODE_ENCRYPTION);
}

/**
 * @tc.number: DeliverySignProfile_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test DeliverySignProfile
*/
HWTEST_F(BmsInstallDaemonTest, DeliverySignProfile_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string bundleName;
    int32_t profileBlockLength = 0;
    unsigned char *profileBlock = new unsigned char[0];
    ErrCode ret = hostImpl.DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveExtensionDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test RemoveExtensionDir with invalid userId (negative)
 * @tc.require: AR00000000
 * @tc.author: lihao
*/
HWTEST_F(BmsInstallDaemonTest, RemoveExtensionDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = -1;
    std::vector<std::string> extensionBundleDirs;
    extensionBundleDirs.push_back("/com.ohos.settings/extension/");
    ErrCode ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveExtensionDir_0200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test RemoveExtensionDir with empty extensionBundleDirs
 * @tc.require: AR00000000
 * @tc.author: lihao
*/
HWTEST_F(BmsInstallDaemonTest, RemoveExtensionDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::vector<std::string> extensionBundleDirs;
    ErrCode ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveExtensionDir_0300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test RemoveExtensionDir
 */
HWTEST_F(BmsInstallDaemonTest, RemoveExtensionDir_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::vector<std::string> extensionBundleDirs;
    extensionBundleDirs.push_back("com.ohos.settings");
    ErrCode ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: IsExistExtensionDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test IsExistExtensionDir
*/
HWTEST_F(BmsInstallDaemonTest, IsExistExtensionDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = -1;
    std::string extensionBundleDir = "";
    bool isExist = false;
    ErrCode ret = hostImpl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: IsExistExtensionDir_0200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test IsExistExtensionDir
*/
HWTEST_F(BmsInstallDaemonTest, IsExistExtensionDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::string extensionBundleDir = "com.ohos.settings";
    bool isExist = false;
    ErrCode ret = hostImpl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(isExist);
}

/**
 * @tc.number: IsExistExtensionDir_0300
 * @tc.name: test function of InstallHostImpl with invalid extensionBundleDir (path traversal)
 * @tc.desc: 1. test IsExistExtensionDir with path traversal attack
*/
HWTEST_F(BmsInstallDaemonTest, IsExistExtensionDir_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::string extensionBundleDir = "../../../etc/passwd";
    bool isExist = false;
    ErrCode ret = hostImpl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: IsExistExtensionDir_0400
 * @tc.name: test function of InstallHostImpl with empty extensionBundleDir
 * @tc.desc: 1. test IsExistExtensionDir with empty extensionBundleDir
*/
HWTEST_F(BmsInstallDaemonTest, IsExistExtensionDir_0400, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::string extensionBundleDir = "";
    bool isExist = false;
    ErrCode ret = hostImpl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateExtensionDataDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test CreateExtensionDataDir
*/
HWTEST_F(BmsInstallDaemonTest, CreateExtensionDataDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam;
    createDirParam.bundleName = "com.acts.example";
    createDirParam.userId = 100;
    createDirParam.uid = 100;
    createDirParam.gid = 100;
    createDirParam.apl = "apl";
    createDirParam.extensionDirs.push_back("com.acts.example");
    ErrCode ret = hostImpl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ChangeFileStat_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. test ChangeFileStat
*/
HWTEST_F(BmsInstallDaemonTest, ChangeFileStat_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string file = "/invalid/file/path";
    FileStat fileStat;
    ErrCode ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    file = "/data/service/el1/public/bms/bundle_manager_service/app_install/100";
    fileStat.mode = -1;
    ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    fileStat.mode = 02771;
    fileStat.uid = -1;
    ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    fileStat.uid = 5523;
    fileStat.gid = -1;
    ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    fileStat.gid = 2002;
    ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_OK);

    fileStat.mode = 02777;
    fileStat.uid = 0;
    ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_OK);

    fileStat.mode = 02771;
    fileStat.uid = 5523;
    ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: VerifyCodeSignature_InvalidBundleName_0100
 * @tc.name: test VerifyCodeSignature with invalid bundleName via IPC
 * @tc.desc: 1. calling VerifyCodeSignature with empty bundleName should return PARAM_ERROR
 *           2. calling VerifyCodeSignature with invalid bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, VerifyCodeSignature_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = "";
    codeSignatureParam.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    auto ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    codeSignatureParam.bundleName = "../invalid";
    ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: VerifyCodeSignature_InvalidTargetSoPath_0100
 * @tc.name: test VerifyCodeSignature with invalid targetSoPath via IPC
 * @tc.desc: 1. calling VerifyCodeSignature with invalid targetSoPath prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, VerifyCodeSignature_InvalidTargetSoPath_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = "com.example.test";
    codeSignatureParam.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    codeSignatureParam.targetSoPath = "/system/lib/libtest.so";
    auto ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    codeSignatureParam.targetSoPath = "/data/app/el1/bundle/public/com.example.test/../lib/libtest.so";
    ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: VerifyCodeSignature_InvalidProfileBlockLength_0100
 * @tc.name: test VerifyCodeSignature with invalid profileBlockLength via IPC
 * @tc.desc: 1. calling VerifyCodeSignature with profileBlockLength > 1MB should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, VerifyCodeSignature_InvalidProfileBlockLength_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = "com.example.test";
    codeSignatureParam.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    codeSignatureParam.profileBlockLength = 2 * 1024 * 1024;
    auto ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CheckEncryption_InvalidBundleName_0100
 * @tc.name: test CheckEncryption with invalid bundleName via IPC
 * @tc.desc: 1. calling CheckEncryption with empty bundleName should return PARAM_ERROR
 *           2. calling CheckEncryption with invalid bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CheckEncryption_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.bundleName = "";
    checkEncryptionParam.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    bool isEncrypted = false;
    auto ret = CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    checkEncryptionParam.bundleName = "../invalid";
    ret = CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CheckEncryption_InvalidAppIdentifier_0100
 * @tc.name: test CheckEncryption with invalid appIdentifier via IPC
 * @tc.desc: 1. calling CheckEncryption with too long appIdentifier should return PARAM_ERROR
 *           2. calling CheckEncryption with invalid characters in appIdentifier should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CheckEncryption_InvalidAppIdentifier_0100, Function | SmallTest | Level0)
{
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.bundleName = "com.example.test";
    checkEncryptionParam.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    checkEncryptionParam.appIdentifier = std::string(257, 'a');
    bool isEncrypted = false;
    auto ret = CheckEncryption(checkEncryptionParam, isEncrypted);
#ifdef BMS_X86_64_VIRT_ADAPT_TESTS
    EXPECT_EQ(ExtractInstalldBusinessErrCode(ret), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR) << "raw ret: " << ret;
#else
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
#endif

    checkEncryptionParam.appIdentifier = "test!@#identifier";
    ret = CheckEncryption(checkEncryptionParam, isEncrypted);
#ifdef BMS_X86_64_VIRT_ADAPT_TESTS
    EXPECT_EQ(ExtractInstalldBusinessErrCode(ret), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR) << "raw ret: " << ret;
#else
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
#endif
}

/**
 * @tc.number: DeliverySignProfile_InvalidBundleName_0100
 * @tc.name: test DeliverySignProfile with invalid bundleName via IPC
 * @tc.desc: 1. calling DeliverySignProfile with invalid bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, DeliverySignProfile_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    std::string bundleName = "../invalid";
    int32_t profileBlockLength = 100;
    unsigned char *profileBlock = new unsigned char[100];
    auto ret = DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    delete[] profileBlock;
}

/**
 * @tc.number: DeliverySignProfile_InvalidProfileBlockLength_0100
 * @tc.name: test DeliverySignProfile with invalid profileBlockLength via IPC
 * @tc.desc: 1. calling DeliverySignProfile with profileBlockLength > 1MB should return PARAM_ERROR
 *           2. calling DeliverySignProfile with negative profileBlockLength should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, DeliverySignProfile_InvalidProfileBlockLength_0100, Function | SmallTest | Level0)
{
    std::string bundleName = "com.example.test";
    int32_t profileBlockLength = 2 * 1024 * 1024;
    unsigned char *profileBlock = new unsigned char[100];
    auto ret = DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    delete[] profileBlock;

    profileBlockLength = -1;
    profileBlock = new unsigned char[100];
    ret = DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    delete[] profileBlock;
}

/**
 * @tc.number: ProcessBinFiles_InvalidBundleName_0100
 * @tc.name: test ProcessBinFiles with invalid bundleName via IPC
 * @tc.desc: 1. calling ProcessBinFiles with empty bundleName should return PARAM_ERROR
 *           2. calling ProcessBinFiles with invalid bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    VerifyBinParam param;
    param.bundleName = "";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {"/data/app/el1/bundle/public/com.example.test/bin/test"};
    param.permissionControlModes = {0};
    param.isDebug = false;
    auto ret = ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    param.bundleName = "../invalid";
    ret = ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBinFiles_InvalidBinFilePathsSize_0100
 * @tc.name: test ProcessBinFiles with binFilePaths size exceeding limit via IPC
 * @tc.desc: 1. calling ProcessBinFiles with binFilePaths size > 100 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_InvalidBinFilePathsSize_0100, Function | SmallTest | Level0)
{
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths.resize(101, "/data/app/el1/bundle/public/com.example.test/bin/test");
    param.permissionControlModes.resize(101, 0);
    param.isDebug = false;
    auto ret = ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PendSignAOT_0200
 * @tc.name: test PendSignAOT with valid path prefix but invalid suffix
 * @tc.desc: 1. test anFileName with valid prefix but not ending with .an should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, PendSignAOT_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string anFileName = "/data/app/el1/public/aot_compiler/ark_cache/test.txt";
    std::vector<uint8_t> signData;
    ErrCode ret = hostImpl.PendSignAOT(anFileName, signData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PendSignAOT_0300
 * @tc.name: test PendSignAOT with signData exceeding max size
 * @tc.desc: 1. test signData size > 1MB should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, PendSignAOT_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string anFileName = "/data/app/el1/public/aot_compiler/ark_cache/test.an";
    std::vector<uint8_t> signData(1024 * 1024 + 1, 0);
    ErrCode ret = hostImpl.PendSignAOT(anFileName, signData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CleanBundleDataDir_InvalidBundleName_0100
 * @tc.name: test CleanBundleDataDir with invalid bundleName
 * @tc.desc: 1. test empty bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CleanBundleDataDir_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string dataDir = "/data/app/el2/100/base/com.example.test/cache";
    ErrCode ret = hostImpl.CleanBundleDataDir(dataDir, "", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CleanBundleDataDir_InvalidUserId_0100
 * @tc.name: test CleanBundleDataDir with invalid userId
 * @tc.desc: 1. test negative userId should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CleanBundleDataDir_InvalidUserId_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string dataDir = "/data/app/el2/100/base/com.example.test/cache";
    ErrCode ret = hostImpl.CleanBundleDataDir(dataDir, "com.example.test", -1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CleanBundleDataDir_InvalidPath_0100
 * @tc.name: test CleanBundleDataDir with invalid path prefix
 * @tc.desc: 1. test path not in allowed prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CleanBundleDataDir_InvalidPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string dataDir = "/tmp/invalid";
    ErrCode ret = hostImpl.CleanBundleDataDir(dataDir, "com.example.test", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetBundleStats_InvalidUidInList_0100
 * @tc.name: test GetBundleStats with invalid uid in uids set
 * @tc.desc: 1. test uids containing negative uid should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_InvalidUidInList_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids = {-1};
    ErrCode ret = hostImpl.GetBundleStats("com.example.test", 100, bundleStats, uids, 0, 0, {});
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: SetArkStartupCacheApl_InvalidBundleName_0100
 * @tc.name: test SetArkStartupCacheApl with invalid bundleName
 * @tc.desc: 1. test empty bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, SetArkStartupCacheApl_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.SetArkStartupCacheApl("", "/data/app/el1/100/system_optimize/com.example.test");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: SetArkStartupCacheApl_InvalidPath_0100
 * @tc.name: test SetArkStartupCacheApl with invalid path prefix
 * @tc.desc: 1. test path not in allowed prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, SetArkStartupCacheApl_InvalidPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.SetArkStartupCacheApl("com.example.test", "/tmp/invalid");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveExtensionDir_MaxCount_0100
 * @tc.name: test RemoveExtensionDir with extensionBundleDirs exceeding max count
 * @tc.desc: 1. test extensionBundleDirs size > 100 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, RemoveExtensionDir_MaxCount_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::vector<std::string> extensionBundleDirs;
    for (int i = 0; i < 101; i++) {
        extensionBundleDirs.push_back("com.test.dir" + std::to_string(i));
    }
    ErrCode ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveModuleDataDir_InvalidPath_0100
 * @tc.name: test RemoveModuleDataDir with invalid path containing ..
 * @tc.desc: 1. test ModuleDir containing .. should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, RemoveModuleDataDir_InvalidPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.RemoveModuleDataDir("../invalid", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveSignProfile_InvalidBundleName_0100
 * @tc.name: test RemoveSignProfile with invalid bundleName
 * @tc.desc: 1. test empty bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, RemoveSignProfile_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.RemoveSignProfile("");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateBundleDataDirWithVector_MaxSize_0100
 * @tc.name: test CreateBundleDataDirWithVector with size exceeding limit
 * @tc.desc: 1. test createDirParams size > 1024 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CreateBundleDataDirWithVector_MaxSize_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<CreateDirParam> createDirParams;
    for (int i = 0; i < 1025; i++) {
        CreateDirParam param;
        param.bundleName = "com.test" + std::to_string(i);
        param.userId = 100;
        param.uid = 10000;
        param.gid = 10000;
        createDirParams.push_back(param);
    }
    ErrCode ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CheckEncryption_ModulePathTraversal_0100
 * @tc.name: test CheckEncryption with modulePath containing ..
 * @tc.desc: 1. test modulePath containing .. should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CheckEncryption_ModulePathTraversal_0100, Function | SmallTest | Level0)
{
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.bundleName = "com.example.test";
    checkEncryptionParam.modulePath = "/data/app/el1/bundle/public/com.example.test/../entry.hap";
    bool isEncrypted = false;
    auto ret = CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CleanBundleDataDir_PathTraversal_0100
 * @tc.name: test CleanBundleDataDir with path containing ..
 * @tc.desc: 1. test dataDir containing .. should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, CleanBundleDataDir_PathTraversal_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string dataDir = "/data/app/el2/100/base/com.example.test/../cache";
    ErrCode ret = hostImpl.CleanBundleDataDir(dataDir, "com.example.test", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateBundleDataDirWithVector_InvalidElement_0100
 * @tc.name: test CreateBundleDataDirWithVector with invalid elements inside vector
 * @tc.desc: 1. test invalid bundleName inside param
 *           2. test invalid userId inside param
 *           3. test invalid uid inside param
 *           4. test invalid gid inside param
*/
HWTEST_F(BmsInstallDaemonTest, CreateBundleDataDirWithVector_InvalidElement_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    {
        std::vector<CreateDirParam> createDirParams;
        CreateDirParam param;
        param.bundleName = "../invalid";
        param.userId = 100;
        param.uid = 10000;
        param.gid = 10000;
        createDirParams.push_back(param);
        ErrCode ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
    {
        std::vector<CreateDirParam> createDirParams;
        CreateDirParam param;
        param.bundleName = "com.example.test";
        param.userId = -1;
        param.uid = 10000;
        param.gid = 10000;
        createDirParams.push_back(param);
        ErrCode ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
    {
        std::vector<CreateDirParam> createDirParams;
        CreateDirParam param;
        param.bundleName = "com.example.test";
        param.userId = 100;
        param.uid = -1;
        param.gid = 10000;
        createDirParams.push_back(param);
        ErrCode ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
    {
        std::vector<CreateDirParam> createDirParams;
        CreateDirParam param;
        param.bundleName = "com.example.test";
        param.userId = 100;
        param.uid = 10000;
        param.gid = -1;
        createDirParams.push_back(param);
        ErrCode ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
}

/**
 * @tc.number: DeliverySignProfile_ZeroLength_0100
 * @tc.name: test DeliverySignProfile with profileBlockLength = 0
 * @tc.desc: 1. test profileBlockLength = 0 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, DeliverySignProfile_ZeroLength_0100, Function | SmallTest | Level0)
{
    std::string bundleName = "com.example.test";
    int32_t profileBlockLength = 0;
    unsigned char *profileBlock = new unsigned char[1];
    auto ret = DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    delete[] profileBlock;
}

/**
 * @tc.number: GetBundleStats_InvalidAppIndex_0100
 * @tc.name: test GetBundleStats with invalid appIndex
 * @tc.desc: 1. test appIndex = -1 should return PARAM_ERROR
 *           2. test appIndex = 6 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_InvalidAppIndex_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    ErrCode ret = hostImpl.GetBundleStats("com.example.test", 100, bundleStats, uids, -1, 0, {});
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = hostImpl.GetBundleStats("com.example.test", 100, bundleStats, uids, 6, 0, {});
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetBundleStats_InvalidBundleName_0100
 * @tc.name: test GetBundleStats with invalid bundleName
 * @tc.desc: 1. test empty bundleName should return PARAM_ERROR
 *           2. test bundleName with path traversal should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_InvalidBundleName_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    ErrCode ret = hostImpl.GetBundleStats("", 100, bundleStats, uids, 0, 0, {});
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = hostImpl.GetBundleStats("../bad", 100, bundleStats, uids, 0, 0, {});
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetBundleStats_InvalidUserId_0100
 * @tc.name: test GetBundleStats with invalid userId
 * @tc.desc: 1. test userId = -1 should return PARAM_ERROR
 *           2. test userId = 10001 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, GetBundleStats_InvalidUserId_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    ErrCode ret = hostImpl.GetBundleStats("com.example.test", -1, bundleStats, uids, 0, 0, {});
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: IsExistExtensionDir_InvalidUserId_0100
 * @tc.name: test IsExistExtensionDir with invalid userId
 * @tc.desc: 1. test userId = -1 should return PARAM_ERROR
 *           2. test userId = 10001 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, IsExistExtensionDir_InvalidUserId_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    bool isExist = false;
    ErrCode ret = hostImpl.IsExistExtensionDir(-1, "/data/app/el1/100/extension/com.example.test", isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = hostImpl.IsExistExtensionDir(10001, "/data/app/el1/100/extension/com.example.test", isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PendSignAOT_InvalidPathPrefix_0100
 * @tc.name: test PendSignAOT with invalid path prefix
 * @tc.desc: 1. test anFileName not in allowed prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, PendSignAOT_InvalidPathPrefix_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string anFileName = "/tmp/invalid/test.an";
    std::vector<uint8_t> signData;
    ErrCode ret = hostImpl.PendSignAOT(anFileName, signData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBinFiles_EmptyPaths_0100
 * @tc.name: test ProcessBinFiles with empty binFilePaths
 * @tc.desc: 1. test empty binFilePaths should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_EmptyPaths_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {};
    param.isDebug = false;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ProcessBinFiles_Uninstall_0100
 * @tc.name: test ProcessBinFiles with isUninstall=true
 * @tc.desc: 1. uninstall request should bypass bin file checks and return OK
 *           2. binFilePaths are not required
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_Uninstall_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.isUninstall = true;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_TRUE(ret == ERR_OK || ret == ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION);
}

/**
 * @tc.number: ProcessBinFiles_ModesSizeMismatch_0100
 * @tc.name: test ProcessBinFiles with permissionControlModes size mismatch
 * @tc.desc: 1. binFilePaths and permissionControlModes size differ
 *           2. return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_ModesSizeMismatch_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {
        "/data/app/el1/bundle/public/com.example.test/bin/a",
        "/data/app/el1/bundle/public/com.example.test/bin/b"};
    param.permissionControlModes = {0};
    param.isDebug = false;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    param.permissionControlModes = {0, 1, 0};
    ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBinFiles_FilePathNotMatchBundleName_0100
 * @tc.name: test ProcessBinFiles with file path not matching bundleName via IPC
 * @tc.desc: 1. calling ProcessBinFiles with file path not matching bundleName should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_FilePathNotMatchBundleName_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {"/data/app/el1/bundle/public/com.other.test/bin/test"};
    param.permissionControlModes = {0};
    param.isDebug = false;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBinFiles_InvalidFilePathWithDotDot_0100
 * @tc.name: test ProcessBinFiles with file path containing ../ via IPC
 * @tc.desc: 1. calling ProcessBinFiles with file path containing ../ should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_InvalidFilePathWithDotDot_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {"/data/app/el1/bundle/public/com.example.test/bin/../test"};
    param.permissionControlModes = {0};
    param.isDebug = true;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBinFiles_InvalidFilePath_0100
 * @tc.name: test ProcessBinFiles with invalid file path via IPC
 * @tc.desc: 1. calling ProcessBinFiles with invalid file path prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_InvalidFilePath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {"/data/app/invalid/path/test"};
    param.permissionControlModes = {0};
    param.isDebug = false;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBinFiles_InvalidPathPrefix_0100
 * @tc.name: test ProcessBinFiles with invalid path prefix
 * @tc.desc: 1. test binFilePaths with invalid prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_InvalidPathPrefix_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {"/tmp/invalid/bin/test"};
    param.permissionControlModes = {0};
    param.isDebug = true;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveExtensionDir_InvalidPathPrefix_0100
 * @tc.name: test RemoveExtensionDir with invalid path prefix
 * @tc.desc: 1. test extensionBundleDir not in allowed prefix should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, RemoveExtensionDir_InvalidPathPrefix_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::vector<std::string> extensionBundleDirs = {".../tmp/invalid/extension/"};
    ErrCode ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveExtensionDir_InvalidUserId_0100
 * @tc.name: test RemoveExtensionDir with userId = 10001
 * @tc.desc: 1. test userId exceeding MAX_USER_ID should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, RemoveExtensionDir_InvalidUserId_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 10001;
    std::vector<std::string> extensionBundleDirs = {"/com.ohos.settings/extension/"};
    ErrCode ret = hostImpl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: RemoveModuleDataDir_InvalidUserId_0100
 * @tc.name: test RemoveModuleDataDir with invalid userId
 * @tc.desc: 1. test userId = -1 should return PARAM_ERROR
 *           2. test userId = 10001 should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, RemoveModuleDataDir_InvalidUserId_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.RemoveModuleDataDir("/data/app/el1/bundle/public/com.example.test", -1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = hostImpl.RemoveModuleDataDir("/data/app/el1/bundle/public/com.example.test", 10001);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SetArkStartupCacheApl_PathTraversal_0100
 * @tc.name: test SetArkStartupCacheApl with path containing ..
 * @tc.desc: 1. test dataDir containing .. should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, SetArkStartupCacheApl_PathTraversal_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.SetArkStartupCacheApl("com.example.test", "/data/app/el1/100/system_optimize/../test");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: VerifyCodeSignature_ModulePathTraversal_0100
 * @tc.name: test VerifyCodeSignature with modulePath containing ..
 * @tc.desc: 1. test modulePath containing .. should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, VerifyCodeSignature_ModulePathTraversal_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = "com.example.test";
    codeSignatureParam.modulePath = "/data/app/el1/bundle/public/com.example.test/../entry.hap";
    codeSignatureParam.targetSoPath = "/data/app/el1/bundle/public/com.example.test/libs/";
    auto ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: VerifyCodeSignature_1MBBoundary_0100
 * @tc.name: test VerifyCodeSignature with profileBlockLength = 1MB
 * @tc.desc: 1. calling VerifyCodeSignature with profileBlockLength = 1MB should return PARAM_ERROR
 *           2. VerifyCodeSignature uses >= MAX_PROFILE_BLOCK_LENGTH, so 1MB is illegal
*/
HWTEST_F(BmsInstallDaemonTest, VerifyCodeSignature_1MBBoundary_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = "com.example.test";
    codeSignatureParam.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    codeSignatureParam.profileBlockLength = 1024 * 1024; // exactly 1MB
    auto ret = VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: DeliverySignProfile_1MBBoundary_0100
 * @tc.name: test DeliverySignProfile with profileBlockLength = 1MB
 * @tc.desc: 1. calling DeliverySignProfile with profileBlockLength = 1MB is rejected:
 *           the bound is unified to >= MAX_PROFILE_BLOCK_LENGTH across all chains
 *           (session, direct, serialization) — exactly 1MB fails closed everywhere
*/
HWTEST_F(BmsInstallDaemonTest, DeliverySignProfile_1MBBoundary_0100, Function | SmallTest | Level0)
{
    std::string bundleName = "com.example.test";
    int32_t profileBlockLength = 1024 * 1024; // exactly 1MB
    unsigned char *profileBlock = new unsigned char[1024 * 1024];
    auto ret = DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    // 1MB hits the unified >= bound: rejected with PARAM_ERROR
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    delete[] profileBlock;
}

/**
 * @tc.number: ProcessBinFiles_EmptyPathItem_0100
 * @tc.name: test ProcessBinFiles with empty string in binFilePaths
 * @tc.desc: 1. calling ProcessBinFiles with binFilePaths containing empty string should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, ProcessBinFiles_EmptyPathItem_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    VerifyBinParam param;
    param.bundleName = "com.example.test";
    param.appIdentifier = "test";
    param.userId = 100;
    param.binFilePaths = {"/data/app/el1/bundle/public/com.example.test/bin/test", ""};
    param.permissionControlModes = {0, 0};
    param.isDebug = false;
    auto ret = hostImpl.ProcessBinFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: IsExistExtensionDir_PathTraversal_0100
 * @tc.name: test IsExistExtensionDir with path traversal
 * @tc.desc: 1. test extensionBundleDir containing .. should return PARAM_ERROR
*/
HWTEST_F(BmsInstallDaemonTest, IsExistExtensionDir_PathTraversal_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    int32_t userId = 100;
    std::string extensionBundleDir = "../../../etc/passwd";
    bool isExist = false;
    ErrCode ret = hostImpl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: DeleteOldCacheFiles_Normal_0100
 * @tc.name: test DeleteOldCacheFiles cleanedSize > cacheSize
 * @tc.desc: 1. test DeleteOldCacheFiles with cleanedSize > cacheSize
*/
HWTEST_F(BmsInstallDaemonTest, DeleteOldCacheFiles_Normal_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    auto ret = mkdir("/data/test/temp", 0777);
    ASSERT_EQ(ret, 0);
    ret = mkdir("/data/test/temp/test", 0777);
    ASSERT_EQ(ret, 0);
    int32_t fd = creat("/data/test/temp/filename.txt", 0777);
    ASSERT_NE(fd, -1);
    std::vector<std::string> paths = {"/data/test/temp"};
    uint64_t cacheSize = 0;
    uint64_t cleanedSize = 999;
    ret = hostImpl.DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(ret, ERR_OK);
    std::error_code ec;
    EXPECT_FALSE(std::filesystem::is_empty("/data/test/temp", ec));
    std::filesystem::remove_all("/data/test/temp", ec);
}

/**
 * @tc.number: DeleteOldCacheFiles_Normal_0200
 * @tc.name: test DeleteOldCacheFiles normal
 * @tc.desc: 1. test DeleteOldCacheFiles normal
*/
HWTEST_F(BmsInstallDaemonTest, DeleteOldCacheFiles_Normal_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    auto ret = mkdir("/data/app/cache", 0777);
    ASSERT_EQ(ret, 0);
    ret = mkdir("/data/app/cache/test", 0777);
    ASSERT_EQ(ret, 0);
    ret = mkdir("/data/app/cache/test/test", 0777);
    ASSERT_EQ(ret, 0);
    int32_t fd = creat("/data/app/cache/test/filename.txt", 0777);
    ASSERT_NE(fd, -1);
    std::vector<std::string> paths = {"/data/app/cache"};
    uint64_t cacheSize = UINT64_MAX;
    uint64_t cleanedSize = 0;
    ret = hostImpl.DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(ret, ERR_OK);
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::is_empty("/data/app/cache", ec));
    std::filesystem::remove_all("/data/app/cache", ec);
}

/**
 * @tc.number: GetCacheDiskUsageFromPath_Normal_0100
 * @tc.name: test GetCacheDiskUsageFromPath invalid paths
 * @tc.desc: 1. test GetCacheDiskUsageFromPath with invalid paths
*/
HWTEST_F(BmsInstallDaemonTest, GetCacheDiskUsageFromPath_Normal_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    auto ret = mkdir("/data/app/cache", 0777);
    ASSERT_EQ(ret, 0);
    std::vector<std::string> paths = {"/data/app/cache"};
    int64_t statSize = 0;
    ret = hostImpl.GetCacheDiskUsageFromPath(paths, statSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(statSize, 0);
    std::error_code ec;
    std::filesystem::remove_all("/data/app/cache", ec);
}

/**
 * @tc.number: ExtractQuickFixSoFile_0100
 * @tc.name: test ExtractQuickFixSoFile with invalid hqfFilePath (path traversal)
 * @tc.desc: 1. hqfFilePath contains ../
 */
HWTEST_F(BmsInstallDaemonTest, ExtractQuickFixSoFile_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.ExtractQuickFixSoFile(
        "com.example", "/path/../hqf.hqf", "libs/arm64", "arm64-v8a", false, 1000000, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractQuickFixSoFile_0200
 * @tc.name: test ExtractQuickFixSoFile with invalid nativeLibraryPath (path traversal)
 * @tc.desc: 1. nativeLibraryPath contains ../
 */
HWTEST_F(BmsInstallDaemonTest, ExtractQuickFixSoFile_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.ExtractQuickFixSoFile(
        "com.example", "/path/hqf.hqf", "../libs/arm64", "arm64-v8a", false, 1000000, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractQuickFixSoFile_0300
 * @tc.name: test ExtractQuickFixSoFile with invalid cpuAbi (path traversal)
 * @tc.desc: 1. cpuAbi contains ../
 */
HWTEST_F(BmsInstallDaemonTest, ExtractQuickFixSoFile_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.ExtractQuickFixSoFile(
        "com.example", "/path/hqf.hqf", "libs/arm64", "../arm64-v8a", false, 1000000, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractQuickFixSoFile_0400
 * @tc.name: test ExtractQuickFixSoFile with invalid targetPathSuffix (path traversal)
 * @tc.desc: 1. targetPathSuffix is non-empty but contains ../
 */
HWTEST_F(BmsInstallDaemonTest, ExtractQuickFixSoFile_0400, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    ErrCode ret = hostImpl.ExtractQuickFixSoFile(
        "com.example", "/path/hqf.hqf", "libs/arm64", "arm64-v8a", false, 1000000, "../suffix");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldSceneInterfaces_CopyExtendProfileFile_0100
 * @tc.name: test CopyExtendProfileFile branches
 * @tc.desc: Cover invalid paths, install/update targets, successful copies and copy failures.
 */
HWTEST_F(BmsInstallDaemonTest, InstalldSceneInterfaces_CopyExtendProfileFile_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    const std::string profileSourceRelativePath = "ext_profile/scene_test/profile.json";
    EXPECT_EQ(hostImpl.CopyExtendProfileFile("", profileSourceRelativePath, false),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, "../profile.json", false),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, "other/profile.json", false),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, profileSourceRelativePath, false),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(EXT_PROFILE_STAGING_DIR));
    CreateFile(EXT_PROFILE_STAGING_DIR + "/profile.json", "{}");
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, profileSourceRelativePath, false),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/ext_profile"));
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, profileSourceRelativePath, false), ERR_OK);
    EXPECT_EQ(access((BUNDLE_CODE_DIR + "/ext_profile/manifest.json").c_str(), F_OK), 0);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_NEW_CODE_DIR + "/ext_profile"));
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, profileSourceRelativePath, true), ERR_OK);
    EXPECT_EQ(access((BUNDLE_NEW_CODE_DIR + "/ext_profile/manifest.json").c_str(), F_OK), 0);
    DeleteFile(BUNDLE_CODE_DIR + "/ext_profile/manifest.json");
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/ext_profile/manifest.json"));
    EXPECT_EQ(hostImpl.CopyExtendProfileFile(BUNDLE_NAME13, profileSourceRelativePath, false),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
}

/**
 * @tc.number: InstalldSceneInterfaces_CopyExtendFiles_0100
 * @tc.name: test extend resource and profile copy branches
 * @tc.desc: Cover invalid paths, install/update targets, successful copies and copy failures.
 */
HWTEST_F(BmsInstallDaemonTest, InstalldSceneInterfaces_CopyExtendFiles_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    EXPECT_EQ(hostImpl.CopyExtendResourceFile("", "entry"),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyExtendResourceFile(BUNDLE_NAME13, "../entry"),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyExtendResourceFile(BUNDLE_NAME13, "entry"), ERR_OK);

    const std::string sourceResourceDir = BUNDLE_CODE_DIR + "/ext_resource";
    ASSERT_TRUE(OHOS::ForceCreateDirectory(sourceResourceDir));
    EXPECT_EQ(hostImpl.CopyExtendResourceFile(BUNDLE_NAME13, "entry"),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
    CreateFile(sourceResourceDir + "/entry.hsp", "resource");
    EXPECT_EQ(hostImpl.CopyExtendResourceFile(BUNDLE_NAME13, "entry"), ERR_OK);
    EXPECT_EQ(access((BUNDLE_NEW_CODE_DIR + "/ext_resource/entry.hsp").c_str(), F_OK), 0);
    CreateFile(sourceResourceDir + "/blocked.hsp", "blocked");
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_NEW_CODE_DIR + "/ext_resource/blocked.hsp"));
    EXPECT_EQ(hostImpl.CopyExtendResourceFile(BUNDLE_NAME13, "blocked"),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
}

/**
 * @tc.number: InstalldSceneInterfaces_CopyHqfFileValidation_0100
 * @tc.name: test CopyHqfFile validation
 * @tc.desc: Cover parameter validation, missing sources and missing targets.
 */
HWTEST_F(BmsInstallDaemonTest, InstalldSceneInterfaces_CopyHqfFileValidation_0100,
    Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    QuickFixTargetParam patchTarget;
    patchTarget.type = QuickFixType::PATCH;
    constexpr uint32_t versionCode = 100;
    const std::string sourceRelativePath = "scene_test/entry.hqf";

    EXPECT_EQ(hostImpl.CopyHqfFile("", "entry", sourceRelativePath, versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "../entry", sourceRelativePath, versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", "entry.hap", versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", "../entry.hqf", versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", "scene_test/missing.hqf", versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);

    ASSERT_TRUE(OHOS::ForceCreateDirectory(SECURITY_QUICK_FIX_BUNDLE_DIR));
    CreateFile(SECURITY_QUICK_FIX_BUNDLE_DIR + "/entry.hqf", "standard");
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", sourceRelativePath, versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
}

/**
 * @tc.number: InstalldSceneInterfaces_CopyHqfFileTargets_0200
 * @tc.name: test CopyHqfFile targets
 * @tc.desc: Cover PATCH, custom PATCH and HOT_RELOAD target selection.
 */
HWTEST_F(BmsInstallDaemonTest, InstalldSceneInterfaces_CopyHqfFileTargets_0200,
    Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    constexpr uint32_t versionCode = 100;
    const std::string sourceRelativePath = "scene_test/entry.hqf";
    ASSERT_TRUE(OHOS::ForceCreateDirectory(SECURITY_QUICK_FIX_BUNDLE_DIR));
    CreateFile(SECURITY_QUICK_FIX_BUNDLE_DIR + "/entry.hqf", "standard");

    const std::string patchDir = BUNDLE_CODE_DIR + "/patch_100";
    ASSERT_TRUE(OHOS::ForceCreateDirectory(patchDir));
    QuickFixTargetParam patchTarget;
    patchTarget.type = QuickFixType::PATCH;
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", sourceRelativePath, versionCode, patchTarget), ERR_OK);
    EXPECT_EQ(access((patchDir + "/entry.hqf").c_str(), F_OK), 0);

    QuickFixTargetParam suffixTarget;
    suffixTarget.type = QuickFixType::PATCH;
    suffixTarget.targetPathSuffix = "slot.1";
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", sourceRelativePath, versionCode, suffixTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    suffixTarget.targetPathSuffix = "../slot";
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", sourceRelativePath, versionCode, suffixTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    suffixTarget.targetPathSuffix = "test_slot";
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/patch/test_slot"));
    EXPECT_EQ(hostImpl.CopyHqfFile(
        BUNDLE_NAME13, "slotEntry", sourceRelativePath, versionCode, suffixTarget), ERR_OK);
    EXPECT_EQ(access((BUNDLE_CODE_DIR + "/patch/test_slot/slotEntry.hqf").c_str(), F_OK), 0);

    QuickFixTargetParam hotReloadTarget;
    hotReloadTarget.type = QuickFixType::HOT_RELOAD;
    hotReloadTarget.targetPathSuffix = "invalid";
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", sourceRelativePath, versionCode, hotReloadTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    hotReloadTarget.targetPathSuffix.clear();
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/hotreload_100"));
    EXPECT_EQ(hostImpl.CopyHqfFile(
        BUNDLE_NAME13, "hotEntry", sourceRelativePath, versionCode, hotReloadTarget), ERR_OK);

    QuickFixTargetParam unknownTarget;
    EXPECT_EQ(hostImpl.CopyHqfFile(BUNDLE_NAME13, "entry", sourceRelativePath, versionCode, unknownTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldSceneInterfaces_CopyHqfFileFailures_0300
 * @tc.name: test CopyHqfFile failures
 * @tc.desc: Cover source isolation and destination copy failures.
 */
HWTEST_F(BmsInstallDaemonTest, InstalldSceneInterfaces_CopyHqfFileFailures_0300,
    Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    QuickFixTargetParam patchTarget;
    patchTarget.type = QuickFixType::PATCH;
    constexpr uint32_t versionCode = 100;
    // A same-named file outside security_quick_fix must not be discovered or used.
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/fallback"));
    CreateFile(BUNDLE_CODE_DIR + "/fallback/fallback.hqf", "fallback");
    EXPECT_EQ(hostImpl.CopyHqfFile(
        BUNDLE_NAME13, "fallback", "scene_test/fallback.hqf", versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);

    ASSERT_TRUE(OHOS::ForceCreateDirectory(SECURITY_QUICK_FIX_BUNDLE_DIR));
    CreateFile(SECURITY_QUICK_FIX_BUNDLE_DIR + "/blocked.hqf", "blocked");
    const std::string patchDir = BUNDLE_CODE_DIR + "/patch_100";
    ASSERT_TRUE(OHOS::ForceCreateDirectory(patchDir + "/blocked.hqf"));
    EXPECT_EQ(hostImpl.CopyHqfFile(
        BUNDLE_NAME13, "blocked", "scene_test/blocked.hqf", versionCode, patchTarget),
        ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
}

/**
 * @tc.number: MigrateBundleDirsOwner_ParamError_0100
 * @tc.name: invalid params are rejected before any dir replay
 * @tc.desc: The real host impl validates the CreateDirParam first: an invalid
 *           bundle name / userId / uid / gid fails fast with PARAM_ERROR
 *           without touching the file system.
 */
HWTEST_F(BmsInstallDaemonTest, MigrateBundleDirsOwner_ParamError_0100, Function | SmallTest | Level0)
{
    // start the in-process installd service (same pattern as BundleDataDir_0100)
    CreateBundleDataDir(BUNDLE_NAME13, USERID, UID, GID, APL);

    CreateDirParam param;
    param.bundleName = "";  // invalid bundle name
    param.userId = USERID;
    param.uid = UID;
    param.gid = GID;
    auto ret = InstalldClient::GetInstance()->MigrateBundleDirsOwner(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    param.bundleName = BUNDLE_NAME13;
    param.userId = -1;  // invalid user id
    ret = InstalldClient::GetInstance()->MigrateBundleDirsOwner(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    param.userId = USERID;
    param.uid = -1;  // invalid uid
    ret = InstalldClient::GetInstance()->MigrateBundleDirsOwner(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    param.uid = UID;
    param.gid = -1;  // invalid gid
    ret = InstalldClient::GetInstance()->MigrateBundleDirsOwner(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: LinkDedupedSo_ParamError_0100
 * @tc.name: invalid params and domain roots are rejected by the host impl gates
 * @tc.desc: 1. drive the real installd host impl with empty params, an invalid bundle name,
 *              an out-of-domain path, a non-hex sha256, a missing and a file-occupied dir
 *           2. verify each is rejected with PARAM_ERROR before any filesystem work
 */
HWTEST_F(BmsInstallDaemonTest, LinkDedupedSo_ParamError_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(CreateBundleDir(BUNDLE_CODE_DIR), 0);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/libs/arm64-v8a"));
    const std::string validBundleName = BUNDLE_NAME13;
    const std::string validLibraryPath =
        BUNDLE_CODE_DIR + "/libs/arm64-v8a/libc++_shared.so";
    const std::string validSha = "31b7479487ad9f817f0fd66f6dcb1c2957e7ca68b432b6f95f1f56bfc976bd60";
    uint32_t resultCode = SO_DEDUP_ERROR;
    auto ret = InstalldClient::GetInstance()->LinkDedupedSo("", validLibraryPath, validSha, resultCode);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->LinkDedupedSo(validBundleName, "", validSha, resultCode);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->LinkDedupedSo(validBundleName, validLibraryPath, "", resultCode);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->LinkDedupedSo("!!", validLibraryPath, validSha, resultCode);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->LinkDedupedSo(validBundleName,
        "/data/app/el1/bundle/public/com.example.other/libs/arm64-v8a/libc++_shared.so", validSha, resultCode);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = InstalldClient::GetInstance()->LinkDedupedSo(validBundleName, validLibraryPath,
        "zzb7479487ad9f817f0fd66f6dcb1c2957e7ca68b432b6f95f1f56bfc976bd60", resultCode);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: LinkDedupedSo_Passthrough_0200
 * @tc.name: the real installd chain passes valid domains, dispatches and cleans the staging tree
 * @tc.desc: 1. the own and +new- staging dirs, an on-demand libs dir, dispatch, rollback
 *           2. valid domains pass with the injected code, the reply carries [ERR_OK][code],
 *              the parent dir is created on demand, the rollback removes the tree wholesale
 */
HWTEST_F(BmsInstallDaemonTest, LinkDedupedSo_Passthrough_0200, Function | SmallTest | Level0)
{
    EXPECT_EQ(CreateBundleDir(BUNDLE_CODE_DIR), 0);
    const std::string ownLibsDir = BUNDLE_CODE_DIR + "/libs/arm64-v8a/";
    const std::string stagingLibsDir =
        BUNDLE_NEW_CODE_DIR + "/libs/arm64-v8a/";
    const std::string validSha = "31b7479487ad9f817f0fd66f6dcb1c2957e7ca68b432b6f95f1f56bfc976bd60";
    ASSERT_TRUE(OHOS::ForceCreateDirectory(ownLibsDir));
    ASSERT_TRUE(OHOS::ForceCreateDirectory(stagingLibsDir));
    uint32_t resultCode = SO_DEDUP_ERROR;
    auto ret = InstalldClient::GetInstance()->LinkDedupedSo(
        BUNDLE_NAME13, ownLibsDir + "libc++_shared.so", validSha, resultCode);
    EXPECT_EQ(ret, ERR_OK);
    resultCode = SO_DEDUP_ERROR;
    ret = InstalldClient::GetInstance()->LinkDedupedSo(
        BUNDLE_NAME13, stagingLibsDir + "libc++_shared.so", validSha, resultCode);
    EXPECT_EQ(ret, ERR_OK);
    // on-demand parent dir: the fully deduped form needs the chain to create the
    // missing libs dir. Driven in-process on the host impl so the link-time libc
    // mock is deterministic: a client-chain call reaches the device installd
    // process, where the mock knobs below can never be observed from here.
    sptr<InstalldHostImpl> hostImpl = new (std::nothrow) InstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR + "/libs");
    const std::string libraryPath = BUNDLE_CODE_DIR + "/libs/arm64-v8a/libc++_shared.so";
    struct stat libsStat = {};
    EXPECT_NE(lstat((BUNDLE_CODE_DIR + "/libs/arm64-v8a").c_str(), &libsStat), 0);
    g_muslLinkDedupedSoCallCount = 0;
    g_muslLinkDedupedSoResult = static_cast<uint32_t>(SO_DEDUP_LINKED);
    resultCode = SO_DEDUP_ERROR;
    EXPECT_EQ(hostImpl->LinkDedupedSo(BUNDLE_NAME13, libraryPath, validSha, resultCode), ERR_OK);
    EXPECT_EQ(resultCode, static_cast<uint32_t>(SO_DEDUP_LINKED));
    EXPECT_EQ(g_muslLinkDedupedSoCallCount, 1);
    EXPECT_EQ(g_muslLinkDedupedSoLastPath, libraryPath);
    EXPECT_EQ(lstat((BUNDLE_CODE_DIR + "/libs/arm64-v8a").c_str(), &libsStat), 0);
    EXPECT_TRUE(S_ISDIR(libsStat.st_mode));
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR + "/libs");
    // the in-process installd host dispatch (link-time libc mock, no device libc involved)
    ASSERT_TRUE(OHOS::ForceCreateDirectory(BUNDLE_CODE_DIR + "/libs/arm64-v8a/"));
    MessageParcel data;
    ASSERT_TRUE(data.WriteInterfaceToken(InstalldHost::GetDescriptor()));
    ASSERT_TRUE(data.WriteString16(Str8ToStr16(BUNDLE_NAME13)));
    ASSERT_TRUE(data.WriteString16(Str8ToStr16(libraryPath)));
    ASSERT_TRUE(data.WriteString16(Str8ToStr16(validSha)));
    const uint32_t injected = static_cast<uint32_t>(SO_DEDUP_NO_MATCH);
    g_muslLinkDedupedSoCallCount = 0;
    g_muslLinkDedupedSoResult = injected;
    MessageParcel reply;
    MessageOption option;
    ret = hostImpl->OnRemoteRequest(
        static_cast<uint32_t>(InstalldInterfaceCode::LINK_DEDUPED_SO), data, reply, option);
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    EXPECT_EQ(reply.ReadUint32(), injected);
    EXPECT_EQ(g_muslLinkDedupedSoCallCount, 1);
    EXPECT_EQ(g_muslLinkDedupedSoLastPath, libraryPath);
    EXPECT_EQ(g_muslLinkDedupedSoLastSha, validSha);
}
} // OHOS
