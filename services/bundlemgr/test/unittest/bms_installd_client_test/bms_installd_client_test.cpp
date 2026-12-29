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

#include <cstdio>
#include <fstream>
#include <gtest/gtest.h>
#include <sys/stat.h>

#define private public
#define protected public
#include "installd_client.h"
#include "installd_death_recipient.h"
#include "ipc/hap_module_extract_param.h"
#undef private
#undef protected
#include "ipc/create_dir_param.h"
#include "ipc/extract_module_files_param.h"
#include "message_parcel.h"
#include "parameters.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::string BUNDLE_DIR = "bundleDir";
const std::string SRC_MODULE_PATH = "srcModulePath";
const std::string TARGET_PATH = "targetPath";
const std::string TARGET_SO_PATH = "targetSoPath";
const std::string RELATIVE_SO_PATH = "libs/arm64";
const std::string CPU_ABI = "cpuAbi";
const std::string SRC_PATH = "srcPath";
const std::string OLD_PATH = "oldPath";
const std::string NEW_PATH = "newPath";
const std::string BUNDLE_NAME = "bundleName";
const std::string APL = "apl";
const std::string MODULE_NAME = "ModuleName";
const std::string DRIVER_FILE_NAME = "driver.file";
const std::string HAP_FILE_NAME = "entry.hap";
const std::string DRIVER_DIR = "/print_service/";
const int32_t HAP_INDEX = 1;
const std::string ABC_RELATIVE_PATH = "entry/modules.abc";
const std::string DIR = "dir";
const std::string FILE = "file";
const std::string FILE_PATH = "filePath";
const std::string OLD_SO_PATH = "oldSoPath";
const std::string DIFF_FILE_PATH = "diffFilePath";
const std::string NEW_SO_PATH = "newSoPath";
const std::string SOURCE_DIR = "sourceDir";
const std::string DESTINATION_DIR = "destinationDir";
const std::string TMP_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo/";
const std::string TEST_BUNDLE_NAME = "com.example.l3jsdemo";
const int32_t USERID = 100;
const int32_t UID = 1000;
const int32_t GID = 1000;
const std::string EMPTY_STRING = "";
const std::string TEST_STRING = "test.string";
const std::string TEST_CPU_ABI = "arm64";
constexpr uint32_t INSTALLS_UID = 3060;
constexpr uint32_t VERSION_CODE = 1;
// The load callback always targets the singleton, so the instance under test never receives the
// proxy; wait the minimum instead of the production timeout in proxy-unavailable cases.
constexpr int32_t LOAD_SA_TIMEOUT_MS_FOR_TEST = 1;
}  // namespace

class BmsInstalldClientTest : public testing::Test {
public:
    BmsInstalldClientTest();
    ~BmsInstalldClientTest();
    std::shared_ptr<InstalldClient> installClient_ = nullptr;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

BmsInstalldClientTest::BmsInstalldClientTest()
{}

BmsInstalldClientTest::~BmsInstalldClientTest()
{}

void BmsInstalldClientTest::SetUpTestCase()
{}

void BmsInstalldClientTest::TearDownTestCase()
{}

void BmsInstalldClientTest::SetUp()
{
    installClient_ = std::make_shared<InstalldClient>();
    installClient_->loadSaTimeoutMs_ = LOAD_SA_TIMEOUT_MS_FOR_TEST;
}

void BmsInstalldClientTest::TearDown()
{}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDir_0100
 * @tc.name: CreateBundleDir
 * @tc.desc: Test whether CreateBundleDir is called normally.(bundleDir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDir_0100 start";
    std::string bundleDir = EMPTY_STRING;
    ErrCode result = installClient_->CreateBundleDir(BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, bundleDir);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDir_0200
 * @tc.name: CreateBundleDir
 * @tc.desc: Test whether CreateBundleDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDir_0200 start";
    std::string bundleDir = BUNDLE_DIR;
    ErrCode result = installClient_->CreateBundleDir(BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, bundleDir);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::CreateBundleDir, BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, bundleDir));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ProcessBundleInstallNative_0100
 * @tc.name: ProcessBundleInstallNative
 * @tc.desc: Test whether ProcessBundleInstallNative is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ProcessBundleInstallNative_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ProcessBundleInstallNative_0100 start";
    InstallHnpParam param;
    param.userId = std::to_string(USERID);
    param.hnpRootPath = SRC_PATH;
    param.hapPath = SRC_PATH;
    param.cpuAbi = CPU_ABI;
    param.packageName = "com.example.test";

    ErrCode result = installClient_->ProcessBundleInstallNative(param);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ProcessBundleInstallNative, param));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ProcessBundleInstallNative_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ProcessBundleUnInstallNative_0100
 * @tc.name: ProcessBundleInstallNative
 * @tc.desc: Test whether ProcessBundleInstallNative is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ProcessBundleUnInstallNative_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ProcessBundleUnInstallNative_0100 start";
    std::string userId = std::to_string(USERID);
    std::string packageName = "com.example.test";

    ErrCode result = installClient_->ProcessBundleUnInstallNative(userId, packageName);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ProcessBundleUnInstallNative, userId, packageName));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ProcessBundleUnInstallNative_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameModuleDir_0100
 * @tc.name: RenameModuleDir
 * @tc.desc: Test whether RenameModuleDir is called normally.(oldPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameModuleDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleDir_0100 start";
    std::string oldPath = EMPTY_STRING;
    std::string newPath = NEW_PATH;
    std::string bundleName = BUNDLE_NAME;
    ErrCode result = installClient_->RenameModuleDir(oldPath, newPath, bundleName, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameModuleInstallDir_0100
 * @tc.name: RenameModuleInstallDir
 * @tc.desc: Test whether RenameModuleInstallDir is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameModuleInstallDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleInstallDir_0100 start";
    std::string bundleName = EMPTY_STRING;
    std::string moduleName = MODULE_NAME;
    ErrCode result = installClient_->RenameModuleInstallDir(bundleName, moduleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleInstallDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameModuleInstallDir_0200
 * @tc.name: RenameModuleInstallDir
 * @tc.desc: Test whether RenameModuleInstallDir is called normally.(moduleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameModuleInstallDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleInstallDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = EMPTY_STRING;
    ErrCode result = installClient_->RenameModuleInstallDir(bundleName, moduleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleInstallDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameModuleInstallDir_0300
 * @tc.name: RenameModuleInstallDir
 * @tc.desc: Test whether RenameModuleInstallDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameModuleInstallDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleInstallDir_0300 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    ErrCode result = installClient_->RenameModuleInstallDir(bundleName, moduleName);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RenameModuleInstallDir, bundleName, moduleName));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleInstallDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameLibsInstallDir_0100
 * @tc.name: RenameLibsInstallDir
 * @tc.desc: Test whether RenameLibsInstallDir is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameLibsInstallDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameLibsInstallDir_0100 start";
    std::string bundleName = EMPTY_STRING;
    ErrCode result = installClient_->RenameLibsInstallDir(bundleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameLibsInstallDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameLibsInstallDir_0200
 * @tc.name: RenameLibsInstallDir
 * @tc.desc: Test whether RenameLibsInstallDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameLibsInstallDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameLibsInstallDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    ErrCode result = installClient_->RenameLibsInstallDir(bundleName);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RenameLibsInstallDir, bundleName));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameLibsInstallDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameSoInstallDir_0100
 * @tc.name: RenameSoInstallDir
 * @tc.desc: Test whether RenameSoInstallDir is called normally.(relativeSoPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameSoInstallDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSoInstallDir_0100 start";
    std::string bundleName = BUNDLE_NAME;
    std::string relativeSoPath = EMPTY_STRING;
    ErrCode result = installClient_->RenameSoInstallDir(bundleName, relativeSoPath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSoInstallDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameSoInstallDir_0200
 * @tc.name: RenameSoInstallDir
 * @tc.desc: Test whether RenameSoInstallDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameSoInstallDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSoInstallDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string relativeSoPath = RELATIVE_SO_PATH;
    ErrCode result = installClient_->RenameSoInstallDir(bundleName, relativeSoPath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RenameSoInstallDir, bundleName, relativeSoPath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSoInstallDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameBundleCodeDir_0100
 * @tc.name: RenameBundleCodeDir
 * @tc.desc: Test whether RenameBundleCodeDir is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameBundleCodeDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameBundleCodeDir_0100 start";
    std::string bundleName = EMPTY_STRING;
    ErrCode result = installClient_->RenameBundleCodeDir(bundleName, CodeDirRenameOp::REAL_TO_OLD);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameBundleCodeDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameBundleCodeDir_0200
 * @tc.name: RenameBundleCodeDir
 * @tc.desc: Test whether RenameBundleCodeDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameBundleCodeDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameBundleCodeDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    ErrCode result = installClient_->RenameBundleCodeDir(bundleName, CodeDirRenameOp::REAL_TO_OLD);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::RenameBundleCodeDir, bundleName, CodeDirRenameOp::REAL_TO_OLD));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameBundleCodeDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameSkillModuleInstallDir_0100
 * @tc.name: RenameSkillModuleInstallDir
 * @tc.desc: Test whether RenameSkillModuleInstallDir is called normally.(moduleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameSkillModuleInstallDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleInstallDir_0100 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = EMPTY_STRING;
    ErrCode result = installClient_->RenameSkillModuleInstallDir(bundleName, moduleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleInstallDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameSkillModuleInstallDir_0200
 * @tc.name: RenameSkillModuleInstallDir
 * @tc.desc: Test whether RenameSkillModuleInstallDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameSkillModuleInstallDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleInstallDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    ErrCode result = installClient_->RenameSkillModuleInstallDir(bundleName, moduleName);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RenameSkillModuleInstallDir, bundleName, moduleName));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleInstallDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameSkillModuleTempDir_0100
 * @tc.name: RenameSkillModuleTempDir
 * @tc.desc: Test whether RenameSkillModuleTempDir is called normally.(moduleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameSkillModuleTempDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleTempDir_0100 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = EMPTY_STRING;
    ErrCode result = installClient_->RenameSkillModuleTempDir(bundleName, moduleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleTempDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameSkillModuleTempDir_0200
 * @tc.name: RenameSkillModuleTempDir
 * @tc.desc: Test whether RenameSkillModuleTempDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameSkillModuleTempDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleTempDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    ErrCode result = installClient_->RenameSkillModuleTempDir(bundleName, moduleName);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RenameSkillModuleTempDir, bundleName, moduleName));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameSkillModuleTempDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameModuleDir_0200
 * @tc.name: RenameModuleDir
 * @tc.desc: Test whether RenameModuleDir is called normally.(newPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameModuleDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleDir_0200 start";
    std::string oldPath = OLD_PATH;
    std::string newPath = EMPTY_STRING;
    std::string bundleName = BUNDLE_NAME;
    ErrCode result = installClient_->RenameModuleDir(oldPath, newPath, bundleName, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RenameModuleDir_0300
 * @tc.name: RenameModuleDir
 * @tc.desc: Test whether RenameModuleDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RenameModuleDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleDir_0300 start";
    std::string oldPath = OLD_PATH;
    std::string newPath = NEW_PATH;
    std::string bundleName = BUNDLE_NAME;
    ErrCode result = installClient_->RenameModuleDir(oldPath, newPath, bundleName, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RenameModuleDir, oldPath, newPath,
        bundleName, BundleDirScene::BUNDLE_CODE_DIR));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RenameModuleDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDataDir_0100
 * @tc.name: CreateBundleDataDir
 * @tc.desc: Test whether CreateBundleDataDir is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDataDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0100 start";
    CreateDirParam createDirParam;
    createDirParam.bundleName = EMPTY_STRING;
    createDirParam.userId = USERID;
    createDirParam.uid = UID;
    createDirParam.gid = GID;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    ErrCode result = installClient_->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDataDir_0200
 * @tc.name: CreateBundleDataDir
 * @tc.desc: Test whether CreateBundleDataDir is called normally.(userid < 0)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDataDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0200 start";
    CreateDirParam createDirParam;
    createDirParam.bundleName = BUNDLE_NAME;
    createDirParam.userId = -1;
    createDirParam.uid = UID;
    createDirParam.gid = GID;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    ErrCode result = installClient_->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDataDir_0300
 * @tc.name: CreateBundleDataDir
 * @tc.desc: Test whether CreateBundleDataDir is called normally.(uid < 0)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDataDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0300 start";
    CreateDirParam createDirParam;
    createDirParam.bundleName = BUNDLE_NAME;
    createDirParam.userId = USERID;
    createDirParam.uid = -1;
    createDirParam.gid = GID;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    ErrCode result = installClient_->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDataDir_0400
 * @tc.name: CreateBundleDataDir
 * @tc.desc: Test whether CreateBundleDataDir is called normally.(gid < 0)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDataDir_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0400 start";
    CreateDirParam createDirParam;
    createDirParam.bundleName = BUNDLE_NAME;
    createDirParam.userId = USERID;
    createDirParam.uid = UID;
    createDirParam.gid = -1;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    ErrCode result = installClient_->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDataDir_0500
 * @tc.name: CreateBundleDataDir
 * @tc.desc: Test whether CreateBundleDataDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDataDir_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0500 start";
    CreateDirParam createDirParam;
    createDirParam.bundleName = BUNDLE_NAME;
    createDirParam.userId = USERID;
    createDirParam.uid = UID;
    createDirParam.gid = GID;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    ErrCode result = installClient_->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CreateBundleDataDir, createDirParam));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CreateBundleDataDir_0500 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveBundleDataDir_0100
 * @tc.name: RemoveBundleDataDir
 * @tc.desc: Test whether RemoveBundleDataDir is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveBundleDataDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveBundleDataDir_0100 start";
    std::string bundleName = EMPTY_STRING;
    int userid = USERID;
    ErrCode result = installClient_->RemoveBundleDataDir(bundleName, userid);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveBundleDataDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveBundleDataDir_0200
 * @tc.name: RemoveBundleDataDir
 * @tc.desc: Test whether RemoveBundleDataDir is called normally.(userid < 0)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveBundleDataDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveBundleDataDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    int userid = -1;
    ErrCode result = installClient_->RemoveBundleDataDir(bundleName, userid);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveBundleDataDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveBundleDataDir_0300
 * @tc.name: RemoveBundleDataDir
 * @tc.desc: Test whether RemoveBundleDataDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveBundleDataDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveBundleDataDir_0300 start";
    std::string bundleName = BUNDLE_NAME;
    int userid = USERID;
    ErrCode result = installClient_->RemoveBundleDataDir(bundleName, userid);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RemoveBundleDataDir, bundleName, userid, false, false));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveBundleDataDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveModuleDataDir_0100
 * @tc.name: RemoveModuleDataDir
 * @tc.desc: Test whether RemoveModuleDataDir is called normally.(ModuleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveModuleDataDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveModuleDataDir_0100 start";
    ErrCode result = installClient_->RemoveModuleDataDir(EMPTY_STRING, USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveModuleDataDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveModuleDataDir_0200
 * @tc.name: RemoveModuleDataDir
 * @tc.desc: Test whether RemoveModuleDataDir is called normally.(userid < 0)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveModuleDataDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveModuleDataDir_0200 start";
    int userid = -1;
    ErrCode result = installClient_->RemoveModuleDataDir(MODULE_NAME, userid);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveModuleDataDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveModuleDataDir_0300
 * @tc.name: RemoveModuleDataDir
 * @tc.desc: Test whether RemoveModuleDataDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveModuleDataDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveModuleDataDir_0300 start";
    ErrCode result = installClient_->RemoveModuleDataDir(MODULE_NAME, USERID);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::RemoveModuleDataDir, MODULE_NAME, USERID));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveModuleDataDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveDir_0100
 * @tc.name: RemoveDir
 * @tc.desc: Test whether RemoveDir is called normally.(dir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveDir_0100 start";
    std::string dir = EMPTY_STRING;
    ErrCode result = installClient_->RemoveDir(dir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveDir_0200
 * @tc.name: RemoveDir
 * @tc.desc: Test whether RemoveDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveDir_0200 start";
    std::string dir = DIR;
    ErrCode result = installClient_->RemoveDir(dir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::RemoveDir, dir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME, false));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_RemoveDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CleanBundleDataDir_0100
 * @tc.name: CleanBundleDataDir
 * @tc.desc: Test whether CleanBundleDataDir is called normally.(bundleDir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CleanBundleDataDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CleanBundleDataDir_0100 start";
    std::string bundleDir = EMPTY_STRING;
    std::string bundleName = "com.example.test";
    int32_t userId = 100;
    ErrCode result = installClient_->CleanBundleDataDir(bundleDir, bundleName, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CleanBundleDataDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CleanBundleDataDir_0200
 * @tc.name: CleanBundleDataDir
 * @tc.desc: Test whether CleanBundleDataDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CleanBundleDataDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CleanBundleDataDir_0200 start";
    std::string bundleDir = BUNDLE_DIR;
    std::string bundleName = "com.example.test";
    int32_t userId = 100;
    ErrCode result = installClient_->CleanBundleDataDir(bundleDir, bundleName, userId);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CleanBundleDataDir,
        bundleDir, bundleName, userId));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CleanBundleDataDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetBundleStats_0100
 * @tc.name: GetBundleStats
 * @tc.desc: Test whether GetBundleStats is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetBundleStats_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleStats_0100 start";
    std::string bundleName = EMPTY_STRING;
    int userId = USERID;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    ErrCode result = installClient_->GetBundleStats(bundleName, userId, bundleStats, uids, 0, 0, {});
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleStats_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetBundleStats_0200
 * @tc.name: GetBundleStats
 * @tc.desc: Test whether GetBundleStats is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetBundleStats_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleStats_0200 start";
    std::string bundleName = BUNDLE_NAME;
    int userId = USERID;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    std::vector<std::string> moduleNameList = {};
    ErrCode result = installClient_->GetBundleStats(bundleName, userId, bundleStats, uids, 0, 0);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::GetBundleStats,
        bundleName, userId, bundleStats, uids, 0, 0, moduleNameList, nullptr));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleStats_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_SetDirApl_0100
 * @tc.name: SetDirApl
 * @tc.desc: Test whether SetDirApl is called normally.(dir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetDirApl_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0100 start";
    std::string dir = EMPTY_STRING;
    std::string bundleName = BUNDLE_NAME;
    std::string apl = APL;
    ErrCode result = installClient_->SetDirApl(dir, bundleName, apl, false, false, UID);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_SetDirApl_0200
 * @tc.name: SetDirApl
 * @tc.desc: Test whether SetDirApl is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetDirApl_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0200 start";
    std::string dir = DIR;
    std::string bundleName = EMPTY_STRING;
    std::string apl = APL;
    ErrCode result = installClient_->SetDirApl(dir, bundleName, apl, true, false, UID);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_SetDirApl_0300
 * @tc.name: SetDirApl
 * @tc.desc: Test whether SetDirApl is called normally.(apl is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetDirApl_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0300 start";
    std::string dir = DIR;
    std::string bundleName = BUNDLE_NAME;
    std::string apl = EMPTY_STRING;
    ErrCode result = installClient_->SetDirApl(dir, bundleName, apl, false, true, UID);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_SetDirApl_0400
 * @tc.name: SetDirApl
 * @tc.desc: Test whether SetDirApl is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetDirApl_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0400 start";
    std::string dir = DIR;
    std::string bundleName = BUNDLE_NAME;
    std::string apl = APL;
    ErrCode result = installClient_->SetDirApl(dir, bundleName, apl, true, false, UID);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::SetDirApl, dir, bundleName, apl, true, false, UID));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_SetDirsApl_0100
 * @tc.name: SetDirsApl
 * @tc.desc: Test whether SetDirsApl is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetDirsApl_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirsApl_0100 start";
    std::vector<std::string> dirs;

    CreateDirParam createDirParam;
    createDirParam.extensionDirs = dirs;
    createDirParam.bundleName = BUNDLE_NAME;
    createDirParam.apl = APL;
    createDirParam.isPreInstallApp = false;
    createDirParam.debug = false;
    createDirParam.uid = UID;
    ErrCode result = installClient_->SetDirsApl(createDirParam, true);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    std::string dir = DIR;
    dirs.emplace_back(dir);
    CreateDirParam createDirParam2;
    createDirParam2.extensionDirs = dirs;
    createDirParam2.bundleName = EMPTY_STRING;
    createDirParam2.apl = APL;
    createDirParam2.isPreInstallApp = true;
    createDirParam2.debug = false;
    createDirParam2.uid = UID;
    result = installClient_->SetDirsApl(createDirParam2, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    CreateDirParam createDirParam3;
    createDirParam3.extensionDirs = dirs;
    createDirParam3.bundleName = BUNDLE_NAME;
    createDirParam3.apl = EMPTY_STRING;
    createDirParam3.isPreInstallApp = false;
    createDirParam3.debug = true;
    createDirParam3.uid = UID;
    result = installClient_->SetDirsApl(createDirParam3, true);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    CreateDirParam createDirParam4;
    createDirParam4.extensionDirs = dirs;
    createDirParam4.bundleName = BUNDLE_NAME;
    createDirParam4.apl = APL;
    createDirParam4.isPreInstallApp = true;
    createDirParam4.debug = false;
    createDirParam4.uid = UID;
    result = installClient_->SetDirsApl(createDirParam4, false);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirsApl_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetBundleCachePath_0100
 * @tc.name: GetBundleCachePath
 * @tc.desc: Test whether GetBundleCachePath is called normally.(dir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetBundleCachePath_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleCachePath_0100 start";
    std::string dir = EMPTY_STRING;
    std::vector<std::string> cachePath;
    ErrCode result = installClient_->GetBundleCachePath(dir, cachePath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleCachePath_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetBundleCachePath_0200
 * @tc.name: GetBundleCachePath
 * @tc.desc: Test whether GetBundleCachePath is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetBundleCachePath_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleCachePath_0200 start";
    std::string dir = DIR;
    std::vector<std::string> cachePath;
    ErrCode result = installClient_->GetBundleCachePath(dir, cachePath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::GetBundleCachePath, dir, cachePath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetBundleCachePath_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ResetInstalldProxy_0100
 * @tc.name: ResetInstalldProxy
 * @tc.desc: Test whether ResetInstalldProxy is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ResetInstalldProxy_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResetInstalldProxy_0100 start";
    installClient_->ResetInstalldProxy();
    EXPECT_EQ(installClient_->installdProxy_, nullptr);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResetInstalldProxy_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_LoadSaTimeoutDefault_0100
 * @tc.name: LoadSaTimeoutDefault
 * @tc.desc: Test that the load sa timeout keeps the production default when not overridden.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_LoadSaTimeoutDefault_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_LoadSaTimeoutDefault_0100 start";
    std::shared_ptr<InstalldClient> installdClient = std::make_shared<InstalldClient>();
    EXPECT_EQ(installdClient->loadSaTimeoutMs_, 0);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_LoadSaTimeoutDefault_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ScanDir_0100
 * @tc.name: ScanDir
 * @tc.desc: Test whether ScanDir is called normally.(dir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ScanDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ScanDir_0100 start";
    std::string dir = EMPTY_STRING;
    std::vector<std::string> paths;
    ErrCode result = installClient_->ScanDir(dir, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ScanDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ScanDir_0200
 * @tc.name: ScanDir
 * @tc.desc: Test whether ScanDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ScanDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ScanDir_0200 start";
    std::string dir = DIR;
    std::vector<std::string> paths;
    ErrCode result = installClient_->ScanDir(dir, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ScanDir,
    dir, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ScanDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MoveFile_0100
 * @tc.name: MoveHapToInstallDir with empty params
 * @tc.desc: Test whether MoveHapToInstallDir returns the param error with empty params.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveFile_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveFile_0100 start";
    std::string moduleName = MODULE_NAME;
    std::string hapFileName = HAP_FILE_NAME;
    MoveHapToInstallDirParam moveHapToInstallDirParam;
    moveHapToInstallDirParam.modulePackage = moduleName;
    moveHapToInstallDirParam.hapFileName = hapFileName;
    ErrCode result = installClient_->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveHapToTempDir(BUNDLE_NAME, EMPTY_STRING, 0);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->RenameDriverKoFile(BUNDLE_NAME, moduleName, EMPTY_STRING);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->RenameDriverSoFile(BUNDLE_NAME, moduleName, DRIVER_FILE_NAME, EMPTY_STRING);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveExtendResourceFileToTempDir(BUNDLE_NAME, EMPTY_STRING);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveExtendResourceFileToInstallDir(BUNDLE_NAME, EMPTY_STRING, hapFileName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveHspToInstallDir(BUNDLE_NAME, EMPTY_STRING, VERSION_CODE, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveAbcFileToRealDir(BUNDLE_NAME, EMPTY_STRING);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveFile_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MoveFile_0200
 * @tc.name: the scene specific move interfaces with empty params
 * @tc.desc: Test whether the scene specific move interfaces return the param error with empty params.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveFile_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveFile_0200 start";
    std::string moduleName = MODULE_NAME;
    std::string hapFileName = MODULE_NAME + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string srcHapPath = OLD_PATH;
    MoveHapToInstallDirParam moveHapToInstallDirParam;
    moveHapToInstallDirParam.bundleName = BUNDLE_NAME;
    moveHapToInstallDirParam.modulePackage = moduleName;
    moveHapToInstallDirParam.hapFileName = hapFileName;
    moveHapToInstallDirParam.isUpdate = true;
    ErrCode result = installClient_->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::MoveHapToInstallDir, moveHapToInstallDirParam));
    result = installClient_->MoveHapToTempDir(BUNDLE_NAME, HAP_FILE_NAME, HAP_INDEX);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::MoveHapToTempDir, BUNDLE_NAME, HAP_FILE_NAME, HAP_INDEX));
    result = installClient_->RenameDriverKoFile(BUNDLE_NAME, moduleName, DRIVER_FILE_NAME);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::RenameDriverKoFile, BUNDLE_NAME, moduleName, DRIVER_FILE_NAME));
    result = installClient_->RenameDriverSoFile(BUNDLE_NAME, moduleName, DRIVER_FILE_NAME, DRIVER_DIR);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::RenameDriverSoFile, BUNDLE_NAME, moduleName, DRIVER_FILE_NAME, DRIVER_DIR));
    result = installClient_->MoveExtendResourceFileToTempDir(BUNDLE_NAME, srcHapPath);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::MoveExtendResourceFileToTempDir, BUNDLE_NAME, srcHapPath));
    result = installClient_->MoveExtendResourceFileToInstallDir(BUNDLE_NAME, moduleName, hapFileName);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::MoveExtendResourceFileToInstallDir, BUNDLE_NAME, moduleName, hapFileName));
    result = installClient_->MoveHspToInstallDir(BUNDLE_NAME, moduleName, VERSION_CODE, true);
    EXPECT_EQ(result, installClient_->CallService(
        &IInstalld::MoveHspToInstallDir, BUNDLE_NAME, moduleName, VERSION_CODE, true));
    result = installClient_->MoveAbcFileToRealDir(BUNDLE_NAME, ABC_RELATIVE_PATH);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::MoveAbcFileToRealDir, BUNDLE_NAME, ABC_RELATIVE_PATH));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveFile_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPluginHsp_0100
 * @tc.name: CopyPluginHsp
 * @tc.desc: Test whether CopyPluginHsp returns param error when hostBundleName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPluginHsp_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyPluginHsp_0100 start";
    std::string hostBundleName = EMPTY_STRING;
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = TMP_DIR + FILE;
    std::string sourceSignaturePath = TMP_DIR + FILE;
    ErrCode result = installClient_->CopyPluginHsp(hostBundleName, bundleName, moduleName, sourceHspPath,
        sourceSignaturePath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyPluginHsp_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPluginHsp_0200
 * @tc.name: CopyPluginHsp
 * @tc.desc: Test whether CopyPluginHsp returns param error when sourceSignaturePath is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPluginHsp_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyPluginHsp_0200 start";
    std::string hostBundleName = BUNDLE_NAME;
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = TMP_DIR + FILE;
    std::string sourceSignaturePath = EMPTY_STRING;
    ErrCode result = installClient_->CopyPluginHsp(hostBundleName, bundleName, moduleName, sourceHspPath,
        sourceSignaturePath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyPluginHsp_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPluginHsp_0300
 * @tc.name: CopyPluginHsp
 * @tc.desc: Test whether CopyPluginHsp is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPluginHsp_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyPluginHsp_0300 start";
    std::string hostBundleName = BUNDLE_NAME;
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = TMP_DIR + FILE;
    std::string sourceSignaturePath = TMP_DIR + FILE;
    ErrCode result = installClient_->CopyPluginHsp(hostBundleName, bundleName, moduleName, sourceHspPath,
        sourceSignaturePath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopyPluginHsp,
        hostBundleName, bundleName, moduleName, sourceHspPath, sourceSignaturePath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyPluginHsp_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MovePluginHspToCodeDir_0100
 * @tc.name: MovePluginHspToCodeDir
 * @tc.desc: Test whether MovePluginHspToCodeDir returns param error when hostBundleName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MovePluginHspToCodeDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MovePluginHspToCodeDir_0100 start";
    std::string hostBundleName = EMPTY_STRING;
    std::string pluginBundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = TMP_DIR + FILE;
    ErrCode result = installClient_->MovePluginHspToCodeDir(hostBundleName, pluginBundleName, moduleName,
        sourceHspPath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MovePluginHspToCodeDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MovePluginHspToCodeDir_0200
 * @tc.name: MovePluginHspToCodeDir
 * @tc.desc: Test whether MovePluginHspToCodeDir returns param error when sourceHspPath is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MovePluginHspToCodeDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MovePluginHspToCodeDir_0200 start";
    std::string hostBundleName = BUNDLE_NAME;
    std::string pluginBundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = EMPTY_STRING;
    ErrCode result = installClient_->MovePluginHspToCodeDir(hostBundleName, pluginBundleName, moduleName,
        sourceHspPath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MovePluginHspToCodeDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MovePluginHspToCodeDir_0300
 * @tc.name: MovePluginHspToCodeDir
 * @tc.desc: Test whether MovePluginHspToCodeDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MovePluginHspToCodeDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MovePluginHspToCodeDir_0300 start";
    std::string hostBundleName = BUNDLE_NAME;
    std::string pluginBundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = TMP_DIR + FILE;
    ErrCode result = installClient_->MovePluginHspToCodeDir(hostBundleName, pluginBundleName, moduleName,
        sourceHspPath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::MovePluginHspToCodeDir,
        hostBundleName, pluginBundleName, moduleName, sourceHspPath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MovePluginHspToCodeDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySkillHsp_0100
 * @tc.name: CopySkillHsp
 * @tc.desc: Test whether CopySkillHsp returns param error when bundleName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySkillHsp_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0100 start";
    std::string bundleName = EMPTY_STRING;
    std::string moduleName = SOURCE_DIR;
    std::string hspFileName = FILE;
    std::string sourceTempDir = TMP_DIR;
    ErrCode result = installClient_->CopySkillHsp(bundleName, moduleName, hspFileName, sourceTempDir, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySkillHsp_0200
 * @tc.name: CopySkillHsp
 * @tc.desc: Test whether CopySkillHsp returns param error when hspFileName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySkillHsp_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string hspFileName = EMPTY_STRING;
    std::string sourceTempDir = TMP_DIR;
    ErrCode result = installClient_->CopySkillHsp(bundleName, moduleName, hspFileName, sourceTempDir, true);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySkillHsp_0300
 * @tc.name: CopySkillHsp
 * @tc.desc: Test whether CopySkillHsp is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySkillHsp_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0300 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string hspFileName = FILE;
    std::string sourceTempDir = TMP_DIR;
    ErrCode result = installClient_->CopySkillHsp(bundleName, moduleName, hspFileName, sourceTempDir, false);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopySkillHsp,
        bundleName, moduleName, hspFileName, sourceTempDir, false));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySkillHsp_0400
 * @tc.name: CopySkillHsp
 * @tc.desc: Test whether CopySkillHsp returns param error when moduleName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySkillHsp_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0400 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = EMPTY_STRING;
    std::string hspFileName = FILE;
    std::string sourceTempDir = TMP_DIR;
    ErrCode result = installClient_->CopySkillHsp(bundleName, moduleName, hspFileName, sourceTempDir, true);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySkillHsp_0500
 * @tc.name: CopySkillHsp
 * @tc.desc: Test whether CopySkillHsp returns param error when sourceTempDir is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySkillHsp_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0500 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string hspFileName = FILE;
    std::string sourceTempDir = EMPTY_STRING;
    ErrCode result = installClient_->CopySkillHsp(bundleName, moduleName, hspFileName, sourceTempDir, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySkillHsp_0500 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySharedHsp_0100
 * @tc.name: CopySharedHsp
 * @tc.desc: Test whether CopySharedHsp is called normally when versionCode is 0.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySharedHsp_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySharedHsp_0100 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE_PATH;
    uint32_t versionCode = 0;
    std::string sourceSignaturePath = FILE_PATH;
    ErrCode result = installClient_->CopySharedHsp(bundleName, moduleName, sourceHspPath,
        versionCode, sourceSignaturePath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopySharedHsp,
        bundleName, moduleName, sourceHspPath, versionCode, sourceSignaturePath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySharedHsp_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySharedHsp_0200
 * @tc.name: CopySharedHsp
 * @tc.desc: Test whether CopySharedHsp returns param error when sourceSignaturePath is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySharedHsp_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySharedHsp_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE_PATH;
    uint32_t versionCode = 1;
    std::string sourceSignaturePath = EMPTY_STRING;
    ErrCode result = installClient_->CopySharedHsp(bundleName, moduleName, sourceHspPath,
        versionCode, sourceSignaturePath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySharedHsp_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopySharedHsp_0300
 * @tc.name: CopySharedHsp
 * @tc.desc: Test whether CopySharedHsp is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopySharedHsp_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySharedHsp_0300 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE_PATH;
    uint32_t versionCode = 1;
    std::string sourceSignaturePath = FILE_PATH;
    ErrCode result = installClient_->CopySharedHsp(bundleName, moduleName, sourceHspPath,
        versionCode, sourceSignaturePath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopySharedHsp,
        bundleName, moduleName, sourceHspPath, versionCode, sourceSignaturePath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopySharedHsp_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MoveSharedHspToCodeDir_0100
 * @tc.name: MoveSharedHspToCodeDir
 * @tc.desc: Test whether MoveSharedHspToCodeDir is called normally when versionCode is 0.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveSharedHspToCodeDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveSharedHspToCodeDir_0100 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE_PATH;
    uint32_t versionCode = 0;
    ErrCode result = installClient_->MoveSharedHspToCodeDir(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::MoveSharedHspToCodeDir,
        bundleName, moduleName, sourceHspPath, versionCode));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveSharedHspToCodeDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MoveSharedHspToCodeDir_0200
 * @tc.name: MoveSharedHspToCodeDir
 * @tc.desc: Test whether MoveSharedHspToCodeDir returns param error when sourceHspPath is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveSharedHspToCodeDir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveSharedHspToCodeDir_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = EMPTY_STRING;
    uint32_t versionCode = 1;
    ErrCode result = installClient_->MoveSharedHspToCodeDir(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveSharedHspToCodeDir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MoveSharedHspToCodeDir_0300
 * @tc.name: MoveSharedHspToCodeDir
 * @tc.desc: Test whether MoveSharedHspToCodeDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveSharedHspToCodeDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveSharedHspToCodeDir_0300 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE_PATH;
    uint32_t versionCode = 1;
    ErrCode result = installClient_->MoveSharedHspToCodeDir(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::MoveSharedHspToCodeDir,
        bundleName, moduleName, sourceHspPath, versionCode));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_MoveSharedHspToCodeDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyServiceHsp_0100
 * @tc.name: CopyServiceHsp
 * @tc.desc: Test whether CopyServiceHsp returns param error when versionCode is 0.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyServiceHsp_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0100 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE;
    uint32_t versionCode = 0;
    ErrCode result = installClient_->CopyServiceHsp(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyServiceHsp_0200
 * @tc.name: CopyServiceHsp
 * @tc.desc: Test whether CopyServiceHsp returns param error when sourceHspPath is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyServiceHsp_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0200 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = EMPTY_STRING;
    uint32_t versionCode = 1;
    ErrCode result = installClient_->CopyServiceHsp(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyServiceHsp_0300
 * @tc.name: CopyServiceHsp
 * @tc.desc: Test whether CopyServiceHsp is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyServiceHsp_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0300 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE;
    uint32_t versionCode = 1;
    ErrCode result = installClient_->CopyServiceHsp(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopyServiceHsp,
        bundleName, moduleName, sourceHspPath, versionCode));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyServiceHsp_0400
 * @tc.name: CopyServiceHsp
 * @tc.desc: Test whether CopyServiceHsp returns param error when bundleName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyServiceHsp_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0400 start";
    std::string bundleName = EMPTY_STRING;
    std::string moduleName = MODULE_NAME;
    std::string sourceHspPath = FILE;
    uint32_t versionCode = 1;
    ErrCode result = installClient_->CopyServiceHsp(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyServiceHsp_0500
 * @tc.name: CopyServiceHsp
 * @tc.desc: Test whether CopyServiceHsp returns param error when moduleName is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyServiceHsp_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0500 start";
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = EMPTY_STRING;
    std::string sourceHspPath = FILE;
    uint32_t versionCode = 1;
    ErrCode result = installClient_->CopyServiceHsp(bundleName, moduleName, sourceHspPath, versionCode);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyServiceHsp_0500 end";
}

/**
 * @tc.number: BmsInstalldClientTest_Mkdir_0100
 * @tc.name: Mkdir
 * @tc.desc: Test whether Mkdir is called normally.(dir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_Mkdir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_Mkdir_0100 start";
    std::string dir = EMPTY_STRING;
    int32_t mode = 1;
    int32_t uid = UID;
    int32_t gid = GID;
    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    ErrCode result = installClient_->Mkdir(dir, mode, uid, gid, createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_Mkdir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_Mkdir_0200
 * @tc.name: Mkdir
 * @tc.desc: Test whether Mkdir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_Mkdir_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_Mkdir_0200 start";
    std::string dir = DIR;
    int32_t mode = 1;
    int32_t uid = UID;
    int32_t gid = GID;
    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    ErrCode result = installClient_->Mkdir(dir, mode, uid, gid, createDirParam);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::Mkdir, dir, mode, uid, gid, createDirParam));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_Mkdir_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetFileStat_0100
 * @tc.name: GetFileStat
 * @tc.desc: Test whether GetFileStat is called normally.(file is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetFileStat_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetFileStat_0100 start";
    std::string file = EMPTY_STRING;
    FileStat fileStat;
    ErrCode result = installClient_->GetFileStat(file, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetFileStat_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetFileStat_0200
 * @tc.name: GetFileStat
 * @tc.desc: Test whether GetFileStat is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetFileStat_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetFileStat_0200 start";
    std::string file = FILE;
    FileStat fileStat;
    ErrCode result = installClient_->GetFileStat(file, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(result,
        installClient_->CallService(&IInstalld::GetFileStat, file, BundleDirScene::GET_BMS_FILE_STAT, fileStat));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetFileStat_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractDiffFiles_0100
 * @tc.name: ExtractDiffFiles
 * @tc.desc: Test whether ExtractDiffFiles is called normally.(filePath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractDiffFiles_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0100 start";
    std::string filePath = EMPTY_STRING;
    std::string targetPath = TARGET_PATH;
    std::string cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractDiffFiles_0200
 * @tc.name: ExtractDiffFiles
 * @tc.desc: Test whether ExtractDiffFiles is called normally.(targetPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractDiffFiles_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0200 start";
    std::string filePath = FILE_PATH;
    std::string targetPath = EMPTY_STRING;
    std::string cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractDiffFiles_0300
 * @tc.name: ExtractDiffFiles
 * @tc.desc: Test whether ExtractDiffFiles is called normally.(cpuAbi is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractDiffFiles_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0300 start";
    std::string filePath = FILE_PATH;
    std::string targetPath = TARGET_PATH;
    std::string cpuAbi = EMPTY_STRING;
    ErrCode result = installClient_->ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractDiffFiles_0400
 * @tc.name: ExtractDiffFiles
 * @tc.desc: Test whether ExtractDiffFiles is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractDiffFiles_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0400 start";
    std::string filePath = FILE_PATH;
    std::string targetPath = TARGET_PATH;
    std::string cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ExtractDiffFiles, filePath, targetPath, cpuAbi));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractDiffFiles_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ApplyDiffPatch_0100
 * @tc.name: ApplyDiffPatch
 * @tc.desc: Test whether ApplyDiffPatch is called normally.(oldSoPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ApplyDiffPatch_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0100 start";
    std::string oldSoPath = EMPTY_STRING;
    std::string diffFilePath = DIFF_FILE_PATH;
    std::string newSoPath = NEW_SO_PATH;
    ErrCode result = installClient_->ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, 0);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ApplyDiffPatch_0200
 * @tc.name: ApplyDiffPatch
 * @tc.desc: Test whether ApplyDiffPatch is called normally.(diffFilePath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ApplyDiffPatch_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0200 start";
    std::string oldSoPath = OLD_SO_PATH;
    std::string diffFilePath = EMPTY_STRING;
    std::string newSoPath = NEW_SO_PATH;
    ErrCode result = installClient_->ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, 0);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ApplyDiffPatch_0300
 * @tc.name: ApplyDiffPatch
 * @tc.desc: Test whether ApplyDiffPatch is called normally.(newSoPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ApplyDiffPatch_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0300 start";
    std::string oldSoPath = OLD_SO_PATH;
    std::string diffFilePath = DIFF_FILE_PATH;
    std::string newSoPath = EMPTY_STRING;
    ErrCode result = installClient_->ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, 0);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ApplyDiffPatch_0400
 * @tc.name: ApplyDiffPatch
 * @tc.desc: Test whether ApplyDiffPatch is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ApplyDiffPatch_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0400 start";
    std::string oldSoPath = OLD_SO_PATH;
    std::string diffFilePath = DIFF_FILE_PATH;
    std::string newSoPath = NEW_SO_PATH;
    ErrCode result = installClient_->ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ApplyDiffPatch, oldSoPath, diffFilePath, newSoPath, 0));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ApplyDiffPatch_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_IsExistDir_0100
 * @tc.name: IsExistDir
 * @tc.desc: Test whether IsExistDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_IsExistDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_IsExistDir_0100 start";
    std::string dir = DIR;
    bool isExist = true;
    ErrCode result = installClient_->IsExistDir(dir, isExist);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::IsExistDir, dir, isExist));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_IsExistDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_IsDirEmpty_0100
 * @tc.name: IsDirEmpty
 * @tc.desc: Test whether IsDirEmpty is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_IsDirEmpty_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_IsDirEmpty_0100 start";
    std::string dir = DIR;
    bool isDirEmpty = true;
    ErrCode result = installClient_->IsDirEmpty(dir, isDirEmpty);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::IsDirEmpty, dir, isDirEmpty));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_IsDirEmpty_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ObtainQuickFixFileDir_0100
 * @tc.name: ObtainQuickFixFileDir
 * @tc.desc: Test whether ObtainQuickFixFileDir is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ObtainQuickFixFileDir_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ObtainQuickFixFileDir_0100 start";
    std::string dir = DIR;
    std::vector<std::string> dirVec ;
    ErrCode result = installClient_->ObtainQuickFixFileDir(dir, dirVec);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ObtainQuickFixFileDir, dir, dirVec));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ObtainQuickFixFileDir_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyFiles_0100
 * @tc.name: CopyFiles
 * @tc.desc: Test whether CopyFiles is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyFiles_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyFiles_0100 start";
    std::string sourceDir = SOURCE_DIR;
    std::string destinationDir = DESTINATION_DIR;
    ErrCode result =
        installClient_->CopyFiles(sourceDir, destinationDir, BUNDLE_NAME, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopyFiles, sourceDir, destinationDir, BUNDLE_NAME,
        BundleDirScene::COPY_QUICK_FIX_FILES));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_SetEncryptionPolicy_0100
 * @tc.name: SetEncryptionPolicy
 * @tc.desc: call SetEncryptionPolicy.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetEncryptionPolicy_0100, TestSize.Level1)
{
    std::string keyId = "";
    EncryptionParam encryptionParam("", "", 0, 100, EncryptionDirType::APP);
    ErrCode result = installClient_->SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_DeleteEncryptionKeyId_0100
 * @tc.name: DeleteEncryptionKeyId
 * @tc.desc: call DeleteEncryptionKeyId.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_DeleteEncryptionKeyId_0100, TestSize.Level1)
{
    EncryptionParam encryptionParam("", "", 0, 100, EncryptionDirType::APP);
    ErrCode result = installClient_->DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExecuteAOTd_0100
 * @tc.name: ExecuteAOT
 * @tc.desc: call ExecuteAOT.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExecuteAOTd_0100, TestSize.Level1)
{
    AOTArgs aotArgs;
    std::vector<uint8_t> pendSignData;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->ExecuteAOT(aotArgs, pendSignData);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_PendSignAOT_0100
 * @tc.name: PendSignAOT
 * @tc.desc: call PendSignAOT.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_PendSignAOT_0100, TestSize.Level1)
{
    std::string anFileName;
    std::vector<uint8_t> signData;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->PendSignAOT(anFileName, signData);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_StopAOT_0100
 * @tc.name: StopAOT
 * @tc.desc: call StopAOT.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_StopAOT_0100, TestSize.Level1)
{
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->StopAOT();
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CreateBundleDataDirWithVector_0100
 * @tc.name: CreateBundleDataDirWithVector
 * @tc.desc: call CreateBundleDataDirWithVector.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateBundleDataDirWithVector_0100, TestSize.Level1)
{
    std::vector<CreateDirParam> createDirParams;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_GetDiskUsageFromPath_0100
 * @tc.name: GetDiskUsageFromPath
 * @tc.desc: call GetDiskUsageFromPath.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetDiskUsageFromPath_0100, TestSize.Level1)
{
    std::vector<std::string> path;
    int64_t statSize = 0;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result =
        installClient_->GetDiskUsageFromPath(path, BUNDLE_NAME, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_GetDiskUsageFromPath_0200
 * @tc.name: GetDiskUsageFromPath
 * @tc.desc: call GetDiskUsageFromPath.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetDiskUsageFromPath_0200, TestSize.Level1)
{
    std::vector<std::string> path;
    int64_t statSize = 0;
    path.emplace_back("disk.path");
    ASSERT_NE(installClient_, nullptr);
    ErrCode result =
        installClient_->GetDiskUsageFromPath(path, BUNDLE_NAME, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

 /**
 * @tc.number: BmsInstalldClientTest_GetBundleInodeCount_0100
 * @tc.name: GetBundleInodeCount
 * @tc.desc: test GetBundleInodeCount with empty uids vector
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetBundleInodeCount_0100, TestSize.Level1)
{
    int32_t uid = 100;
    uint64_t inodeCount = 0;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

 /**
 * @tc.number: BmsInstalldClientTest_IsExistFile_0100
 * @tc.name: IsExistFile
 * @tc.desc: call IsExistFile.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_IsExistFile_0100, TestSize.Level1)
{
    std::string path = "path.test";
    bool isExist = true;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->IsExistFile(path, isExist);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

 /**
 * @tc.number: BmsInstalldClientTest_IsExistApFile_0100
 * @tc.name: IsExistApFile
 * @tc.desc: call IsExistApFile.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_IsExistApFile_0100, TestSize.Level1)
{
    std::string path = "path.test";
    bool isExist = true;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->IsExistApFile(path, isExist);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_VerifyCodeSignature_0100
 * @tc.name: VerifyCodeSignature
 * @tc.desc: call VerifyCodeSignature.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_VerifyCodeSignature_0100, TestSize.Level1)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = "";
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_VerifyCodeSignature_0200
 * @tc.name: VerifyCodeSignature
 * @tc.desc: call VerifyCodeSignature.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_VerifyCodeSignature_0200, TestSize.Level1)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = "module.path";
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CheckEncryption_0100
 * @tc.name: CheckEncryption
 * @tc.desc: call CheckEncryption.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CheckEncryption_0100, TestSize.Level1)
{
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = "";
    bool isEncryption = true;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CheckEncryption(checkEncryptionParam, isEncryption);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CheckEncryption_0200
 * @tc.name: CheckEncryption
 * @tc.desc: call CheckEncryption.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CheckEncryption_0200, TestSize.Level1)
{
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = "module.path";
    bool isEncryption = true;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CheckEncryption(checkEncryptionParam, isEncryption);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_MoveFiles_0100
 * @tc.name: MoveFiles
 * @tc.desc: call MoveFiles.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveFiles_0100, TestSize.Level1)
{
    CheckEncryptionParam checkEncryptionParam;
    bool isEncryption;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CheckEncryption(checkEncryptionParam, isEncryption);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_MoveFiles_0200
 * @tc.name: MoveFiles
 * @tc.desc: call MoveFiles.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveFiles_0200, TestSize.Level1)
{
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = "module.path";
    bool isEncryption = true;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CheckEncryption(checkEncryptionParam, isEncryption);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractDriverSoFiles_0100
 * @tc.name: ExtractDriverSoFiles
 * @tc.desc: call ExtractDriverSoFiles.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractDriverSoFiles_0100, TestSize.Level1)
{
    std::string srcPath;
    std::unordered_multimap<std::string, std::string> dirMap;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->ExtractDriverSoFiles(srcPath, dirMap);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractDriverSoFiles_0200
 * @tc.name: ExtractDriverSoFiles
 * @tc.desc: call ExtractDriverSoFiles.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractDriverSoFiles_0200, TestSize.Level1)
{
    std::string srcPath = "src.path";
    std::unordered_multimap<std::string, std::string> dirMap;
    dirMap.insert(std::make_pair("key", "val1"));
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->ExtractDriverSoFiles(srcPath, dirMap);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_VerifyCodeSignatureForHap_0100
 * @tc.name: VerifyCodeSignatureForHap
 * @tc.desc: call VerifyCodeSignatureForHap.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_VerifyCodeSignatureForHap_0100, TestSize.Level1)
{
    CodeSignatureParam codeSignatureParam;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_VerifyCodeSignatureForHap_0200
 * @tc.name: VerifyCodeSignatureForHap
 * @tc.desc: call VerifyCodeSignatureForHap.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_VerifyCodeSignatureForHap_0200, TestSize.Level1)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = "module.path";
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_DeliverySignProfile_0100
 * @tc.name: DeliverySignProfile
 * @tc.desc: call DeliverySignProfile.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_DeliverySignProfile_0100, TestSize.Level1)
{
    std::string bundleName;
    int32_t profileBlockLength = 0;
    unsigned char *profileBlock = new unsigned char[0];
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_DeliverySignProfile_0200
 * @tc.name: DeliverySignProfile
 * @tc.desc: call DeliverySignProfile.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_DeliverySignProfile_0200, TestSize.Level1)
{
    std::string bundleName = "bundleName";
    int32_t profileBlockLength = 1;
    unsigned char *profileBlock = new unsigned char[1];
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_StartInstalldService_0100
 * @tc.name: StartInstalldService
 * @tc.desc: call StartInstalldService.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_StartInstalldService_0100, TestSize.Level1)
{
    ASSERT_NE(installClient_, nullptr);
    bool result = installClient_->StartInstalldService();
    EXPECT_FALSE(result);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractEncryptedSoFiles_0100
 * @tc.name: ExtractEncryptedSoFiles
 * @tc.desc: call ExtractEncryptedSoFiles.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractEncryptedSoFiles_0100, TestSize.Level1)
{
    std::string hapPath;
    const std::string realSoFilesPath;
    const std::string cpuAbi;
    std::string tmpSoPath;
    int32_t uid = -1;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->ExtractEncryptedSoFiles(hapPath,
        realSoFilesPath, cpuAbi, tmpSoPath, uid);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractEncryptedSoFiles_0200
 * @tc.name: ExtractEncryptedSoFiles
 * @tc.desc: call ExtractEncryptedSoFiles.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractEncryptedSoFiles_0200, TestSize.Level1)
{
    std::string hapPath = "hap.path";
    const std::string realSoFilesPath = "realSofiles.path";
    const std::string cpuAbi = "cpuabi";
    std::string tmpSoPath = "tmpso.path";
    int32_t uid = 100;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->ExtractEncryptedSoFiles(hapPath,
        realSoFilesPath, cpuAbi, tmpSoPath, uid);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveExtensionDir_0100
 * @tc.name: RemoveExtensionDir
 * @tc.desc: call RemoveExtensionDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveExtensionDir_0100, TestSize.Level1)
{
    int32_t userId = -1;
    const std::vector<std::string> extensionBundleDirs;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveExtensionDir_0200
 * @tc.name: RemoveExtensionDir
 * @tc.desc: call RemoveExtensionDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveExtensionDir_0200, TestSize.Level1)
{
    int32_t userId = 100;
    std::vector<std::string> extensionBundleDirs;
    extensionBundleDirs.push_back("com.bundleName.extension");
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_IsExistExtensionDir_0100
 * @tc.name: IsExistExtensionDir
 * @tc.desc: call IsExistExtensionDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_IsExistExtensionDir_0100, TestSize.Level1)
{
    int32_t userId = -1;
    std::string extensionBundleDir;
    bool isExist;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_IsExistExtensionDir_0200
 * @tc.name: IsExistExtensionDir
 * @tc.desc: call IsExistExtensionDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_IsExistExtensionDir_0200, TestSize.Level1)
{
    int32_t userId = 100;
    std::string extensionBundleDir = "com.extension.bundle";
    bool isExist = true;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CreateExtensionDataDir_0100
 * @tc.name: CreateExtensionDataDir
 * @tc.desc: call CreateExtensionDataDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateExtensionDataDir_0100, TestSize.Level1)
{
    CreateDirParam createDirParam;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CreateExtensionDataDir_0200
 * @tc.name: CreateExtensionDataDir
 * @tc.desc: call CreateExtensionDataDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateExtensionDataDir_0200, TestSize.Level1)
{
    CreateDirParam createDirParam;
    createDirParam.bundleName = "bundleName";
    createDirParam.userId  = 100;
    createDirParam.uid = 100;
    createDirParam.gid = 100;
    createDirParam.extensionDirs.push_back("com.acts.extension");
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_GetAllBundleStats_0100
 * @tc.name: GetAllBundleStats
 * @tc.desc: call GetAllBundleStats.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetAllBundleStats_0100, TestSize.Level1)
{
    int32_t userId = 100;
    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_GetAllBundleStats_0200
 * @tc.name: GetAllBundleStats
 * @tc.desc: call GetAllBundleStats.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetAllBundleStats_0200, TestSize.Level1)
{
    int32_t userId = 100;
    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_GetAllBundleStats_0300
 * @tc.name: GetAllBundleStats
 * @tc.desc: call GetAllBundleStats.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetAllBundleStats_0300, TestSize.Level1)
{
    int32_t userId = 100;
    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    uids.push_back(100);
    uids.push_back(101);
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveSignProfile_0100
 * @tc.name: RemoveSignProfile
 * @tc.desc: call RemoveSignProfile.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveSignProfile_0100, TestSize.Level1)
{
    std::string bundleName;
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->RemoveSignProfile(bundleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_RemoveSignProfile_0200
 * @tc.name: RemoveSignProfile
 * @tc.desc: call RemoveSignProfile.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RemoveSignProfile_0200, TestSize.Level1)
{
    std::string bundleName = "com.acts.settings";
    ASSERT_NE(installClient_, nullptr);
    ErrCode result = installClient_->RemoveSignProfile(bundleName);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_AddCertAndEnableKey_0100
 * @tc.name: AddCertAndEnableKey
 * @tc.desc: call AddCertAndEnableKey.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_AddCertAndEnableKey_0100, TestSize.Level1)
{
    ASSERT_NE(installClient_, nullptr);

    std::string certPath = "cert/path";
    std::string certContent = "cert.content";
    ErrCode result = installClient_->AddCertAndEnableKey(certPath, certContent);
    EXPECT_NE(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->AddCertAndEnableKey(certPath, "");
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->AddCertAndEnableKey("", certContent);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldDeathRecipientTest_OnRemoteDied_0100
 * @tc.name: OnRemoteDied
 * @tc.desc: call OnRemoteDied.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldDeathRecipientTest_OnRemoteDied_0100, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    InstalldDeathRecipient install;
    installClient_->installdProxy_ = nullptr;
    install.OnRemoteDied(nullptr);
    EXPECT_EQ(nullptr, installClient_->installdProxy_);
}

/**
 * @tc.number: BmsInstalldDeathRecipientTest_MoveHapToCodeDir_0100
 * @tc.name: MoveHapToCodeDir
 * @tc.desc: call MoveHapToCodeDir.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldDeathRecipientTest_MoveHapToCodeDir_0100, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    std::string originPath;
    std::string targetPath;
    auto result = installClient_->MoveHapToCodeDir(originPath, targetPath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldDeathRecipientTest_AddUserDirDeleteDfx_0100
 * @tc.name: AddUserDirDeleteDfx
 * @tc.desc: call AddUserDirDeleteDfx.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldDeathRecipientTest_AddUserDirDeleteDfx_0100, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    auto result = installClient_->AddUserDirDeleteDfx(USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldDeathRecipientTest_OnLoadSystemAbilityFail_0100
 * @tc.name: OnLoadSystemAbilityFail
 * @tc.desc: call OnLoadSystemAbilityFail.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldDeathRecipientTest_OnLoadSystemAbilityFail_0100, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    installClient_->OnLoadSystemAbilityFail();
    EXPECT_EQ(installClient_->installdProxy_, nullptr);
}

/**
 * @tc.number: MoveSoFilesToRealPath_0100
 * @tc.name: MoveSoFilesToRealPath
 * @tc.desc: call MoveModuleSoFilesToRealPath and MoveHapSoFilesToRealPath with empty param.
 */
HWTEST_F(BmsInstalldClientTest, MoveSoFilesToRealPath_0100, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    auto result = installClient_->MoveModuleSoFilesToRealPath("", VERSION_CODE, BUNDLE_NAME, BUNDLE_NAME);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveModuleSoFilesToRealPath(BUNDLE_NAME, VERSION_CODE, "", BUNDLE_NAME);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveModuleSoFilesToRealPath(BUNDLE_NAME, VERSION_CODE, BUNDLE_NAME, "");
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveHapSoFilesToRealPath("", BUNDLE_NAME, BUNDLE_NAME, false, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveHapSoFilesToRealPath(BUNDLE_NAME, "", BUNDLE_NAME, false, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    result = installClient_->MoveHapSoFilesToRealPath(BUNDLE_NAME, BUNDLE_NAME, "", false, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldDeathRecipientTest_CleanBundleDataDirByName_0100
 * @tc.name: CleanBundleDataDirByName
 * @tc.desc: call CleanBundleDataDirByName.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldDeathRecipientTest_CleanBundleDataDirByName_0100, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    std::string bundleName;
    auto result = installClient_->CleanBundleDataDirByName(bundleName, USERID, GID, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalld_LoadInstalls0001
 * @tc.name: LoadInstalls
 * @tc.desc: call LoadInstalls.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalld_LoadInstalls0001, TestSize.Level0)
{
    ASSERT_NE(installClient_, nullptr);
    auto result = installClient_->LoadInstalls();
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ClearDir_0100
 * @tc.name: ClearDir_0100
 * @tc.desc: ClearDir success testcase
 */
HWTEST_F(BmsInstalldClientTest, ClearDir_0100, TestSize.Level0)
{
    uid_t uid = getuid();
    setuid(Constants::FOUNDATION_UID);

    (void)InstalldClient::GetInstance()->RemoveDir(TMP_DIR, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    // create dir
    int32_t ret = mkdir(TMP_DIR.c_str(), 0777);
    EXPECT_EQ(ret, 0);
    // create file
    std::string tmpFile = TMP_DIR + "test.txt";
    std::ofstream ofs(tmpFile);
    if (ofs.is_open()) {
        ofs << "test" << std::endl;
        ofs.close();
    } else {
        EXPECT_TRUE(false);
    }
    // expect file exist
    struct stat st;
    ret = stat(tmpFile.c_str(), &st);
    EXPECT_EQ(ret, 0);
    // clear dir
    ErrCode clearRet = InstalldClient::GetInstance()->ClearDir(TMP_DIR, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(clearRet, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // expect file not exist
    ret = stat(tmpFile.c_str(), &st);
    EXPECT_EQ(ret, 0);
    // expect dir exist
    bool isDirExist = stat(TMP_DIR.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    EXPECT_TRUE(isDirExist);

    (void)InstalldClient::GetInstance()->RemoveDir(TMP_DIR, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    setuid(uid);
}

/**
 * @tc.number: BmsInstalldClientTest_ClearDir_0200
 * @tc.name: ClearDir_0200
 * @tc.desc: ClearDir failed testcase, permission denied
 */
HWTEST_F(BmsInstalldClientTest, ClearDir_0200, TestSize.Level0)
{
    ErrCode ret = InstalldClient::GetInstance()->ClearDir(TMP_DIR, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsInstalldClientTest_ClearDir_0300
 * @tc.name: ClearDir_0300
 * @tc.desc: ClearDir failed testcase, empty dir
 */
HWTEST_F(BmsInstalldClientTest, ClearDir_0300, TestSize.Level0)
{
    uid_t uid = getuid();
    setuid(Constants::FOUNDATION_UID);

    std::string emptyDir;
    ErrCode ret = InstalldClient::GetInstance()->ClearDir(emptyDir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    setuid(uid);
}

/**
 * @tc.number: BmsInstalldClientTest_ClearDir_0400
 * @tc.name: ClearDir_0400
 * @tc.desc: ClearDir failed testcase, not exit dir
 */
HWTEST_F(BmsInstalldClientTest, ClearDir_0400, TestSize.Level0)
{
    uid_t uid = getuid();
    setuid(Constants::FOUNDATION_UID);

    std::string notExistDir = "/bms/not/exist/dir";
    ErrCode ret = InstalldClient::GetInstance()->ClearDir(notExistDir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    setuid(uid);
}

/**
 * @tc.number: BmsInstalldClientTest_ClearDir_0500
 * @tc.name: ClearDir_0500
 * @tc.desc: ClearDir failed testcase, not dir
 */
HWTEST_F(BmsInstalldClientTest, ClearDir_0500, TestSize.Level0)
{
    uid_t uid = getuid();
    setuid(Constants::FOUNDATION_UID);

    // create file
    std::string tmpFile = "/data/app/el1/bundle/public/bms-test-file.txt";
    std::ofstream ofs(tmpFile);
    if (ofs.is_open()) {
        ofs << "test" << std::endl;
        ofs.close();
    } else {
        EXPECT_TRUE(false);
    }
    // expect file exist
    struct stat st;
    int32_t ret = stat(tmpFile.c_str(), &st);
    EXPECT_EQ(ret, 0);
    // clear dir
    ErrCode clearRet = InstalldClient::GetInstance()->ClearDir(tmpFile, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(clearRet, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    (void)std::remove(tmpFile.c_str());
    setuid(uid);
}

/**
 * @tc.number: BmsInstalldClientTest_BatchGetBundleStats_0100
 * @tc.name: BatchGetBundleStats
 * @tc.desc: Test whether BatchGetBundleStats is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_BatchGetBundleStats_0100, TestSize.Level1)
{
    const std::vector<std::string> bundleNames = {"com.example.bundlekit.test"};
    std::vector<BundleStorageStats> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(10000);
    const std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap = {{"com.example.bundlekit.test", uids}};
    auto ret = installClient_->BatchGetBundleStats(bundleNames, uidMap, bundleStats);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_BatchGetBundleStats_0200
 * @tc.name: BatchGetBundleStats
 * @tc.desc: Test BatchGetBundleStats bundleNames is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_BatchGetBundleStats_0200, TestSize.Level1)
{
    const std::vector<std::string> bundleNames = {};
    std::vector<BundleStorageStats> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(10000);
    const std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap = {{"com.example.bundlekit.test", uids}};
    auto ret = installClient_->BatchGetBundleStats(bundleNames, uidMap, bundleStats);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_BatchGetBundleStats_0300
 * @tc.name: BatchGetBundleStats
 * @tc.desc: Test BatchGetBundleStats uidMap is empty.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_BatchGetBundleStats_0300, TestSize.Level1)
{
    const std::vector<std::string> bundleNames = {"com.example.bundlekit.test"};
    std::vector<BundleStorageStats> bundleStats;
    const std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap = {};
    auto ret = installClient_->BatchGetBundleStats(bundleNames, uidMap, bundleStats);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_SetArkStartupCacheApl_0100
 * @tc.name: SetArkStartupCacheApl
 * @tc.desc: Test whether SetArkStartupCacheApl is called normally.(dir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetArkStartupCacheApl_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0200 start";
    std::string dir = EMPTY_STRING;
    ErrCode result = installClient_->SetArkStartupCacheApl(EMPTY_STRING, dir);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetDirApl_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_RestoreconPath_0100
 * @tc.name: RestoreconPath
 * @tc.desc: Test whether RestoreconPath is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_RestoreconPath_0100, TestSize.Level1)
{
    const std::string arkWebName = OHOS::system::GetParameter("persist.arkwebcore.package_name", "");
    const std::string arkWebLibPath = "/data/app/el1/bundle/public/" + arkWebName + "/libs/arm64/";
    ErrCode result =
        installClient_->RestoreconPath(arkWebLibPath, arkWebName, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ResetBmsDBSecurity_0100
 * @tc.name: ResetBmsDBSecurity
 * @tc.desc: Test whether ResetBmsDBSecurity is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ResetBmsDBSecurity_0100, TestSize.Level1)
{
    ErrCode result = installClient_->ResetBmsDBSecurity();
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPluginDirWhenUpdate_0100
 * @tc.name: CopyPluginDirWhenUpdate
 * @tc.desc: Test whether CopyPluginDirWhenUpdate is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPluginDirWhenUpdate_0100, TestSize.Level1)
{
    ErrCode result = installClient_->CopyPluginDirWhenUpdate(BUNDLE_NAME);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPluginDirWhenUpdate_0200
 * @tc.name: CopyPluginDirWhenUpdate
 * @tc.desc: Test client-side validation for empty bundleName.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPluginDirWhenUpdate_0200, TestSize.Level1)
{
    ErrCode result = installClient_->CopyPluginDirWhenUpdate("");
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_SetArkStartupCacheApl_0200
 * @tc.name: SetArkStartupCacheApl
 * @tc.desc: Test client-side validation for empty bundleName.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SetArkStartupCacheApl_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetArkStartupCacheApl_0200 start";
    std::string bundleName = EMPTY_STRING;
    std::string dir = "/data/app/el1/100/system_optimize/com.example.test";
    ErrCode result = installClient_->SetArkStartupCacheApl(bundleName, dir);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_SetArkStartupCacheApl_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CleanBundleDataDir_0300
 * @tc.name: CleanBundleDataDir
 * @tc.desc: Test client-side validation for empty bundleName and negative userId.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CleanBundleDataDir_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CleanBundleDataDir_0300 start";
    std::string bundleDir = "/data/app/el2/100/base/com.example.test/cache";
    std::string bundleName = EMPTY_STRING;
    int32_t userId = 100;
    ErrCode result = installClient_->CleanBundleDataDir(bundleDir, bundleName, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    bundleName = "com.example.test";
    userId = -1;
    result = installClient_->CleanBundleDataDir(bundleDir, bundleName, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CleanBundleDataDir_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_DeleteOldCacheFiles_0100
 * @tc.name: DeleteOldCacheFiles
 * @tc.desc: Test client-side validation for empty paths.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_DeleteOldCacheFiles_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_DeleteOldCacheFiles_0100 start";
    std::vector<std::string> paths;
    uint64_t cacheSize = 0;
    uint64_t cleanedSize = 0;
    ErrCode result = installClient_->DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    paths.push_back("/data/app/el2/100/base/com.example.test/cache");
    result = installClient_->DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_DeleteOldCacheFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetCacheDiskUsageFromPath_0100
 * @tc.name: DeleteOldCacheFiles
 * @tc.desc: Test client-side validation for empty paths.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetCacheDiskUsageFromPath_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_DeleteOldCacheFiles_0100 start";
    std::vector<std::string> paths;
    int64_t statSize = 0;
    ErrCode result = installClient_->GetCacheDiskUsageFromPath(paths, statSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    paths.push_back("/data/app/el2/100/base/com.example.test/cache");
    result = installClient_->GetCacheDiskUsageFromPath(paths, statSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_DeleteOldCacheFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CheckExternalSourcePluginSwitch_0100
 * @tc.name: CheckExternalSourcePluginSwitch
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CheckExternalSourcePluginSwitch_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CheckExternalSourcePluginSwitch_0100 start";
    int32_t outSwitchStatus = 0;
    ErrCode result = installClient_->CheckExternalSourcePluginSwitch(outSwitchStatus);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);

    outSwitchStatus = 1;
    result = installClient_->CheckExternalSourcePluginSwitch(outSwitchStatus);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CheckExternalSourcePluginSwitch_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractHapModuleFiles_0400
 * @tc.name: ExtractHapModuleFiles
 * @tc.desc: Test ExtractHapModuleFiles with empty hapCopySubDir and hapSrcPath returns error
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractHapModuleFiles_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractHapModuleFiles_0400 start";
    HapModuleExtractParam param;
    param.bundleName = BUNDLE_NAME;
    param.moduleName = "entry";
    ErrCode result = installClient_->ExtractHapModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractHapModuleFiles_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractHapModuleFiles_0500
 * @tc.name: ExtractHapModuleFiles
 * @tc.desc: Test ExtractHapModuleFiles with hapSrcPath calls service
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractHapModuleFiles_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractHapModuleFiles_0500 start";
    HapModuleExtractParam param;
    param.bundleName = BUNDLE_NAME;
    param.moduleName = "entry";
    param.hapSrcPath = "/system/app/com.example.test/entry.hap";
    ErrCode result = installClient_->ExtractHapModuleFiles(param);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ExtractHapModuleFiles, param));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractHapModuleFiles_0500 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPgoFile_0100
 * @tc.name: CopyPgoFile
 * @tc.desc: Test whether CopyPgoFile is called normally.(pgoFileName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPgoFile_0100, TestSize.Level1)
{
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = "moduleName";
    std::string pgoFileName = EMPTY_STRING;
    std::string pgoFileDir = "dir";
    int32_t userId = USERID;
    ErrCode result = installClient_->CopyPgoFile(bundleName, moduleName, pgoFileName, pgoFileDir, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPgoFile_0200
 * @tc.name: CopyPgoFile
 * @tc.desc: Test whether CopyPgoFile is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPgoFile_0200, TestSize.Level1)
{
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = "moduleName";
    std::string pgoFileName = "module.ap";
    std::string pgoFileDir = "dir";
    int32_t userId = USERID;
    ErrCode result = installClient_->CopyPgoFile(bundleName, moduleName, pgoFileName, pgoFileDir, userId);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopyPgoFile,
        bundleName, moduleName, pgoFileName, pgoFileDir, userId));
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPgoFile_0300
 * @tc.name: CopyPgoFile
 * @tc.desc: Test whether CopyPgoFile is called normally.(bundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPgoFile_0300, TestSize.Level1)
{
    std::string bundleName = EMPTY_STRING;
    std::string moduleName = "moduleName";
    std::string pgoFileName = "module.ap";
    std::string pgoFileDir = "dir";
    int32_t userId = USERID;
    ErrCode result = installClient_->CopyPgoFile(bundleName, moduleName, pgoFileName, pgoFileDir, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPgoFile_0400
 * @tc.name: CopyPgoFile
 * @tc.desc: Test whether CopyPgoFile is called normally.(moduleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPgoFile_0400, TestSize.Level1)
{
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = EMPTY_STRING;
    std::string pgoFileName = "module.ap";
    std::string pgoFileDir = "dir";
    int32_t userId = USERID;
    ErrCode result = installClient_->CopyPgoFile(bundleName, moduleName, pgoFileName, pgoFileDir, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyPgoFile_0500
 * @tc.name: CopyPgoFile
 * @tc.desc: Test whether CopyPgoFile is called normally.(pgoFileDir is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyPgoFile_0500, TestSize.Level1)
{
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = "moduleName";
    std::string pgoFileName = "module.ap";
    std::string pgoFileDir = EMPTY_STRING;
    int32_t userId = USERID;
    ErrCode result = installClient_->CopyPgoFile(bundleName, moduleName, pgoFileName, pgoFileDir, userId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CheckHspPluginCertValidity_0100
 * @tc.name: CheckHspPluginCertValidity
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CheckHspPluginCertValidity_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CheckHspPluginCertValidity_0100 start";
    std::string bundleName = "testBundle";
    int32_t sessionId = 0;
    ErrCode result = installClient_->CheckHspPluginCertValidity(bundleName, sessionId);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CheckHspPluginCertValidity_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyExtendProfileFileInvalidParams_0100
 * @tc.name: CopyExtendProfileFileInvalidParams
 * @tc.desc: Verify CopyExtendProfileFile rejects invalid parameters.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyExtendProfileFileInvalidParams_0100,
    TestSize.Level1)
{
    EXPECT_EQ(installClient_->CopyExtendProfileFile(BUNDLE_NAME, EMPTY_STRING, false),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(installClient_->CopyExtendProfileFile(EMPTY_STRING, "profile.json", false),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyExtendProfileFileProxyError_0100
 * @tc.name: CopyExtendProfileFileProxyError
 * @tc.desc: Verify CopyExtendProfileFile returns proxy error when service is unavailable.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyExtendProfileFileProxyError_0100,
    Function | SmallTest | Level0)
{
    ASSERT_NE(installClient_, nullptr);

    EXPECT_EQ(installClient_->CopyExtendProfileFile(TEST_BUNDLE_NAME, "manifest.json", false),
        ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtendResourceInterfacesInvalidParams_0100
 * @tc.name: ExtendResourceInterfacesInvalidParams
 * @tc.desc: Verify extend resource interfaces reject invalid parameters.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtendResourceInterfacesInvalidParams_0100,
    TestSize.Level1)
{
    EXPECT_EQ(installClient_->CopyExtendResourceFile(BUNDLE_NAME, EMPTY_STRING),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(installClient_->CopyExtendResourceFile(EMPTY_STRING, MODULE_NAME),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_SceneInterfaces_0200
 * @tc.name: test scene-specific installd IPC
 * @tc.desc: Verify fixed IPC codes and proxy-to-host dispatch for all new interfaces.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_SceneInterfaces_0200, Function | SmallTest | Level0)
{
    ASSERT_NE(installClient_, nullptr);
    EXPECT_EQ(installClient_->CopyExtendResourceFile(TEST_BUNDLE_NAME, "entry"),
        ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_GetAppDataDirCategorySizes_0100
 * @tc.name: empty bundleName returns PARAM_ERROR
 * @tc.desc: 1. bundleName is empty
 *           2. client rejects before IPC, returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetAppDataDirCategorySizes_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetAppDataDirCategorySizes_0100 start";
    int64_t cacheSize = 0;
    int64_t filesSize = 0;
    int64_t databaseSize = 0;
    ErrCode result = installClient_->GetAppDataDirCategorySizes("", 0, 100, 30,
        cacheSize, filesSize, databaseSize);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetAppDataDirCategorySizes_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0100
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.(hostBundleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0100 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = EMPTY_STRING;
    param.bundleNameWithTime = BUNDLE_NAME;
    param.moduleName = MODULE_NAME;
    param.bundlePath = SRC_PATH;
    param.nativeLibraryPath = TARGET_SO_PATH;
    param.cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0200
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.(bundleNameWithTime is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0200 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = BUNDLE_NAME;
    param.bundleNameWithTime = EMPTY_STRING;
    param.moduleName = MODULE_NAME;
    param.bundlePath = SRC_PATH;
    param.nativeLibraryPath = TARGET_SO_PATH;
    param.cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0300
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.(moduleName is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0300 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = BUNDLE_NAME;
    param.bundleNameWithTime = BUNDLE_NAME;
    param.moduleName = EMPTY_STRING;
    param.bundlePath = SRC_PATH;
    param.nativeLibraryPath = TARGET_SO_PATH;
    param.cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0400
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.(bundlePath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0400 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = BUNDLE_NAME;
    param.bundleNameWithTime = BUNDLE_NAME;
    param.moduleName = MODULE_NAME;
    param.bundlePath = EMPTY_STRING;
    param.nativeLibraryPath = TARGET_SO_PATH;
    param.cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0500
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.(nativeLibraryPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0500 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = BUNDLE_NAME;
    param.bundleNameWithTime = BUNDLE_NAME;
    param.moduleName = MODULE_NAME;
    param.bundlePath = SRC_PATH;
    param.nativeLibraryPath = EMPTY_STRING;
    param.cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0500 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0600
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.(cpuAbi is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0600, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0600 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = BUNDLE_NAME;
    param.bundleNameWithTime = BUNDLE_NAME;
    param.moduleName = MODULE_NAME;
    param.bundlePath = SRC_PATH;
    param.nativeLibraryPath = TARGET_SO_PATH;
    param.cpuAbi = EMPTY_STRING;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0600 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractPluginModuleFiles_0700
 * @tc.name: ExtractPluginModuleFiles
 * @tc.desc: Test whether ExtractPluginModuleFiles is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractPluginModuleFiles_0700, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0700 start";
    ExtractModuleFilesParam param;
    param.hostBundleName = BUNDLE_NAME;
    param.bundleNameWithTime = BUNDLE_NAME;
    param.moduleName = MODULE_NAME;
    param.bundlePath = SRC_PATH;
    param.nativeLibraryPath = TARGET_SO_PATH;
    param.cpuAbi = CPU_ABI;
    ErrCode result = installClient_->ExtractPluginModuleFiles(param);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ExtractPluginModuleFiles, param));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractPluginModuleFiles_0700 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractServiceModuleFiles_0100
 * @tc.name: ExtractServiceModuleFiles
 * @tc.desc: Test ExtractServiceModuleFiles with empty bundleName returns error
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractServiceModuleFiles_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractServiceModuleFiles_0100 start";
    ExtractModuleFilesParam param;
    param.bundleName = "";
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    ErrCode result = installClient_->ExtractServiceModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractServiceModuleFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractServiceModuleFiles_0200
 * @tc.name: ExtractServiceModuleFiles
 * @tc.desc: Test ExtractServiceModuleFiles with empty moduleName returns error
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractServiceModuleFiles_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractServiceModuleFiles_0200 start";
    ExtractModuleFilesParam param;
    param.bundleName = BUNDLE_NAME;
    param.moduleName = "";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    ErrCode result = installClient_->ExtractServiceModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractServiceModuleFiles_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractServiceModuleFiles_0300
 * @tc.name: ExtractServiceModuleFiles
 * @tc.desc: Test ExtractServiceModuleFiles with valid param calls service
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractServiceModuleFiles_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractServiceModuleFiles_0300 start";
    ExtractModuleFilesParam param;
    param.bundleName = BUNDLE_NAME;
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    ErrCode result = installClient_->ExtractServiceModuleFiles(param);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ExtractServiceModuleFiles, param));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractServiceModuleFiles_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractSharedModuleFiles_0100
 * @tc.name: ExtractSharedModuleFiles
 * @tc.desc: Test whether ExtractSharedModuleFiles is called normally.(bundleName is empty)
*/
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractSharedModuleFiles_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0100 start";
    ExtractModuleFilesParam param;
    param.bundleName = "";
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    ErrCode result = installClient_->ExtractSharedModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractSharedModuleFiles_0200
 * @tc.name: ExtractSharedModuleFiles
 * @tc.desc: Test whether ExtractSharedModuleFiles is called normally.(moduleName is empty)
*/
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractSharedModuleFiles_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0200 start";
    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = "";
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    ErrCode result = installClient_->ExtractSharedModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractSharedModuleFiles_0300
 * @tc.name: ExtractSharedModuleFiles
 * @tc.desc: Test whether ExtractSharedModuleFiles is called normally.(bundlePath is empty)
*/
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractSharedModuleFiles_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0300 start";
    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = "";
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    ErrCode result = installClient_->ExtractSharedModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractSharedModuleFiles_0400
 * @tc.name: ExtractSharedModuleFiles
 * @tc.desc: Test whether ExtractSharedModuleFiles is called normally.(nativeLibraryPath is empty)
*/
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractSharedModuleFiles_0400, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0400 start";
    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = "";
    param.cpuAbi = TEST_CPU_ABI;
    ErrCode result = installClient_->ExtractSharedModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0400 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractSharedModuleFiles_0500
 * @tc.name: ExtractSharedModuleFiles
 * @tc.desc: Test whether ExtractSharedModuleFiles is called normally.(cpuAbi is empty)
*/
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractSharedModuleFiles_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0500 start";
    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = "";
    ErrCode result = installClient_->ExtractSharedModuleFiles(param);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0500 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractSharedModuleFiles_0600
 * @tc.name: ExtractSharedModuleFiles
 * @tc.desc: Test whether ExtractSharedModuleFiles is called normally.
*/
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractSharedModuleFiles_0600, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0600 start";
    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    ErrCode result = installClient_->ExtractSharedModuleFiles(param);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::ExtractSharedModuleFiles, param));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ExtractSharedModuleFiles_0600 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractNPAPIPlugin_0100
 * @tc.name: ExtractNPAPIPlugin
 * @tc.desc: empty params
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractNPAPIPlugin_0100, TestSize.Level1)
{
    ErrCode result = installClient_->ExtractNPAPIPlugin("", "entry", "/data/test.hap", 100);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyHqfFileInvalidParams_0100
 * @tc.name: CopyHqfFileInvalidParams
 * @tc.desc: Verify CopyHqfFile rejects invalid parameters.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyHqfFileInvalidParams_0100, TestSize.Level1)
{
    QuickFixTargetParam patchTarget;
    patchTarget.type = QuickFixType::PATCH;
    EXPECT_EQ(installClient_->CopyHqfFile(EMPTY_STRING, MODULE_NAME, "entry.hqf", 1, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(installClient_->CopyHqfFile(BUNDLE_NAME, EMPTY_STRING, "entry.hqf", 1, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(installClient_->CopyHqfFile(BUNDLE_NAME, MODULE_NAME, EMPTY_STRING, 1, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    QuickFixTargetParam unknownTarget;
    EXPECT_EQ(installClient_->CopyHqfFile(BUNDLE_NAME, MODULE_NAME, "entry.hqf", 1, unknownTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    QuickFixTargetParam invalidHotReloadTarget;
    invalidHotReloadTarget.type = QuickFixType::HOT_RELOAD;
    invalidHotReloadTarget.targetPathSuffix = "suffix";
    EXPECT_EQ(installClient_->CopyHqfFile(
        BUNDLE_NAME, MODULE_NAME, "entry.hqf", 1, invalidHotReloadTarget),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyHqfFileProxyError_0100
 * @tc.name: CopyHqfFileProxyError
 * @tc.desc: Verify CopyHqfFile returns proxy error when service is unavailable.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyHqfFileProxyError_0100, Function | SmallTest | Level0)
{
    ASSERT_NE(installClient_, nullptr);
    QuickFixTargetParam patchTarget;
    patchTarget.type = QuickFixType::PATCH;
    EXPECT_EQ(installClient_->CopyHqfFile(TEST_BUNDLE_NAME, "entry", "entry.hqf", 1, patchTarget),
        ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractQuickFixRes_0100
 * @tc.name: ExtractQuickFixRes
 * @tc.desc: empty params
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractQuickFixRes_0100, TestSize.Level1)
{
    ErrCode result = installClient_->ExtractQuickFixRes("", "entry", "/data/test.hqf", false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyHapToInstallPath_0100
 * @tc.name: CopyHapToInstallPath
 * @tc.desc: Test whether CopyHapToInstallPath is called normally.(srcHapPath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyHapToInstallPath_0100, TestSize.Level1)
{
    CopyHapToInstallPathParam copyHapToInstallPathParam;
    copyHapToInstallPathParam.bundleName = BUNDLE_NAME;
    copyHapToInstallPathParam.moduleName = "moduleName";
    copyHapToInstallPathParam.hapFileName = "module.hap";
    ErrCode result = installClient_->CopyHapToInstallPath(copyHapToInstallPathParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyHapToInstallPath_0200
 * @tc.name: CopyHapToInstallPath
 * @tc.desc: Test whether CopyHapToInstallPath is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyHapToInstallPath_0200, TestSize.Level1)
{
    CopyHapToInstallPathParam copyHapToInstallPathParam;
    copyHapToInstallPathParam.bundleName = BUNDLE_NAME;
    copyHapToInstallPathParam.moduleName = "moduleName";
    copyHapToInstallPathParam.hapFileName = "module.hap";
    copyHapToInstallPathParam.srcHapPath = "/data/service/el1/public/bms/bundle_manager_service/module.hap";
    copyHapToInstallPathParam.isUpdate = true;
    copyHapToInstallPathParam.isFeatureNeedUninstall = false;
    copyHapToInstallPathParam.signatureFileSubPath = "timestamp_count/moduleName";
    copyHapToInstallPathParam.signatureFileName = "module.sig";
    ErrCode result = installClient_->CopyHapToInstallPath(copyHapToInstallPathParam);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopyHapToInstallPath, copyHapToInstallPathParam));
}

/**
 * @tc.number: BmsInstalldClientTest_CreateDirParamHasDriverExtension_0100
 * @tc.name: CreateDirParam hasDriverExtension serialization
 * @tc.desc: Verify hasDriverExtension field survives Marshalling/ReadFromParcel round-trip
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateDirParamHasDriverExtension_0100, TestSize.Level1)
{
    CreateDirParam param;
    param.bundleName = "com.example.driver";
    param.userId = 100;
    param.uid = 12400;
    param.gid = 12400;
    param.appIndex = 0;
    param.hasDriverExtension = true;
    param.isContainsEl5Dir = false;
    param.hasInputMethodExtension = false;

    Parcel parcel;
    bool writeResult = param.Marshalling(parcel);
    EXPECT_TRUE(writeResult);

    parcel.SetDataCapacity(parcel.GetDataCapacity());
    parcel.SetDataSize(parcel.GetDataSize());
    CreateDirParam *readParam = CreateDirParam::Unmarshalling(parcel);
    EXPECT_NE(readParam, nullptr);
    if (readParam != nullptr) {
        EXPECT_EQ(readParam->hasDriverExtension, true);
        EXPECT_EQ(readParam->bundleName, "com.example.driver");
        EXPECT_EQ(readParam->userId, 100);
        delete readParam;
    }
}

/**
 * @tc.number: BmsInstalldClientTest_CreateDirParamHasDriverExtension_0200
 * @tc.name: CreateDirParam hasDriverExtension serialization (false)
 * @tc.desc: Verify hasDriverExtension=false survives Marshalling/ReadFromParcel round-trip
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CreateDirParamHasDriverExtension_0200, TestSize.Level1)
{
    CreateDirParam param;
    param.bundleName = "com.example.normal";
    param.hasDriverExtension = false;

    Parcel parcel;
    bool writeResult = param.Marshalling(parcel);
    EXPECT_TRUE(writeResult);

    CreateDirParam *readParam = CreateDirParam::Unmarshalling(parcel);
    EXPECT_NE(readParam, nullptr);
    if (readParam != nullptr) {
        EXPECT_EQ(readParam->hasDriverExtension, false);
        delete readParam;
    }
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractArkNative_0100
 * @tc.name: ExtractArkNative
 * @tc.desc: empty params
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractArkNative_0100, TestSize.Level1)
{
    ErrCode result = installClient_->ExtractArkNative("", "entry", "/data/test.hap", "arm64-v8a", false, false, 100);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_ExtractArkProfile_0100
 * @tc.name: ExtractArkProfile
 * @tc.desc: empty params
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ExtractArkProfile_0100, TestSize.Level1)
{
    ErrCode result = installClient_->ExtractArkProfile("", "entry", "/data/test.hap", 100);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsInstalldClientTest_CopyAbcFile_0100
 * @tc.name: CopyAbcFile
 * @tc.desc: Test whether CopyAbcFile is called normally.(abcRelativePath is empty)
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyAbcFile_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyAbcFile_0100 start";
    std::string bundleName = BUNDLE_NAME;
    int32_t userId = USERID;
    std::string abcRelativePath = EMPTY_STRING;
    ErrCode result = installClient_->CopyAbcFile(bundleName, userId, abcRelativePath);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyAbcFile_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_CopyAbcFile_0200
 * @tc.name: CopyAbcFile
 * @tc.desc: Test whether CopyAbcFile is called normally.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_CopyAbcFile_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyAbcFile_0200 start";
    std::string bundleName = BUNDLE_NAME;
    int32_t userId = USERID;
    std::string abcRelativePath = "modules.abc";
    ErrCode result = installClient_->CopyAbcFile(bundleName, userId, abcRelativePath);
    EXPECT_EQ(result, installClient_->CallService(&IInstalld::CopyAbcFile, bundleName, userId, abcRelativePath));
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_CopyAbcFile_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetEnterpriseCertInfo_0100
 * @tc.name: GetEnterpriseCertInfo
 * @tc.desc: call GetEnterpriseCertInfo with empty certPath.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetEnterpriseCertInfo_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetEnterpriseCertInfo_0100 start";
    ASSERT_NE(installClient_, nullptr);
    std::string certPath = "";
    EnterpriseCertInfo certInfo;
    ErrCode result = installClient_->GetEnterpriseCertInfo(certPath, certInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetEnterpriseCertInfo_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetEnterpriseCertInfo_0200
 * @tc.name: GetEnterpriseCertInfo
 * @tc.desc: call GetEnterpriseCertInfo with too long certPath.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetEnterpriseCertInfo_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetEnterpriseCertInfo_0200 start";
    ASSERT_NE(installClient_, nullptr);
    std::string certPath(Constants::BMS_MAX_PATH_LENGTH + 1, 'a');
    EnterpriseCertInfo certInfo;
    ErrCode result = installClient_->GetEnterpriseCertInfo(certPath, certInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetEnterpriseCertInfo_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_GetEnterpriseCertInfo_0300
 * @tc.name: GetEnterpriseCertInfo
 * @tc.desc: call GetEnterpriseCertInfo with valid format certPath which does not exist.
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_GetEnterpriseCertInfo_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetEnterpriseCertInfo_0300 start";
    ASSERT_NE(installClient_, nullptr);
    std::string certPath =
        "/data/service/el1/public/bms/bundle_manager_service/certificates/enterprise/100/not_exist.cer";
    EnterpriseCertInfo certInfo;
    ErrCode result = installClient_->GetEnterpriseCertInfo(certPath, certInfo);
    EXPECT_NE(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_GetEnterpriseCertInfo_0300 end";
}

/**
 * @tc.number: BmsInstalldClientTest_MoveHapToInstallDirParam_0100
 * @tc.name: MoveHapToInstallDirParam serialization
 * @tc.desc: Verify every field of MoveHapToInstallDirParam survives Marshalling/Unmarshalling round-trip
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveHapToInstallDirParam_0100, TestSize.Level1)
{
    MoveHapToInstallDirParam param;
    param.bundleName = BUNDLE_NAME;
    param.modulePackage = "entry";
    param.hapFileName = "entry.hap";
    param.isUpdate = true;
    param.isFeatureNeedUninstall = true;

    Parcel parcel;
    EXPECT_TRUE(param.Marshalling(parcel));
    parcel.SetDataCapacity(parcel.GetDataCapacity());
    parcel.SetDataSize(parcel.GetDataSize());
    std::unique_ptr<MoveHapToInstallDirParam> readParam(MoveHapToInstallDirParam::Unmarshalling(parcel));
    ASSERT_NE(readParam, nullptr);
    EXPECT_EQ(readParam->bundleName, param.bundleName);
    EXPECT_EQ(readParam->modulePackage, param.modulePackage);
    EXPECT_EQ(readParam->hapFileName, param.hapFileName);
    EXPECT_TRUE(readParam->isUpdate);
    EXPECT_TRUE(readParam->isFeatureNeedUninstall);
}

/**
 * @tc.number: BmsInstalldClientTest_MoveHapToInstallDirParam_0200
 * @tc.name: MoveHapToInstallDirParam serialization (default values)
 * @tc.desc: Verify the default bool values of MoveHapToInstallDirParam survive the round-trip
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_MoveHapToInstallDirParam_0200, TestSize.Level1)
{
    MoveHapToInstallDirParam param;
    param.bundleName = BUNDLE_NAME;
    param.hapFileName = "library.hsp";

    Parcel parcel;
    EXPECT_TRUE(param.Marshalling(parcel));
    std::unique_ptr<MoveHapToInstallDirParam> readParam(MoveHapToInstallDirParam::Unmarshalling(parcel));
    ASSERT_NE(readParam, nullptr);
    EXPECT_EQ(readParam->bundleName, BUNDLE_NAME);
    EXPECT_EQ(readParam->hapFileName, "library.hsp");
    EXPECT_FALSE(readParam->isUpdate);
    EXPECT_FALSE(readParam->isFeatureNeedUninstall);
}

/**
 * @tc.number: BmsInstalldClientTest_ResolveVnodePath_0100
 * @tc.name: ResolveVnodePath
 * @tc.desc: Test ResolveVnodePath returns PARAM_ERROR when vnode is 0 (param check, no proxy needed).
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ResolveVnodePath_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResolveVnodePath_0100 start";
    ASSERT_NE(installClient_, nullptr);
    std::string path;
    ErrCode result = installClient_->ResolveVnodePath(0, path);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResolveVnodePath_0100 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ResolveVnodePath_0200
 * @tc.name: ResolveVnodePath
 * @tc.desc: Test ResolveVnodePath returns GET_PROXY_ERROR when proxy is unavailable (valid vnode reaches CallService).
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ResolveVnodePath_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResolveVnodePath_0200 start";
    ASSERT_NE(installClient_, nullptr);
    std::string path;
    ErrCode result = installClient_->ResolveVnodePath(12345, path);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResolveVnodePath_0200 end";
}

/**
 * @tc.number: BmsInstalldClientTest_ResolveVnodePath_0300
 * @tc.name: ResolveVnodePath
 * @tc.desc: Test ResolveVnodePath with a large vnode still reaches CallService (GET_PROXY_ERROR, not PARAM_ERROR).
 */
HWTEST_F(BmsInstalldClientTest, BmsInstalldClientTest_ResolveVnodePath_0300, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResolveVnodePath_0300 start";
    ASSERT_NE(installClient_, nullptr);
    std::string path;
    ErrCode result = installClient_->ResolveVnodePath(999999999998ULL, path);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
    GTEST_LOG_(INFO) << "BmsInstalldClientTest_ResolveVnodePath_0300 end";
}

} // namespace AppExecFwk
} // namespace OHOS
