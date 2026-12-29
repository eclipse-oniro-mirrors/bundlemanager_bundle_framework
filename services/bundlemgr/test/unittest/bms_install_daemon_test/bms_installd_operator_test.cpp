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

#include <cstdio>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <gtest/gtest.h>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

#include "bundle_util.h"
#include "bundle_constants.h"
#include "bundle_extractor.h"
#include "bundle_service_constants.h"
#include "directory_ex.h"
#include "file_ex.h"
#include "hnp_api.h"
#define private public
#include "installd/installd_operator.h"
#undef private
#include "ipc/extract_hnp_files_param.h"
#include "ipc/install_hnp_param.h"
#include "parameters.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace {
// Capture sink for the NativeInstallHnp stub below; the stub definition in
// this TU shadows the real libhnpapi symbol at link time, keeping the
// ProcessBundleInstallNative tests hermetic (the real entry would touch
// /data and the appspawn runtime).
HapInfo g_lastNativeInstallHapInfo = {};
bool g_nativeInstallHnpCalled = false;
}

extern "C" int NativeInstallHnp(const char *userId, const char *hnpRootPath, const HapInfo *hapInfo,
    int installOptions, int32_t sessionId)
{
    (void)userId;
    (void)hnpRootPath;
    (void)installOptions;
    (void)sessionId;
    if (hapInfo == nullptr) {
        return -1;
    }
    g_lastNativeInstallHapInfo = *hapInfo;
    g_nativeInstallHnpCalled = true;
    return 0;
}

namespace OHOS {
namespace {
const std::string TEST_STRING = "testString";
const std::string TEST_OTHER_BUNDLE_NAME = "com.example.testOther";
const std::string TEST_BUNDLE_NAME = "com.example.testOperator";
const std::string TEST_BUNDLE_PATCH = "/data/app/el1/bundle/public/com.example.testOperator/";
const std::string HQF_PATCH_PATH = "/patch";
const std::string VERIFY_FILE_PATH = "/abcs/";
const std::string BASE_SKILL_DIR = "/data/app/el1/bundle/public/skills";
const std::string APP_EL1_PATH = "/data/app/el1";
const std::string APP_EL2_PATH = "/data/app/el2";
const std::string APP_EL3_PATH = "/data/app/el3";
const std::string APP_EL4_PATH = "/data/app/el4";
const std::string ARK_PROFILE_PATH = "/aot_compiler/ark_profile/";
const std::string SERVICE_EL2_PATH = "/data/service/el2/";
const std::string SYSTEM_OPTIMIZE_DIR = "/system_optimize/";
const std::string BUNDLE_BACKUP_KEEP_DIR = "/.backup";
const std::string HMDFS_CLOUD_DATA_PATH = "/hmdfs/cloud/data/";
const std::string PGO_DIR_PATH = "/data/local/pgo/";
const std::string LIBS_TMP_DIR = "libs+tmp";
const std::string DEPRECATED_ARK_CACHE_PATH = "/data/local/ark-cache";
const std::string DEPRECATED_ARK_PROFILE_PATH = "/data/local/ark-profile";
const std::string PGO_FILE_PATH = "pgo_files";
const std::string VERIFY_FILE_SUFFIX = ".abc";
const std::string FRAMEWORK_ARK_CACHE_PATH = "framework_ark_cache/";
const std::string TEST_REMOVE_PATH = "/data/app/el2/100/sharefiles/test";
}; // namespace
class BmsInstalldOperatorTest : public testing::Test {
public:
    BmsInstalldOperatorTest();
    ~BmsInstalldOperatorTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

BmsInstalldOperatorTest::BmsInstalldOperatorTest()
{}

BmsInstalldOperatorTest::~BmsInstalldOperatorTest()
{}

void BmsInstalldOperatorTest::SetUpTestCase()
{
}

void BmsInstalldOperatorTest::TearDownTestCase()
{}

void BmsInstalldOperatorTest::SetUp()
{}

void BmsInstalldOperatorTest::TearDown()
{}

/**
 * @tc.number: InstalldOperatorTest_0100
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetSameLevelTmpPath of InstalldOperator
*/
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0100, Function | SmallTest | Level0)
{
    std::string path;
    auto ret = InstalldOperator::GetSameLevelTmpPath(path);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);

    path = "data/";
    EXPECT_NO_THROW(InstalldOperator::GetSameLevelTmpPath(path));
}

/**
 * @tc.number: InstalldOperatorTest_0200
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling RenameFile of InstalldOperator
*/
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0200, Function | SmallTest | Level0)
{
    std::string oldPath = "data/test";
    std::string newPath = "wrongPath/";
    auto ret = InstalldOperator::RenameFile(oldPath, newPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InstalldOperatorTest_0300
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GenerateKeyId of InstalldOperator
*/
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0300, Function | SmallTest | Level0)
{
    EncryptionParam encryptionParam;
    encryptionParam.encryptionDirType = EncryptionDirType::GROUP;
    std::string keyId;
    EXPECT_NO_THROW(InstalldOperator::GenerateKeyId(encryptionParam, keyId));
}

/**
 * @tc.number: InstalldOperatorTest_0001
 * @tc.name: test function of SetKeyIdPolicy
 * @tc.desc: 1. calling SetKeyIdPolicy of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0001, Function | SmallTest | Level0)
{
    EncryptionParam encryptionParam;
    encryptionParam.encryptionDirType = EncryptionDirType::APP;
    std::string keyId = "testKeyId";
    EXPECT_NO_THROW(InstalldOperator::SetKeyIdPolicy(encryptionParam, keyId));

    encryptionParam.encryptionDirType = EncryptionDirType::GROUP;
    EXPECT_NO_THROW(InstalldOperator::SetKeyIdPolicy(encryptionParam, keyId));
}

/**
 * @tc.number: InstalldOperatorTest_0002
 * @tc.name: test function of DeleteKeyId
 * @tc.desc: 1. calling DeleteKeyId of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0002, Function | SmallTest | Level0)
{
    EncryptionParam encryptionParam;
    encryptionParam.encryptionDirType = EncryptionDirType::APP;
    EXPECT_NO_THROW(InstalldOperator::DeleteKeyId(encryptionParam));

    encryptionParam.encryptionDirType = EncryptionDirType::GROUP;
    EXPECT_NO_THROW(InstalldOperator::DeleteKeyId(encryptionParam));
}

/**
 * @tc.number: InstalldOperatorTest_0003
 * @tc.name: test function of MigrateData
 * @tc.desc: 1. calling MigrateData of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0003, Function | SmallTest | Level0)
{
    std::vector<std::string> sourcePaths;
    std::string destinationPath;
    EXPECT_NO_THROW(InstalldOperator::MigrateData(sourcePaths, destinationPath));
    sourcePaths.push_back("/data/test/sourcePath/test.txt");
    sourcePaths.push_back("/data/test/sourcePath/test2.txt");
    EXPECT_NO_THROW(InstalldOperator::MigrateData(sourcePaths, destinationPath));

    sourcePaths.push_back("/data/log");
    destinationPath = "data/log/hilog";
    EXPECT_NO_THROW(InstalldOperator::MigrateData(sourcePaths, destinationPath));
}

/**
 * @tc.number: InstalldOperatorTest_0004
 * @tc.name: test function of InnerMigrateData
 * @tc.desc: 1. calling InnerMigrateData of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0004, Function | SmallTest | Level0)
{
    std::string sourcePaths;
    std::string destinationPath;
    AppExecFwk::InstalldOperator::OwnershipInfo info;
    EXPECT_NE(InstalldOperator::InnerMigrateData(sourcePaths, destinationPath, info), ERR_OK);

    sourcePaths = "/data/log";
    EXPECT_NO_THROW(InstalldOperator::InnerMigrateData(sourcePaths, destinationPath, info));
}

/**
 * @tc.number: InstalldOperatorTest_0005
 * @tc.name: test function of MigrateDataCopyFile
 * @tc.desc: 1. calling MigrateDataCopyFile of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0005, Function | SmallTest | Level0)
{
    std::string sourcePaths;
    std::string destinationPath;
    AppExecFwk::InstalldOperator::OwnershipInfo info;
    EXPECT_NO_THROW(InstalldOperator::MigrateDataCopyFile(sourcePaths, destinationPath, info));

    sourcePaths = "/data/log";
    EXPECT_NO_THROW(InstalldOperator::MigrateDataCopyFile(sourcePaths, destinationPath, info));

    std::vector<std::string> realSourcePaths;
    EXPECT_NO_THROW(InstalldOperator::MigrateDataCheckPrmissions(realSourcePaths, destinationPath, info));

    realSourcePaths.push_back("/data/log");
    EXPECT_NO_THROW(InstalldOperator::MigrateDataCheckPrmissions(realSourcePaths, destinationPath, info));
}

/**
 * @tc.number: InstalldOperatorTest_0006
 * @tc.name: test function of ClearDir
 * @tc.desc: 1. calling ClearDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0006, Function | SmallTest | Level0)
{
    std::string dir = "/data/test/InstalldOperatorTest_0006";
    auto ret = InstalldOperator::MkOwnerDir(dir, 0, 0, 0);
    EXPECT_TRUE(ret);
    EXPECT_NO_THROW(InstalldOperator::ClearDir(dir));
}

/**
 * @tc.number: InstalldOperatorTest_0007
 * @tc.name: test function of RestoreconPath
 * @tc.desc: 1. calling RestoreconPath of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0007, Function | SmallTest | Level0)
{
    const std::string arkWebName = OHOS::system::GetParameter("persist.arkwebcore.package_name", "");
    const std::string arkWebLibPath = "/data/app/el1/bundle/public/" + arkWebName + "/libs/arm64/";
    if (std::filesystem::exists(arkWebLibPath)) {
        auto ret = InstalldOperator::RestoreconPath(arkWebLibPath);
        EXPECT_TRUE(ret);
    } else {
        auto ret = InstalldOperator::RestoreconPath(arkWebLibPath);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: InstalldOperatorTest_0008
 * @tc.name: test function of CheckDeviceMode
 * @tc.desc: 1. calling CheckDeviceMode with different cmdline values
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0008, Function | SmallTest | Level0)
{
    char normalMode[] = "console=test";
    EXPECT_FALSE(InstalldOperator::CheckDeviceMode(normalMode));

    char userMode[] = "oemmode=user";
    EXPECT_FALSE(InstalldOperator::CheckDeviceMode(userMode));

    char attackedMode[] = "oemmode=rd oemmode=user";
    EXPECT_FALSE(InstalldOperator::CheckDeviceMode(attackedMode));

    char rdMode[] = "boot=normal oemmode=rd";
    EXPECT_TRUE(InstalldOperator::CheckDeviceMode(rdMode));
}

/**
 * @tc.number: InstalldOperatorTest_0009
 * @tc.name: test function of CheckEfuseStatus
 * @tc.desc: 1. calling CheckEfuseStatus with different cmdline values
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0009, Function | SmallTest | Level0)
{
    char defaultStatus[] = "console=test";
    EXPECT_FALSE(InstalldOperator::CheckEfuseStatus(defaultStatus));

    char efusedStatus[] = "efuse_status=0";
    EXPECT_FALSE(InstalldOperator::CheckEfuseStatus(efusedStatus));

    char attackedStatus[] = "efuse_status=1 efuse_status=0";
    EXPECT_FALSE(InstalldOperator::CheckEfuseStatus(attackedStatus));

    char notEfusedStatus[] = "mode=debug efuse_status=1";
    EXPECT_TRUE(InstalldOperator::CheckEfuseStatus(notEfusedStatus));
}

/**
 * @tc.number: InstalldOperatorTest_0010
 * @tc.name: test function of ParsePluginId
 * @tc.desc: 1. calling ParsePluginId with invalid parameters
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0010, Function | SmallTest | Level0)
{
    std::vector<std::string> pluginIds;
    EXPECT_FALSE(InstalldOperator::ParsePluginId("", pluginIds));

    const std::string noPermission = R"({"other.permission":"{\"pluginDistributionIDs\":\"plugin1\"}"})";
    EXPECT_FALSE(InstalldOperator::ParsePluginId(noPermission, pluginIds));

    const std::string noPluginId = R"({"ohos.permission.kernel.SUPPORT_PLUGIN":"{\"otherKey\":\"plugin1\"}"})";
    EXPECT_FALSE(InstalldOperator::ParsePluginId(noPluginId, pluginIds));
}

/**
 * @tc.number: InstalldOperatorTest_0011
 * @tc.name: test function of ParsePluginId
 * @tc.desc: 1. calling ParsePluginId with different separators
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0011, Function | SmallTest | Level0)
{
    std::vector<std::string> pluginIds;
    const std::string pluginIdsWithComma =
        R"({"ohos.permission.kernel.SUPPORT_PLUGIN":"{\"pluginDistributionIDs\":\"plugin1, plugin2\"}"})";
    EXPECT_TRUE(InstalldOperator::ParsePluginId(pluginIdsWithComma, pluginIds));
    ASSERT_EQ(pluginIds.size(), 2);
    EXPECT_EQ(pluginIds[0], "plugin1");
    EXPECT_EQ(pluginIds[1], "plugin2");

    pluginIds.clear();
    const std::string pluginIdsWithPipe =
        R"({"ohos.permission.kernel.SUPPORT_PLUGIN":"{\"pluginDistributionIDs\":\"plugin3|plugin4\"}"})";
    EXPECT_TRUE(InstalldOperator::ParsePluginId(pluginIdsWithPipe, pluginIds));
    ASSERT_EQ(pluginIds.size(), 2);
    EXPECT_EQ(pluginIds[0], "plugin3");
    EXPECT_EQ(pluginIds[1], "plugin4");
}

/**
 * @tc.number: SetBinFileLabel_001
 * @tc.name: test SetBinFileLabel with empty path
 * @tc.desc: 1. binFilePath is empty
 *           2. verify return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldOperatorTest, SetBinFileLabel_001, Function | SmallTest | Level0)
{
    std::string emptyPath = "";
    auto result = InstalldOperator::SetBinFileLabel(emptyPath, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: SetBinFileLabel_002
 * @tc.name: test SetBinFileLabel with non-existent file
 * @tc.desc: 1. binFilePath not exists
 *           2. verify return ERR_APPEXECFWK_INSTALL_FAILED_ACCESS_BIN_FILE
 */
HWTEST_F(BmsInstalldOperatorTest, SetBinFileLabel_002, Function | SmallTest | Level0)
{
    std::string nonExistPath = "/data/test/non_exist_bin_file_12345.bin";
    auto result = InstalldOperator::SetBinFileLabel(nonExistPath, true);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_FAILED_ACCESS_BIN_FILE);
}

/**
 * @tc.number: IsValidPathByCreateBundleDirScene_0100
 * @tc.name: test IsValidPathByCreateBundleDirScene
 * @tc.desc: test IsValidPathByCreateBundleDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCreateBundleDirScene_0100, Function | SmallTest | Level0)
{
    std::string path = ServiceConstants::RELATIVE_PATH;
    auto ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::BUNDLE_CODE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::BUNDLE_CODE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::BUNDLE_CODE_DIR, TEST_STRING, path);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::BUNDLE_CODE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::MODULE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::SO_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByCreateBundleDirScene_0200
 * @tc.name: test IsValidPathByCreateBundleDirScene
 * @tc.desc: test IsValidPathByCreateBundleDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCreateBundleDirScene_0200, Function | SmallTest | Level0)
{
    std::string path = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByCreateBundleDirScene(
        BundleDirScene::EXTEND_RESOURCE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(
        BundleDirScene::EXTEND_RESOURCE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = TEST_BUNDLE_PATCH + TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::EXTEND_PROFILE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::EXT_PROFILE;
    ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::EXTEND_PROFILE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::PLUGIN_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::PLUGIN_FILE_PATH;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::PLUGIN_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByCreateBundleDirScene_0300
 * @tc.name: test IsValidPathByCreateBundleDirScene
 * @tc.desc: test IsValidPathByCreateBundleDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCreateBundleDirScene_0300, Function | SmallTest | Level0)
{
    std::string path = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::QUICKFIX_PATCH_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::QUICKFIX_PATCH_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::HOT_RELOAD_PATH + TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::QUICKFIX_PATCH_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = TEST_BUNDLE_PATCH + HQF_PATCH_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::QUICKFIX_PATCH_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByCreateBundleDirScene_0400
 * @tc.name: test IsValidPathByCreateBundleDirScene
 * @tc.desc: test IsValidPathByCreateBundleDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCreateBundleDirScene_0400, Function | SmallTest | Level0)
{
    std::string path = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::VERIFY_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::VERIFY_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::BASE_SKILL_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::BASE_SKILL_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByCreateBundleDirScene(BundleDirScene::SET_DIR_APL, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNeedBundleName_0100
 * @tc.name: test IsValidPathByMkDirSceneNeedBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNeedBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNeedBundleName_0100, Function | SmallTest | Level0)
{
    std::string path =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_PROFILE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_PROFILE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_PROFILE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_PROFILE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = std::string(ServiceConstants::BUNDLE_ASAN_LOG_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(BundleDirScene::ASAN_LOG_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNeedBundleName_0200
 * @tc.name: test IsValidPathByMkDirSceneNeedBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNeedBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNeedBundleName_0200, Function | SmallTest | Level0)
{
    std::string path = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_STARTUP_CACHE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_STARTUP_CACHE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + ServiceConstants::ARK_STARTUP_CACHE_DIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_ARK_STARTUP_CACHE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNeedBundleName_0300
 * @tc.name: test IsValidPathByMkDirSceneNeedBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNeedBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNeedBundleName_0300, Function | SmallTest | Level0)
{
    std::string path =
        std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::SCREEN_LOCK_FILE_BASE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::BASE + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::SCREEN_LOCK_FILE_BASE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::DATABASE + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::SCREEN_LOCK_FILE_DATA_BASE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNeedBundleName_0400
 * @tc.name: test IsValidPathByMkDirSceneNeedBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNeedBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNeedBundleName_0400, Function | SmallTest | Level0)
{
    std::string path = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_SYSTEM_OPTIMIZE_SHADER_CACHE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + ServiceConstants::SHADER_CACHE_SUBDIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL1_SYSTEM_OPTIMIZE_SHADER_CACHE_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = std::string(APP_EL1_PATH) + ServiceConstants::BASE + TEST_BUNDLE_NAME + BUNDLE_BACKUP_KEEP_DIR;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(BundleDirScene::BACK_UP_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = std::string(APP_EL2_PATH) + ServiceConstants::LOG + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::APP_EL2_LOG_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = std::string(SERVICE_EL2_PATH) + HMDFS_CLOUD_DATA_PATH + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::SERVICE_HMDFS_CLOUD_DATA_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    path = std::string(APP_EL2_PATH) + ServiceConstants::SHAREFILES + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(
        BundleDirScene::EL2_SHARE_FILES_DIR, TEST_BUNDLE_NAME, path);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByMkDirSceneNeedBundleName(BundleDirScene::SET_DIR_APL, TEST_BUNDLE_NAME, path);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNoBundleName_0200
 * @tc.name: test IsValidPathByMkDirSceneNoBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNoBundleName_0200, Function | SmallTest | Level0)
{
    std::string path = TEST_BUNDLE_PATCH + ServiceConstants::GALLERY_DOWNLOAD_PATH;
    auto ret =
        InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SERVICE_BMS_GALLERY_DOWNLOAD_DIR, path);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SERVICE_BMS_GALLERY_DOWNLOAD_DIR, path);
    EXPECT_TRUE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::ENTERPRISE_CERT_PATH;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SERVICE_BMS_ENTERPRISE_CERT_DIR, path);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SERVICE_BMS_ENTERPRISE_CERT_DIR, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNoBundleName_0300
 * @tc.name: test IsValidPathByMkDirSceneNoBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNoBundleName_0300, Function | SmallTest | Level0)
{
    std::string path = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR, path);
    EXPECT_TRUE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SERVICE_BMS_DIR, path);
    EXPECT_TRUE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
           ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(
        BundleDirScene::SERVICE_BMS_SECURITY_STREAM_INSTALL_DIR, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirSceneNoBundleName_0400
 * @tc.name: test IsValidPathByMkDirSceneNoBundleName
 * @tc.desc: test IsValidPathByMkDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirSceneNoBundleName_0400, Function | SmallTest | Level0)
{
    std::string path =
        std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret =
        InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SCREEN_LOCK_FILE_DATA_GROUP_DIR, path);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::DATA_GROUP_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SCREEN_LOCK_FILE_DATA_GROUP_DIR, path);
    EXPECT_TRUE(ret);

    path = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::PGO_DIR, path);
    EXPECT_FALSE(ret);

    path = PGO_DIR_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::PGO_DIR, path);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByMkDirSceneNoBundleName(BundleDirScene::SET_DIR_APL, path);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirScene_0100
 * @tc.name: test IsValidPathByMkDirScene
 * @tc.desc: test IsValidPathByMkDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirScene_0100, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string path = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::EL1_ARK_PROFILE_DIR, bundleName, path);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::SERVICE_BMS_DIR, bundleName, path);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirScene_0200
 * @tc.name: test IsValidPathByMkDirScene
 * @tc.desc: test IsValidPathByMkDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirScene_0200, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string path = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    auto ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::EL1_ARK_PROFILE_DIR, bundleName, path);
    EXPECT_FALSE(ret);

    path = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + bundleName;
    ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::EL1_ARK_PROFILE_DIR, bundleName, path);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::SET_DIR_APL, bundleName, path);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMkDirScene_0300
 * @tc.name: test IsValidPathByMkDirScene
 * @tc.desc: test IsValidPathByMkDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMkDirScene_0300, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string path = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::SERVICE_BMS_DIR, bundleName, path);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirScene(BundleDirScene::SERVICE_BMS_DIR, bundleName, path);
    EXPECT_TRUE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
           ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMkDirScene(
        BundleDirScene::SERVICE_BMS_SECURITY_STREAM_INSTALL_DIR, bundleName, path);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRenameModuleDir_0100
 * @tc.name: test IsValidPathByRenameModuleDir
 * @tc.desc: test IsValidPathByRenameModuleDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRenameModuleDir_0100, Function | SmallTest | Level0)
{
    std::string oldPath = ServiceConstants::RELATIVE_PATH;
    std::string newPath = TEST_BUNDLE_PATCH;
    auto ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    oldPath = TEST_BUNDLE_PATCH;
    newPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    oldPath = ServiceConstants::RELATIVE_PATH;
    newPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRenameModuleDir_0200
 * @tc.name: test IsValidPathByRenameModuleDir
 * @tc.desc: test IsValidPathByRenameModuleDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRenameModuleDir_0200, Function | SmallTest | Level0)
{
    std::string oldPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    std::string newPath = TEST_BUNDLE_PATCH;
    auto ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    oldPath = TEST_BUNDLE_PATCH;
    newPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    oldPath = TEST_BUNDLE_PATCH + TEST_STRING;
    newPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_OTHER_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    oldPath = TEST_BUNDLE_PATCH;
    newPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRenameModuleDir_0300
 * @tc.name: test IsValidPathByRenameModuleDir
 * @tc.desc: test IsValidPathByRenameModuleDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRenameModuleDir_0300, Function | SmallTest | Level0)
{
    std::string oldPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string newPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BASE_SKILL_DIR);
    EXPECT_FALSE(ret);

    oldPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    // the segment appended with extra characters after the bundle name must be rejected:
    // segment level matching replaces the former substring containment rule
    newPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BASE_SKILL_DIR);
    EXPECT_FALSE(ret);

    ret =
        InstalldOperator::IsValidPathByRenameModuleDir(oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRenameModuleDir_0400
 * @tc.name: test IsValidPathByRenameModuleDir
 * @tc.desc: test segment level matching of InstalldOperator IsValidPathByRenameModuleDir
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRenameModuleDir_0400, Function | SmallTest | Level0)
{
    // rename the real dir to the +old- variant must be accepted (segment level match)
    std::string oldPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        TEST_BUNDLE_NAME;
    std::string newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_OLD_CODE_DIR) + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_TRUE(ret);

    // a module dir below the bundle dir within the depth limit must be accepted
    oldPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::TMP_SUFFIX;
    newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_TRUE(ret);

    // a path deeper than the segment limit must be rejected
    oldPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    // a first segment belonging to another bundle must be rejected
    oldPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_OTHER_BUNDLE_NAME;
    newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    // a sibling root which merely shares the string prefix must be rejected
    oldPath = "/data/app/el1/bundle/public2/" + TEST_BUNDLE_NAME;
    newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    // a skill module dir within the depth limit must be accepted
    oldPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::SKILL_TEMP_PATH;
    newPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BASE_SKILL_DIR);
    EXPECT_TRUE(ret);

    // a skill path deeper than one sub segment must be rejected
    oldPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    newPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRenameModuleDir(
        oldPath, newPath, TEST_BUNDLE_NAME, BundleDirScene::BASE_SKILL_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidSourcePathByMoveFileScene_0100
 * @tc.name: test IsValidSourcePathByMoveFileScene
 * @tc.desc: test IsValidSourcePathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByMoveFileScene_0100, Function | SmallTest | Level0)
{
    std::string sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                             TEST_BUNDLE_NAME + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HAP_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HAP_TO_TEMP_DIR, TEST_OTHER_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidSourcePathByMoveFileScene_0200
 * @tc.name: test IsValidSourcePathByMoveFileScene
 * @tc.desc: test IsValidSourcePathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByMoveFileScene_0200, Function | SmallTest | Level0)
{
    std::string sourcePath = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_DRIVER_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_DRIVER_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::PATH_SEPARATOR +
                 TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_DRIVER_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByMoveFileScene_0300
 * @tc.name: test IsValidSourcePathByMoveFileScene
 * @tc.desc: test IsValidSourcePathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByMoveFileScene_0300, Function | SmallTest | Level0)
{
    std::string sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                             ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                             TEST_BUNDLE_NAME + ServiceConstants::HSP_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                 TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidSourcePathByMoveFileScene_0400
 * @tc.name: test IsValidSourcePathByMoveFileScene
 * @tc.desc: test IsValidSourcePathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByMoveFileScene_0400, Function | SmallTest | Level0)
{
    std::string sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HSP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(
        sourcePath, BundleDirScene::MOVE_HSP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret =
        InstalldOperator::IsValidSourcePathByMoveFileScene(sourcePath, BundleDirScene::MOVE_ABC_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING;
    ret =
        InstalldOperator::IsValidSourcePathByMoveFileScene(sourcePath, BundleDirScene::MOVE_ABC_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidSourcePathByMoveFileScene(sourcePath, BundleDirScene::SET_DIR_APL, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidTargetPathByMoveFileScene_0100
 * @tc.name: test IsValidTargetPathByMoveFileScene
 * @tc.desc: test IsValidTargetPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByMoveFileScene_0100, Function | SmallTest | Level0)
{
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                             TEST_BUNDLE_NAME + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_OTHER_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidTargetPathByMoveFileScene_0200
 * @tc.name: test IsValidTargetPathByMoveFileScene
 * @tc.desc: test IsValidTargetPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByMoveFileScene_0200, Function | SmallTest | Level0)
{
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HAP_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    targetPath = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_DRIVER_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::PATH_SEPARATOR +
                 TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_DRIVER_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidTargetPathByMoveFileScene_0300
 * @tc.name: test IsValidTargetPathByMoveFileScene
 * @tc.desc: test IsValidTargetPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByMoveFileScene_0300, Function | SmallTest | Level0)
{
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                 TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                 TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE_TO_TEMP_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidTargetPathByMoveFileScene_0400
 * @tc.name: test IsValidTargetPathByMoveFileScene
 * @tc.desc: test IsValidTargetPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByMoveFileScene_0400, Function | SmallTest | Level0)
{
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HSP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(
        targetPath, BundleDirScene::MOVE_HSP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret =
        InstalldOperator::IsValidTargetPathByMoveFileScene(targetPath, BundleDirScene::MOVE_ABC_FILE, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING;
    ret =
        InstalldOperator::IsValidTargetPathByMoveFileScene(targetPath, BundleDirScene::MOVE_ABC_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidTargetPathByMoveFileScene(targetPath, BundleDirScene::SET_DIR_APL, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMoveFileScene_0100
 * @tc.name: test IsValidPathByMoveFileScene
 * @tc.desc: test IsValidPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveFileScene_0100, Function | SmallTest | Level0)
{
    std::string oldPath = ServiceConstants::RELATIVE_PATH;
    std::string newPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidPathByMoveFileScene(
        oldPath, newPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    oldPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    newPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByMoveFileScene(
        oldPath, newPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    oldPath = ServiceConstants::RELATIVE_PATH;
    newPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByMoveFileScene(
        oldPath, newPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMoveFileScene_0200
 * @tc.name: test IsValidPathByMoveFileScene
 * @tc.desc: test IsValidPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveFileScene_0200, Function | SmallTest | Level0)
{
    std::string oldPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                          TEST_BUNDLE_NAME + ServiceConstants::INSTALL_FILE_SUFFIX;                // source false
    std::string newPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX; // target true
    auto ret = InstalldOperator::IsValidPathByMoveFileScene(
        oldPath, newPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);

    oldPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX; // source true
    newPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
              ServiceConstants::INSTALL_FILE_SUFFIX; // target false
    ret = InstalldOperator::IsValidPathByMoveFileScene(
        oldPath, newPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMoveFileScene_0300
 * @tc.name: test IsValidPathByMoveFileScene
 * @tc.desc: test IsValidPathByMoveFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveFileScene_0300, Function | SmallTest | Level0)
{
    std::string oldPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string newPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidPathByMoveFileScene(
        oldPath, newPath, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    oldPath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING;
    newPath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByMoveFileScene(oldPath, newPath, BundleDirScene::MOVE_ABC_FILE, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByMoveFileScene(oldPath, newPath, BundleDirScene::SET_DIR_APL, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByCopyFileScene_0100
 * @tc.name: test IsValidPathByCopyFileScene
 * @tc.desc: test IsValidPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCopyFileScene_0100, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsValidPathByCopyFileScene(
        ServiceConstants::RELATIVE_PATH, ServiceConstants::RELATIVE_PATH, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByCopyFileScene(
        ServiceConstants::RELATIVE_PATH, TEST_BUNDLE_PATCH, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByCopyFileScene(
        TEST_BUNDLE_PATCH, ServiceConstants::RELATIVE_PATH, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByCopyFileScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_PATCH, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    std::string oldPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                          PGO_FILE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                          ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByCopyFileScene(oldPath, TEST_BUNDLE_PATCH, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    std::string newPath =
        std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING + ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByCopyFileScene(oldPath, newPath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirScene_0100
 * @tc.name: test IsValidPathByRemoveDirScene
 * @tc.desc: test IsValidPathByRemoveDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirScene_0100, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsValidPathByRemoveDirScene(
        ServiceConstants::RELATIVE_PATH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_CODE_DIR);
    EXPECT_TRUE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_MODULE_DIR);
    EXPECT_TRUE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_AOT_ARK_CACHE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_HNP_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BMS_BUNDLE_LIB_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BMS_BUNDLE_TEMP_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_AOT_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_LIB_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirScene_0200
 * @tc.name: test IsValidPathByRemoveDirScene
 * @tc.desc: test IsValidPathByRemoveDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirScene_0200, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SHARE_FILE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_CLOUD_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_AP_FILE);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SKILL_MODULE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SKILL_BUNDLE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_VERIFY_FILE);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirScene_0300
 * @tc.name: test IsValidPathByRemoveDirScene
 * @tc.desc: test IsValidPathByRemoveDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirScene_0300, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_PRELOAD_APP_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ASAN_LOG_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_GALLERY_DOWNLOAD_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ENTERPRISE_CERT_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SYSTEM_OPTIMIZE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_LOCAL_ARK_CACHE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_LOCAL_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SYSTEM_SERVICE_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_FILE);
    EXPECT_TRUE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SECURITY_QUICK_FIX_DIR);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SANDBOX_DATA_DIR);
    EXPECT_FALSE(ret);
    ret =
        InstalldOperator::IsValidPathByRemoveDirScene(TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByRemoveDirScene(
        TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SANDBOX_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsContainsPathPart_0100
 * @tc.name: test IsContainsPathPart
 * @tc.desc: test IsContainsPathPart of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsContainsPathPart_0100, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsContainsPathPart(ServiceConstants::RELATIVE_PATH, TEST_STRING);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsContainsPathPart(ServiceConstants::RELATIVE_PATH, ServiceConstants::RELATIVE_PATH);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsContainsPathPart(TEST_BUNDLE_PATCH, ServiceConstants::RELATIVE_PATH);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsContainsPathPart(TEST_BUNDLE_PATCH, TEST_STRING);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsContainsPathPart(TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsContainsBundleName_0100
 * @tc.name: test IsContainsBundleName
 * @tc.desc: test IsContainsBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsContainsBundleName_0100, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsContainsBundleName(ServiceConstants::RELATIVE_PATH, TEST_BUNDLE_NAME);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsContainsBundleName(TEST_BUNDLE_PATCH, TEST_STRING);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsContainsBundleName(TEST_BUNDLE_PATCH, TEST_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyVerifyFile_0100
 * @tc.name: test IsValidSourcePathByCopyVerifyFile
 * @tc.desc: test IsValidSourcePathByCopyVerifyFile of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyVerifyFile_0100, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(ServiceConstants::RELATIVE_PATH);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(TEST_STRING);
    EXPECT_FALSE(ret);
    std::string sourcePath = TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_FALSE(ret);
    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
    sourcePath = std::string(APP_EL1_PATH) + ServiceConstants::BASE + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
    sourcePath = std::string(APP_EL1_PATH) + ServiceConstants::DATABASE + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
    sourcePath = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_FALSE(ret);
    sourcePath = std::string(APP_EL2_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_FALSE(ret);
    sourcePath = std::string(APP_EL2_PATH) + ServiceConstants::BASE + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
    sourcePath = std::string(APP_EL2_PATH) + ServiceConstants::DATABASE + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
    sourcePath = std::string(APP_EL3_PATH) + ServiceConstants::DATABASE + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
    sourcePath = std::string(APP_EL4_PATH) + ServiceConstants::DATABASE + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyVerifyFile(sourcePath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyFileScene_0100
 * @tc.name: test IsValidSourcePathByCopyFileScene
 * @tc.desc: test IsValidSourcePathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyFileScene_0100, Function | SmallTest | Level0)
{
    std::string sourcePath = std::string(ServiceConstants::RELATIVE_PATH);
    auto ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + PGO_FILE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + PGO_FILE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    sourcePath =
        std::string(ServiceConstants::HAP_COPY_PATH) + PGO_FILE_PATH + TEST_STRING + ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyFileScene_0200
 * @tc.name: test IsValidSourcePathByCopyFileScene
 * @tc.desc: test IsValidSourcePathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyFileScene_0200, Function | SmallTest | Level0)
{
    std::string sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_TRUE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_TRUE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    sourcePath =
        TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                 TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyFileScene_0300
 * @tc.name: test IsValidSourcePathByCopyFileScene
 * @tc.desc: test IsValidSourcePathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyFileScene_0300, Function | SmallTest | Level0)
{
    std::string sourcePath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_PROFILE;
    auto ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::EXT_PROFILE + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_TRUE(ret);

    sourcePath = std::string(APP_EL2_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_TEMP_PATH);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_TEMP_PATH);
    EXPECT_FALSE(ret);

    sourcePath = std::string(APP_EL2_PATH) + ServiceConstants::BASE + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_TEMP_PATH);
    EXPECT_TRUE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HAP_TO_TEMP_PATH);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyFileScene_0400
 * @tc.name: test IsValidSourcePathByCopyFileScene
 * @tc.desc: test IsValidSourcePathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyFileScene_0400, Function | SmallTest | Level0)
{
    std::string sourcePath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ARK_PROFILE_PATH + TEST_STRING + ServiceConstants::AP_SUFFIX;
    auto ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_AP_FILE);
    EXPECT_FALSE(ret);

    sourcePath =
        std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::AP_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_AP_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_AP_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING + ServiceConstants::AP_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_AP_FILE);
    EXPECT_TRUE(ret);

    sourcePath = TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_SERVICE_HSP);
    EXPECT_FALSE(ret);

    sourcePath = TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_SERVICE_HSP);
    EXPECT_TRUE(ret);

    sourcePath = TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_SKILL_HSP);
    EXPECT_FALSE(ret);

    sourcePath = TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_SKILL_HSP);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyFileScene_0500
 * @tc.name: test IsValidSourcePathByCopyFileScene
 * @tc.desc: test IsValidSourcePathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyFileScene_0500, Function | SmallTest | Level0)
{
    std::string sourcePath = TEST_BUNDLE_PATCH + ServiceConstants::SECURITY_STREAM_INSTALL_PATH +
                             ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_SHARED_HSP);
    EXPECT_TRUE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidSourcePathByCopyFileScene_0600
 * @tc.name: test IsValidSourcePathByCopyFileScene
 * @tc.desc: test IsValidSourcePathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidSourcePathByCopyFileScene_0600, Function | SmallTest | Level0)
{
    std::string sourcePath = TEST_STRING;
    auto ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_FALSE(ret);

    sourcePath = TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_FALSE(ret);

    sourcePath = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_FALSE(ret);

    sourcePath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidSourcePathByCopyFileScene(sourcePath, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractQuickFixRes_0100
 * @tc.name: test IsValidPathByExtractQuickFixRes
 * @tc.desc: test IsValidPathByExtractQuickFixRes of InstalldOperator (Option2: full hqfFilePath + IsExistFile)
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractQuickFixRes_0100, Function | SmallTest | Level0)
{
    std::string moduleName = "entry";
    // valid-looking but non-existent path -> false due to IsExistFile
    std::string hqfFilePath = std::string(Constants::BUNDLE_CODE_DIR) + "/com.example.test/entry/patch.hqf";
    auto ret = InstalldOperator::IsValidPathByExtractQuickFixRes(TEST_BUNDLE_NAME, moduleName, hqfFilePath);
    EXPECT_FALSE(ret);
    // path traversal in moduleName
    ret = InstalldOperator::IsValidPathByExtractQuickFixRes(TEST_BUNDLE_NAME, "../entry", hqfFilePath);
    EXPECT_FALSE(ret);
    // wrong suffix
    ret = InstalldOperator::IsValidPathByExtractQuickFixRes(TEST_BUNDLE_NAME, moduleName, "patch.txt");
    EXPECT_FALSE(ret);
    // empty module
    ret = InstalldOperator::IsValidPathByExtractQuickFixRes(TEST_BUNDLE_NAME, "", hqfFilePath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractArkProfile_0100
 * @tc.name: test IsValidPathByExtractArkProfile
 * @tc.desc: test IsValidPathByExtractArkProfile of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractArkProfile_0100, Function | SmallTest | Level0)
{
    std::string hapFilePath = std::string(Constants::BUNDLE_CODE_DIR) + "/com.example.test/entry/entry.hap";
    auto ret = InstalldOperator::IsValidPathByExtractArkProfile(TEST_BUNDLE_NAME, "entry", hapFilePath, 100);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByExtractArkProfile(TEST_BUNDLE_NAME, "../entry", hapFilePath, 100);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByExtractArkProfile(TEST_BUNDLE_NAME, "entry", hapFilePath, -1);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractArkNative_0100
 * @tc.name: test IsValidPathByExtractArkNative
 * @tc.desc: test IsValidPathByExtractArkNative of InstalldOperator (Option2: full hapFilePath + IsExistFile)
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractArkNative_0100, Function | SmallTest | Level0)
{
    std::string hapFilePath = std::string(Constants::BUNDLE_CODE_DIR) + "/com.example.test/entry/entry.hap";
    auto ret = InstalldOperator::IsValidPathByExtractArkNative(TEST_BUNDLE_NAME, "entry", hapFilePath, "arm64");
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByExtractArkNative(TEST_BUNDLE_NAME, "entry", hapFilePath, "../arm");
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByExtractArkNative(TEST_BUNDLE_NAME, "entry", "", "arm64");
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractNPAPIPlugin_0100
 * @tc.name: test IsValidPathByExtractNPAPIPlugin
 * @tc.desc: test IsValidPathByExtractNPAPIPlugin of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractNPAPIPlugin_0100, Function | SmallTest | Level0)
{
    std::string hapFilePath = std::string(Constants::BUNDLE_CODE_DIR) + "/com.example.test/entry/entry.hap";
    auto ret = InstalldOperator::IsValidPathByExtractNPAPIPlugin(TEST_BUNDLE_NAME, "entry", hapFilePath, 100);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByExtractNPAPIPlugin(TEST_BUNDLE_NAME, "../entry", hapFilePath, 100);
    EXPECT_FALSE(ret);
    ret = InstalldOperator::IsValidPathByExtractNPAPIPlugin(TEST_BUNDLE_NAME, "entry", hapFilePath, -1);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidTargetPathByCopyFileScene_0100
 * @tc.name: test IsValidTargetPathByCopyFileScene
 * @tc.desc: test IsValidTargetPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByCopyFileScene_0100, Function | SmallTest | Level0)
{
    std::string targetPath = std::string(ServiceConstants::RELATIVE_PATH);
    auto ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ARK_PROFILE_PATH + TEST_STRING +
                             ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    targetPath =
        std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    targetPath = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_FALSE(ret);

    targetPath = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING + ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PGO_FILE);
    EXPECT_TRUE(ret);

    targetPath = ServiceConstants::HAP_COPY_PATH;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HAP_TO_TEMP_PATH);
    EXPECT_TRUE(ret);

    targetPath = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HAP_TO_TEMP_PATH);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidTargetPathByCopyFileScene_0200
 * @tc.name: test IsValidTargetPathByCopyFileScene
 * @tc.desc: test IsValidTargetPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByCopyFileScene_0200, Function | SmallTest | Level0)
{
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                             TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HAP_TO_INSTALL_PATH);
    EXPECT_TRUE(ret);

    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::EXT_RESOURCE_FILE_PATH +
                 ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                 TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_RESOURCE_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidTargetPathByCopyFileScene_0300
 * @tc.name: test IsValidTargetPathByCopyFileScene
 * @tc.desc: test IsValidTargetPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByCopyFileScene_0300, Function | SmallTest | Level0)
{
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::EXT_PROFILE +
                             ServiceConstants::PATH_SEPARATOR + ServiceConstants::MANIFEST_JSON;
    auto ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::PATH_SEPARATOR + ServiceConstants::MANIFEST_JSON;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_PROFILE + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::EXT_PROFILE + ServiceConstants::PATH_SEPARATOR +
                 ServiceConstants::MANIFEST_JSON;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_EXTEND_PROFILE_FILE);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::AP_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_AP_FILE);
    EXPECT_FALSE(ret);

    targetPath = PGO_DIR_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_AP_FILE);
    EXPECT_FALSE(ret);

    targetPath = PGO_DIR_PATH + TEST_STRING + ServiceConstants::AP_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_AP_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidTargetPathByCopyFileScene_0400
 * @tc.name: test IsValidTargetPathByCopyFileScene
 * @tc.desc: test IsValidTargetPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByCopyFileScene_0400, Function | SmallTest | Level0)
{
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_SERVICE_HSP);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_SERVICE_HSP);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_SHARED_HSP);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_SHARED_HSP);
    EXPECT_TRUE(ret);

    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PLUGIN_FILE_PATH +
                 ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_FALSE(ret);

    targetPath =
        TEST_BUNDLE_PATCH + ServiceConstants::PLUGIN_FILE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::PLUGIN_FILE_PATH + ServiceConstants::PATH_SEPARATOR +
                 TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_PLUGIN_HSP);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidTargetPathByCopyFileScene_0500
 * @tc.name: test IsValidTargetPathByCopyFileScene
 * @tc.desc: test IsValidTargetPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByCopyFileScene_0500, Function | SmallTest | Level0)
{
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATCH_PATH + TEST_STRING +
                             ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_FALSE(ret);

    targetPath =
        TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_STRING + ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_TRUE(ret);

    targetPath =
        TEST_BUNDLE_PATCH + ServiceConstants::HOT_RELOAD_PATH + TEST_STRING + ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_TRUE(ret);

    targetPath = TEST_BUNDLE_PATCH + "patch" + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_HQF_FILE);
    EXPECT_TRUE(ret);

    targetPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_SKILL_HSP);
    EXPECT_FALSE(ret);

    targetPath = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_SKILL_HSP);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidTargetPathByCopyFileScene_0600
 * @tc.name: test IsValidTargetPathByCopyFileScene
 * @tc.desc: test IsValidTargetPathByCopyFileScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidTargetPathByCopyFileScene_0600, Function | SmallTest | Level0)
{
    std::string targetPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + VERIFY_FILE_PATH + TEST_STRING + VERIFY_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH + TEST_STRING + VERIFY_FILE_SUFFIX;
    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::COPY_ABC_FILE);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidTargetPathByCopyFileScene(targetPath, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0100
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0100, Function | SmallTest | Level0)
{
    std::string dir = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_CODE_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_CODE_DIR);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_MODULE_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_STRING, BundleDirScene::REMOVE_BUNDLE_CODE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0200
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0200, Function | SmallTest | Level0)
{
    std::string dir = std::string(ServiceConstants::HAP_ARK_CACHE_PATH) + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_AOT_ARK_CACHE_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_HNP_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::HNPS_FILE_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_HNP_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0300
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0300, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH + ServiceConstants::LIBS;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BMS_BUNDLE_LIB_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
          ServiceConstants::PATH_SEPARATOR + ServiceConstants::LIBS;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BMS_BUNDLE_LIB_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BMS_BUNDLE_TEMP_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
          ServiceConstants::TMP_SUFFIX;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BMS_BUNDLE_TEMP_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
          ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0400
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartOne of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartOne_0400, Function | SmallTest | Level0)
{
    std::string dir =
        std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::BASE + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::DATABASE + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_AOT_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_AOT_ARK_PROFILE_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_LIB_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::LIBS;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_LIB_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + LIBS_TMP_DIR;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_LIB_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0100
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0100, Function | SmallTest | Level0)
{
    std::string dir = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + ServiceConstants::ARK_STARTUP_CACHE_DIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0200
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0200, Function | SmallTest | Level0)
{
    std::string dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SHARE_FILE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL2_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SHARE_FILE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL2_PATH) + ServiceConstants::SHAREFILES + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SHARE_FILE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0300
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0300, Function | SmallTest | Level0)
{
    std::string dir = std::string(ServiceConstants::HAP_COPY_PATH) + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_CLOUD_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::NEW_CLOUD_SHADER_PATH) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_CLOUD_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::NEW_CLOUD_SHADER_PATH) + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_CLOUD_SHADER_CACHE_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PLUGIN_FILE_PATH +
          ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::PLUGIN_FILE_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0400
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0400, Function | SmallTest | Level0)
{
    std::string dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_AP_FILE);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_AP_FILE);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_BUNDLE_NAME + ServiceConstants::PGO_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_ARK_AP_FILE);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::EXT_RESOURCE_FILE_PATH +
          ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_EXTEND_RESOURCE_FILE);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::EXT_RESOURCE_FILE_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_EXTEND_RESOURCE_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0500
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0500, Function | SmallTest | Level0)
{
    std::string dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATCH_PATH + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::HOT_RELOAD_PATH + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + HQF_PATCH_PATH + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_QUICK_FIX_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0600
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0600, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SKILL_MODULE_DIR);
    EXPECT_FALSE(ret);

    dir = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SKILL_MODULE_DIR);
    EXPECT_FALSE(ret);

    dir = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SKILL_MODULE_DIR);
    EXPECT_TRUE(ret);

    dir = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_SKILL_BUNDLE_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_VERIFY_FILE);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + VERIFY_FILE_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_VERIFY_FILE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0700
 * @tc.name: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo
 * @tc.desc: test IsValidPathByRemoveDirSceneNeedBundleNamePartTwo for REMOVE_NPAPI_PLUGIN_DIR
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNeedBundleNamePartTwo_0700, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH) + "100" +
          ServiceConstants::NPAPI_PLUGIN_TARGET_DIR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH) + "100" +
          ServiceConstants::NPAPI_PLUGIN_TARGET_DIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH) + "200" +
          ServiceConstants::NPAPI_PLUGIN_TARGET_DIR + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR);
    EXPECT_TRUE(ret);

    dir = std::string("/storage/media/") + "100" + "/local/files/Docs/Download/.mozilla/plugins/" + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR);
    EXPECT_TRUE(ret);

    dir = std::string("/invalid/path/") + TEST_BUNDLE_NAME;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        dir, TEST_BUNDLE_NAME, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNoBundleName_0100
 * @tc.name: test IsValidPathByRemoveDirSceneNoBundleName
 * @tc.desc: test IsValidPathByRemoveDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNoBundleName_0100, Function | SmallTest | Level0)
{
    std::string dir = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_PRELOAD_APP_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_PRELOAD_APP_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::DATA_PRELOAD_APP) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_PRELOAD_APP_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_ASAN_LOG_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::BUNDLE_ASAN_LOG_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_ASAN_LOG_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNoBundleName_0200
 * @tc.name: test IsValidPathByRemoveDirSceneNoBundleName
 * @tc.desc: test IsValidPathByRemoveDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNoBundleName_0200, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH + ServiceConstants::GALLERY_DOWNLOAD_PATH;
    auto ret =
        InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_GALLERY_DOWNLOAD_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_GALLERY_DOWNLOAD_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_GALLERY_DOWNLOAD_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::ENTERPRISE_CERT_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_ENTERPRISE_CERT_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_ENTERPRISE_CERT_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_ENTERPRISE_CERT_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNoBundleName_0300
 * @tc.name: test IsValidPathByRemoveDirSceneNoBundleName
 * @tc.desc: test IsValidPathByRemoveDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNoBundleName_0300, Function | SmallTest | Level0)
{
    std::string dir = SYSTEM_OPTIMIZE_DIR + TEST_STRING;
    auto ret =
        InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SYSTEM_OPTIMIZE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SYSTEM_OPTIMIZE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SYSTEM_OPTIMIZE_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_LOCAL_ARK_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = DEPRECATED_ARK_CACHE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_LOCAL_ARK_CACHE_DIR);
    EXPECT_TRUE(ret);

    dir = DEPRECATED_ARK_PROFILE_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_LOCAL_ARK_PROFILE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNoBundleName_0400
 * @tc.name: test IsValidPathByRemoveDirSceneNoBundleName
 * @tc.desc: test IsValidPathByRemoveDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNoBundleName_0400, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH;
    auto ret =
        InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SYSTEM_SERVICE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SYSTEM_SERVICE_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_QUICK_FIX_FILE);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::SECURITY_QUICK_FIX_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SECURITY_QUICK_FIX_DIR);
    EXPECT_TRUE(ret);

    dir = TEST_BUNDLE_PATCH + ServiceConstants::SECURITY_QUICK_FIX_PATH;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SECURITY_QUICK_FIX_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRemoveDirSceneNoBundleName_0500
 * @tc.name: test IsValidPathByRemoveDirSceneNoBundleName
 * @tc.desc: test IsValidPathByRemoveDirSceneNoBundleName of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRemoveDirSceneNoBundleName_0500, Function | SmallTest | Level0)
{
    std::string dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SANDBOX_DATA_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::BASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SANDBOX_DATA_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL2_PATH) + ServiceConstants::DATABASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SANDBOX_DATA_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL3_PATH) + ServiceConstants::BASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SANDBOX_DATA_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL4_PATH) + ServiceConstants::DATABASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(dir, BundleDirScene::REMOVE_SANDBOX_DATA_DIR);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(TEST_STRING, BundleDirScene::REMOVE_SANDBOX_DIR);
    EXPECT_FALSE(ret);
    ret =
        InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(TEST_REMOVE_PATH, BundleDirScene::REMOVE_SANDBOX_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMoveHapToCodeDir_0100
 * @tc.name: test IsValidPathByMoveHapToCodeDir
 * @tc.desc: test IsValidPathByMoveHapToCodeDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveHapToCodeDir_0100, Function | SmallTest | Level0)
{
    std::string originPath = ServiceConstants::RELATIVE_PATH;
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);

    originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);

    originPath = ServiceConstants::RELATIVE_PATH;
    targetPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMoveHapToCodeDir_0200
 * @tc.name: test IsValidPathByMoveHapToCodeDir
 * @tc.desc: test IsValidPathByMoveHapToCodeDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveHapToCodeDir_0200, Function | SmallTest | Level0)
{
    std::string originPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                             TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);

    originPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);

    originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);

    originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_TRUE(ret);

    originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMoveHapToCodeDir_0300
 * @tc.name: test IsValidPathByMoveHapToCodeDir
 * @tc.desc: test IsValidPathByMoveHapToCodeDir of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveHapToCodeDir_0300, Function | SmallTest | Level0)
{
    std::string originPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                             ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);

    originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                 ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMoveHapToCodeDir_0400
 * @tc.name: test IsValidPathByMoveHapToCodeDir with ag_config.json
 * @tc.desc: 1. an ag_config.json staged in the security dir can be moved into the bundle code dir
 *           2. a file name only ending with ag_config.json is rejected as the origin or the target
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveHapToCodeDir_0400, Function | SmallTest | Level0)
{
    std::string agConfigFile = std::string(ServiceConstants::PATH_SEPARATOR) + ServiceConstants::AG_CONFIG_FILE;
    std::string originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING + agConfigFile;
    std::string targetPath =
        std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING + agConfigFile;
    EXPECT_TRUE(InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath));

    std::string fakeOriginPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        TEST_STRING + ServiceConstants::AG_CONFIG_FILE;
    EXPECT_FALSE(InstalldOperator::IsValidPathByMoveHapToCodeDir(fakeOriginPath, targetPath));
    std::string fakeTargetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        TEST_STRING + ServiceConstants::AG_CONFIG_FILE;
    EXPECT_FALSE(InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, fakeTargetPath));
}

/**
 * @tc.number: IsValidPathByExtractDiffFiles_0100
 * @tc.name: test IsValidPathByExtractDiffFiles
 * @tc.desc: test IsValidPathByExtractDiffFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractDiffFiles_0100, Function | SmallTest | Level0)
{
    std::string filePath = ServiceConstants::RELATIVE_PATH;
    std::string targetPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    filePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
               ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    targetPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    filePath = ServiceConstants::RELATIVE_PATH;
    targetPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractDiffFiles_0200
 * @tc.name: test IsValidPathByExtractDiffFiles
 * @tc.desc: test IsValidPathByExtractDiffFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractDiffFiles_0200, Function | SmallTest | Level0)
{
    std::string filePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    std::string targetPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_TRUE(ret);

    filePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
               ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    filePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
               ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    filePath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    filePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
               ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
               ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByExtractDiffFiles_0300
 * @tc.name: test IsValidPathByExtractDiffFiles
 * @tc.desc: test IsValidPathByExtractDiffFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractDiffFiles_0300, Function | SmallTest | Level0)
{
    std::string filePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                           ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                           ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    targetPath = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_FALSE(ret);

    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_TRUE(ret);

    filePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByApplyDiffPatch_0100
 * @tc.name: test IsValidPathByApplyDiffPatch
 * @tc.desc: test IsValidPathByApplyDiffPatch of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByApplyDiffPatch_0100, Function | SmallTest | Level0)
{
    std::string oldSoPath = ServiceConstants::RELATIVE_PATH;
    std::string diffFilePath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string newSoPath = TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);

    oldSoPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    diffFilePath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);

    diffFilePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    newSoPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByApplyDiffPatch_0200
 * @tc.name: test IsValidPathByApplyDiffPatch
 * @tc.desc: test IsValidPathByApplyDiffPatch of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByApplyDiffPatch_0200, Function | SmallTest | Level0)
{
    std::string oldSoPath = TEST_BUNDLE_PATCH + TEST_STRING;
    std::string diffFilePath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string newSoPath = TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);

    oldSoPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    diffFilePath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);

    diffFilePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByApplyDiffPatch_0300
 * @tc.name: test IsValidPathByApplyDiffPatch
 * @tc.desc: test IsValidPathByApplyDiffPatch of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByApplyDiffPatch_0300, Function | SmallTest | Level0)
{
    std::string oldSoPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string diffFilePath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string newSoPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);

    newSoPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_FALSE(ret);

    newSoPath = TEST_BUNDLE_PATCH + ServiceConstants::PATCH_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_TRUE(ret);

    newSoPath = TEST_BUNDLE_PATCH + ServiceConstants::HOT_RELOAD_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_TRUE(ret);

    newSoPath = TEST_BUNDLE_PATCH + HQF_PATCH_PATH + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByExtractEncryptedSoFiles_0100
 * @tc.name: test IsValidPathByExtractEncryptedSoFiles
 * @tc.desc: test IsValidPathByExtractEncryptedSoFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractEncryptedSoFiles_0100, Function | SmallTest | Level0)
{
    std::string hapPath = ServiceConstants::RELATIVE_PATH;
    std::string realSoFilesPath = "";
    std::string tmpSoPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);

    hapPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    tmpSoPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);

    hapPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    realSoFilesPath = ServiceConstants::RELATIVE_PATH;
    tmpSoPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractEncryptedSoFiles_0200
 * @tc.name: test IsValidPathByExtractEncryptedSoFiles
 * @tc.desc: test IsValidPathByExtractEncryptedSoFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractEncryptedSoFiles_0200, Function | SmallTest | Level0)
{
    std::string hapPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                          TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string realSoFilesPath = "";
    std::string tmpSoPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);

    hapPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);

    hapPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    tmpSoPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);

    tmpSoPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_TRUE(ret);

    hapPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByExtractEncryptedSoFiles_0300
 * @tc.name: test IsValidPathByExtractEncryptedSoFiles
 * @tc.desc: test IsValidPathByExtractEncryptedSoFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractEncryptedSoFiles_0300, Function | SmallTest | Level0)
{
    std::string hapPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string realSoFilesPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    std::string tmpSoPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);

    realSoFilesPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_TRUE(ret);

    hapPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_TRUE(ret);

    realSoFilesPath.clear();
    tmpSoPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractModuleFiles_0100
 * @tc.name: test IsValidPathByExtractModuleFiles
 * @tc.desc: test IsValidPathByExtractModuleFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractModuleFiles_0100, Function | SmallTest | Level0)
{
    std::string srcModulePath = ServiceConstants::RELATIVE_PATH;
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    std::string targetSoPath = "";
    auto ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);

    srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);

    srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    targetSoPath = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByExtractModuleFiles_0200
 * @tc.name: test IsValidPathByExtractModuleFiles
 * @tc.desc: test IsValidPathByExtractModuleFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractModuleFiles_0200, Function | SmallTest | Level0)
{
    std::string srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING;
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    std::string targetSoPath = "";
    auto ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);

    srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ".txt";
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);

    srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);

    targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_TRUE(ret);

    srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByExtractModuleFiles_0300
 * @tc.name: test IsValidPathByExtractModuleFiles
 * @tc.desc: test IsValidPathByExtractModuleFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByExtractModuleFiles_0300, Function | SmallTest | Level0)
{
    std::string srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string targetPath = TEST_BUNDLE_PATCH + TEST_STRING;
    std::string targetSoPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_FALSE(ret);

    targetSoPath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_TRUE(ret);

    srcModulePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_TRUE(ret);

    targetSoPath.clear();
    ret = InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidCertPath_0100
 * @tc.name: test IsValidCertPath
 * @tc.desc: test IsValidCertPath of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidCertPath_0100, Function | SmallTest | Level0)
{
    std::string certPath = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);

    certPath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::CER_SUFFIX;
    ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);

    certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
               ServiceConstants::CER_SUFFIX;
    ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidCertPath_0200
 * @tc.name: test IsValidCertPath
 * @tc.desc: test IsValidCertPath of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidCertPath_0200, Function | SmallTest | Level0)
{
    std::string certPath =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH + TEST_STRING;
    auto ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);

    certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH + TEST_STRING +
               ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);

    certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH + TEST_STRING +
               ServiceConstants::CER_SUFFIX;
    ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidCertPath_0300
 * @tc.name: test IsValidCertPath rejects traversal patterns
 * @tc.desc: 1. test cert paths with ".." traversal patterns are rejected
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidCertPath_0300, Function | SmallTest | Level0)
{
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + "../test.cer";
    auto ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);

    certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ".." +
        ServiceConstants::ENTERPRISE_CERT_PATH + "test.cer";
    ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidCertPath_0400
 * @tc.name: test IsValidCertPath rejects non-.cer suffix and wrong prefix
 * @tc.desc: 1. test cert paths outside cert dir or wrong suffix are rejected
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidCertPath_0400, Function | SmallTest | Level0)
{
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + "test" + ServiceConstants::HSP_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);

    certPath = std::string("/data/evil") + ServiceConstants::CER_SUFFIX;
    ret = InstalldOperator::IsValidCertPath(certPath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByClearDirScene_0100
 * @tc.name: test IsValidPathByClearDirScene
 * @tc.desc: test IsValidPathByClearDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByClearDirScene_0100, Function | SmallTest | Level0)
{
    std::string dir = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByClearDirScene_0200
 * @tc.name: test IsValidPathByClearDirScene
 * @tc.desc: test IsValidPathByClearDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByClearDirScene_0200, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::FOR_ALL_APP_DIR) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::FOR_ALL_APP_DIR) + FRAMEWORK_ARK_CACHE_PATH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_CACHE_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::HAP_ARK_CACHE_PATH) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_CACHE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByClearDirScene_0300
 * @tc.name: test IsValidPathByClearDirScene
 * @tc.desc: test IsValidPathByClearDirScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByClearDirScene_0300, Function | SmallTest | Level0)
{
    std::string dir = std::string(APP_EL1_PATH) + ARK_PROFILE_PATH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(ServiceConstants::HAP_ARK_CACHE_PATH) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_FALSE(ret);

    dir = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByClearDirScene(dir, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByGetNativeLibraryFileNames_0100
 * @tc.name: test IsValidPathByGetNativeLibraryFileNames
 * @tc.desc: test IsValidPathByGetNativeLibraryFileNames of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetNativeLibraryFileNames_0100, Function | SmallTest | Level0)
{
    std::string filePath = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByGetNativeLibraryFileNames(filePath);
    EXPECT_FALSE(ret);

    filePath = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetNativeLibraryFileNames(filePath);
    EXPECT_FALSE(ret);

    filePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::CER_SUFFIX;
    ret = InstalldOperator::IsValidPathByGetNativeLibraryFileNames(filePath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByGetNativeLibraryFileNames_0200
 * @tc.name: test IsValidPathByGetNativeLibraryFileNames
 * @tc.desc: test IsValidPathByGetNativeLibraryFileNames of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetNativeLibraryFileNames_0200, Function | SmallTest | Level0)
{
    std::string filePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    auto ret = InstalldOperator::IsValidPathByGetNativeLibraryFileNames(filePath);
    EXPECT_TRUE(ret);

    filePath = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    ret = InstalldOperator::IsValidPathByGetNativeLibraryFileNames(filePath);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByRestoreconPathScene_0100
 * @tc.name: test IsValidPathByRestoreconPathScene
 * @tc.desc: test IsValidPathByRestoreconPathScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRestoreconPathScene_0100, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_STRING;
    std::string path = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByRestoreconPathScene(
        bundleName, path, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName +
           ServiceConstants::PATH_SEPARATOR + ServiceConstants::LIBS;
    ret = InstalldOperator::IsValidPathByRestoreconPathScene(
        bundleName, path, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_FALSE(ret);

    bundleName = TEST_STRING;
    path = TEST_BUNDLE_PATCH + ServiceConstants::LIBS;
    ret = InstalldOperator::IsValidPathByRestoreconPathScene(
        bundleName, path, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByRestoreconPathScene_0200
 * @tc.name: test IsValidPathByRestoreconPathScene
 * @tc.desc: test IsValidPathByRestoreconPathScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByRestoreconPathScene_0200, Function | SmallTest | Level0)
{
    std::string path = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByRestoreconPathScene(
        TEST_BUNDLE_NAME, path, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + ServiceConstants::LIBS;
    ret = InstalldOperator::IsValidPathByRestoreconPathScene(
        TEST_BUNDLE_NAME, path, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByRestoreconPathScene(TEST_BUNDLE_NAME, path, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByCopyFilesScene_0100
 * @tc.name: test IsValidPathByCopyFilesScene
 * @tc.desc: test IsValidPathByCopyFilesScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCopyFilesScene_0100, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string sourceDir = ServiceConstants::RELATIVE_PATH;
    std::string destinationDir = std::string(ServiceConstants::HAP_COPY_PATH) +
                                 ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR +
                                 bundleName;
    auto ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    sourceDir = TEST_BUNDLE_PATCH;
    destinationDir = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    sourceDir = ServiceConstants::RELATIVE_PATH;
    destinationDir = ServiceConstants::RELATIVE_PATH;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByCopyFilesScene_0200
 * @tc.name: test IsValidPathByCopyFilesScene
 * @tc.desc: test IsValidPathByCopyFilesScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCopyFilesScene_0200, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string sourceDir =
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    std::string destinationDir = std::string(ServiceConstants::HAP_COPY_PATH) +
                                 ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR +
                                 bundleName;
    auto ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    sourceDir = TEST_STRING;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    sourceDir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, TEST_STRING, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByCopyFilesScene_0300
 * @tc.name: test IsValidPathByCopyFilesScene
 * @tc.desc: test IsValidPathByCopyFilesScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCopyFilesScene_0300, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string sourceDir = TEST_BUNDLE_PATCH;
    std::string destinationDir = TEST_BUNDLE_PATCH + bundleName;
    auto ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    destinationDir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    destinationDir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::SECURITY_QUICK_FIX_PATH +
                     ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_FALSE(ret);

    destinationDir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::SECURITY_QUICK_FIX_PATH +
                     ServiceConstants::PATH_SEPARATOR + bundleName;
    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByCopyFilesScene(
        sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMoveFilesScene_0100
 * @tc.name: test IsValidPathByMoveFilesScene
 * @tc.desc: test IsValidPathByMoveFilesScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveFilesScene_0100, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string srcDir = ServiceConstants::RELATIVE_PATH;
    std::string desDir = TEST_BUNDLE_PATCH;
    auto ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    srcDir = TEST_BUNDLE_PATCH;
    desDir = ServiceConstants::RELATIVE_PATH;
    ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    srcDir = ServiceConstants::RELATIVE_PATH;
    desDir = ServiceConstants::RELATIVE_PATH;
    ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMoveFilesScene_0200
 * @tc.name: test IsValidPathByMoveFilesScene
 * @tc.desc: test IsValidPathByMoveFilesScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveFilesScene_0200, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string srcDir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    std::string desDir = TEST_BUNDLE_PATCH;
    auto ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    srcDir = TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    srcDir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByMoveFilesScene(
        srcDir, desDir, TEST_STRING, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByMoveFilesScene_0300
 * @tc.name: test IsValidPathByMoveFilesScene
 * @tc.desc: test IsValidPathByMoveFilesScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMoveFilesScene_0300, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string srcDir = TEST_BUNDLE_PATCH;
    std::string desDir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    auto ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    desDir = TEST_STRING;
    ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_FALSE(ret);

    desDir = TEST_BUNDLE_PATCH;
    ret = InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);

    ret =
        InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByGetDiskUsageFromPathScene_0100
 * @tc.name: test IsValidPathByGetDiskUsageFromPathScene
 * @tc.desc: test IsValidPathByGetDiskUsageFromPathScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetDiskUsageFromPathScene_0100, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string path = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_FALSE(ret);

    path = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByGetDiskUsageFromPathScene_0200
 * @tc.name: test IsValidPathByGetDiskUsageFromPathScene
 * @tc.desc: test IsValidPathByGetDiskUsageFromPathScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetDiskUsageFromPathScene_0200, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string path = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + bundleName +
                       ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + TEST_STRING + ServiceConstants::PATH_SEPARATOR +
           Constants::CACHE_DIR;
    ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_FALSE(ret);

    path = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + bundleName + ServiceConstants::PATH_SEPARATOR +
           Constants::CACHE_DIR;
    ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByGetDiskUsageFromPathScene_0300
 * @tc.name: test IsValidPathByGetDiskUsageFromPathScene
 * @tc.desc: test IsValidPathByGetDiskUsageFromPathScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetDiskUsageFromPathScene_0300, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string path = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + bundleName +
                       ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR;
    auto ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(
        path, TEST_STRING, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(path, bundleName, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByGetFileStatScene_0100
 * @tc.name: test IsValidPathByGetFileStatScene
 * @tc.desc: test IsValidPathByGetFileStatScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetFileStatScene_0100, Function | SmallTest | Level0)
{
    std::string file = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_BMS_FILE_STAT);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_USER_DATA_FILE_STAT);
    EXPECT_FALSE(ret);

    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_DATA_BASE_FILE_STAT);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByGetFileStatScene_0200
 * @tc.name: test IsValidPathByGetFileStatScene
 * @tc.desc: test IsValidPathByGetFileStatScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetFileStatScene_0200, Function | SmallTest | Level0)
{
    std::string file = TEST_BUNDLE_PATCH + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_BMS_FILE_STAT);
    EXPECT_FALSE(ret);

    file = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_BMS_FILE_STAT);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByGetFileStatScene_0300
 * @tc.name: test IsValidPathByGetFileStatScene
 * @tc.desc: test IsValidPathByGetFileStatScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByGetFileStatScene_0300, Function | SmallTest | Level0)
{
    std::string file = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_USER_DATA_FILE_STAT);
    EXPECT_FALSE(ret);

    file = std::string(APP_EL1_PATH) + ServiceConstants::BASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_USER_DATA_FILE_STAT);
    EXPECT_TRUE(ret);

    file = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_DATA_BASE_FILE_STAT);
    EXPECT_FALSE(ret);

    file = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + ServiceConstants::DATABASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByGetFileStatScene(file, BundleDirScene::GET_DATA_BASE_FILE_STAT);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByHashFiles_0100
 * @tc.name: test IsValidPathByHashFiles
 * @tc.desc: test IsValidPathByHashFiles of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByHashFiles_0100, Function | SmallTest | Level0)
{
    std::string file = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByHashFiles(file);
    EXPECT_FALSE(ret);

    file = TEST_BUNDLE_PATCH + TEST_STRING;
    ret = InstalldOperator::IsValidPathByHashFiles(file);
    EXPECT_FALSE(ret);

    file = TEST_BUNDLE_PATCH + TEST_STRING + ServiceConstants::CER_SUFFIX;
    ret = InstalldOperator::IsValidPathByHashFiles(file);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByMigrateData_0100
 * @tc.name: test IsValidPathByMigrateData
 * @tc.desc: test IsValidPathByMigrateData of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMigrateData_0100, Function | SmallTest | Level0)
{
    std::vector<std::string> sourcePaths;
    std::string destinationPath = TEST_STRING;
    bool isInvalidsourcePath = false;

    sourcePaths.push_back(ServiceConstants::RELATIVE_PATH);
    auto ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_FALSE(ret);
    EXPECT_TRUE(isInvalidsourcePath);

    sourcePaths.clear();
    sourcePaths.push_back(TEST_STRING);
    sourcePaths.push_back(ServiceConstants::RELATIVE_PATH);
    isInvalidsourcePath = false;
    ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_FALSE(ret);
    EXPECT_TRUE(isInvalidsourcePath);
}

/**
 * @tc.number: IsValidPathByMigrateData_0200
 * @tc.name: test IsValidPathByMigrateData
 * @tc.desc: test IsValidPathByMigrateData of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMigrateData_0200, Function | SmallTest | Level0)
{
    std::vector<std::string> sourcePaths;
    std::string destinationPath = TEST_STRING;
    bool isInvalidsourcePath = false;

    sourcePaths.push_back(ServiceConstants::SANDBOX_DATA_PATH);
    auto ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_FALSE(ret);
    EXPECT_TRUE(isInvalidsourcePath);

    sourcePaths.clear();
    sourcePaths.push_back(TEST_STRING);
    destinationPath = ServiceConstants::RELATIVE_PATH;
    isInvalidsourcePath = true;
    ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_FALSE(ret);
    EXPECT_FALSE(isInvalidsourcePath);

    destinationPath = ServiceConstants::SANDBOX_DATA_PATH;
    isInvalidsourcePath = true;
    ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_FALSE(ret);
    EXPECT_FALSE(isInvalidsourcePath);
}

/**
 * @tc.number: IsValidPathByMigrateData_0300
 * @tc.name: test IsValidPathByMigrateData
 * @tc.desc: test IsValidPathByMigrateData of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByMigrateData_0300, Function | SmallTest | Level0)
{
    std::vector<std::string> sourcePaths;
    std::string destinationPath = TEST_STRING;
    bool isInvalidsourcePath = true;

    auto ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(isInvalidsourcePath);

    sourcePaths.push_back(TEST_STRING);
    sourcePaths.push_back(TEST_STRING);
    ret = InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(isInvalidsourcePath);
}

/**
 * @tc.number: IsValidPathByCleanBundleDirsScene_0100
 * @tc.name: test IsValidPathByCleanBundleDirsScene
 * @tc.desc: test IsValidPathByCleanBundleDirsScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCleanBundleDirsScene_0100, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string dir = ServiceConstants::RELATIVE_PATH;
    auto ret =
        InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, TEST_STRING, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByCleanBundleDirsScene_0200
 * @tc.name: test IsValidPathByCleanBundleDirsScene
 * @tc.desc: test IsValidPathByCleanBundleDirsScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCleanBundleDirsScene_0200, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName +
                      ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    auto ret =
        InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::SHADER_CACHE_SUBDIR + bundleName;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByCleanBundleDirsScene_0300
 * @tc.name: test IsValidPathByCleanBundleDirsScene
 * @tc.desc: test IsValidPathByCleanBundleDirsScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCleanBundleDirsScene_0300, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    auto ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(
        dir, bundleName, BundleDirScene::CLEAN_ARK_STARTUP_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + bundleName;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(
        dir, bundleName, BundleDirScene::CLEAN_ARK_STARTUP_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + ServiceConstants::ARK_STARTUP_CACHE_DIR + bundleName;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(
        dir, bundleName, BundleDirScene::CLEAN_ARK_STARTUP_CACHE_DIR);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: IsValidPathByCleanBundleDirsScene_0400
 * @tc.name: test IsValidPathByCleanBundleDirsScene
 * @tc.desc: test IsValidPathByCleanBundleDirsScene of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByCleanBundleDirsScene_0400, Function | SmallTest | Level0)
{
    std::string bundleName = TEST_BUNDLE_NAME;
    std::string dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + bundleName;
    auto ret =
        InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_EL1_CACHE_DIR);
    EXPECT_FALSE(ret);

    dir = std::string(APP_EL1_PATH) + SYSTEM_OPTIMIZE_DIR + bundleName;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_EL1_CACHE_DIR);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::SHADER_CACHE_SUBDIR + bundleName;
    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::CLEAN_EL1_CACHE_DIR);
    EXPECT_TRUE(ret);

    ret = InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, BundleDirScene::SET_DIR_APL);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByDeleteUninstallTmpDirs_0100
 * @tc.name: test IsValidPathByDeleteUninstallTmpDirs
 * @tc.desc: test IsValidPathByDeleteUninstallTmpDirs of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByDeleteUninstallTmpDirs_0100, Function | SmallTest | Level0)
{
    std::string dir = ServiceConstants::RELATIVE_PATH;
    auto ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);

    dir = "/data/local" + std::string(ServiceConstants::PATH_SEPARATOR) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByDeleteUninstallTmpDirs_0200
 * @tc.name: test IsValidPathByDeleteUninstallTmpDirs
 * @tc.desc: test IsValidPathByDeleteUninstallTmpDirs of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByDeleteUninstallTmpDirs_0200, Function | SmallTest | Level0)
{
    std::string dir = TEST_BUNDLE_PATCH;
    auto ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(ServiceConstants::NEW_CLOUD_SHADER_PATH) + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::BASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::DATABASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL1_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByDeleteUninstallTmpDirs_0300
 * @tc.name: test IsValidPathByDeleteUninstallTmpDirs
 * @tc.desc: test IsValidPathByDeleteUninstallTmpDirs of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByDeleteUninstallTmpDirs_0300, Function | SmallTest | Level0)
{
    std::string dir = std::string(APP_EL2_PATH) + ServiceConstants::BASE + TEST_STRING;
    auto ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL2_PATH) + ServiceConstants::DATABASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL3_PATH) + ServiceConstants::DATABASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL4_PATH) + ServiceConstants::BASE + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = std::string(APP_EL2_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsValidPathByDeleteUninstallTmpDirs_0400
 * @tc.name: test IsValidPathByDeleteUninstallTmpDirs
 * @tc.desc: test IsValidPathByDeleteUninstallTmpDirs of InstalldOperator
 */
HWTEST_F(BmsInstalldOperatorTest, IsValidPathByDeleteUninstallTmpDirs_0400, Function | SmallTest | Level0)
{
    std::string dir = SERVICE_EL2_PATH + "100/hmdfs/account/data";
    auto ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = SERVICE_EL2_PATH + "100/hmdfs/account/data/";
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_TRUE(ret);

    dir = SERVICE_EL2_PATH + "100/hmdfs/non_account/data";
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);

    dir = SERVICE_EL2_PATH + "100/hmdfs/account";
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);

    dir = SERVICE_EL2_PATH + "100/share";
    ret = InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsFileNameValid_0100
 * @tc.name: test IsFileNameValid with empty string
 * @tc.desc: test IsFileNameValid of InstalldOperator with empty returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0100, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsFileNameValid(""));
}

/**
 * @tc.number: IsFileNameValid_0200
 * @tc.name: test IsFileNameValid with parent dir
 * @tc.desc: test IsFileNameValid of InstalldOperator with .. returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0200, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsFileNameValid(".."));
}

/**
 * @tc.number: IsFileNameValid_0300
 * @tc.name: test IsFileNameValid with ../ traversal
 * @tc.desc: test IsFileNameValid of InstalldOperator with ../ returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0300, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsFileNameValid("../../../etc/passwd"));
}

/**
 * @tc.number: IsFileNameValid_0400
 * @tc.name: test IsFileNameValid with backslash
 * @tc.desc: test IsFileNameValid of InstalldOperator with backslash returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0400, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsFileNameValid("abc\\def"));
}

/**
 * @tc.number: IsFileNameValid_0500
 * @tc.name: test IsFileNameValid with null byte
 * @tc.desc: test IsFileNameValid of InstalldOperator with null byte returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0500, Function | SmallTest | Level0)
{
    std::string withNull("abc");
    withNull.push_back('\0');
    withNull.append("def");
    EXPECT_FALSE(InstalldOperator::IsFileNameValid(withNull));
}

/**
 * @tc.number: IsFileNameValid_0600
 * @tc.name: test IsFileNameValid with control chars
 * @tc.desc: test IsFileNameValid of InstalldOperator with control chars returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0600, Function | SmallTest | Level0)
{
    std::string withCtrl("abc");
    withCtrl.push_back(static_cast<char>(0x01));
    EXPECT_FALSE(InstalldOperator::IsFileNameValid(withCtrl));
}

/**
 * @tc.number: IsFileNameValid_0700
 * @tc.name: test IsFileNameValid with valid name
 * @tc.desc: test IsFileNameValid of InstalldOperator with valid name returns true.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0700, Function | SmallTest | Level0)
{
    EXPECT_TRUE(InstalldOperator::IsFileNameValid("valid_file.txt"));
}

/**
 * @tc.number: IsFileNameValid_0800
 * @tc.name: test IsFileNameValid with valid path
 * @tc.desc: test IsFileNameValid of InstalldOperator with valid path returns true.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0800, Function | SmallTest | Level0)
{
    EXPECT_TRUE(InstalldOperator::IsFileNameValid("lib/arm64-v8a"));
}

/**
 * @tc.number: IsFileNameValid_0900
 * @tc.name: test IsFileNameValid with /.. traversal
 * @tc.desc: test IsFileNameValid of InstalldOperator with /.. returns false.
 */
HWTEST_F(BmsInstalldOperatorTest, IsFileNameValid_0900, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsFileNameValid("abc/../etc"));
}

/**
 * @tc.number: InstalldOperatorTest_0012
 * @tc.name: test ValidateAndBuildHnpPaths with invalid bundleName
 * @tc.desc: 1. bundleName starts with digit → return false
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0012, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "123test";
    param.moduleName = "entry";
    param.srcPath = "test.hap";
    param.hnpPackageMap.try_emplace("hnp1", "type1");
    std::string srcPath;
    std::string targetPath;
    EXPECT_FALSE(InstalldOperator::ValidateAndBuildHnpPaths(param, srcPath, targetPath));
}

/**
 * @tc.number: InstalldOperatorTest_0013
 * @tc.name: test ValidateAndBuildHnpPaths with invalid srcPath
 * @tc.desc: 1. srcPath contains ../ → return false
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0013, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.srcPath = "../../test.hap";
    param.hnpPackageMap.try_emplace("hnp1", "type1");
    std::string srcPath;
    std::string targetPath;
    EXPECT_FALSE(InstalldOperator::ValidateAndBuildHnpPaths(param, srcPath, targetPath));
}

/**
 * @tc.number: InstalldOperatorTest_0014
 * @tc.name: test ValidateAndBuildHnpPaths with empty moduleName
 * @tc.desc: 1. moduleName is empty → return false
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0014, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "";
    param.srcPath = "test.hap";
    param.hnpPackageMap.try_emplace("hnp1", "type1");
    std::string srcPath;
    std::string targetPath;
    EXPECT_FALSE(InstalldOperator::ValidateAndBuildHnpPaths(param, srcPath, targetPath));
}

/**
 * @tc.number: InstalldOperatorTest_0015
 * @tc.name: test ValidateAndBuildHnpPaths with empty srcPath
 * @tc.desc: 1. srcPath is empty → return false
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0015, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.srcPath = "";
    param.hnpPackageMap.try_emplace("hnp1", "type1");
    std::string srcPath;
    std::string targetPath;
    EXPECT_FALSE(InstalldOperator::ValidateAndBuildHnpPaths(param, srcPath, targetPath));
}

/**
 * @tc.number: InstalldOperatorTest_0016
 * @tc.name: test BuildHnpTargetPath with STANDARD scene
 * @tc.desc: 1. isBundleUpdate=false, isModuleUpdate=false → correct target path
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0016, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.isBundleUpdate = false;
    param.isModuleUpdate = false;
    std::string targetPath;
    EXPECT_TRUE(InstalldOperator::BuildHnpTargetPath(param, targetPath));
    EXPECT_EQ(targetPath, "/data/app/el1/bundle/public/com.example.test/entry/hnp_tmp_extract_dir/");
}

/**
 * @tc.number: InstalldOperatorTest_0017
 * @tc.name: test BuildHnpTargetPath with BUNDLE_UPDATE scene
 * @tc.desc: 1. isBundleUpdate=true, isModuleUpdate=false → +new- prefix concatenated with bundleName
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0017, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.isBundleUpdate = true;
    param.isModuleUpdate = false;
    std::string targetPath;
    EXPECT_TRUE(InstalldOperator::BuildHnpTargetPath(param, targetPath));
    EXPECT_EQ(targetPath, "/data/app/el1/bundle/public/+new-com.example.test/entry/hnp_tmp_extract_dir/");
}

/**
 * @tc.number: InstalldOperatorTest_0018
 * @tc.name: test BuildHnpTargetPath with MODULE_UPDATE scene
 * @tc.desc: 1. isBundleUpdate=false, isModuleUpdate=true → correct target path with _tmp
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0018, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.isBundleUpdate = false;
    param.isModuleUpdate = true;
    std::string targetPath;
    EXPECT_TRUE(InstalldOperator::BuildHnpTargetPath(param, targetPath));
    EXPECT_EQ(targetPath, "/data/app/el1/bundle/public/com.example.test/entry_tmp/hnp_tmp_extract_dir/");
}

/**
 * @tc.number: InstalldOperatorTest_0019
 * @tc.name: test BuildHnpTargetPath with BUNDLE_UPDATE and MODULE_UPDATE both true
 * @tc.desc: 1. isBundleUpdate=true, isModuleUpdate=true → isBundleUpdate takes priority, no _tmp suffix
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_0019, Function | SmallTest | Level0)
{
    ExtractHnpFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.isBundleUpdate = true;
    param.isModuleUpdate = true;
    std::string targetPath;
    EXPECT_TRUE(InstalldOperator::BuildHnpTargetPath(param, targetPath));
    EXPECT_EQ(targetPath, "/data/app/el1/bundle/public/+new-com.example.test/entry/hnp_tmp_extract_dir/");
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0100
 * @tc.name: empty dirPaths returns true with empty outputs
 * @tc.desc: 1. input dirPaths is empty
 *           2. returns true, extTotalSizes and extDirSizes are empty
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0100, Function | SmallTest | Level0)
{
    std::vector<std::string> dirPaths;
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    EXPECT_TRUE(extTotalSizes.empty());
    EXPECT_TRUE(extDirSizes.empty());
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0200
 * @tc.name: scan real temp directory classifies files by extension
 * @tc.desc: 1. create temp dir with .so, .json, .txt files of known sizes
 *           2. scan returns extensions sorted by total size desc
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0200, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0200";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    std::ofstream f1(baseDir + "/lib.so", std::ios::binary);
    f1 << std::string(4096, 'x');
    f1.close();

    std::ofstream f2(baseDir + "/config.json", std::ios::binary);
    f2 << std::string(1024, 'y');
    f2.close();

    std::ofstream f3(baseDir + "/notes.txt", std::ios::binary);
    f3 << std::string(512, 'z');
    f3.close();

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    ASSERT_EQ(extTotalSizes.size(), 3u);
    EXPECT_EQ(extTotalSizes[0].first, "so");
    EXPECT_EQ(extTotalSizes[0].second, 4096u);
    EXPECT_EQ(extTotalSizes[1].first, "json");
    EXPECT_EQ(extTotalSizes[1].second, 1024u);
    EXPECT_EQ(extTotalSizes[2].first, "txt");
    EXPECT_EQ(extTotalSizes[2].second, 512u);

    ASSERT_EQ(extDirSizes.size(), 3u);
    EXPECT_EQ(extDirSizes[0].first, "so");
    EXPECT_EQ(extDirSizes[0].second.size(), 1u);
    EXPECT_EQ(extDirSizes[0].second[0].second, 4096u);

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0300
 * @tc.name: scan skips non-existent and empty paths
 * @tc.desc: 1. mix of non-existent path, a file (not dir), and valid dir
 *           2. valid dir scanned, invalid paths skipped without crash
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0300, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0300";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    std::ofstream f1(baseDir + "/data.so", std::ios::binary);
    f1 << std::string(2048, 'a');
    f1.close();

    std::vector<std::string> dirPaths = {
        "/data/test/nonexistent_path_0300",
        "",
        baseDir,
    };
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    ASSERT_EQ(extTotalSizes.size(), 1u);
    EXPECT_EQ(extTotalSizes[0].first, "so");
    EXPECT_EQ(extTotalSizes[0].second, 2048u);

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0400
 * @tc.name: files with no extension or hidden files produce empty extension key
 * @tc.desc: 1. create files: no_ext, .hidden, normal.so
 *           2. "so" extension found; no-extension and hidden files produce "" key
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0400, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0400";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    std::ofstream f1(baseDir + "/noext", std::ios::binary);
    f1 << std::string(100, 'a');
    f1.close();

    std::ofstream f2(baseDir + "/.hidden", std::ios::binary);
    f2 << std::string(200, 'b');
    f2.close();

    std::ofstream f3(baseDir + "/real.so", std::ios::binary);
    f3 << std::string(300, 'c');
    f3.close();

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    bool foundSo = false;
    bool foundEmpty = false;
    for (const auto &ext : extTotalSizes) {
        if (ext.first == "so") {
            foundSo = true;
            EXPECT_EQ(ext.second, 300u);
        }
        if (ext.first.empty()) {
            foundEmpty = true;
        }
    }
    EXPECT_TRUE(foundSo);
    EXPECT_TRUE(foundEmpty);

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0500
 * @tc.name: many extensions capped to FILE_CATEGORY_MAX_EXTENSIONS (100)
 * @tc.desc: 1. create 150 files with unique extensions
 *           2. output extTotalSizes has exactly 100, sorted desc
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0500, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0500";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    for (int i = 0; i < 150; ++i) {
        std::ofstream f(baseDir + "/file" + std::to_string(i) + ".ext" + std::to_string(i),
            std::ios::binary);
        f << std::string(static_cast<size_t>((i + 1) * 10), 'x');
        f.close();
    }

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    EXPECT_EQ(extTotalSizes.size(), 100u);
    EXPECT_LE(extDirSizes.size(), 5u);
    bool sortedDesc = true;
    for (size_t i = 1; i < extTotalSizes.size(); ++i) {
        if (extTotalSizes[i].second > extTotalSizes[i - 1].second) {
            sortedDesc = false;
            break;
        }
    }
    EXPECT_TRUE(sortedDesc);

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0600
 * @tc.name: timeout clamped to minimum when <= 0
 * @tc.desc: 1. pass timeout=0 (<= NFTW_TIMEOUT_MIN_SECONDS)
 *           2. function uses NFTW_TIMEOUT_MIN_SECONDS, scan still succeeds
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0600, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0600";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    std::ofstream f(baseDir + "/data.so", std::ios::binary);
    f << std::string(256, 'x');
    f.close();

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 0, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    ASSERT_EQ(extTotalSizes.size(), 1u);
    EXPECT_EQ(extTotalSizes[0].first, "so");

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0700
 * @tc.name: scan caps unique extensions at FILE_CATEGORY_MAX_EXT_ENTRIES
 * @tc.desc: 1. create 1001 files with unique extensions (> scan cap 1000)
 *           2. scan does not crash/OOM; report truncated to FILE_CATEGORY_MAX_EXTENSIONS (100)
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0700, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0700";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    constexpr int32_t extCount = 1001;  // > FILE_CATEGORY_MAX_EXT_ENTRIES (1000)
    for (int32_t i = 0; i < extCount; ++i) {
        std::ofstream f(baseDir + "/file" + std::to_string(i) + ".ext" + std::to_string(i),
            std::ios::binary);
        f << std::string(10, 'x');
        f.close();
    }

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    EXPECT_EQ(extTotalSizes.size(), 100u);   // scan caps unique exts at 1000, report truncates to 100
    EXPECT_LE(extDirSizes.size(), 5u);

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0800
 * @tc.name: scan caps unique dirs per ext at FILE_CATEGORY_MAX_DIRS_PER_EXT
 * @tc.desc: 1. create 121 subdirs each with a .so file (> dir cap 120 per ext)
 *           2. scan does not crash; dir breakdown truncated to FILE_CATEGORY_MAX_DIRS_PER_EXTENSION (10)
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0800, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0800";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    constexpr int32_t dirCount = 121;  // > FILE_CATEGORY_MAX_DIRS_PER_EXT (120)
    for (int32_t i = 0; i < dirCount; ++i) {
        std::string subDir = baseDir + "/sub" + std::to_string(i);
        std::filesystem::create_directories(subDir);
        std::ofstream f(subDir + "/data.so", std::ios::binary);
        f << std::string(static_cast<size_t>((i + 1) * 10), 'x');
        f.close();
    }

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    ASSERT_EQ(extTotalSizes.size(), 1u);
    EXPECT_EQ(extTotalSizes[0].first, "so");
    ASSERT_EQ(extDirSizes.size(), 1u);
    EXPECT_EQ(extDirSizes[0].first, "so");
    EXPECT_EQ(extDirSizes[0].second.size(), 10u);   // scan caps dirs at 120, report truncates to 10

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAppDataFileCategoryStats_0900
 * @tc.name: scan skips files beyond MAX_FTW_DEPTH
 * @tc.desc: 1. create a top-level .so file (depth 1, within cap)
 *           2. create a deep .so file (depth > MAX_FTW_DEPTH=1000, beyond cap)
 *           3. only the top .so is counted; deep .so skipped by depth guard
 */
HWTEST_F(BmsInstalldOperatorTest, GetAppDataFileCategoryStats_0900, Function | SmallTest | Level0)
{
    std::string baseDir = "/data/test/installd_test_0900";
    std::filesystem::remove_all(baseDir);
    std::filesystem::create_directories(baseDir);

    std::ofstream topFile(baseDir + "/top.so", std::ios::binary);
    topFile << std::string(100, 'x');
    topFile.close();

    constexpr int32_t depth = 1001;  // > MAX_FTW_DEPTH (1000)
    std::string deepDir = baseDir;
    for (int32_t i = 0; i < depth; ++i) {
        deepDir += "/d";
        std::filesystem::create_directory(deepDir);
    }
    std::ofstream deepFile(deepDir + "/deep.so", std::ios::binary);
    deepFile << std::string(999, 'x');
    deepFile.close();

    std::vector<std::string> dirPaths = {baseDir};
    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;

    bool ret = InstalldOperator::GetAppDataFileCategoryStats(dirPaths, 30, extTotalSizes, extDirSizes);

    EXPECT_TRUE(ret);
    ASSERT_EQ(extTotalSizes.size(), 1u);
    EXPECT_EQ(extTotalSizes[0].first, "so");
    EXPECT_EQ(extTotalSizes[0].second, 100u);   // only top.so counted, deep.so skipped by depth guard

    std::filesystem::remove_all(baseDir);
}

/**
 * @tc.number: GetAbcRealPath_0100
 * @tc.name: test GetAbcRealPath
 * @tc.desc: test GetAbcRealPath with data/storage/el1/bundle prefix
 */
HWTEST_F(BmsInstalldOperatorTest, GetAbcRealPath_0100, Function | SmallTest | Level0)
{
    std::string relativePath = "/data/storage/el1/bundle/modules.abc";
    auto result = InstalldOperator::GetAbcRealPath(TEST_BUNDLE_NAME, Constants::START_USERID, relativePath);
    std::string expected = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "modules.abc";
    EXPECT_EQ(result, expected);
}

/**
 * @tc.number: GetAbcRealPath_0200
 * @tc.name: test GetAbcRealPath
 * @tc.desc: test GetAbcRealPath with data/storage/el1/base prefix
 */
HWTEST_F(BmsInstalldOperatorTest, GetAbcRealPath_0200, Function | SmallTest | Level0)
{
    std::string relativePath = "/data/storage/el1/base/cache/modules.abc";
    int32_t userId = Constants::START_USERID;
    auto result = InstalldOperator::GetAbcRealPath(TEST_BUNDLE_NAME, userId, relativePath);
    std::string expected = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + ServiceConstants::DIR_EL1 +
        ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE +
        TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "cache/modules.abc";
    EXPECT_EQ(result, expected);
}

/**
 * @tc.number: GetAbcRealPath_0300
 * @tc.name: test GetAbcRealPath
 * @tc.desc: test GetAbcRealPath with data/storage/el2/database prefix
 */
HWTEST_F(BmsInstalldOperatorTest, GetAbcRealPath_0300, Function | SmallTest | Level0)
{
    std::string relativePath = "/data/storage/el2/database/rdb/modules.abc";
    int32_t userId = Constants::START_USERID;
    auto result = InstalldOperator::GetAbcRealPath(TEST_BUNDLE_NAME, userId, relativePath);
    std::string expected = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + ServiceConstants::DIR_EL2 +
        ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::DATABASE +
        TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "rdb/modules.abc";
    EXPECT_EQ(result, expected);
}

/**
 * @tc.number: GetAbcRealPath_0400
 * @tc.name: test GetAbcRealPath
 * @tc.desc: test GetAbcRealPath with illegal path returns empty
 */
HWTEST_F(BmsInstalldOperatorTest, GetAbcRealPath_0400, Function | SmallTest | Level0)
{
    std::string relativePath = "/data/illegal/path/modules.abc";
    auto result = InstalldOperator::GetAbcRealPath(TEST_BUNDLE_NAME, Constants::START_USERID, relativePath);
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.number: GetAbcRealPath_0500
 * @tc.name: test GetAbcRealPath
 * @tc.desc: test GetAbcRealPath normalizes path without leading separator
 */
HWTEST_F(BmsInstalldOperatorTest, GetAbcRealPath_0500, Function | SmallTest | Level0)
{
    std::string relativePath = "data/storage/el1/bundle/modules.abc";
    auto result = InstalldOperator::GetAbcRealPath(TEST_BUNDLE_NAME, Constants::START_USERID, relativePath);
    std::string expected = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "modules.abc";
    EXPECT_EQ(result, expected);
}

/**
 * @tc.number: BuildHapToInstallPath_0100
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with invalid bundleName returns false
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0100, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = "";
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + "com.example.test" + ServiceConstants::PATH_SEPARATOR + "test.hap";
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BuildHapToInstallPath_0200
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with invalid moduleName returns false
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0200, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "";
    param.hapFileName = "test.hap";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BuildHapToInstallPath_0300
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with invalid hapFileName returns false
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0300, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BuildHapToInstallPath_0400
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with empty srcHapPath returns false
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0400, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = "";
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BuildHapToInstallPath_0500
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with normal params returns true and correct targetPath
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0500, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    param.isUpdate = false;
    param.isFeatureNeedUninstall = false;
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_TRUE(ret);
    std::string expectedTarget = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR +
        "module1" + ServiceConstants::PATH_SEPARATOR + "test.hap";
    EXPECT_EQ(targetPath, expectedTarget);
    EXPECT_TRUE(signatureFilePath.empty());
}

/**
 * @tc.number: BuildHapToInstallPath_0600
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with isUpdate=true returns correct targetPath with _tmp suffix
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0600, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    param.isUpdate = true;
    param.isFeatureNeedUninstall = false;
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_TRUE(ret);
    std::string expectedTarget = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR +
        "module1" + ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + "test.hap";
    EXPECT_EQ(targetPath, expectedTarget);
    EXPECT_TRUE(signatureFilePath.empty());
}

/**
 * @tc.number: BuildHapToInstallPath_0700
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with isFeatureNeedUninstall=true returns correct targetPath with +new-
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0700, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    param.isUpdate = false;
    param.isFeatureNeedUninstall = true;
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_TRUE(ret);
    std::string expectedTarget = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) +
        TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    EXPECT_EQ(targetPath, expectedTarget);
    EXPECT_TRUE(signatureFilePath.empty());
}

/**
 * @tc.number: BuildHapToInstallPath_0800
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with signature file returns correct signatureFilePath
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0800, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + "test.hap";
    param.isUpdate = false;
    param.isFeatureNeedUninstall = false;
    param.signatureFileSubPath = "sub";
    param.signatureFileName = "sig.dat";
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_TRUE(ret);
    std::string expectedSignature = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::SECURITY_SIGNATURE_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR + "sub" + ServiceConstants::PATH_SEPARATOR + "sig.dat";
    EXPECT_EQ(signatureFilePath, expectedSignature);
}

/**
 * @tc.number: BuildHapToInstallPath_0900
 * @tc.name: test BuildHapToInstallPath
 * @tc.desc: 1. calling BuildHapToInstallPath with invalid srcHapPath returns false
 */
HWTEST_F(BmsInstalldOperatorTest, BuildHapToInstallPath_0900, Function | SmallTest | Level0)
{
    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = "/invalid/path/test.hap";
    std::string targetPath;
    std::string signatureFilePath;
    auto ret = InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath);
    EXPECT_FALSE(ret);
}
/**
 * @tc.number: LegacySkillDirScene_0100
 * @tc.name: test IsValidPathByRemoveDirScene with REMOVE_LEGACY_SKILL_DIR
 * @tc.desc: 1. only the legacy skills dir is accepted by REMOVE_LEGACY_SKILL_DIR
 */
HWTEST_F(BmsInstalldOperatorTest, LegacySkillDirScene_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(InstalldOperator::IsValidPathByRemoveDirScene(
        ServiceConstants::LEGACY_SKILL_BASE_DIR, "", BundleDirScene::REMOVE_LEGACY_SKILL_DIR));
    EXPECT_TRUE(InstalldOperator::IsValidPathByRemoveDirSceneNoBundleName(
        ServiceConstants::LEGACY_SKILL_BASE_DIR, BundleDirScene::REMOVE_LEGACY_SKILL_DIR));

    const std::string legacyDir = ServiceConstants::LEGACY_SKILL_BASE_DIR;
    const std::vector<std::string> invalidDirs = {
        "",
        legacyDir + "/",
        legacyDir + "/public",
        legacyDir + "x",
        legacyDir + "/../skills",
        APP_EL1_PATH,
        Constants::BASE_SKILL_DIR,
        Constants::BUNDLE_CODE_DIR,
    };
    for (const auto &dir : invalidDirs) {
        EXPECT_FALSE(InstalldOperator::IsValidPathByRemoveDirScene(
            dir, "", BundleDirScene::REMOVE_LEGACY_SKILL_DIR)) << dir;
    }
    EXPECT_FALSE(InstalldOperator::IsValidPathByRemoveDirScene(
        legacyDir, "", BundleDirScene::REMOVE_SKILL_BUNDLE_DIR));
}

/**
 * @tc.number: SkillHspCopyScene_0100
 * @tc.name: test COPY_SKILL_HSP target path
 * @tc.desc: 1. COPY_SKILL_HSP only accepts hsp files under the skills root dir, so that CopyFile can not write an
 *              hsp file into other dirs
 */
HWTEST_F(BmsInstalldOperatorTest, SkillHspCopyScene_0100, Function | SmallTest | Level0)
{
    const std::string sourcePath = TEST_STRING + ServiceConstants::HSP_FILE_SUFFIX;
    const std::string skillHsp = BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + "/entry/entry" +
        ServiceConstants::HSP_FILE_SUFFIX;
    EXPECT_TRUE(InstalldOperator::IsValidTargetPathByCopyFileScene(skillHsp, BundleDirScene::COPY_SKILL_HSP));
    EXPECT_TRUE(InstalldOperator::IsValidPathByCopyFileScene(sourcePath, skillHsp, BundleDirScene::COPY_SKILL_HSP));

    const std::vector<std::string> invalidTargets = {
        TEST_BUNDLE_PATCH + "entry" + ServiceConstants::HSP_FILE_SUFFIX,
        std::string(Constants::BUNDLE_CODE_DIR) + "/skills.demo.app/entry" + ServiceConstants::HSP_FILE_SUFFIX,
        BASE_SKILL_DIR + ServiceConstants::HSP_FILE_SUFFIX,
        "/data/test/entry" + std::string(ServiceConstants::HSP_FILE_SUFFIX),
        "/data/app/el1/skills/public/com.example.test/entry" + std::string(ServiceConstants::HSP_FILE_SUFFIX),
        BASE_SKILL_DIR + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + "/entry/entry.hap",
    };
    for (const auto &targetPath : invalidTargets) {
        EXPECT_FALSE(InstalldOperator::IsValidTargetPathByCopyFileScene(
            targetPath, BundleDirScene::COPY_SKILL_HSP)) << targetPath;
        EXPECT_FALSE(InstalldOperator::IsValidPathByCopyFileScene(
            sourcePath, targetPath, BundleDirScene::COPY_SKILL_HSP)) << targetPath;
    }
}

/**
 * @tc.number: SkillDirScene_0100
 * @tc.name: test the skill dir scenes
 * @tc.desc: 1. the skill dir scenes accept the dirs under the skills root dir
 *           2. the skill dir scenes reject the bundle code dir whose name starts with skills
 */
HWTEST_F(BmsInstalldOperatorTest, SkillDirScene_0100, Function | SmallTest | Level0)
{
    const std::string bundleName = "skills.demo.app";
    const std::string skillDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    EXPECT_TRUE(InstalldOperator::IsValidPathByCreateBundleDirScene(
        BundleDirScene::BASE_SKILL_DIR, bundleName, skillDir));
    EXPECT_TRUE(InstalldOperator::IsValidPathByRenameModuleDir(
        skillDir + "/entry_tmp", skillDir + "/entry", bundleName, BundleDirScene::BASE_SKILL_DIR));
    EXPECT_TRUE(InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        skillDir, bundleName, BundleDirScene::REMOVE_SKILL_BUNDLE_DIR));
    EXPECT_TRUE(InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        skillDir + "/entry", bundleName, BundleDirScene::REMOVE_SKILL_MODULE_DIR));

    const std::string codeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    EXPECT_FALSE(InstalldOperator::IsValidPathByCreateBundleDirScene(
        BundleDirScene::BASE_SKILL_DIR, bundleName, codeDir));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRenameModuleDir(
        codeDir + "/entry_tmp", codeDir + "/entry", bundleName, BundleDirScene::BASE_SKILL_DIR));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRenameModuleDir(
        skillDir + "/entry_tmp", codeDir + "/entry", bundleName, BundleDirScene::BASE_SKILL_DIR));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        codeDir, bundleName, BundleDirScene::REMOVE_SKILL_BUNDLE_DIR));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        codeDir + "/entry", bundleName, BundleDirScene::REMOVE_SKILL_MODULE_DIR));
}

/**
 * @tc.number: SkillDirScene_0200
 * @tc.name: test the skill dir scenes
 * @tc.desc: 1. the skill dir scenes reject the dirs of other bundles under the skills root dir
 */
HWTEST_F(BmsInstalldOperatorTest, SkillDirScene_0200, Function | SmallTest | Level0)
{
    const std::string bundleName = "skills.demo.app";
    const std::string skillDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    const std::string otherSkillDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR +
        TEST_OTHER_BUNDLE_NAME;
    EXPECT_FALSE(InstalldOperator::IsValidPathByCreateBundleDirScene(
        BundleDirScene::BASE_SKILL_DIR, bundleName, otherSkillDir));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRenameModuleDir(
        otherSkillDir + "/entry_tmp", skillDir + "/entry", bundleName, BundleDirScene::BASE_SKILL_DIR));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRenameModuleDir(
        skillDir + "/entry_tmp", otherSkillDir + "/entry", bundleName, BundleDirScene::BASE_SKILL_DIR));
    EXPECT_FALSE(InstalldOperator::IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        otherSkillDir, bundleName, BundleDirScene::REMOVE_SKILL_BUNDLE_DIR));
}

/**
 * @tc.number: GetAppIndexByBundleName_0100
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with empty bundleName
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0100, Function | SmallTest | Level0)
{
    std::string bundleName;
    auto ret = InstalldOperator::GetAppIndexByBundleName(bundleName);
    EXPECT_EQ(ret, 0);
    EXPECT_TRUE(bundleName.empty());
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0200
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with invalid bundleName
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0200, Function | SmallTest | Level0)
{
    std::string bundleName = "../com.example.testOperator";
    auto ret = InstalldOperator::GetAppIndexByBundleName(bundleName);
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(bundleName, "../com.example.testOperator");
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0400
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with clone bundleName
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0400, Function | SmallTest | Level0)
{
    std::string cloneBundleName = std::string(ServiceConstants::CLONE_PREFIX) +
        std::to_string(ServiceConstants::CLONE_APP_INDEX_MIN) + ServiceConstants::PLUS_SIGN + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::GetAppIndexByBundleName(cloneBundleName);
    EXPECT_EQ(ret, ServiceConstants::CLONE_APP_INDEX_MIN);
    EXPECT_EQ(cloneBundleName, TEST_BUNDLE_NAME);
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0500
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with dual mode bundleName
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0500, Function | SmallTest | Level0)
{
    std::string dualModeBundleName = std::string(ServiceConstants::CLONE_PREFIX) +
        std::to_string(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) + ServiceConstants::PLUS_SIGN + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::GetAppIndexByBundleName(dualModeBundleName);
    EXPECT_EQ(ret, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(dualModeBundleName, TEST_BUNDLE_NAME);
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0600
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with clone bundleName without plus sign
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0600, Function | SmallTest | Level0)
{
    std::string bundleName = std::string(ServiceConstants::CLONE_PREFIX) + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::GetAppIndexByBundleName(bundleName);
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(bundleName, std::string(ServiceConstants::CLONE_PREFIX) + TEST_BUNDLE_NAME);
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0700
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with non-numeric app index
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0700, Function | SmallTest | Level0)
{
    std::string bundleName = std::string(ServiceConstants::CLONE_PREFIX) + "abc" +
        ServiceConstants::PLUS_SIGN + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::GetAppIndexByBundleName(bundleName);
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(bundleName, std::string(ServiceConstants::CLONE_PREFIX) + "abc" +
        ServiceConstants::PLUS_SIGN + TEST_BUNDLE_NAME);
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0800
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with empty app index
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0800, Function | SmallTest | Level0)
{
    std::string bundleName = std::string(ServiceConstants::CLONE_PREFIX) +
        ServiceConstants::PLUS_SIGN + TEST_BUNDLE_NAME;
    auto ret = InstalldOperator::GetAppIndexByBundleName(bundleName);
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(bundleName, std::string(ServiceConstants::CLONE_PREFIX) +
        ServiceConstants::PLUS_SIGN + TEST_BUNDLE_NAME);
}
 
/**
 * @tc.number: GetAppIndexByBundleName_0900
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling GetAppIndexByBundleName of InstalldOperator with plus sign in real bundleName
*/
HWTEST_F(BmsInstalldOperatorTest, GetAppIndexByBundleName_0900, Function | SmallTest | Level0)
{
    const std::string realName = TEST_BUNDLE_NAME + ServiceConstants::PLUS_SIGN + "suffix";
    std::string bundleName = std::string(ServiceConstants::CLONE_PREFIX) +
        std::to_string(ServiceConstants::CLONE_APP_INDEX_MAX) + ServiceConstants::PLUS_SIGN + realName;
    auto ret = InstalldOperator::GetAppIndexByBundleName(bundleName);
    EXPECT_EQ(ret, ServiceConstants::CLONE_APP_INDEX_MAX);
    EXPECT_EQ(bundleName, realName);
}

/**
 * @tc.number: VerifyCodeSignatureScene_0100
 * @tc.name: test IsValidPathByBundleDirScene with VERIFY_CODE_SIGNATURE
 * @tc.desc: 1. the hsp under the skills root dir is accepted and the hsp under the legacy skills dir is rejected
 */
HWTEST_F(BmsInstalldOperatorTest, VerifyCodeSignatureScene_0100, Function | SmallTest | Level0)
{
    const std::string hspPath = ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME + "/entry/entry" +
        ServiceConstants::HSP_FILE_SUFFIX;
    EXPECT_TRUE(InstalldOperator::IsValidPathByBundleDirScene(
        BundleDirScene::VERIFY_CODE_SIGNATURE, BASE_SKILL_DIR + hspPath));
    EXPECT_FALSE(InstalldOperator::IsValidPathByBundleDirScene(
        BundleDirScene::VERIFY_CODE_SIGNATURE, std::string(ServiceConstants::LEGACY_SKILL_BASE_DIR) + "/public" +
        hspPath));
}

namespace {
// The identity fields shared by the ProcessBundleInstallNative test params.
InstallHnpParam MakeNativeParam()
{
    InstallHnpParam param;
    param.userId = "100";
    param.hnpRootPath = "/tmp/hnps";
    param.hapPath = "/tmp/module/module.hap";
    param.cpuAbi = "arm64-v8a";
    param.packageName = "com.example.hnp";
    param.appIdentifier = "appIdentifier";
    return param;
}
} // namespace

/**
 * @tc.number: ProcessBundleInstallNativeOperator_0100
 * @tc.name: test InstalldOperator ProcessBundleInstallNative bitmap copy
 * @tc.desc: 1. fill an InstallHnpParam with a valid bitmap len
 *           2. verify the whole bitmap, the len and the identity fields
 *              reach the hnp installer entry by value
 */
HWTEST_F(BmsInstalldOperatorTest, ProcessBundleInstallNativeOperator_0100, Function | SmallTest | Level0)
{
    InstallHnpParam param = MakeNativeParam();
    param.sessionId = 7;
    param.permissionBitmap[0] = 0x21;
    param.permissionBitmap[1] = 0x2;
    param.permissionBitmap[63] = 0x80000000;
    param.permissionBitmapLen = HNP_PERMISSION_BITMAP_WORD_NUM;

    g_nativeInstallHnpCalled = false;
    EXPECT_TRUE(InstalldOperator::ProcessBundleInstallNative(param));
    EXPECT_TRUE(g_nativeInstallHnpCalled);
    EXPECT_STREQ(g_lastNativeInstallHapInfo.packageName, "com.example.hnp");
    EXPECT_STREQ(g_lastNativeInstallHapInfo.abi, "arm64-v8a");
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmap[0], 0x21u);
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmap[1], 0x2u);
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmap[63], 0x80000000u);
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmapLen, HNP_PERMISSION_BITMAP_WORD_NUM);
}

/**
 * @tc.number: ProcessBundleInstallNativeOperator_0200
 * @tc.name: test InstalldOperator ProcessBundleInstallNative rejects oversized len
 * @tc.desc: 1. fill a permissionBitmapLen beyond the word num
 *           2. verify the call fails closed before reaching the hnp installer
 */
HWTEST_F(BmsInstalldOperatorTest, ProcessBundleInstallNativeOperator_0200, Function | SmallTest | Level0)
{
    InstallHnpParam param = MakeNativeParam();
    param.permissionBitmap[0] = 1u;
    param.permissionBitmapLen = HNP_PERMISSION_BITMAP_WORD_NUM + 1;

    g_nativeInstallHnpCalled = false;
    EXPECT_FALSE(InstalldOperator::ProcessBundleInstallNative(param));
    EXPECT_FALSE(g_nativeInstallHnpCalled);
}

/**
 * @tc.number: ProcessBundleInstallNativeOperator_0300
 * @tc.name: test InstalldOperator ProcessBundleInstallNative len zero pass-through
 * @tc.desc: 1. carry no permission (len 0, the "nothing carried" contract)
 *           2. verify the hnp installer still receives len 0 and zeroed words
 */
HWTEST_F(BmsInstalldOperatorTest, ProcessBundleInstallNativeOperator_0300, Function | SmallTest | Level0)
{
    InstallHnpParam param = MakeNativeParam();
    param.permissionBitmapLen = 0;

    g_nativeInstallHnpCalled = false;
    EXPECT_TRUE(InstalldOperator::ProcessBundleInstallNative(param));
    EXPECT_TRUE(g_nativeInstallHnpCalled);
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmapLen, 0u);
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmap[0], 0u);
    EXPECT_EQ(g_lastNativeInstallHapInfo.permissionBitmap[63], 0u);
}

/**
 * @tc.number: InstalldOperatorTest_ResolveVnodePath_0100
 * @tc.name: test ResolveVnodePath of InstalldOperator
 * @tc.desc: 1. call ResolveVnodePath with a vnode exceeding uint32_t max
 *           2. verify it returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_ResolveVnodePath_0100, Function | SmallTest | Level0)
{
    std::string path;
    ErrCode ret = InstalldOperator::ResolveVnodePath(4294967296ULL, path);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldOperatorTest_ResolveVnodePath_0200
 * @tc.name: test ResolveVnodePath of InstalldOperator
 * @tc.desc: 1. call ResolveVnodePath with vnode 0 (valid range, non-existent inode)
 *           2. verify it returns ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED (syscall fails in sandbox)
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_ResolveVnodePath_0200, Function | SmallTest | Level0)
{
    std::string path;
    ErrCode ret = InstalldOperator::ResolveVnodePath(0, path);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED);
}

/**
 * @tc.number: InstalldOperatorTest_ResolveVnodePath_0300
 * @tc.name: test ResolveVnodePath of InstalldOperator
 * @tc.desc: 1. call ResolveVnodePath with a valid but non-existent inode
 *           2. verify it returns ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED (syscall fails in sandbox)
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_ResolveVnodePath_0300, Function | SmallTest | Level0)
{
    std::string path;
    // A large inode number unlikely to exist; open_by_handle_at will fail in the test sandbox
    ErrCode ret = InstalldOperator::ResolveVnodePath(999999999, path);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED);
}

/**
 * @tc.number: InstalldOperatorTest_ResolveVnodePath_0400
 * @tc.name: CC-5 regression — readlink truncation threshold alignment
 * @tc.desc: CC-5 fixed an off-by-one in the readlink truncation check: the
 *           pre-fix code passed bufsiz = pathBuffer.size()-1 (4095) to readlink
 *           but checked `len >= pathBuffer.size()` (>= 4096), which is always
 *           false — a 4095-byte truncated path was silently accepted. The fix
 *           aligns the threshold with the bufsiz (`len >= pathBuffer.size()-1`,
 *           mirroring installd_operator.cpp:4467 `linkSize >= PATH_MAX - 1`,
 *           fail-closed on a buffer filled to the cap).
 *
 *           This case documents the fix and guards against regression. In the
 *           test sandbox open_by_handle_at fails before readlink is reached
 *           (no CAP_DAC_READ_SEARCH), so the truncation branch cannot be
 *           triggered end-to-end here; the 4095-byte path boundary is
 *           exercised by the bmsinstalldresolvevnodepath_fuzzer (CC-4). This
 *           case verifies the syscall-failure path still returns
 *           RESOLVE_VNODE_FAILED after the threshold change (no regression in
 *           the pre-readlink error handling).
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_ResolveVnodePath_0400, Function | SmallTest | Level0)
{
    std::string path;
    // Re-run the non-existent-inode case: after the CC-5 threshold change the
    // pre-readlink (open_by_handle_at) failure must still surface as
    // RESOLVE_VNODE_FAILED, proving the threshold edit did not perturb the
    // earlier error path.
    ErrCode ret = InstalldOperator::ResolveVnodePath(999999999, path);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED);
    // path must remain untouched on failure (no partial/truncated assignment)
    EXPECT_TRUE(path.empty());
}

/**
 * @tc.number: InstalldOperatorTest_ResolveVnodePath_0500
 * @tc.name: CC-6 regression — IsUnderBundleCodeRoot separator guard
 * @tc.desc: CC-6 hardened IsUnderBundleCodeRoot (an internal helper inside an
 *           anonymous namespace, only reachable via ResolveVnodePath) to reject
 *           sibling directories that share the MOUNT_ANCHOR as a string prefix
 *           (e.g. "/data/app/el1/bundle/public_evil/..."). The pre-fix code did
 *           a bare path.compare(0, rootLen, MOUNT_ANCHOR) == 0 with no
 *           separator check, so a sibling-prefixed resolved path would pass the
 *           only installd-side boundary check (defense in depth, HIST-7).
 *
 *           The helper is not directly callable from tests (anonymous
 *           namespace), and ResolveVnodePath's open_by_handle_at fails in the
 *           test sandbox (no CAP_DAC_READ_SEARCH) before the helper is reached,
 *           so this case cannot drive the separator branch end-to-end. The
 *           4095-byte path boundary and the sibling-prefix rejection are
 *           exercised by bmsinstalldresolvevnodepath_fuzzer (CC-4). This case
 *           re-confirms the pre-helper (open_by_handle_at) failure path still
 *           returns RESOLVE_VNODE_FAILED after the CC-6 edit, proving the edit
 *           did not perturb the earlier error path.
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_ResolveVnodePath_0500, Function | SmallTest | Level0)
{
    std::string path;
    ErrCode ret = InstalldOperator::ResolveVnodePath(999999999, path);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED);
    EXPECT_TRUE(path.empty());
}

// --- ResolveVnodePath success-path pure-logic branch tests (CC-12) ---
//
// CC-12: the success path of ResolveVnodePath (open_by_handle_at succeeds →
// fstat inode matches → readlink succeeds → EndsWith(deleted) reject →
// IsUnderBundleCodeRoot pass → return ERR_OK + path) had zero coverage. The
// three existing cases (0100/0200/0300) all expect RESOLVE_VNODE_FAILED or
// PARAM_ERROR because open_by_handle_at needs CAP_DAC_READ_SEARCH, which the
// unit-test sandbox does not hold (CapBnd lacks bit 2), so the syscall always
// returns EPERM before the success-path branches are reached.
//
// To cover the success-path pure-logic branches without the syscall dep,
// IsUnderBundleCodeRoot was extracted from the anonymous namespace to a class
// static (installd_operator.h). These cases drive it + EndsWith directly:
//   - IsUnderBundleCodeRoot: accept true sub-path, reject sibling-prefixed
//     path (CC-6 separator guard), reject anchor-equal path, reject unrelated
//     path, reject empty path.
//   - EndsWith with DELETED_SUFFIX: the deleted-suffix reject branch that
//     ResolveVnodePath uses to refuse "(deleted)" readlink results.

/**
 * @tc.number: InstalldOperatorTest_IsUnderBundleCodeRoot_0100
 * @tc.name: CC-12 — IsUnderBundleCodeRoot accepts a true sub-path
 * @tc.desc: Given a path strictly under MOUNT_ANCHOR
 *           ("/data/app/el1/bundle/public/<bundle>"), When IsUnderBundleCodeRoot
 *           is called, Then it returns true (ResolveVnodePath success-path
 *           accept branch). The char right after the anchor is a path separator.
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_IsUnderBundleCodeRoot_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(InstalldOperator::IsUnderBundleCodeRoot(
        "/data/app/el1/bundle/public/com.example.app"));
    EXPECT_TRUE(InstalldOperator::IsUnderBundleCodeRoot(
        "/data/app/el1/bundle/public/com.example.app/libs/arm64/libfoo.so"));
}

/**
 * @tc.number: InstalldOperatorTest_IsUnderBundleCodeRoot_0200
 * @tc.name: CC-12/CC-6 — IsUnderBundleCodeRoot rejects sibling-prefixed paths
 * @tc.desc: Given a path whose prefix is MOUNT_ANCHOR as a string but whose
 *           next char is NOT a separator (e.g. ".../public_evil",
 *           ".../publicXXX"), When IsUnderBundleCodeRoot is called, Then it
 *           returns false. This is the CC-6 separator guard (HIST-7 defense
 *           in depth): the pre-fix bare prefix compare would have accepted
 *           these sibling directories.
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_IsUnderBundleCodeRoot_0200, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot(
        "/data/app/el1/bundle/public_evil/com.evil/lib.so"));
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot(
        "/data/app/el1/bundle/publicXXX"));
}

/**
 * @tc.number: InstalldOperatorTest_IsUnderBundleCodeRoot_0300
 * @tc.name: CC-12 — IsUnderBundleCodeRoot rejects the anchor itself
 * @tc.desc: Given a path equal to MOUNT_ANCHOR (no sub-path), When
 *           IsUnderBundleCodeRoot is called, Then it returns false (the size()
 *           guard rejects anchor-equal paths; only true sub-paths match).
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_IsUnderBundleCodeRoot_0300, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot(
        "/data/app/el1/bundle/public"));
}

/**
 * @tc.number: InstalldOperatorTest_IsUnderBundleCodeRoot_0400
 * @tc.name: CC-12 — IsUnderBundleCodeRoot rejects unrelated and empty paths
 * @tc.desc: Given a path not under MOUNT_ANCHOR (e.g. "/data/misc", "/tmp/x")
 *           or an empty path, When IsUnderBundleCodeRoot is called, Then it
 *           returns false. Guards the ResolveVnodePath reject branch for
 *           readlink results that resolve outside the bundle code directory.
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_IsUnderBundleCodeRoot_0400, Function | SmallTest | Level0)
{
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot("/data/misc"));
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot("/tmp/x"));
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot(""));
    EXPECT_FALSE(InstalldOperator::IsUnderBundleCodeRoot("/data/app/el1/bundle/publi"));
}

/**
 * @tc.number: InstalldOperatorTest_ResolveVnodePath_DeletedSuffix_0100
 * @tc.name: CC-12 — EndsWith detects the "(deleted)" suffix ResolveVnodePath rejects
 * @tc.desc: ResolveVnodePath's success path rejects readlink results that
 *           EndsWith(resolved, " (deleted)") — a kernel marker that the inode
 *           was deleted after open. open_by_handle_at cannot be driven in the
 *           host test sandbox (no CAP_DAC_READ_SEARCH), so this case covers the
 *           suffix-detection predicate directly: a path ending in
 *           " (deleted)" is detected, a normal path is not. This guards the
 *           deleted-inode reject branch of ResolveVnodePath's success path.
 */
HWTEST_F(BmsInstalldOperatorTest, InstalldOperatorTest_ResolveVnodePath_DeletedSuffix_0100,
    Function | SmallTest | Level0)
{
    constexpr const char *DELETED_SUFFIX = " (deleted)";
    // A readlink result for a deleted inode ends with " (deleted)" — the
    // success path must reject it.
    EXPECT_TRUE(InstalldOperator::EndsWith(
        "/data/app/el1/bundle/public/com.example.app/libs/arm64/libfoo.so (deleted)",
        DELETED_SUFFIX));
    // A normal (non-deleted) readlink result must not be rejected by the
    // suffix check.
    EXPECT_FALSE(InstalldOperator::EndsWith(
        "/data/app/el1/bundle/public/com.example.app/libs/arm64/libfoo.so",
        DELETED_SUFFIX));
    // Empty / suffix-only edge cases.
    EXPECT_FALSE(InstalldOperator::EndsWith("", DELETED_SUFFIX));
    EXPECT_TRUE(InstalldOperator::EndsWith(DELETED_SUFFIX, DELETED_SUFFIX));
}
} // OHOS
