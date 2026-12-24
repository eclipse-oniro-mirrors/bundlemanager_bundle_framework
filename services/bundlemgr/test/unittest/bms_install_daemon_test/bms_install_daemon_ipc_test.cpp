/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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
#include <vector>

#include "ipc/file_stat.h"
#include "ipc/hap_module_extract_param.h"
#include "ipc/skills_package_param.h"
#include "mock_installd_move_args.h"
#include "parcel_macro.h"
#include "installd/installd_host_impl.h"
#include "ipc/installd_proxy.h"
#include "skills_installer/skills_package_info.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
namespace OHOS {
namespace AppExecFwk {
void ResetMockInstalldProcessBinFilesParam();
bool GetMockInstalldProcessBinFilesParam(VerifyBinParam &verifyBinParam);
void ResetMockInstalldMigrateBundleDirsOwnerParam();
bool GetMockInstalldMigrateBundleDirsOwnerParam(CreateDirParam &createDirParam);
}
namespace {
constexpr int32_t UID = 100;
constexpr int32_t GID = 100;
constexpr int32_t DATA_LENGTH = 100;
constexpr int32_t MAX_PARCEL_CAPACITY = 101 * 1024 * 1024;
constexpr int64_t LAST_MODIFY_TIME = 8707247;
constexpr bool IS_DIR = false;
std::string TEST_STRING = "test.string";
const std::string TEST_BUNDLE_NAME = "com.example.test";
constexpr uint32_t TEST_VERSION_CODE = 1;
const std::string TEST_BUNDLE_DIR = "/data/app/el1/bundle/public/com.example.test";
const std::string TEST_SYSTEM_OPTIMIZE_DIR = "/data/app/el1/100/system_optimize/";
}; // namespace
class BmsInstallDaemonIpcTest : public testing::Test {
public:
    BmsInstallDaemonIpcTest();
    ~BmsInstallDaemonIpcTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    sptr<InstalldProxy> GetInstallProxy();
    void SetUp();
    void TearDown();

private:
    sptr<InstalldHostImpl> hostImpl_ = nullptr;
    sptr<InstalldProxy> installdProxy_ = nullptr;
};

BmsInstallDaemonIpcTest::BmsInstallDaemonIpcTest()
{}

BmsInstallDaemonIpcTest::~BmsInstallDaemonIpcTest()
{}

void BmsInstallDaemonIpcTest::SetUpTestCase()
{
}

void BmsInstallDaemonIpcTest::TearDownTestCase()
{}

void BmsInstallDaemonIpcTest::SetUp()
{}

void BmsInstallDaemonIpcTest::TearDown()
{}

sptr<InstalldProxy> BmsInstallDaemonIpcTest::GetInstallProxy()
{
    if ((hostImpl_ != nullptr) && (installdProxy_ != nullptr)) {
        return installdProxy_;
    }
    hostImpl_ = new (std::nothrow) InstalldHostImpl();
    if (hostImpl_ == nullptr || hostImpl_->AsObject() == nullptr) {
        return nullptr;
    }
    installdProxy_ = new (std::nothrow) InstalldProxy(hostImpl_->AsObject());
    if (installdProxy_ == nullptr) {
        return nullptr;
    }
    return installdProxy_;
}

/**
 * @tc.number: FileStatTest_0100
 * @tc.name: test ReadFromParcel function of FileStat
 * @tc.desc: 1. create a parcel
 *           2. ReadFromParcel
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, FileStatTest_0100, Function | SmallTest | Level0)
{
    Parcel parcel;
    parcel.WriteInt32(UID);
    parcel.WriteInt32(GID);
    parcel.WriteInt64(LAST_MODIFY_TIME);
    parcel.WriteBool(IS_DIR);
    FileStat fileStat;
    auto ret = fileStat.ReadFromParcel(parcel);
    EXPECT_TRUE(ret);
    EXPECT_EQ(fileStat.uid, UID);
    EXPECT_EQ(fileStat.gid, GID);
    EXPECT_EQ(fileStat.lastModifyTime, LAST_MODIFY_TIME);
    EXPECT_EQ(fileStat.isDir, IS_DIR);
}

/**
 * @tc.number: FileStatTest_0200
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. create a parceland a filestat
 *           2. calling Marshalling
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, FileStatTest_0200, Function | SmallTest | Level0)
{
    FileStat fileStat;
    fileStat.uid = UID;
    fileStat.gid = GID;
    fileStat.lastModifyTime = LAST_MODIFY_TIME;
    fileStat.isDir = IS_DIR;

    Parcel parcel;
    auto ret = fileStat.Marshalling(parcel);
    EXPECT_TRUE(ret);

    FileStat fileStatBack;
    ret = fileStatBack.ReadFromParcel(parcel);
    EXPECT_TRUE(ret);
    EXPECT_EQ(fileStatBack.uid, UID);
    EXPECT_EQ(fileStatBack.gid, GID);
    EXPECT_EQ(fileStatBack.lastModifyTime, LAST_MODIFY_TIME);
    EXPECT_EQ(fileStatBack.isDir, IS_DIR);
}

/**
 * @tc.number: FileStatTest_0300
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. create a parceland a filestat
 *           2. calling Marshalling
 *           3. calling Unmarshalling
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, FileStatTest_0300, Function | SmallTest | Level0)
{
    FileStat fileStat;
    fileStat.uid = UID;
    fileStat.gid = GID;
    fileStat.lastModifyTime = LAST_MODIFY_TIME;
    fileStat.isDir = IS_DIR;

    Parcel parcel;
    auto ret = fileStat.Marshalling(parcel);
    EXPECT_TRUE(ret);

    FileStat fileStatBack;
    auto innerFileStat = fileStatBack.Unmarshalling(parcel);
    EXPECT_NE(innerFileStat, nullptr);
}

/**
 * @tc.number: InstalldProxyTest_0100
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CreateBundleDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->CreateBundleDir(TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, TEST_BUNDLE_DIR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0300
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling RenameModuleDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0300, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameModuleDir(TEST_STRING, TEST_STRING, TEST_STRING, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_RenameModuleInstallDir_0100
 * @tc.name: test RenameModuleInstallDir of proxy
 * @tc.desc: 1. calling RenameModuleInstallDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_RenameModuleInstallDir_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameModuleInstallDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_RenameLibsInstallDir_0100
 * @tc.name: test RenameLibsInstallDir of proxy
 * @tc.desc: 1. calling RenameLibsInstallDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_RenameLibsInstallDir_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameLibsInstallDir(TEST_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_RenameSoInstallDir_0100
 * @tc.name: test RenameSoInstallDir of proxy
 * @tc.desc: 1. calling RenameSoInstallDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_RenameSoInstallDir_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameSoInstallDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_RenameBundleCodeDir_0100
 * @tc.name: test RenameBundleCodeDir of proxy
 * @tc.desc: 1. calling RenameBundleCodeDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_RenameBundleCodeDir_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameBundleCodeDir(TEST_BUNDLE_NAME, CodeDirRenameOp::REAL_TO_OLD);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_RenameSkillModuleInstallDir_0100
 * @tc.name: test RenameSkillModuleInstallDir of proxy
 * @tc.desc: 1. calling RenameSkillModuleInstallDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_RenameSkillModuleInstallDir_0100,
    Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameSkillModuleInstallDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_RenameSkillModuleTempDir_0100
 * @tc.name: test RenameSkillModuleTempDir of proxy
 * @tc.desc: 1. calling RenameSkillModuleTempDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_RenameSkillModuleTempDir_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RenameSkillModuleTempDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0400
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CreateBundleDataDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0400, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.userId = 0;
    createDirParam.uid = 0;
    createDirParam.gid = 0;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    auto ret = proxy->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0500
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling RemoveBundleDataDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RemoveBundleDataDir(TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0600
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling RemoveModuleDataDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0600, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RemoveModuleDataDir(TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0700
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling RemoveDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0700, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RemoveDir(TEST_STRING, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0800
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CleanBundleDataDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0800, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::string bundleName = "com.example.test";
    int32_t userId = 100;
    auto ret = proxy->CleanBundleDataDir(TEST_STRING, bundleName, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_0900
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling GetBundleStats of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_0900, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<int64_t> vec;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    auto ret = proxy->GetBundleStats(TEST_STRING, 0, vec, uids);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1000
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling SetDirApl of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1000, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->SetDirApl(TEST_STRING, TEST_STRING, TEST_STRING, false, false, UID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1100
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling GetBundleCachePath of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> vec;
    auto ret = proxy->GetBundleCachePath(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1200
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling ScanDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> vec;
    auto ret = proxy->ScanDir(TEST_STRING, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, vec);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1300
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling MoveHapToInstallDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1300, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    ResetMockInstalldMoveArgs();

    // every param differs from the others, so a changed value or a swapped order is detected
    const std::string moduleName = "module.test";
    const std::string fileName = "file.test";
    const std::string driverDir = "/dir.test/";
    MoveHapToInstallDirParam moveHapToInstallDirParam;
    moveHapToInstallDirParam.bundleName = TEST_BUNDLE_NAME;
    moveHapToInstallDirParam.modulePackage = moduleName;
    moveHapToInstallDirParam.hapFileName = fileName;
    moveHapToInstallDirParam.isUpdate = true;
    auto ret = proxy->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_EQ(ret, ERR_OK);
    MockInstalldMoveArgs args;
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.moveHapToInstallDirCalled);
    EXPECT_EQ(args.moveHapToInstallDirParam.bundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.moveHapToInstallDirParam.modulePackage, moduleName);
    EXPECT_EQ(args.moveHapToInstallDirParam.hapFileName, fileName);
    EXPECT_TRUE(args.moveHapToInstallDirParam.isUpdate);
    EXPECT_FALSE(args.moveHapToInstallDirParam.isFeatureNeedUninstall);

    ResetMockInstalldMoveArgs();
    ret = proxy->MoveHapToTempDir(TEST_BUNDLE_NAME, fileName, 7);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.moveHapToTempDirCalled);
    EXPECT_EQ(args.tempDirBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.tempDirHapFileName, fileName);
    EXPECT_EQ(args.tempDirHapIndex, 7);

    ResetMockInstalldMoveArgs();
    ret = proxy->RenameDriverKoFile(TEST_BUNDLE_NAME, moduleName, fileName);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.renameDriverKoFileCalled);
    EXPECT_EQ(args.koBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.koModuleName, moduleName);
    EXPECT_EQ(args.koFileName, fileName);

    ResetMockInstalldMoveArgs();
    ret = proxy->RenameDriverSoFile(TEST_BUNDLE_NAME, moduleName, fileName, driverDir);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.renameDriverSoFileCalled);
    EXPECT_EQ(args.soBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.soModuleName, moduleName);
    EXPECT_EQ(args.soFileName, fileName);
    EXPECT_EQ(args.soDriverDir, driverDir);

    ResetMockInstalldMoveArgs();
    ret = proxy->MoveExtendResourceFileToTempDir(TEST_BUNDLE_NAME, fileName);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.moveExtendResourceFileToTempDirCalled);
    EXPECT_EQ(args.toTempDirBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.toTempDirSrcFilePath, fileName);

    ResetMockInstalldMoveArgs();
    ret = proxy->MoveExtendResourceFileToInstallDir(TEST_BUNDLE_NAME, moduleName, fileName);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.moveExtendResourceFileToInstallDirCalled);
    EXPECT_EQ(args.toInstallDirBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.toInstallDirModuleName, moduleName);
    EXPECT_EQ(args.toInstallDirTempFileName, fileName);

    ResetMockInstalldMoveArgs();
    ret = proxy->MoveHspToInstallDir(TEST_BUNDLE_NAME, moduleName, 7, true);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.moveHspToInstallDirCalled);
    EXPECT_EQ(args.hspBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.hspModuleName, moduleName);
    EXPECT_EQ(args.hspVersionCode, static_cast<uint32_t>(7));
    EXPECT_TRUE(args.hspIsEscape);

    ResetMockInstalldMoveArgs();
    ret = proxy->MoveAbcFileToRealDir(TEST_BUNDLE_NAME, fileName);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_TRUE(GetMockInstalldMoveArgs(args));
    EXPECT_TRUE(args.moveAbcFileToRealDirCalled);
    EXPECT_EQ(args.abcBundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(args.abcRelativePath, fileName);
}

/**
 * @tc.number: InstalldProxyTest_1355
 * @tc.name: test BackupSandboxDir serialization of proxy
 * @tc.desc: 1. calling BackupSandboxDir of proxy
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1355, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->BackupSandboxDir(UID, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1356
 * @tc.name: test RecoverSandboxDir serialization of proxy
 * @tc.desc: 1. calling RecoverSandboxDir of proxy
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1356, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->RecoverSandboxDir(UID, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1357
 * @tc.name: test DeleteSandboxDir serialization of proxy
 * @tc.desc: 1. calling DeleteSandboxDir of proxy
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1357, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->DeleteSandboxDir(UID, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1358
 * @tc.name: test DeleteBackupSandboxDir serialization of proxy
 * @tc.desc: 1. calling DeleteBackupSandboxDir of proxy
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1358, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->DeleteBackupSandboxDir(UID, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1500
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling Mkdir of proxy
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    auto ret = proxy->Mkdir(TEST_SYSTEM_OPTIMIZE_DIR, 0, 0, 0, createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1600
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling GetFileStat of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1600, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    FileStat fileStat;
    auto ret = proxy->GetFileStat(TEST_STRING, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1650
 * @tc.name: test Marshalling function of ChangeFileStat
 * @tc.desc: 1. calling ChangeFileStat of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1650, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    FileStat fileStat;
    auto ret = proxy->ChangeFileStat(TEST_STRING, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1700
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling ExtractDiffFiles of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1700, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->ExtractDiffFiles(TEST_STRING, TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1800
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling ApplyDiffPatch of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1800, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->ApplyDiffPatch(TEST_STRING, TEST_STRING, TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_1900
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling IsExistDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_1900, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    bool isExist = true;
    auto ret = proxy->IsExistDir(TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_2000
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling IsDirEmpty of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2000, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    bool isDirEmpty = true;
    auto ret = proxy->IsDirEmpty(TEST_STRING, isDirEmpty);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_2100
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling ObtainQuickFixFileDir of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> vec;
    auto ret = proxy->ObtainQuickFixFileDir(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_2200
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CopyFiles of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> vec;
    auto ret = proxy->CopyFiles(TEST_STRING, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_2300
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CopyFiles of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2300, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    auto ret =
        installdProxy->CopyFiles(TEST_STRING, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_2400
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CopyFiles of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2400, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::vector<std::string> vec;
    auto ret = installdProxy->ObtainQuickFixFileDir(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_2500
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CopyFiles of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = TEST_STRING;
    codeSignatureParam.cpuAbi = TEST_STRING;
    codeSignatureParam.targetSoPath = TEST_STRING;
    codeSignatureParam.signatureFileDir = TEST_STRING;
    codeSignatureParam.isEnterpriseBundle = false;
    codeSignatureParam.appIdentifier = TEST_STRING;
    auto ret = proxy->VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_2600
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling VerifyCodeSignature of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = TEST_STRING;
    codeSignatureParam.cpuAbi = TEST_STRING;
    codeSignatureParam.targetSoPath = TEST_STRING;
    codeSignatureParam.signatureFileDir = TEST_STRING;
    codeSignatureParam.isEnterpriseBundle = false;
    codeSignatureParam.appIdentifier = TEST_STRING;
    auto ret = installdProxy->VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: CodeSignatureParamTest_0100
 * @tc.name: test Marshalling and Unmarshalling of CodeSignatureParam
 * @tc.desc: 1. write CodeSignatureParam into parcel
 *           2. verify enterprise resigned and internaltesting flags are retained
 */
HWTEST_F(BmsInstallDaemonIpcTest, CodeSignatureParamTest_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = TEST_STRING;
    codeSignatureParam.cpuAbi = TEST_STRING;
    codeSignatureParam.targetSoPath = TEST_STRING;
    codeSignatureParam.signatureFileDir = TEST_STRING;
    codeSignatureParam.isEnterpriseBundle = true;
    codeSignatureParam.isEnterpriseResigned = true;
    codeSignatureParam.appIdentifier = TEST_STRING;
    codeSignatureParam.isPreInstalledBundle = true;
    codeSignatureParam.isCompileSdkOpenHarmony = true;

    Parcel parcel;
    EXPECT_TRUE(codeSignatureParam.Marshalling(parcel));
    std::unique_ptr<CodeSignatureParam> unmarshalled(CodeSignatureParam::Unmarshalling(parcel));
    ASSERT_NE(unmarshalled, nullptr);
    EXPECT_TRUE(unmarshalled->isEnterpriseBundle);
    EXPECT_TRUE(unmarshalled->isEnterpriseResigned);
    EXPECT_TRUE(unmarshalled->isPreInstalledBundle);
    EXPECT_TRUE(unmarshalled->isCompileSdkOpenHarmony);
}

/**
 * @tc.number: InstalldProxyTest_2700
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling ExecuteAOT of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2700, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    AOTArgs aotArgs;
    std::vector<uint8_t> pendSignData;
    auto ret = installdProxy->ExecuteAOT(aotArgs, pendSignData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_2800
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling IsExistFile of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2800, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    bool isExist = false;
    auto ret = installdProxy->IsExistFile("data/test", isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_2900
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling GetNativeLibraryFileNames of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_2900, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::vector<std::string> fileNames;
    std::string apuAbi = "libs/arm";
    auto ret = installdProxy->GetNativeLibraryFileNames("data/test", apuAbi, fileNames);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3000
 * @tc.name: test Marshalling function of CheckEncryptionParam
 * @tc.desc: 1. calling CheckEncryption of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3000, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = TEST_STRING;
    checkEncryptionParam.cpuAbi = TEST_STRING;
    checkEncryptionParam.targetSoPath = TEST_STRING;
    checkEncryptionParam.bundleId = -1;
    bool isEncrypted = false;
    auto ret = proxy->CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_3100
 * @tc.name: test Marshalling function of CheckEncryptionParam
 * @tc.desc: 1. calling CheckEncryption of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3100, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = TEST_STRING;
    checkEncryptionParam.cpuAbi = TEST_STRING;
    checkEncryptionParam.targetSoPath = TEST_STRING;
    checkEncryptionParam.bundleId = -1;
    bool isEncrypted = false;
    auto ret = installdProxy->CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3200
 * @tc.name: test Marshalling function of CreateBundleDataDirWithVector
 * @tc.desc: 1. calling CreateBundleDataDirWithVector of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3200, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::vector<CreateDirParam> createDirParams;
    auto ret = installdProxy->CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    CreateDirParam createDirParam;
    createDirParams.push_back(createDirParam);
    ret = installdProxy->CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3300
 * @tc.name: test Marshalling function of GetAllBundleStats
 * @tc.desc: 1. calling GetAllBundleStats of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3300, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    bundleStats.push_back(LAST_MODIFY_TIME);
    uids.push_back(UID);
    auto ret = installdProxy->GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3400
 * @tc.name: test Marshalling function of IsExistApFile
 * @tc.desc: 1. calling IsExistApFile of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3400, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    bool isExist = true;
    auto ret = installdProxy->IsExistApFile(TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3500
 * @tc.name: test Marshalling function of MoveModuleSoFilesToRealPath
 * @tc.desc: 1. calling MoveModuleSoFilesToRealPath of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3500, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    auto ret = installdProxy->MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, TEST_VERSION_CODE, TEST_STRING,
        TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3501
 * @tc.name: test Marshalling function of MoveHapSoFilesToRealPath
 * @tc.desc: 1. calling MoveHapSoFilesToRealPath of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3501, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    auto ret = installdProxy->MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, TEST_STRING, TEST_STRING, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3600
 * @tc.name: test Marshalling function of ExtractDriverSoFiles
 * @tc.desc: 1. calling ExtractDriverSoFiles of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::unordered_multimap<std::string, std::string> dirMap;
    auto ret = installdProxy->ExtractDriverSoFiles(TEST_STRING, dirMap);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3600
 * @tc.name: test Marshalling function of ExtractEncryptedSoFiles
 * @tc.desc: 1. calling ExtractEncryptedSoFiles of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3700, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::unordered_multimap<std::string, std::string> dirMap;
    auto ret = installdProxy->ExtractEncryptedSoFiles(TEST_STRING, TEST_STRING, TEST_STRING, TEST_STRING, UID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3800
 * @tc.name: test Marshalling function of VerifyCodeSignatureForHap
 * @tc.desc: 1. calling VerifyCodeSignatureForHap of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3800, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    CodeSignatureParam codeSignatureParam;
    auto ret = installdProxy->VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_3900
 * @tc.name: test Marshalling function of DeliverySignProfile
 * @tc.desc: 1. calling DeliverySignProfile of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_3900, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    unsigned char *profileBlock;
    auto ret = installdProxy->DeliverySignProfile(TEST_STRING, DATA_LENGTH, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = installdProxy->DeliverySignProfile(TEST_STRING, MAX_PARCEL_CAPACITY, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_4000
 * @tc.name: test Marshalling function of RemoveSignProfile
 * @tc.desc: 1. calling RemoveSignProfile of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4000, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    auto ret = installdProxy->RemoveSignProfile(TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_4100
 * @tc.name: test function SetEncryptionPolicy
 * @tc.desc: 1. calling SetEncryptionPolicy of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    int32_t uid = 0;
    std::string bundleName = TEST_STRING;
    int32_t userId = 100;
    std::string keyId = "";
    EncryptionParam encryptionParam(bundleName, "", uid, userId, EncryptionDirType::APP);
    auto ret = proxy->SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4200
 * @tc.name: test function DeleteEncryptionKeyId
 * @tc.desc: 1. calling DeleteEncryptionKeyId of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::string bundleName = TEST_STRING;
    int32_t userId = 100;
    EncryptionParam encryptionParam(bundleName, "", 0, userId, EncryptionDirType::APP);
    auto ret = proxy->DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4300
 * @tc.name: test function CleanBundleDataDirByName
 * @tc.desc: 1. calling CleanBundleDataDirByName of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4300, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    std::string bundleName = TEST_STRING;
    int userId = 100;
    int appIndex = 1;
    auto ret = proxy->CleanBundleDataDirByName(TEST_STRING, userId, appIndex, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4400
 * @tc.name: test function GetExtensionSandboxTypeList
 * @tc.desc: 1. calling GetExtensionSandboxTypeList of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4400, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    std::vector<std::string> types;
    auto ret = proxy->GetExtensionSandboxTypeList(types);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4500
 * @tc.name: test function of DeliverySignProfile
 * @tc.desc: 1. calling DeliverySignProfile of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    int32_t profileBlockLength = 1;
    unsigned char *profileBlock = new unsigned char[1];
    auto ret = proxy->DeliverySignProfile(TEST_STRING, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4600
 * @tc.name: test function of RemoveExtensionDir
 * @tc.desc: 1. calling RemoveExtensionDir of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4600, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    int32_t userid = 0;
    std::vector<std::string> extensionBundleDirs;
    extensionBundleDirs.push_back(TEST_STRING);
    extensionBundleDirs.push_back(TEST_STRING);
    auto ret = proxy->RemoveExtensionDir(userid, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4700
 * @tc.name: test function of VerifyCodeSignatureForHap
 * @tc.desc: 1. calling VerifyCodeSignatureForHap of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4700, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = TEST_STRING;
    codeSignatureParam.cpuAbi = TEST_STRING;
    codeSignatureParam.targetSoPath = TEST_STRING;
    codeSignatureParam.signatureFileDir = TEST_STRING;
    codeSignatureParam.isEnterpriseBundle = false;
    codeSignatureParam.appIdentifier = TEST_STRING;
    auto ret = proxy->VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4800
 * @tc.name: test function of CreateExtensionDataDir
 * @tc.desc: 1. calling CreateExtensionDataDir of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4800, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.userId = 0;
    createDirParam.uid = 0;
    createDirParam.gid = 0;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    createDirParam.createDirFlag = CreateDirFlag::CREATE_DIR_UNLOCKED;
    ErrCode res = proxy->CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_4900
 * @tc.name: test Marshalling function of RemoveSignProfile
 * @tc.desc: 1. calling RemoveSignProfile of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_4900, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    auto ret = proxy->RemoveSignProfile(TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5000
 * @tc.name: test Marshalling function of CreateBundleDataDirWithVector
 * @tc.desc: 1. calling CreateBundleDataDirWithVector of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5000, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    std::vector<CreateDirParam> createDirParams;
    CreateDirParam createDirParam;
    createDirParams.push_back(createDirParam);
    auto ret = proxy->CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5100
 * @tc.name: test Marshalling function of StopAOT
 * @tc.desc: 1. calling StopAOT of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    auto ret = proxy->StopAOT();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5200
 * @tc.name: test Marshalling function of ExecuteAOT
 * @tc.desc: 1. calling ExecuteAOT of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    AOTArgs aotArgs;
    std::vector<uint8_t> pendSignData;
    auto ret = proxy->ExecuteAOT(aotArgs, pendSignData);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5300
 * @tc.name: test Marshalling function of PendSignAOT
 * @tc.desc: 1. calling PendSignAOT of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5300, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    std::string anFileName = TEST_STRING;
    std::vector<uint8_t> signData;
    auto ret = proxy->PendSignAOT(anFileName, signData);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5400
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling IsExistFile of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5400, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    bool isExist = false;
    auto ret = proxy->IsExistFile("data/test", isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5500
 * @tc.name: test Marshalling function of IsExistApFile
 * @tc.desc: 1. calling IsExistApFile of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    bool isExist = true;
    auto ret = proxy->IsExistApFile(TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5600
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling IsDirEmpty of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);

    bool isDirEmpty = true;
    auto ret = proxy->IsDirEmpty(TEST_STRING, isDirEmpty);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_5700
 * @tc.name: test Marshalling function of MoveHapSoFilesToRealPath
 * @tc.desc: 1. calling MoveHapSoFilesToRealPath of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5700, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    auto ret = proxy->MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, TEST_STRING, TEST_STRING, false, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5800
 * @tc.name: test Marshalling function of ExtractDriverSoFiles
 * @tc.desc: 1. calling ExtractDriverSoFiles of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5800, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    std::unordered_multimap<std::string, std::string> dirMap;
    dirMap.insert(std::make_pair(TEST_STRING, TEST_STRING));
    auto ret = proxy->ExtractDriverSoFiles(TEST_STRING, dirMap);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_5900
 * @tc.name: test Marshalling function of ExtractEncryptedSoFiles
 * @tc.desc: 1. calling ExtractEncryptedSoFiles of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_5900, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    auto ret = proxy->ExtractEncryptedSoFiles(TEST_STRING, TEST_STRING, TEST_STRING, TEST_STRING, UID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_6000
 * @tc.name: test function SetEncryptionPolicy
 * @tc.desc: 1. calling SetEncryptionPolicy of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6000, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);

    int32_t uid = 0;
    std::string bundleName = TEST_STRING;
    int32_t userId = 100;
    std::string keyId = "";
    EncryptionParam encryptionParam(bundleName, "", uid, userId, EncryptionDirType::APP);
    auto ret = proxy->SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6100
 * @tc.name: test function DeleteEncryptionKeyId
 * @tc.desc: 1. calling DeleteEncryptionKeyId of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6100, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);

    std::string bundleName = TEST_STRING;
    int32_t userId = 100;
    EncryptionParam encryptionParam(bundleName, "", 0, userId, EncryptionDirType::APP);
    auto ret = proxy->DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6200
 * @tc.name: test function of RemoveExtensionDir
 * @tc.desc: 1. calling RemoveExtensionDir of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    int32_t userid = 0;
    std::vector<std::string> extensionBundleDirs;
    for (size_t i = 0; i < 1200; i++) {
        extensionBundleDirs.push_back(TEST_STRING);
    }
    auto ret = proxy->RemoveExtensionDir(userid, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6300
 * @tc.name: test function of RemoveExtensionDir
 * @tc.desc: 1. calling RemoveExtensionDir of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6300, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    int32_t userid = 0;
    std::vector<std::string> extensionBundleDirs;
    std::string extensionBundleDir(2000, ' ');
    extensionBundleDirs.push_back(extensionBundleDir);
    auto ret = proxy->RemoveExtensionDir(userid, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6400
 * @tc.name: test function of IsExistExtensionDir
 * @tc.desc: 1. calling IsExistExtensionDir of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6400, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    int32_t userid = 0;
    std::string extensionBundleDir(2000, ' ');
    bool isExist = false;
    auto ret = proxy->IsExistExtensionDir(userid, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6500
 * @tc.name: test function of IsExistExtensionDir
 * @tc.desc: 1. calling IsExistExtensionDir of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    int32_t userid = 0;
    bool isExist = false;
    auto ret = proxy->IsExistExtensionDir(userid, TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_6600
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling GetBundleStats of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);

    std::vector<int64_t> vec;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    auto ret = proxy->GetBundleStats(TEST_STRING, 0, vec, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6700
 * @tc.name: test Marshalling function of GetAllBundleStats
 * @tc.desc: 1. calling GetAllBundleStats of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6700, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    std::vector<int64_t> bundleStats;
    std::vector<int32_t> uids;
    bundleStats.push_back(LAST_MODIFY_TIME);
    uids.push_back(UID);
    auto ret = proxy->GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_6800
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling SetDirApl of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6800, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);

    auto ret = proxy->SetDirApl(TEST_STRING, TEST_STRING, TEST_STRING, false, false, UID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_6900
 * @tc.name: test Marshalling function of AddUserDirDeleteDfx
 * @tc.desc: 1. calling AddUserDirDeleteDfx of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_6900, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);

    int32_t userId = 10;
    auto ret = proxy->AddUserDirDeleteDfx(userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_5000
 * @tc.name: test Marshalling function of MigrateData
 * @tc.desc: 1. calling MigrateData of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7000, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);
    std::vector<std::string> sourcePaths;
    sourcePaths.push_back("xxx");
    std::string destPath = "yyy";

    auto ret = installdProxy->MigrateData(sourcePaths, destPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_7100
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling SetArkStartupCacheApl of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);
 
    auto ret = proxy->SetArkStartupCacheApl(TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}
 
/**
 * @tc.number: InstalldProxyTest_7200
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling SetArkStartupCacheApl of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7200, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);
 
    auto ret = proxy->SetArkStartupCacheApl(TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_7300
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling CleanBundleDirs of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7300, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> dirs;
    dirs.push_back(TEST_STRING);
    auto ret = proxy->CleanBundleDirs(dirs, true, TEST_BUNDLE_NAME, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_7400
 * @tc.name: test Marshalling function of CopyPluginDirWhenUpdate
 * @tc.desc: 1. calling CopyPluginDirWhenUpdate of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7400, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->CopyPluginDirWhenUpdate(TEST_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_7500
 * @tc.name: test Marshalling function of CopyDir
 * @tc.desc: 1. calling CopyDir of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7500, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);
 
    uint32_t catchSoNum = 10;
    uint64_t catchSoMaxSize = 10241024;
    std::vector<std::string> soName;
    std::vector<std::string> soHash;
 
    std::string bundleName = "com.ohos.telephonydataability";
 
    std::string soPath1 = "/data/app/el1/bundle/public/" + bundleName + "/libs/arm/";
    std::string soPath2 = "/data/app/el1/bundle/public/" + bundleName + "/libs/arm64/";
    ErrCode ret = ERR_OK;
    if (access(soPath1.c_str(), F_OK) == 0) {
        ret = proxy->HashSoFile(soPath1, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_OK);
    }
 
    if (access(soPath2.c_str(), F_OK) == 0) {
        ret = proxy->HashSoFile(soPath2, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_OK);
    }
}
 
/**
 * @tc.number: InstalldProxyTest_7600
 * @tc.name: test Marshalling function of CopyDir
 * @tc.desc: 1. calling CopyDir of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7600, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);
 
    std::vector<std::string> files;
    files.push_back("/data/test/1");
    files.push_back("/data/test/2");
    std::vector<std::string> filesHash;
    
    auto ret = proxy->HashFiles(files, filesHash);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_7700
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling SetDirsApl of proxy
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7700, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);
    std::vector<std::string> dirs;
    dirs.emplace_back(TEST_STRING);
    CreateDirParam createDirParam;
    createDirParam.extensionDirs = dirs;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    createDirParam.debug = false;
    createDirParam.uid = UID;
    auto ret = proxy->SetDirsApl(createDirParam, true);
    EXPECT_EQ(ret, ERR_OK);
}
 
/**
 * @tc.number: InstalldProxyTest_7800
 * @tc.name: test Marshalling function of FileStat
 * @tc.desc: 1. calling SetDirsApl of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7800, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> proxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(proxy, nullptr);
    std::vector<std::string> dirs;
    dirs.emplace_back(TEST_STRING);
    CreateDirParam createDirParam;
    createDirParam.extensionDirs = dirs;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    createDirParam.debug = false;
    createDirParam.uid = UID;
    auto ret = proxy->SetDirsApl(createDirParam, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_7900
 * @tc.name: test Marshalling function of DeleteOldCacheFiles
 * @tc.desc: 1. calling DeleteOldCacheFiles of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_7900, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> paths;
    uint64_t cacheSize = 0;
    uint64_t cleanedSize;
    auto ret = proxy->DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_8000
 * @tc.name: test Marshalling function of DeleteOldCacheFiles
 * @tc.desc: 1. calling DeleteOldCacheFiles of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_8000, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = mkdir("/data/test/temp", 0777);
    ASSERT_EQ(ret, 0);
    std::vector<std::string> paths = {"/data/test/temp"};
    uint64_t cacheSize = 1;
    uint64_t cleanedSize;
    ret = proxy->DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(ret, ERR_OK);
    std::error_code ec;
    std::filesystem::remove_all("/data/test/temp", ec);
}

/**
 * @tc.number: InstalldProxyTest_8100
 * @tc.name: test Marshalling function of DeleteOldCacheFiles
 * @tc.desc: 1. calling DeleteOldCacheFiles of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_8100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    std::vector<std::string> paths = {""};
    uint64_t cacheSize = UINT64_MAX;
    uint64_t cleanedSize;
    auto ret = proxy->DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_SERVICE_DIED);
}

/**
 * @tc.number: InstalldProxyTest_8200
 * @tc.name: test Marshalling function of DeleteOldCacheFiles
 * @tc.desc: 1. calling DeleteOldCacheFiles of proxy
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_8200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = mkdir("/data/test/temp", 0777);
    ASSERT_EQ(ret, 0);
    std::vector<std::string> paths = {"/data/test/temp"};
    int64_t statSize = 0;
    ret = proxy->GetCacheDiskUsageFromPath(paths, statSize);
    EXPECT_EQ(ret, ERR_OK);
    std::error_code ec;
    std::filesystem::remove_all("/data/test/temp", ec);
}

/**
 * @tc.number: ProcessBinFilesTest_001
 * @tc.name: test ProcessBinFiles
 * @tc.desc: 1. calling ProcessBinFiles of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, ProcessBinFilesTest_001, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    VerifyBinParam verifyBinParam;
    verifyBinParam.bundleName = "com.ohos.test";
    verifyBinParam.appIdentifier = "test";
    verifyBinParam.userId = 100;
    verifyBinParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    verifyBinParam.permissionControlModes = {1};
    verifyBinParam.isDebug = true;
    verifyBinParam.permMap[0] = 1u << 5;
    verifyBinParam.permMap[63] = 0x80000000;
    ResetMockInstalldProcessBinFilesParam();
    auto ret = proxy->ProcessBinFiles(verifyBinParam);
    EXPECT_EQ(ret, ERR_OK);
    VerifyBinParam receivedParam;
    ASSERT_TRUE(GetMockInstalldProcessBinFilesParam(receivedParam));
    EXPECT_TRUE(receivedParam.isDebug);
    EXPECT_EQ(receivedParam.userId, verifyBinParam.userId);
    EXPECT_EQ(receivedParam.binFilePaths, verifyBinParam.binFilePaths);
    EXPECT_EQ(receivedParam.permissionControlModes, verifyBinParam.permissionControlModes);
    EXPECT_EQ(receivedParam.permMap[0], 1u << 5);
    EXPECT_EQ(receivedParam.permMap[1], 0u);
    EXPECT_EQ(receivedParam.permMap[63], 0x80000000u);
}

/**
 * @tc.number: ProcessBinFilesTest_002
 * @tc.name: test ProcessBinFiles with userId and mixed modes
 * @tc.desc: 1. calling ProcessBinFiles of proxy
 *           2. verify userId and permissionControlModes
 */
HWTEST_F(BmsInstallDaemonIpcTest, ProcessBinFilesTest_002, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    VerifyBinParam verifyBinParam;
    verifyBinParam.bundleName = "com.ohos.test";
    verifyBinParam.appIdentifier = "testAppId";
    verifyBinParam.userId = 100;
    verifyBinParam.binFilePaths = {
        "/data/app/el1/bundle/public/com.ohos.test/bin/a",
        "/data/app/el1/bundle/public/com.ohos.test/bin/b"};
    verifyBinParam.permissionControlModes = {0, 1};
    verifyBinParam.isDebug = false;
    ResetMockInstalldProcessBinFilesParam();
    auto ret = proxy->ProcessBinFiles(verifyBinParam);
    EXPECT_EQ(ret, ERR_OK);
    VerifyBinParam receivedParam;
    ASSERT_TRUE(GetMockInstalldProcessBinFilesParam(receivedParam));
    EXPECT_EQ(receivedParam.userId, verifyBinParam.userId);
    EXPECT_EQ(receivedParam.appIdentifier, verifyBinParam.appIdentifier);
    EXPECT_EQ(receivedParam.binFilePaths, verifyBinParam.binFilePaths);
    EXPECT_EQ(receivedParam.permissionControlModes, verifyBinParam.permissionControlModes);
    EXPECT_FALSE(receivedParam.isDebug);
}

/**
 * @tc.number: VerifyBinParam_ReadFromParcel_ModeRange_001
 * @tc.name: test VerifyBinParam with permissionControlMode=0
 * @tc.desc: 1. permissionControlModes contains 0
 *           2. verify Unmarshalling success
 */
HWTEST_F(BmsInstallDaemonIpcTest, VerifyBinParam_ReadFromParcel_ModeRange_001, Function | SmallTest | Level0)
{
    Parcel parcel;
    VerifyBinParam validParam;
    validParam.bundleName = "com.ohos.test";
    validParam.appIdentifier = "test";
    validParam.userId = 100;
    validParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    validParam.permissionControlModes = {0};
    validParam.isDebug = false;
    ASSERT_TRUE(validParam.Marshalling(parcel));
    auto *roundTrip = VerifyBinParam::Unmarshalling(parcel);
    ASSERT_NE(roundTrip, nullptr);
    EXPECT_EQ(roundTrip->permissionControlModes.size(), 1);
    EXPECT_EQ(roundTrip->permissionControlModes[0], 0);
    EXPECT_FALSE(roundTrip->isUninstall);
    delete roundTrip;
}

/**
 * @tc.number: VerifyBinParam_ReadFromParcel_ModeRange_002
 * @tc.name: test VerifyBinParam with permissionControlMode=1
 * @tc.desc: 1. permissionControlModes contains 1
 *           2. verify Unmarshalling success
 */
HWTEST_F(BmsInstallDaemonIpcTest, VerifyBinParam_ReadFromParcel_ModeRange_002, Function | SmallTest | Level0)
{
    Parcel parcel;
    VerifyBinParam validParam;
    validParam.bundleName = "com.ohos.test";
    validParam.appIdentifier = "test";
    validParam.userId = 100;
    validParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    validParam.permissionControlModes = {1};
    validParam.isDebug = true;
    validParam.isUninstall = true;
    ASSERT_TRUE(validParam.Marshalling(parcel));
    auto *roundTrip = VerifyBinParam::Unmarshalling(parcel);
    ASSERT_NE(roundTrip, nullptr);
    EXPECT_EQ(roundTrip->userId, 100);
    ASSERT_EQ(roundTrip->permissionControlModes.size(), 1);
    EXPECT_EQ(roundTrip->permissionControlModes[0], 1);
    EXPECT_TRUE(roundTrip->isDebug);
    EXPECT_TRUE(roundTrip->isUninstall);
    delete roundTrip;
}

/**
 * @tc.number: VerifyBinParam_ReadFromParcel_ModeRange_003
 * @tc.name: test VerifyBinParam with permissionControlMode=2
 * @tc.desc: 1. permissionControlModes contains 2
 *           2. verify Unmarshalling passes value through as-is (range validated at profile parsing)
 */
HWTEST_F(BmsInstallDaemonIpcTest, VerifyBinParam_ReadFromParcel_ModeRange_003, Function | SmallTest | Level0)
{
    Parcel parcel;
    VerifyBinParam badParam;
    badParam.bundleName = "com.ohos.test";
    badParam.appIdentifier = "test";
    badParam.userId = 100;
    badParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    badParam.permissionControlModes = {2};
    badParam.isDebug = false;
    ASSERT_TRUE(badParam.Marshalling(parcel));
    auto *result = VerifyBinParam::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    ASSERT_EQ(result->permissionControlModes.size(), 1);
    EXPECT_EQ(result->permissionControlModes[0], 2);
    delete result;
}

/**
 * @tc.number: VerifyBinParam_ReadFromParcel_ModeRange_004
 * @tc.name: test VerifyBinParam with permissionControlMode=-1
 * @tc.desc: 1. permissionControlModes contains -1
 *           2. verify Unmarshalling passes value through as-is (range validated at profile parsing)
 */
HWTEST_F(BmsInstallDaemonIpcTest, VerifyBinParam_ReadFromParcel_ModeRange_004, Function | SmallTest | Level0)
{
    Parcel parcel;
    VerifyBinParam badParam;
    badParam.bundleName = "com.ohos.test";
    badParam.appIdentifier = "test";
    badParam.userId = 100;
    badParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    badParam.permissionControlModes = {-1};
    badParam.isDebug = false;
    ASSERT_TRUE(badParam.Marshalling(parcel));
    auto *result = VerifyBinParam::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    ASSERT_EQ(result->permissionControlModes.size(), 1);
    EXPECT_EQ(result->permissionControlModes[0], -1);
    delete result;
}

/**
 * @tc.number: VerifyBinParam_ReadFromParcel_ModeRange_005
 * @tc.name: test VerifyBinParam with empty permissionControlModes
 * @tc.desc: 1. permissionControlModes is empty
 *           2. verify Unmarshalling success
 */
HWTEST_F(BmsInstallDaemonIpcTest, VerifyBinParam_ReadFromParcel_ModeRange_005, Function | SmallTest | Level0)
{
    Parcel parcel;
    VerifyBinParam emptyModesParam;
    emptyModesParam.bundleName = "com.ohos.test";
    emptyModesParam.appIdentifier = "test";
    emptyModesParam.userId = 100;
    emptyModesParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    emptyModesParam.permissionControlModes.clear();
    emptyModesParam.isDebug = false;
    ASSERT_TRUE(emptyModesParam.Marshalling(parcel));
    auto *emptyModes = VerifyBinParam::Unmarshalling(parcel);
    ASSERT_NE(emptyModes, nullptr);
    EXPECT_TRUE(emptyModes->permissionControlModes.empty());
    EXPECT_EQ(emptyModes->binFilePaths.size(), 1);
    delete emptyModes;
}

/**
 * @tc.number: CheckEncryptionParam_Marshalling_0100
 * @tc.name: test CheckEncryptionParam Marshalling and Unmarshalling with bundleName
 * @tc.desc: 1. test bundleName is correctly preserved after round-trip
 *           2. test appIdentifier is correctly preserved after round-trip
*/
HWTEST_F(BmsInstallDaemonIpcTest, CheckEncryptionParam_Marshalling_0100, Function | SmallTest | Level0)
{
    Parcel parcel;
    CheckEncryptionParam param;
    param.bundleName = "com.example.test";
    param.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    param.appIdentifier = "abc-123_def.X";
    bool res = param.Marshalling(parcel);
    EXPECT_TRUE(res);

    CheckEncryptionParam *unmarshalled = CheckEncryptionParam::Unmarshalling(parcel);
    ASSERT_NE(unmarshalled, nullptr);
    EXPECT_EQ(unmarshalled->bundleName, param.bundleName);
    EXPECT_EQ(unmarshalled->modulePath, param.modulePath);
    EXPECT_EQ(unmarshalled->appIdentifier, param.appIdentifier);
    delete unmarshalled;
}

/**
 * @tc.number: CopyPgoFile_0200
 * @tc.name: test Marshalling function of CopyPgoFile
 * @tc.desc: 1. calling CopyPgoFile of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, CopyPgoFile_0200, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->CopyPgoFile(TEST_BUNDLE_NAME, "moduleName", "module.ap", "dir",
        Constants::START_USERID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CodeSignatureParam_Marshalling_0100
 * @tc.name: test CodeSignatureParam Marshalling and Unmarshalling with bundleName
 * @tc.desc: 1. test bundleName is correctly preserved after round-trip
 *           2. test empty bundleName round-trip
*/
HWTEST_F(BmsInstallDaemonIpcTest, CodeSignatureParam_Marshalling_0100, Function | SmallTest | Level0)
{
    Parcel parcel;
    CodeSignatureParam param;
    param.bundleName = "com.example.test";
    param.modulePath = "/data/app/el1/bundle/public/com.example.test/entry.hap";
    param.targetSoPath = "/data/app/el1/bundle/public/com.example.test/libs/";
    param.profileBlockLength = 100;
    param.profileBlock = std::shared_ptr<unsigned char>(
        new unsigned char[100],
        std::default_delete<unsigned char[]>()
    );
    bool res = param.Marshalling(parcel);
    EXPECT_TRUE(res);

    CodeSignatureParam *unmarshalled = CodeSignatureParam::Unmarshalling(parcel);
    ASSERT_NE(unmarshalled, nullptr);
    EXPECT_EQ(unmarshalled->bundleName, param.bundleName);
    EXPECT_EQ(unmarshalled->modulePath, param.modulePath);
    EXPECT_EQ(unmarshalled->targetSoPath, param.targetSoPath);
    EXPECT_EQ(unmarshalled->profileBlockLength, param.profileBlockLength);
    delete unmarshalled;
}

/**
 * @tc.number: CodeSignatureParam_Marshalling_0200
 * @tc.name: test isSideloadApp round-trip
 * @tc.desc: 1. isSideloadApp survives Marshalling->Unmarshalling
 */
HWTEST_F(BmsInstallDaemonIpcTest, CodeSignatureParam_Marshalling_0200, Function | SmallTest | Level0)
{
    Parcel parcel;
    CodeSignatureParam param;
    param.bundleName = "com.example.test";
    param.isSideloadApp = true;
    bool res = param.Marshalling(parcel);
    EXPECT_TRUE(res);

    CodeSignatureParam *unmarshalled = CodeSignatureParam::Unmarshalling(parcel);
    ASSERT_NE(unmarshalled, nullptr);
    EXPECT_EQ(unmarshalled->isSideloadApp, true);
    EXPECT_EQ(unmarshalled->bundleName, param.bundleName);
    delete unmarshalled;
}

/**
 * @tc.number: CodeSignatureParam_Marshalling_0300
 * @tc.name: test isSideloadApp default false round-trip
 * @tc.desc: 1. isSideloadApp defaults to false and survives Marshalling->Unmarshalling
 */
HWTEST_F(BmsInstallDaemonIpcTest, CodeSignatureParam_Marshalling_0300, Function | SmallTest | Level0)
{
    Parcel parcel;
    CodeSignatureParam param;
    param.bundleName = "com.example.test";
    EXPECT_FALSE(param.isSideloadApp);
    bool res = param.Marshalling(parcel);
    EXPECT_TRUE(res);
 
    CodeSignatureParam *unmarshalled = CodeSignatureParam::Unmarshalling(parcel);
    ASSERT_NE(unmarshalled, nullptr);
    EXPECT_EQ(unmarshalled->isSideloadApp, false);
    delete unmarshalled;
}

/**
 * @tc.number: CodeSignatureParam_ToString_0100
 * @tc.name: test ToString includes isSideloadApp
 * @tc.desc: 1. ToString output contains isSideloadApp field
 */
HWTEST_F(BmsInstallDaemonIpcTest, CodeSignatureParam_ToString_0100, Function | SmallTest | Level0)
{
    CodeSignatureParam param;
    param.bundleName = "com.example.test";
    param.isSideloadApp = true;
    std::string str = param.ToString();
    EXPECT_NE(str.find("isSideloadApp"), std::string::npos);
}
 
/**
 * @tc.number: InstalldProxyTest_ExtractServiceModuleFiles_0100
 * @tc.name: test ExtractServiceModuleFiles of proxy
 * @tc.desc: 1. calling ExtractServiceModuleFiles with valid param
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_ExtractServiceModuleFiles_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    auto ret = proxy->ExtractServiceModuleFiles(param);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_ExtractPluginModuleFiles_0100
 * @tc.name: test ExtractPluginModuleFiles of proxy
 * @tc.desc: 1. calling ExtractPluginModuleFiles with valid param
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_ExtractPluginModuleFiles_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    ExtractModuleFilesParam param;
    param.hostBundleName = TEST_BUNDLE_NAME;
    param.bundleNameWithTime = "com.example.plugin.1234567890";
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.bundlePath = "/data/test/entry.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    auto ret = proxy->ExtractPluginModuleFiles(param);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_ExtractSharedModuleFiles_0100
 * @tc.name: test ExtractSharedModuleFiles of proxy
 * @tc.desc: 1. calling ExtractSharedModuleFiles with valid param
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_ExtractSharedModuleFiles_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    auto ret = proxy->ExtractSharedModuleFiles(param);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldSceneInterfacesIpc_CopyExtendProfileFile_0100
 * @tc.name: test CopyExtendProfileFile IPC
 * @tc.desc: Verify fixed IPC code and proxy-to-host dispatch for CopyExtendProfileFile.
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldSceneInterfacesIpc_CopyExtendProfileFile_0100,
    Function | SmallTest | Level0)
{
    EXPECT_EQ(static_cast<uint32_t>(InstalldInterfaceCode::COPY_EXTEND_PROFILE_FILE), 103U);
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    EXPECT_EQ(proxy->CopyExtendProfileFile(
        TEST_BUNDLE_NAME, "ext_profile/scene_test/profile.json", false), ERR_OK);
}

/**
 * @tc.number: HapModuleExtractParamTest_0100
 * @tc.name: test Marshalling of HapModuleExtractParam
 * @tc.desc: 1. hapSrcPath survives Marshalling/ReadFromParcel round trip
*/
HWTEST_F(BmsInstallDaemonIpcTest, HapModuleExtractParamTest_0100, Function | SmallTest | Level0)
{
    HapModuleExtractParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.hapSrcPath = "/system/app/com.example.test/entry.hap";
    param.cpuAbi = "arm64-v8a";
    param.installMode = static_cast<int32_t>(HapExtractMode::NORMAL);
    param.needFakeDecompression = true;
    param.isSystemApp = true;

    Parcel parcel;
    EXPECT_TRUE(param.Marshalling(parcel));
    std::unique_ptr<HapModuleExtractParam> unmarshalled(HapModuleExtractParam::Unmarshalling(parcel));
    ASSERT_NE(unmarshalled, nullptr);
    EXPECT_EQ(unmarshalled->bundleName, param.bundleName);
    EXPECT_EQ(unmarshalled->moduleName, param.moduleName);
    EXPECT_EQ(unmarshalled->hapSrcPath, param.hapSrcPath);
    EXPECT_EQ(unmarshalled->cpuAbi, param.cpuAbi);
    EXPECT_EQ(unmarshalled->installMode, param.installMode);
    EXPECT_EQ(unmarshalled->needFakeDecompression, param.needFakeDecompression);
    EXPECT_EQ(unmarshalled->isSystemApp, param.isSystemApp);
}

/**
 * @tc.number: InstalldProxyTest_ExtractHapModuleFiles_0100
 * @tc.name: test ExtractHapModuleFiles of proxy
 * @tc.desc: 1. calling ExtractHapModuleFiles with valid param
*/
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_ExtractHapModuleFiles_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    HapModuleExtractParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.hapCopySubDir = "subdir";
    param.hapFileName = "entry.hap";
    auto ret = proxy->ExtractHapModuleFiles(param);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldSceneInterfacesIpc_0100
 * @tc.name: test scene-specific installd IPC
 * @tc.desc: Verify fixed IPC codes and proxy-to-host dispatch for all new interfaces.
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldSceneInterfacesIpc_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(static_cast<uint32_t>(InstalldInterfaceCode::COPY_EXTEND_RESOURCE_FILE), 102U);
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    EXPECT_EQ(proxy->CopyExtendResourceFile(TEST_BUNDLE_NAME, "entry"), ERR_OK);
}

/**
 * @tc.number: InstalldSceneInterfacesIpc_CopyHqfFile_0100
 * @tc.name: test CopyHqfFile IPC
 * @tc.desc: Verify fixed IPC code and proxy-to-host dispatch for CopyHqfFile.
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldSceneInterfacesIpc_CopyHqfFile_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    QuickFixTargetParam targetParam;
    targetParam.type = QuickFixType::PATCH;
    targetParam.targetPathSuffix = "test_slot";
    EXPECT_EQ(proxy->CopyHqfFile(
        TEST_BUNDLE_NAME, "entry", "scene_test/entry.hqf", 100, targetParam), ERR_OK);
}

/**
 * @tc.number: CopyHapToTempPath_Ipc_0100
 * @tc.name: test CopyHapToTempPath IPC serialization
 * @tc.desc: 1. verify Proxy write order matches Host read order
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonIpcTest, CopyHapToTempPath_Ipc_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    std::string bundleName = "com.example.test";
    std::string hapRealPath = "/data/app/el2/100/base/com.example.test/entry.hap";
    std::string tempDirName = "1788255600000000000_42";
    std::string hapFileName = "entry.hap";
    auto ret = proxy->CopyHapToTempPath(bundleName, hapRealPath, tempDirName, hapFileName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CopyAbcFilet_0100
 * @tc.name: test Marshalling function of CopyAbcFile
 * @tc.desc: 1. calling CopyAbcFile of proxy
 */
HWTEST_F(BmsInstallDaemonIpcTest, CopyAbcFile_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    EXPECT_NE(proxy, nullptr);

    auto ret = proxy->CopyAbcFile(TEST_BUNDLE_NAME, Constants::START_USERID, TEST_STRING);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CopyApFile_Ipc_0100
 * @tc.name: test CopyApFile IPC serialization
 * @tc.desc: 1. verify Proxy write order matches Host read order
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonIpcTest, CopyApFile_Ipc_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    std::string bundleName = "com.example.test";
    std::string moduleName = "entry";
    int32_t userId = 100;
    auto ret = proxy->CopyApFile(bundleName, moduleName, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_CleanBundleDirs_InvalidSize_0100
 * @tc.name: test CleanBundleDirs rejects oversized dirs vector
 * @tc.desc: 1. call CleanBundleDirs with dirs.size() > MAX_VEC_SIZE
 *           2. verify it returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR without IPC
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_CleanBundleDirs_InvalidSize_0100, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    // MAX_VEC_SIZE is 1000 in installd_proxy.cpp anonymous namespace; exceed it.
    std::vector<std::string> dirs(static_cast<size_t>(1001), TEST_STRING);
    auto ret = installdProxy->CleanBundleDirs(dirs, true, TEST_BUNDLE_NAME, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_GetAllBundleStats_InvalidSize_0100
 * @tc.name: test GetAllBundleStats rejects oversized uids vector
 * @tc.desc: 1. call GetAllBundleStats with uids.size() > Constants::CAPACITY_SIZE
 *           2. verify it returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR without IPC
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_GetAllBundleStats_InvalidSize_0100, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    // Constants::CAPACITY_SIZE == 1 * 1024 * 1000 (1024000); exceed it by one.
    std::vector<int32_t> uids(static_cast<size_t>(Constants::CAPACITY_SIZE) + 1, UID);
    std::vector<int64_t> bundleStats;
    auto ret = installdProxy->GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldProxyTest_ExtractSkillsPackage_0100
 * @tc.name: test ExtractSkillsPackage IPC round-trip with empty result
 * @tc.desc: 1. call ExtractSkillsPackage via proxy->host loopback
 *           2. host (mock) returns ERR_OK with empty skillInfoList
 *           3. verify proxy parses the reply (InnerGetVectorFromParcelIntelligent +
 *              ParseVectorFromParcel) and returns ERR_OK
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_ExtractSkillsPackage_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);

    SkillsPackageParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.extractModuleName = "entry";
    param.hspPath = "/data/app/el1/bundle/public/com.example.test/entry.hsp";
    std::vector<SkillsPackageInfo> skillInfoList;
    auto ret = proxy->ExtractSkillsPackage(param, skillInfoList);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldProxyTest_MigrateBundleDirsOwner_0100
 * @tc.name: test MigrateBundleDirsOwner IPC round-trip with a full param
 * @tc.desc: 1. call MigrateBundleDirsOwner via the proxy->host loopback with
 *              every CreateDirParam field filled
 *           2. the mock host captures the deserialized param
 *           3. verify no field is lost by the parcel round-trip (especially
 *              sessionId, which sits at the end of the parcel)
 */
HWTEST_F(BmsInstallDaemonIpcTest, InstalldProxyTest_MigrateBundleDirsOwner_0100, Function | SmallTest | Level0)
{
    auto proxy = GetInstallProxy();
    ASSERT_NE(proxy, nullptr);
    ResetMockInstalldMigrateBundleDirsOwnerParam();

    CreateDirParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.userId = 100;
    param.uid = 12400;
    param.gid = 12400;
    param.appIndex = 2;
    param.apl = "system_basic";
    param.isPreInstallApp = true;
    param.debug = true;
    param.hasDriverExtension = true;
    param.isContainsEl5Dir = true;
    param.extensionDirs = {"ext/entry_module/TestAbility/+" + TEST_BUNDLE_NAME};
    param.sessionId = 77;
    auto ret = proxy->MigrateBundleDirsOwner(param);
    EXPECT_EQ(ret, ERR_OK);

    CreateDirParam received;
    ASSERT_TRUE(GetMockInstalldMigrateBundleDirsOwnerParam(received));
    EXPECT_EQ(received.bundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(received.userId, 100);
    EXPECT_EQ(received.uid, 12400);
    EXPECT_EQ(received.gid, 12400);
    EXPECT_EQ(received.appIndex, 2);
    EXPECT_EQ(received.apl, "system_basic");
    EXPECT_TRUE(received.isPreInstallApp);
    EXPECT_TRUE(received.debug);
    EXPECT_TRUE(received.hasDriverExtension);
    EXPECT_TRUE(received.isContainsEl5Dir);
    ASSERT_EQ(received.extensionDirs.size(), static_cast<size_t>(1));
    EXPECT_EQ(received.extensionDirs[0], param.extensionDirs[0]);
    EXPECT_EQ(received.sessionId, 77);
}
} // OHOS
