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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <vector>
#include <sys/stat.h>

#define private public
#include "ipc/file_stat.h"
#include "installd/installd_host_impl.h"
#include "installd/installd_operator.h"
#include "installd/installd_permission_mgr.h"
#include "ipc/hap_module_extract_param.h"
#include "ipc/installd_proxy.h"
#include "ipc/extract_module_files_param.h"
#include "ipc/skills_package_param.h"
#include "skills_installer/skills_package_info.h"
#include "enterprise_cert_info.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
namespace OHOS {
namespace {
std::string TEST_STRING = "test.string";
const std::string TEST_BUNDLE_NAME = "com.example.test";
const std::string TEST_CPU_ABI = "arm64";
const std::string HAP_FILE_PATH =
    "/data/app/el1/bundle/public/com.example.test/entry.hap";
const std::string TEST_PATH = "/data/app/el1/bundle/public/com.example.test/";
const std::string TEST_PATH_TARGET = "/data/test";
const std::string OVER_MAX_PATH_SIZE(300, 'x');
const int32_t INVALID_CODE = -1;
}; // namespace
class BmsInstallDaemonHostImplTest : public testing::Test {
public:
    BmsInstallDaemonHostImplTest();
    ~BmsInstallDaemonHostImplTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    sptr<InstalldHostImpl> GetInstalldHostImpl();
    void SetUp();
    void TearDown();

private:
    sptr<InstalldHostImpl> hostImpl_ = nullptr;
};

BmsInstallDaemonHostImplTest::BmsInstallDaemonHostImplTest()
{}

BmsInstallDaemonHostImplTest::~BmsInstallDaemonHostImplTest()
{}

void BmsInstallDaemonHostImplTest::SetUpTestCase()
{
}

void BmsInstallDaemonHostImplTest::TearDownTestCase()
{}

void BmsInstallDaemonHostImplTest::SetUp()
{}

void BmsInstallDaemonHostImplTest::TearDown()
{}

sptr<InstalldHostImpl> BmsInstallDaemonHostImplTest::GetInstalldHostImpl()
{
    if (hostImpl_ != nullptr) {
        return hostImpl_;
    }
    hostImpl_ = new (std::nothrow) InstalldHostImpl();
    if (hostImpl_ == nullptr || hostImpl_->AsObject() == nullptr) {
        return nullptr;
    }
    return hostImpl_;
}

/**
 * @tc.number: InstalldHostImplTest_
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateBundleDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->CreateBundleDir(TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, TEST_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameModuleDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameModuleDir(TEST_STRING, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_RenameModuleInstallDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameModuleInstallDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_RenameModuleInstallDir_0100,
    Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameModuleInstallDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_RenameLibsInstallDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameLibsInstallDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_RenameLibsInstallDir_0100,
    Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameLibsInstallDir(TEST_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_RenameSoInstallDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameSoInstallDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_RenameSoInstallDir_0100,
    Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameSoInstallDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_RenameBundleCodeDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameBundleCodeDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_RenameBundleCodeDir_0100,
    Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameBundleCodeDir(TEST_BUNDLE_NAME, CodeDirRenameOp::REAL_TO_OLD);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_RenameSkillModuleInstallDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameSkillModuleInstallDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_RenameSkillModuleInstallDir_0100,
    Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameSkillModuleInstallDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_RenameSkillModuleTempDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameSkillModuleTempDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_RenameSkillModuleTempDir_0100,
    Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameSkillModuleTempDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateBundleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0400, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.userId = 0;
    createDirParam.uid = 0;
    createDirParam.gid = 0;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    auto ret = hostImpl->CreateBundleDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveBundleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0500, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RemoveBundleDataDir(TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveModuleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0600, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RemoveModuleDataDir(TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RemoveDir(TEST_STRING, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0800
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CleanBundleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0800, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->CleanBundleDataDir(TEST_STRING, "com.example.test", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_0900
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetBundleStats of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_0900, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<int64_t> vec;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    auto ret = hostImpl->GetBundleStats(TEST_STRING, 0, vec, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling SetDirApl of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1000, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->SetDirApl(TEST_STRING, TEST_STRING, TEST_STRING, false, false, 0);
#ifdef WITH_SELINUX
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, ERR_OK);
#endif
}

/**
 * @tc.number: InstalldHostImplTest_1100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetBundleCachePath of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<std::string> vec;
    auto ret = hostImpl->GetBundleCachePath(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ScanDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<std::string> vec;
    auto ret = hostImpl->ScanDir(TEST_STRING, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1300
 * @tc.name: test the scene specific move interfaces of InstallHostImpl with permission denied
 * @tc.desc: 1. calling the scene specific move interfaces of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    MoveHapToInstallDirParam moveHapToInstallDirParam;
    moveHapToInstallDirParam.bundleName = TEST_BUNDLE_NAME;
    moveHapToInstallDirParam.modulePackage = TEST_STRING;
    moveHapToInstallDirParam.hapFileName = TEST_STRING;
    auto ret = hostImpl->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->MoveHapToTempDir(TEST_BUNDLE_NAME, TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->RenameDriverKoFile(TEST_BUNDLE_NAME, TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->RenameDriverSoFile(TEST_BUNDLE_NAME, TEST_STRING, TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->MoveExtendResourceFileToTempDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->MoveExtendResourceFileToInstallDir(TEST_BUNDLE_NAME, TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->MoveHspToInstallDir(TEST_BUNDLE_NAME, TEST_STRING, 1, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->MoveAbcFileToRealDir(TEST_BUNDLE_NAME, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1355
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling Backup/Recover/Delete/DeleteBackupSandboxDir of hostImpl
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1355, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->BackupSandboxDir(0, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->RecoverSandboxDir(0, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->DeleteSandboxDir(0, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    ret = hostImpl->DeleteBackupSandboxDir(0, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling Mkdir of hostImpl
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1500, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    auto ret = hostImpl->Mkdir(TEST_STRING, 0, 0, 0, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetFileStat of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1600, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    FileStat fileStat;
    auto ret = hostImpl->GetFileStat(TEST_STRING, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractDiffFiles of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->ExtractDiffFiles(TEST_STRING, TEST_STRING, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1800
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ApplyDiffPatch of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1800, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->ApplyDiffPatch(TEST_STRING, TEST_STRING, TEST_STRING, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_1900
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling IsExistDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_1900, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    bool isExist = true;
    auto ret = hostImpl->IsExistDir(TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_2000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling IsDirEmpty of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_2000, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    bool isDirEmpty = true;
    auto ret = hostImpl->IsDirEmpty(TEST_STRING, isDirEmpty);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_2100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ObtainQuickFixFileDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_2100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<std::string> vec;
    auto ret = hostImpl->ObtainQuickFixFileDir(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_2200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CopyFiles of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_2200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<std::string> vec;
    auto ret = hostImpl->CopyFiles(TEST_STRING, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_2300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CopyFiles of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_2300, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    auto ret =
        installdProxy->CopyFiles(TEST_STRING, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_2400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CopyFiles of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_2400, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::vector<std::string> vec;
    auto ret = installdProxy->ObtainQuickFixFileDir(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_2700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateBundleDir of hostImpl
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_2700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->CreateBundleDir(TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_3000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameModuleDir of hostImpl
 * @tc.require: issueI5T6P3
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3000, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RenameModuleDir("", TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->RenameModuleDir(TEST_STRING, "", TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->RenameModuleDir("", "", TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RenameModuleDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret =
        hostImpl->RenameModuleDir(OVER_MAX_PATH_SIZE, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateBundleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.userId = -1;
    createDirParam.uid = -1;
    createDirParam.gid = -1;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    auto ret = hostImpl->CreateBundleDataDir(createDirParam);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_0500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveBundleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RemoveBundleDataDir("", 0);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->RemoveBundleDataDir(TEST_STRING, -1);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->RemoveBundleDataDir("", -1);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->RemoveBundleDataDir(TEST_STRING, 0, true);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3400, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->RemoveDir("", BundleDirScene::REMOVE_BUNDLE_CODE_DIR, TEST_BUNDLE_NAME);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CleanBundleDataDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3500, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->CleanBundleDataDir("", "com.example.test", 100);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetBundleStats of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3600, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<int64_t> vec;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    auto ret = hostImpl->GetBundleStats("", 0, vec, uids);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetBundleCachePath of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<std::string> vec;
    auto ret = hostImpl->GetBundleCachePath("", vec);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3800
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ScanDir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3800, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    std::vector<std::string> vec;
    auto ret = hostImpl->ScanDir("", ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, vec);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_3900
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling MoveHapToInstallDir of hostImpl with invalid params
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_3900, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    MoveHapToInstallDirParam moveHapToInstallDirParam;
    moveHapToInstallDirParam.modulePackage = TEST_STRING;
    moveHapToInstallDirParam.hapFileName = TEST_STRING;
    auto ret = hostImpl->MoveHapToInstallDir(moveHapToInstallDirParam);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_4000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling Mkdir of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4000, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    auto ret = hostImpl->Mkdir("", 0, 0, 0, createDirParam);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_4100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractDiffFiles of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->ExtractDiffFiles("", TEST_STRING, TEST_STRING);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->ExtractDiffFiles(TEST_STRING, "", TEST_STRING);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->ExtractDiffFiles("", "", TEST_STRING);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_4200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ApplyDiffPatch of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->ApplyDiffPatch("", TEST_STRING, TEST_STRING, 0);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->ApplyDiffPatch(TEST_STRING, "", TEST_STRING, 0);
    EXPECT_NE(ret, ERR_OK);
    ret = hostImpl->ApplyDiffPatch("", "", TEST_STRING, 0);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_4300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling VerifyCodeSignature of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = TEST_STRING;
    codeSignatureParam.cpuAbi = TEST_STRING;
    codeSignatureParam.targetSoPath = TEST_STRING;
    codeSignatureParam.signatureFileDir = TEST_STRING;
    codeSignatureParam.isEnterpriseBundle = false;
    codeSignatureParam.appIdentifier = TEST_STRING;
    auto ret = hostImpl->VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_4500
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4500, Function | SmallTest | Level1)
{
    InstalldHostImpl impl;
    AOTArgs aotArgs;
    std::vector<uint8_t> pendSignData;
    auto ret = impl.ExecuteAOT(aotArgs, pendSignData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_4600
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4600, Function | SmallTest | Level1)
{
    InstalldHostImpl impl;
    bool isExist = false;
    auto ret = impl.IsExistFile(TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_4700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CheckEncryption of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = TEST_STRING;
    checkEncryptionParam.cpuAbi = TEST_STRING;
    checkEncryptionParam.targetSoPath = TEST_STRING;
    checkEncryptionParam.bundleId = -1;
    bool isEncrypted = false;
    auto ret = hostImpl->CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_4800
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4800, Function | SmallTest | Level1)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> fileNames;
    auto ret = hostImpl->GetNativeLibraryFileNames(TEST_STRING, TEST_STRING, fileNames);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_4900
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_4900, Function | SmallTest | Level1)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> fileNames;
    auto ret = hostImpl->MoveFiles(TEST_STRING, TEST_STRING, TEST_BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_4900
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5000, Function | SmallTest | Level1)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::unordered_multimap<std::string, std::string> dirMap;
    auto ret = hostImpl->ExtractDriverSoFiles("", dirMap);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_5100
 * @tc.name: test SetEncryptionPolicy
 * @tc.desc: 1.system run normally
 *           2.SetEncryptionPolicy failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5100, Function | SmallTest | Level1)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string keyId = "";
    EncryptionParam encryptionParam("", "", 0, 100, EncryptionDirType::APP);
    auto ret = hostImpl->SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_5200
 * @tc.name: test DeleteEncryptionKeyId
 * @tc.desc: 1.system run normally
 *           2.DeleteEncryptionKeyId failed
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5200, Function | SmallTest | Level1)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    EncryptionParam encryptionParam("", "", 0, 100, EncryptionDirType::APP);
    auto ret = hostImpl->DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}


/**
 * @tc.number: InstalldHostImplTest_5400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ProcessBundleInstallNative of hostImpl
 * @tc.require: issueI5VW01
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5400, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    InstallHnpParam param;
    param.userId = "";
    param.hnpRootPath = "";
    param.hapPath = "";
    param.cpuAbi = "";
    param.packageName = "";
    ErrCode ret = installdProxy->ProcessBundleInstallNative(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_5500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ProcessBundleUnInstallNative of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5500, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    std::string userId = "";
    std::string packageName = "";
    ErrCode ret = installdProxy->ProcessBundleUnInstallNative(userId, packageName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_5600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling PendSignAOT of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    std::string anFileName = "";
    std::vector<uint8_t> signData ;
    ErrCode ret = installdProxy->PendSignAOT(anFileName, signData);
    EXPECT_NE(ret, ERR_APPEXECFWK_INSTALLD_AOT_EXECUTE_FAILED);
}

/**
 * @tc.number: InstalldHostImplTest_5700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling StopAOT of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_5700, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    ErrCode ret = installdProxy->StopAOT();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling DeliverySignProfile of hostImpl
 * @tc.require: issueI5VW01
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6000, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    std::string bundleName = "com.acts.example";
    int32_t  profileBlockLength = 0;
    const unsigned char * profileBlock = new unsigned char[0];
    ErrCode ret = installdProxy->DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret,  ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveExtensionDir of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6100, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    int32_t  userid = 0;
    std::vector<std::string> extensionBundleDirs;
    ErrCode ret = installdProxy->RemoveExtensionDir(userid, extensionBundleDirs);
    EXPECT_EQ(ret,  ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveExtensionDir of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6200, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    int32_t  userid = 0;
    std::vector<std::string> extensionBundleDirs;
    extensionBundleDirs.push_back("");
    ErrCode ret = installdProxy->RemoveExtensionDir(userid, extensionBundleDirs);
    EXPECT_EQ(ret,  ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveExtensionDir of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6300, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    int32_t  userid = 0;
    std::vector<std::string> extensionBundleDirs;
    extensionBundleDirs.push_back("com.acts.extension");
    ErrCode ret = installdProxy->RemoveExtensionDir(userid, extensionBundleDirs);
    EXPECT_EQ(ret,  ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling IsExistExtensionDir of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6400, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);
    int32_t  userid = 0;
    std::string extensionBundleDir = "com.acts.extension";
    bool isExist = true;
    ErrCode ret = installdProxy->IsExistExtensionDir(userid, extensionBundleDir, isExist);
    EXPECT_EQ(ret,  ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateExtensionDataDir of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6500, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleName = "";
    createDirParam.userId = -1;
    ErrCode res = installdProxy->CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(res,  ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreateExtensionDataDir of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.userId = 0;
    createDirParam.uid = 0;
    createDirParam.gid = 0;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    createDirParam.createDirFlag = CreateDirFlag::CREATE_DIR_UNLOCKED;
    ErrCode res = installdProxy->CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(res,  ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling PrepareEntryMap of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CodeSignatureParam codeSignatureParam;
    Security::CodeSign::EntryMap entryMap;
    ErrCode res = hostImpl->PrepareEntryMap(codeSignatureParam, entryMap);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_6800
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling AddUserDirDeleteDfx of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_6800, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    ErrCode res = hostImpl->AddUserDirDeleteDfx(100);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling IsExistFile of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7000, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    bool isExist = false;
    ErrCode res = hostImpl->IsExistFile("", isExist);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling VerifyCodeSignatureForHap of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CodeSignatureParam codeSignatureParam;
    ErrCode res = hostImpl->VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling DeliverySignProfile of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string bundleName = "com.example.test";
    int32_t profileBlockLength = 1;
    unsigned char *profileBlock = new unsigned char[1];
    ErrCode res = hostImpl->DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    delete[] profileBlock;
}

/**
 * @tc.number: InstalldHostImplTest_7300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling RemoveSignProfile of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    ErrCode res = hostImpl->RemoveSignProfile("");
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7310
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling AddCertAndEnableKey of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7310, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    ErrCode res = hostImpl->AddCertAndEnableKey("", "");
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetExtensionSandboxTypeList of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7400, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> typeList;
    ErrCode res = hostImpl->GetExtensionSandboxTypeList(typeList);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetDiskUsageFromPath of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7500, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    std::vector<std::string> path;
    int64_t statSize = 0;
    ErrCode res = installdProxy->GetDiskUsageFromPath(
        path, TEST_BUNDLE_NAME, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_7600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetDiskUsage of hostImpl
 * @tc.require: issueI5VW01
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7600, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);

    std::vector<std::string> path;
    path.emplace_back("com.acts.example");
    int64_t statSize = 0;
    ErrCode res = installdProxy->GetDiskUsageFromPath(
        path, TEST_BUNDLE_NAME, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_7700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling BatchGetBundleStats of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    const std::vector<std::string> bundleNames = {"com.example.bundlekit.test"};
    std::vector<BundleStorageStats> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(10000);
    const std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap = {{"com.example.bundlekit.test", uids}};
    auto ret = hostImpl->BatchGetBundleStats(bundleNames, uidMap, bundleStats);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_7800
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling SetArkStartupCacheApl of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7800, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
 
    auto ret = hostImpl->SetArkStartupCacheApl(TEST_STRING, TEST_STRING);
#ifdef WITH_SELINUX
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, ERR_OK);
#endif
}

/**
 * @tc.number: InstalldHostImplTest_7900
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling VerifyCodeSignatureForHap of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_7900, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    setuid(Constants::FOUNDATION_UID);
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = "modulePath";
    codeSignatureParam.isPlugin = true;
    auto ret = hostImpl->VerifyCodeSignatureForHap(codeSignatureParam);
    setuid(Constants::ROOT_UID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_8000
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CleanBundleDirs of hostImpl
 * @tc.require: issueI5T6P3
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8000, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> dirs;
    auto ret = hostImpl->CleanBundleDirs(dirs, true, TEST_BUNDLE_NAME, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_8100
 * @tc.name: test HashSoFile
 * @tc.desc: 1.Test the HashSoFile of InstalldHostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8100, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);
 
    uint32_t catchSoNum = 10;
    uint64_t catchSoMaxSize = 1024;
    std::string soPath = "/data/app/el1/bundle/public/";
    std::vector<std::string> soName;
    std::vector<std::string> soHash;
 
    ErrCode res = installdProxy->HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}
 
/**
 * @tc.number: InstalldHostImplTest_8200
 * @tc.name: test HashFiles
 * @tc.desc: 1.Test the HashFiles of InstalldHostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8200, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    ASSERT_NE(installdProxy, nullptr);
 
    std::vector<std::string> files;
    std::vector<std::string> filesHash;
 
    ErrCode res = installdProxy->HashFiles(files, filesHash);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: InstalldHostImplTest_8300
 * @tc.name: test SetDirsApl of InstallHostImpl
 * @tc.desc: 1. calling SetDirsApl of hostImpl
 * @tc.require:
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> dirs;
    dirs.emplace_back(TEST_STRING);

    CreateDirParam createDirParam;
    createDirParam.extensionDirs = dirs;
    createDirParam.bundleName = TEST_STRING;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    createDirParam.debug = false;
    createDirParam.uid = 0;
    auto ret = hostImpl->SetDirsApl(createDirParam, true);
#ifdef WITH_SELINUX
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, ERR_OK);
#endif
}

/**
 * @tc.number: DeleteUninstallTmpDirs_0100
 * @tc.name: test DeleteUninstallTmpDirs
 * @tc.desc: test DeleteUninstallTmpDirs of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, DeleteUninstallTmpDirs_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> dirs;
    auto ret = hostImpl->DeleteUninstallTmpDirs(dirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0100
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CreateSharefilesDataDirEl2_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CreateDirParam createDirParam;
    auto ret = hostImpl->CreateSharefilesDataDirEl2(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0100
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: test CreateBundleDataDirWithEl of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CreateBundleDataDirWithEl_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CreateDirParam createDirParam;
    auto ret = hostImpl->CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyHapToTempPath_0100
 * @tc.name: test CopyHapToTempPath permission denied
 * @tc.desc: 1. calling CopyHapToTempPath without foundation UID
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CopyHapToTempPath_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CopyHapToTempPath(TEST_BUNDLE_NAME,
        "/data/app/el2/100/base/com.example.test/entry.hap",
        "1788255600000000000_42", "entry.hap");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: SetFileConForce_0100
 * @tc.name: test SetFileConForce
 * @tc.desc: test SetFileConForce of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, SetFileConForce_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> paths;
    CreateDirParam createDirParam;
    auto ret = hostImpl->SetFileConForce(paths, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: StopSetFileCon_0100
 * @tc.name: test StopSetFileCon
 * @tc.desc: test StopSetFileCon of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, StopSetFileCon_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    CreateDirParam createDirParam;
    int32_t reason = INVALID_CODE;
    auto ret = hostImpl->StopSetFileCon(createDirParam, reason);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: IsExistApFile_0100
 * @tc.name: test IsExistApFile
 * @tc.desc: test IsExistApFile of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, IsExistApFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string path = TEST_STRING;
    bool isExist = true;
    auto ret = hostImpl->IsExistApFile(path, isExist);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: MigrateData_0100
 * @tc.name: test MigrateData
 * @tc.desc: test MigrateData of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, MigrateData_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> sourcePaths;
    std::string destinationPath = TEST_STRING;
    auto ret = hostImpl->MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: MoveHapToCodeDir_0100
 * @tc.name: test MoveHapToCodeDir
 * @tc.desc: test MoveHapToCodeDir of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, MoveHapToCodeDir_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string originPath = TEST_STRING;
    std::string targetPath = TEST_STRING;
    auto ret = hostImpl->MoveHapToCodeDir(originPath, targetPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreateDataGroupDirs_0100
 * @tc.name: test CreateDataGroupDirs
 * @tc.desc: test CreateDataGroupDirs of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CreateDataGroupDirs_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<CreateDirParam> params;
    auto ret = hostImpl->CreateDataGroupDirs(params);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: DeleteDataGroupDirs_0100
 * @tc.name: test DeleteDataGroupDirs
 * @tc.desc: test DeleteDataGroupDirs of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, DeleteDataGroupDirs_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> uuidList;
    int32_t userId = INVALID_CODE;
    auto ret = hostImpl->DeleteDataGroupDirs(uuidList, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ClearDir_0100
 * @tc.name: test ClearDir
 * @tc.desc: test ClearDir of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ClearDir_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string dir = TEST_STRING;
    auto ret = hostImpl->ClearDir(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: RestoreconPath_0100
 * @tc.name: test RestoreconPath
 * @tc.desc: test RestoreconPath of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, RestoreconPath_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string path = TEST_STRING;
    auto ret = hostImpl->RestoreconPath(path, TEST_BUNDLE_NAME, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ResetBmsDBSecurity_0100
 * @tc.name: test ResetBmsDBSecurity
 * @tc.desc: test ResetBmsDBSecurity of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ResetBmsDBSecurity_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->ResetBmsDBSecurity();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: DeleteCertAndRemoveKey_0100
 * @tc.name: test DeleteCertAndRemoveKey
 * @tc.desc: test DeleteCertAndRemoveKey of InstalldHostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, DeleteCertAndRemoveKey_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> certPaths;
    auto ret = hostImpl->DeleteCertAndRemoveKey(certPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CheckAppSideLoadingAsync_0100
 * @tc.name: test CheckAppSideLoadingAsync permission denied
 * @tc.desc: 1.CheckAppSideLoadingAsync returns PERMISSION_DENIED when caller is not Foundation UID
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CheckAppSideLoadingAsync_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CheckAppSideLoadingAsync(100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractSkillsPackage_0100
 * @tc.name: test ExtractSkillsPackage
 * @tc.desc: test ExtractSkillsPackage of InstalldHostImpl with empty bundleName
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractSkillsPackage_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    SkillsPackageParam param;
    param.bundleName = "";
    param.moduleName = "testModule";
    param.hspPath = "/data/test/test.hsp";
    param.skillNameList.push_back("skill1");
    std::vector<SkillsPackageInfo> skillInfoList;
    auto ret = hostImpl->ExtractSkillsPackage(param, skillInfoList);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ProcessBinFilesTest_001
 * @tc.name: test ProcessBinFiles
 * @tc.desc: 1. calling ProcessBinFiles of hostImpl
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ProcessBinFilesTest_001, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    EXPECT_NE(hostImpl, nullptr);

    VerifyBinParam verifyBinParam;
    verifyBinParam.bundleName = "com.ohos.test";
    verifyBinParam.appIdentifier = "test";
    verifyBinParam.userId = 100;
    verifyBinParam.binFilePaths = {"/data/app/el1/bundle/public/com.ohos.test/bin/test"};
    verifyBinParam.isDebug = true;
    auto ret = hostImpl->ProcessBinFiles(verifyBinParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_8400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling GetBundleInodeCount of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8400, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    int32_t uid = 100;
    uint64_t inodeCount = 0;
    auto ret = hostImpl->GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyApFile_0100
 * @tc.name: test CopyApFile permission denied
 * @tc.desc: 1. calling CopyApFile without foundation UID
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CopyApFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CopyApFile(TEST_BUNDLE_NAME, "entry_module", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyApFile_0200
 * @tc.name: test CopyApFile with invalid bundleName
 * @tc.desc: 1. under BUNDLE_FRAMEWORK_RETURN_FALSE, permission check fails first
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CopyApFile_0200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CopyApFile("", "entry_module", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyApFile_0300
 * @tc.name: test CopyApFile with empty moduleName
 * @tc.desc: 1. under BUNDLE_FRAMEWORK_RETURN_FALSE, permission check fails first
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CopyApFile_0300, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CopyApFile(TEST_BUNDLE_NAME, "", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyApFile_0400
 * @tc.name: test CopyApFile with path traversal in moduleName
 * @tc.desc: 1. under BUNDLE_FRAMEWORK_RETURN_FALSE, permission check fails first
 * @tc.require:
 */
HWTEST_F(BmsInstallDaemonHostImplTest, CopyApFile_0400, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CopyApFile(TEST_BUNDLE_NAME, "../entry_module", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetExtensionSandboxTypeList_0100
 * @tc.name: test GetExtensionSandboxTypeList normal path
 * @tc.desc: 1. verify GetExtensionConfigPath returns path without ..
 *           2. calling GetExtensionSandboxTypeList should not hit path traversal check
 *           3. in test environment permission check returns false
*/
HWTEST_F(BmsInstallDaemonHostImplTest, GetExtensionSandboxTypeList_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    // Verify that the default config path does not contain path traversal
    std::string configPath = hostImpl->GetExtensionConfigPath();
    EXPECT_EQ(configPath.find(".."), std::string::npos);

    std::vector<std::string> typeList;
    auto ret = hostImpl->GetExtensionSandboxTypeList(typeList);
    // In current test environment, VerifyCallingPermission returns false
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: DeleteOldCacheFiles_0100
 * @tc.name: test DeleteOldCacheFiles
 * @tc.desc: 1. verify DeleteOldCacheFiles when permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, DeleteOldCacheFiles_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> paths;
    uint64_t cacheSize = 0;
    uint64_t cleanedSize = 0;
    auto ret = hostImpl->DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    EXPECT_EQ(cleanedSize, 0);
}


/**
 * @tc.number: ExtractQuickFixRes_0100
 * @tc.name: ExtractQuickFixRes
 * @tc.desc: permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractQuickFixRes_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->ExtractQuickFixRes(TEST_BUNDLE_NAME, "entry", "/data/test.hqf", false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractArkProfile_0100
 * @tc.name: ExtractArkProfile
 * @tc.desc: permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractArkProfile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->ExtractArkProfile(TEST_BUNDLE_NAME, "entry", "/data/test.hap", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractArkNative_0100
 * @tc.name: ExtractArkNative
 * @tc.desc: permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractArkNative_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->ExtractArkNative(TEST_BUNDLE_NAME, "entry", "/data/test.hap", "arm64-v8a", false, false, 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyPgoFile_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CopyPgoFile of hostImpl without foundation permission
*/
HWTEST_F(BmsInstallDaemonHostImplTest, CopyPgoFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->CopyPgoFile(TEST_BUNDLE_NAME, "moduleName", "module.ap", "dir",
        Constants::START_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractNPAPIPlugin_0100
 * @tc.name: ExtractNPAPIPlugin
 * @tc.desc: permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractNPAPIPlugin_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->ExtractNPAPIPlugin(TEST_BUNDLE_NAME, "entry", "/data/test.hap", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: GetCacheDiskUsageFromPath_0100
 * @tc.name: test GetCacheDiskUsageFromPath
 * @tc.desc: 1. verify GetCacheDiskUsageFromPath when permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, GetCacheDiskUsageFromPath_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::vector<std::string> paths;
    int64_t statSize = 0;
    auto ret = hostImpl->GetCacheDiskUsageFromPath(paths, statSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
    EXPECT_EQ(statSize, 0);
}

/**
 * @tc.number: InstalldHostImplTest_8500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractPluginModuleFiles of hostImpl with permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8500, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.hostBundleName = TEST_BUNDLE_NAME;
    param.bundleNameWithTime = TEST_STRING;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_8600
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractPluginModuleFiles with invalid hostBundleName
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8600, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.hostBundleName = "";
    param.bundleNameWithTime = TEST_STRING;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_8700
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractPluginModuleFiles with empty params
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8700, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.hostBundleName = TEST_BUNDLE_NAME;
    param.bundleNameWithTime = "";
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
    param.bundleNameWithTime = TEST_STRING;
    param.moduleName = "";
    ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
    param.moduleName = TEST_STRING;
    param.bundlePath = "";
    ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = "";
    ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = "";
    ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_8800
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractPluginModuleFiles with invalid moduleName or nativeLibraryPath
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8800, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.hostBundleName = TEST_BUNDLE_NAME;
    param.bundleNameWithTime = TEST_STRING;
    param.moduleName = "../invalid";
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
    param.moduleName = TEST_STRING;
    param.nativeLibraryPath = "../invalid";
    ret = hostImpl->ExtractPluginModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_8900
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractPluginModuleFiles with invalid path via InstalldProxy
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_8900, Function | SmallTest | Level0)
{
    sptr<InstalldProxy> installdProxy = new (std::nothrow) InstalldProxy(nullptr);
    EXPECT_NE(installdProxy, nullptr);

    ExtractModuleFilesParam param;
    param.hostBundleName = TEST_BUNDLE_NAME;
    param.bundleNameWithTime = TEST_STRING;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = installdProxy->ExtractPluginModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INSTALLD_SERVICE_ERROR);
}

/**
 * @tc.number: ExtractServiceModuleFiles_0100
 * @tc.name: test ExtractServiceModuleFiles
 * @tc.desc: 1. calling ExtractServiceModuleFiles with permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractServiceModuleFiles_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 1;
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    auto ret = hostImpl->ExtractServiceModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractServiceModuleFiles_0200
 * @tc.name: test ExtractServiceModuleFiles
 * @tc.desc: 1. calling ExtractServiceModuleFiles with invalid param (empty bundleName)
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractServiceModuleFiles_0200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = "";
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 1;
    auto ret = hostImpl->ExtractServiceModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_9100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractSharedModuleFiles with permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9100, Function | SmallTest | Level0)
{
    auto hostImpl = std::make_shared<InstalldHostImpl>();
    EXPECT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_9200
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractSharedModuleFiles with invalid bundleName
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9200, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_shared<InstalldHostImpl>();
    EXPECT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = "invalid";
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_9300
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractSharedModuleFiles with empty params
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9300, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_shared<InstalldHostImpl>();
    EXPECT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    auto ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);

    param.moduleName = TEST_STRING;
    ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);

    param.bundlePath = TEST_STRING;
    ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);

    param.nativeLibraryPath = TEST_STRING;
    ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);

    param.cpuAbi = TEST_CPU_ABI;
    ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_9400
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractSharedModuleFiles with invalid moduleName, nativeLibraryPath or bundlePath
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9400, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_shared<InstalldHostImpl>();
    EXPECT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = "../invalid";
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);

    param.moduleName = TEST_STRING;
    param.nativeLibraryPath = "../invalid";
    ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);

    param.nativeLibraryPath = TEST_STRING;
    param.bundlePath = "../invalid";
    ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImplTest_9500
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ExtractSharedModuleFiles with valid params and permission granted
*/
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9500, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_shared<InstalldHostImpl>();
    EXPECT_NE(hostImpl, nullptr);

    ExtractModuleFilesParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.versionCode = 100;
    param.moduleName = TEST_STRING;
    param.bundlePath = TEST_STRING;
    param.nativeLibraryPath = TEST_STRING;
    param.cpuAbi = TEST_CPU_ABI;
    auto ret = hostImpl->ExtractSharedModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplCopyExtendProfileFile_0100
 * @tc.name: test CopyExtendProfileFile
 * @tc.desc: Verify CopyExtendProfileFile rejects a non-foundation caller.
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplCopyExtendProfileFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    EXPECT_EQ(hostImpl->CopyExtendProfileFile(TEST_BUNDLE_NAME, "manifest.json", false),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractHapModuleFiles_0100
 * @tc.name: test ExtractHapModuleFiles
 * @tc.desc: 1. calling ExtractHapModuleFiles with permission denied
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractHapModuleFiles_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    HapModuleExtractParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "entry";
    param.hapCopySubDir = "subdir";
    param.hapFileName = "entry.hap";
    auto ret = hostImpl->ExtractHapModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplCopyExtendResourceFile_0100
 * @tc.name: test CopyExtendResourceFile
 * @tc.desc: Verify CopyExtendResourceFile rejects a non-foundation caller.
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplCopyExtendResourceFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    EXPECT_EQ(hostImpl->CopyExtendResourceFile(TEST_BUNDLE_NAME, "entry"),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyHapToInstallPath_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CopyHapToInstallPath of hostImpl without foundation permission
*/
HWTEST_F(BmsInstallDaemonHostImplTest, CopyHapToInstallPath_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    CopyHapToInstallPathParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    param.moduleName = "module1";
    param.hapFileName = "test.hap";
    param.srcHapPath = "/data/service/el1/public/bms/bundle_manager_service/test.hap";
    auto ret = hostImpl->CopyHapToInstallPath(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreatePrintServiceDir_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CreatePrintServiceDir of hostImpl
*/
HWTEST_F(BmsInstallDaemonHostImplTest, CreatePrintServiceDir_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    auto ret = hostImpl->CreatePrintServiceDir(TEST_BUNDLE_NAME, 100, 0, 12400);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ClearSessionProvisionCache_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling ClearSessionProvisionCache of hostImpl (new SPM stage-3 shell, code 81);
 *           asserts the foundation-uid gate first, aligned with sibling cases
*/
HWTEST_F(BmsInstallDaemonHostImplTest, ClearSessionProvisionCache_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->ClearSessionProvisionCache(0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplCopyHqfFile_0100
 * @tc.name: test CopyHqfFile
 * @tc.desc: Verify CopyHqfFile rejects a non-foundation caller.
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplCopyHqfFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    QuickFixTargetParam patchTarget;
    patchTarget.type = QuickFixType::PATCH;
    EXPECT_EQ(hostImpl->CopyHqfFile(TEST_BUNDLE_NAME, "entry", "entry.hqf", 1, patchTarget),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CopyAbcFile_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling CopyAbcFile of hostImpl without foundation permission
*/
HWTEST_F(BmsInstallDaemonHostImplTest, CopyAbcFile_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    auto ret = hostImpl->CopyAbcFile(TEST_BUNDLE_NAME, Constants::START_USERID, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractSkillsPackage_0200
 * @tc.name: test ExtractSkillsPackage permission denied with valid params
 * @tc.desc: 1. calling ExtractSkillsPackage with valid params but no foundation permission
 *           2. verify permission denied returned (validation not reached)
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractSkillsPackage_0200, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    SkillsPackageParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "testModule";
    param.hspPath = "/data/app/el1/skills/public/com.example.test/testModule.hsp";
    param.skillNameList.push_back("skill1");
    std::vector<SkillsPackageInfo> skillInfoList;
    auto ret = hostImpl->ExtractSkillsPackage(param, skillInfoList);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ExtractSkillsPackage_0300
 * @tc.name: test ExtractSkillsPackage validation - bundleName with slash
 * @tc.desc: 1. bundleName containing '/' fails IsValidBundleName (HostImpl gate)
 *           2. IsValidPathByExtractSkillsPackage does not check bundleName
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractSkillsPackage_0300, Function | SmallTest | Level0)
{
    SkillsPackageParam param;
    param.bundleName = "com.example/evil";
    param.moduleName = "testModule";
    param.hspPath = "/data/app/el1/skills/public/com.example.test/testModule.hsp";
    param.skillNameList.push_back("skill1");

    EXPECT_FALSE(InstalldOperator::IsValidBundleName(param.bundleName));
    // Path validator only checks moduleName/extractModuleName/hspPath
    EXPECT_TRUE(InstalldOperator::IsValidPathByExtractSkillsPackage(param));
}

/**
 * @tc.number: ExtractSkillsPackage_0400
 * @tc.name: test IsValidPathByExtractSkillsPackage via Operator
 * @tc.desc: 1. verify IsValidPathByExtractSkillsPackage rejects hspPath with path traversal
 */
HWTEST_F(BmsInstallDaemonHostImplTest, ExtractSkillsPackage_0400, Function | SmallTest | Level0)
{
    SkillsPackageParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "testModule";
    param.hspPath = "/data/app/el1/skills/public/com.example.test/../../evil.hsp";
    param.skillNameList.push_back("skill1");

    EXPECT_FALSE(InstalldOperator::IsValidPathByExtractSkillsPackage(param));
    EXPECT_FALSE(InstalldOperator::IsValidBundleName("com.example/evil"));
}

/**
 * @tc.number: RemoveLegacySkillDir_0100
 * @tc.name: test RemoveDir with REMOVE_LEGACY_SKILL_DIR
 * @tc.desc: 1. removing the legacy skills dir is denied for non-foundation caller
 */
HWTEST_F(BmsInstallDaemonHostImplTest, RemoveLegacySkillDir_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    EXPECT_EQ(hostImpl->RemoveDir(ServiceConstants::LEGACY_SKILL_BASE_DIR, BundleDirScene::REMOVE_LEGACY_SKILL_DIR),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: MigrateBundleDirsOwner_0100
 * @tc.name: test function of InstallHostImpl
 * @tc.desc: 1. calling MigrateBundleDirsOwner of hostImpl (SPM ON uid refresh,
 *           code 107); asserts the foundation-uid gate first, aligned with
 *           sibling cases
*/
HWTEST_F(BmsInstallDaemonHostImplTest, MigrateBundleDirsOwner_0100, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);

    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_BUNDLE_NAME;
    createDirParam.userId = 100;
    createDirParam.appIndex = 0;
    createDirParam.uid = 12400;
    createDirParam.gid = 12400;
    auto ret = hostImpl->MigrateBundleDirsOwner(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_9510
 * @tc.name: test GetEnterpriseCertInfo of hostImpl
 * @tc.desc: 1. calling GetEnterpriseCertInfo without foundation uid
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9510, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    EnterpriseCertInfo certInfo;
    ErrCode res = hostImpl->GetEnterpriseCertInfo(
        "/data/service/el1/public/bms/bundle_manager_service/certificates/enterprise/100/not_exist.cer",
        certInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_9520
 * @tc.name: test ResolveVnodePath of hostImpl
 * @tc.desc: 1. calling ResolveVnodePath without foundation uid
 *           2. verify permission check fails first with PERMISSION_DENIED
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9520, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string path;
    ErrCode res = hostImpl->ResolveVnodePath(12345, path);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_9521
 * @tc.name: test ResolveVnodePath of hostImpl
 * @tc.desc: 1. calling ResolveVnodePath with vnode 0
 *           2. verify permission check fails first (BUNDLE_FRAMEWORK_RETURN_FALSE path)
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9521, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    std::string path;
    ErrCode res = hostImpl->ResolveVnodePath(0, path);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: InstalldHostImplTest_9522
 * @tc.name: CC-25 — ResolveVnodePath vnode==0 reaches PARAM_ERROR after permission pass
 * @tc.desc: CC-25: the existing InstalldHostImplTest_9521 case calls ResolveVnodePath
 *           with vnode==0 but the BUNDLE_FRAMEWORK_RETURN_FALSE mock makes
 *           VerifyCallingPermission return false, so it stops at the permission
 *           check and never reaches the vnode==0→PARAM_ERROR branch.
 *           This case uses SetVerifyCallingPermissionResultForTest(true) so the
 *           permission gate passes, then calls ResolveVnodePath(0, path) and
 *           verifies it reaches the vnode==0 guard and returns
 *           ERR_APPEXECFWK_INSTALLD_PARAM_ERROR (not PERMISSION_DENIED). This is
 *           the missing branch coverage flagged by CC-25. setuid(FOUNDATION_UID)
 *           is ineffective here because the mock ignores the process uid; the
 *           injection point is the only way to drive this branch in this target.
 */
HWTEST_F(BmsInstallDaemonHostImplTest, InstalldHostImplTest_9522, Function | SmallTest | Level0)
{
    auto hostImpl = GetInstalldHostImpl();
    ASSERT_NE(hostImpl, nullptr);
    // Pass the permission check so execution reaches the vnode==0 guard.
    // setuid is ineffective under BUNDLE_FRAMEWORK_RETURN_FALSE (the mock does
    // not read the uid), so use the test injection point instead.
    SetVerifyCallingPermissionResultForTest(true);
    std::string path;
    ErrCode res = hostImpl->ResolveVnodePath(0, path);
    // Restore the deny-all default so later tests in this binary see the
    // historical BUNDLE_FRAMEWORK_RETURN_FALSE behavior.
    SetVerifyCallingPermissionResultForTest(false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_TRUE(path.empty());
}
} // OHOS
