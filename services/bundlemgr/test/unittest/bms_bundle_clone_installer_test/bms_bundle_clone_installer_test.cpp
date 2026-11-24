/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <atomic>
#include <cstdlib>
#include <chrono>
#include <gtest/gtest.h>
#include <thread>
#include <unistd.h>

#include "bundle_clone_installer.h"

#include "appexecfwk_errors.h"
#include "accesstoken_kit.h"
#include "bundle_data_storage_rdb.h"
#include "bundle_installer.h"
#include "bundle_constants.h"
#include "bundle_mgr_service.h"
#include "bundle_service_constants.h"
#include "dual_mode_helper.h"
#include "parameters.h"
#include "scope_guard.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::AppExecFwk;
using OHOS::DelayedSingleton;

namespace {
const std::string BUNDLE_NAME = "com.ohos.cloneinstall";
const std::string MODULE_NAME_TEST = "moduleName";
const std::int32_t installer = 1;
const std::int32_t userId_ = 9989;
const std::int32_t uid_ = 1;
constexpr int32_t  CLONE_NUM = 4;

// SPM ON mock knobs for the mocked AT boundary (see SetUp). The sample uid
// lives in user 100's segment; the mock rebases it into each install's
// actual user segment (user 1, user 9989, ...).
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
constexpr int32_t TEST_SPM_UID = 100 * Constants::BASE_USER_RANGE + 102;
constexpr int32_t TEST_HOLD_LOCK_MS = 300;
constexpr int32_t TEST_USER_ID = 1;
}

namespace OHOS {
class BmsBundleCloneInstallerTest : public testing::Test {
public:
    BmsBundleCloneInstallerTest();
    ~BmsBundleCloneInstallerTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    void SetInnerBundleInfo(const std::string &bundleName, const std::string &hapPath = "");
    void SetInnerBundleInfoWithPolicy(const std::string &bundleName, DeviceModeDistributionPolicy policy);
    BundlePackInfo CreateBundlePackInfo(const std::string &bundleName);
    void DeleteBundle(const std::string &bundleName);
    void SetBundleDataMgr();
    void UnsetBundleDataMgr();
    void SetUserIdToDataMgr(const std::int32_t userId);
    std::shared_ptr<AppExecFwk::BundleCloneInstaller>  bundleCloneInstall_ = nullptr;
    int64_t installerId_ = 1;
    int32_t appIdx_ = 0;
    int32_t appIdx2_ = 2;
    int32_t appIdxs_[CLONE_NUM] = {0};
};

BmsBundleCloneInstallerTest::BmsBundleCloneInstallerTest()
{}

BmsBundleCloneInstallerTest::~BmsBundleCloneInstallerTest()
{}

void BmsBundleCloneInstallerTest::SetUpTestCase()
{}

void BmsBundleCloneInstallerTest::TearDownTestCase()
{}

BundlePackInfo BmsBundleCloneInstallerTest::CreateBundlePackInfo(const std::string &bundleName)
{
    Packages packages;
    packages.name = bundleName;
    Summary summary;
    summary.app.bundleName = bundleName;
    PackageModule packageModule;
    packageModule.mainAbility = "testCloneInstall";
    packageModule.distro.moduleName = MODULE_NAME_TEST;
    summary.modules.push_back(packageModule);

    BundlePackInfo packInfo;
    packInfo.packages.push_back(packages);
    packInfo.summary = summary;
    packInfo.SetValid(true);
    return packInfo;
}

void BmsBundleCloneInstallerTest::SetInnerBundleInfo(const std::string &bundleName, const std::string &hapPath)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;

    ApplicationInfo application;
    application.name = bundleName;
    application.bundleName = bundleName;
    application.multiAppMode.multiAppModeType = MultiAppModeType::APP_CLONE;
    application.multiAppMode.maxCount = CLONE_NUM;

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = installer;

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.modulePackage = MODULE_NAME_TEST;
    moduleInfo.hapPath = hapPath;

    std::map<std::string, InnerModuleInfo> innerModuleInfoMap;
    innerModuleInfoMap[MODULE_NAME_TEST] = moduleInfo;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(application);
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);
    innerBundleInfo.SetBundlePackInfo(CreateBundlePackInfo(bundleName));
    innerBundleInfo.AddInnerModuleInfo(innerModuleInfoMap);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_SUCCESS);
}

void BmsBundleCloneInstallerTest::SetInnerBundleInfoWithPolicy(const std::string &bundleName,
    DeviceModeDistributionPolicy policy)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;

    ApplicationInfo application;
    application.name = bundleName;
    application.bundleName = bundleName;
    application.multiAppMode.multiAppModeType = MultiAppModeType::APP_CLONE;
    application.multiAppMode.maxCount = CLONE_NUM;

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = installer;

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.modulePackage = MODULE_NAME_TEST;

    std::map<std::string, InnerModuleInfo> innerModuleInfoMap;
    innerModuleInfoMap[MODULE_NAME_TEST] = moduleInfo;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(application);
    innerBundleInfo.SetDeviceModeDistributionPolicy(policy);
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);
    innerBundleInfo.SetBundlePackInfo(CreateBundlePackInfo(bundleName));
    innerBundleInfo.AddInnerModuleInfo(innerModuleInfoMap);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_SUCCESS);
}

void BmsBundleCloneInstallerTest::DeleteBundle(const std::string &bundleName)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);
}

void BmsBundleCloneInstallerTest::SetUp()
{
    bundleCloneInstall_ = std::make_shared<AppExecFwk::BundleCloneInstaller>();
    // SPM ON: the clone install flows run InitToken, whose PrepareHapIdentity
    // takes the identity from the mocked AT boundary — without the knobs the
    // mock returns uid 0 and InitToken fails fast with
    // ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED BEFORE the
    // installd step the cases intend to exercise (the mock rebases the uid
    // into each install's actual user segment).
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}

void BmsBundleCloneInstallerTest::TearDown()
{}

void BmsBundleCloneInstallerTest::SetBundleDataMgr()
{
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<AppExecFwk::BundleDataMgr>();
    EXPECT_TRUE(DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ != nullptr);
    // SPM ON: InitToken succeeds, so the deep path reaches CreateCloneDataDir
    // and its failure guards dereference the installer's dataMgr_ member (the
    // install flow itself only uses a local dataMgr reference) — refresh the
    // member from the singleton here, after the fresh instance exists (a null
    // dataMgr_ in the createCloneDataDirGuard lambda would crash at the
    // expected installd failure return).
    bundleCloneInstall_->GetDataMgr();
}

void BmsBundleCloneInstallerTest::UnsetBundleDataMgr()
{
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    EXPECT_TRUE(DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ == nullptr);
}

void BmsBundleCloneInstallerTest::SetUserIdToDataMgr(const std::int32_t userId)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    dataMgr->AddUserId(userId);
}
/**
 * @tc.number: CloneInstall_PackageSizeError_0100
 * @tc.name: Distinguish an oversized clone host package from a missing package
 * @tc.desc: Reject a package above 4 GiB as unsupported and report a missing package as an internal error.
 */
HWTEST_F(BmsBundleCloneInstallerTest, CloneInstall_PackageSizeError_0100, TestSize.Level1)
{
    constexpr int64_t limit = 4LL * 1024 * 1024 * 1024;
    char hapPath[] = "/data/local/tmp/bms_clone_size_XXXXXX.hap";
    const int fd = mkstemps(hapPath, 4);
    ASSERT_GE(fd, 0);
    ScopeGuard cleanup([&] {
        close(fd);
        unlink(hapPath);
    });
    ASSERT_EQ(ftruncate(fd, limit), 0);

    SetBundleDataMgr();
    SetInnerBundleInfo(BUNDLE_NAME, hapPath);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    SetUserIdToDataMgr(installer);

    int32_t appIndex = -1;
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex),
        ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX);

    ASSERT_EQ(ftruncate(fd, limit + 1), 0);
    appIndex = 0;
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex),
        ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE);
    EXPECT_EQ(appIndex, 0);

    ASSERT_EQ(unlink(hapPath), 0);
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex),
        ERR_APPEXECFWK_CLONE_INSTALL_INTERNAL_ERROR);
    EXPECT_EQ(appIndex, 0);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_001
 * @tc.name: BmsBundleCloneInstallerTest
 * @tc.desc: ProcessCloneBundleInstall() and ProcessCloneBundleUninstall()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_001, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall("", userId_, appIdx_),
        ERR_APPEXECFWK_CLONE_INSTALL_PARAM_ERROR);
    SetBundleDataMgr();
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, userId_, appIdx_),
        ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_EXISTED);

    SetInnerBundleInfo(BUNDLE_NAME);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, -1, appIdx_),
        ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST);

    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, userId_, appIdx_),
        ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST);

    SetUserIdToDataMgr(userId_);

    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, userId_, appIdx_),
        ERR_APPEXECFWK_CLONE_INSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID);

    int32_t appIndex = 0;
    SetUserIdToDataMgr(installer);
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex),
        ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);

    DestroyAppCloneParam param;
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleUninstall("", userId_, appIdx_, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME);

    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, 0, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX);

    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, 6, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX);

    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, installer, appIndex, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_CLONED);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_002
 * @tc.name: BmsBundleCloneInstallerTest
 * @tc.desc: InstallCloneApp() and UninstallCloneApp() and UninstallAllCloneApps()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_002, TestSize.Level1)
{
    EXPECT_EQ(bundleCloneInstall_->InstallCloneApp("", userId_, appIdx_),
        ERR_APPEXECFWK_CLONE_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_003
 * @tc.name: BmsBundleCloneInstallerTest
 * @tc.desc: test UninstallCloneApp()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_003, TestSize.Level1)
{
    std::string bundleName = "bundleName";
    ASSERT_NE(bundleCloneInstall_, nullptr);
    DestroyAppCloneParam param;
    EXPECT_EQ(bundleCloneInstall_->UninstallCloneApp("", userId_, appIdx_, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME);
    EXPECT_EQ(bundleCloneInstall_->UninstallCloneApp(bundleName, userId_, appIdx_, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX);
    EXPECT_EQ(bundleCloneInstall_->UninstallCloneApp(bundleName, userId_, appIdx2_, true, param),
        ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_EXISTED);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_004
 * @tc.name: CreateCloneDataDir
 * @tc.desc: test CreateCloneDataDir()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_004, TestSize.Level1)
{
    InnerBundleInfo innerBundleInfo;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo info;
    info.bundleUserInfo.userId = 100;
    innerBundleUserInfos["_100"] = info;
    innerBundleInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(bundleCloneInstall_->CreateCloneDataDir(innerBundleInfo, userId_, uid_, appIdx_),
        ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_005
 * @tc.name: RemoveCloneDataDir
 * @tc.desc: test RemoveCloneDataDir()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_005, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(
        bundleCloneInstall_->RemoveCloneDataDir("", userId_, appIdx_, true),
        ERR_APPEXECFWK_CLONE_INSTALL_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_006
 * @tc.name: UninstallAllCloneApps
 * @tc.desc: test UninstallAllCloneApps()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_006, TestSize.Level1)
{
    std::string bundleName = "";
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(bundleCloneInstall_->UninstallAllCloneApps(bundleName, true, false, userId_),
        ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME);
    bundleName = "bundleName006";
    int32_t userId = 101;
    EXPECT_EQ(bundleCloneInstall_->UninstallAllCloneApps(bundleName, true, false, userId),
        ERR_APPEXECFWK_CLONE_UNINSTALL_USER_NOT_EXIST);
    EXPECT_EQ(bundleCloneInstall_->UninstallAllCloneApps(bundleName, true, false, userId_),
        ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_EXISTED);
    SetInnerBundleInfo(bundleName);
    ScopeGuard deleteGuard([this, bundleName] { DeleteBundle(bundleName); });
    EXPECT_EQ(bundleCloneInstall_->UninstallAllCloneApps(bundleName, true, false, userId_),
        ERR_APPEXECFWK_CLONE_UNINSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID);
    int32_t appIndex = 0;
    bundleCloneInstall_->InstallCloneApp(bundleName, installer, appIndex);
    EXPECT_EQ(bundleCloneInstall_->UninstallAllCloneApps(bundleName, true, false, installer), ERR_OK);

    appIndex = 0;
    bundleCloneInstall_->InstallCloneApp(bundleName, installer, appIndex);
    EXPECT_EQ(bundleCloneInstall_->UninstallAllCloneApps(bundleName, false, false, installer), ERR_OK);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_007
 * @tc.name: GetDataMgr
 * @tc.desc: test GetDataMgr()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_007, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(bundleCloneInstall_->GetDataMgr(), ERR_OK);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_008
 * @tc.name: ResetInstallProperties
 * @tc.desc: test ResetInstallProperties()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_008, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    bundleCloneInstall_->ResetInstallProperties();
    EXPECT_EQ(bundleCloneInstall_->uid_, 0);
    EXPECT_EQ(bundleCloneInstall_->accessTokenId_, 0);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_009
 * @tc.name: ProcessCloneBundleUninstall
 * @tc.desc: Test ProcessCloneBundleUninstall()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_009, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    bundleCloneInstall_->dataMgr_ = nullptr;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    DestroyAppCloneParam param;
    auto res = bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, installer, true, param);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = dataMgr;
    bundleCloneInstall_->GetDataMgr();
    EXPECT_EQ(ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR, res);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_010
 * @tc.name: ProcessCloneBundleUninstall
 * @tc.desc: Test ProcessCloneBundleUninstall()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_010, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    ASSERT_NE(DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_->multiUserIdsSet_.clear();
    DestroyAppCloneParam param;
    auto res = bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, installer, true, param);
    EXPECT_EQ(ERR_APPEXECFWK_CLONE_UNINSTALL_USER_NOT_EXIST, res);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_011
 * @tc.name: ProcessCloneBundleUninstall
 * @tc.desc: Test ProcessCloneBundleUninstall()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_011, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    ASSERT_NE(DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr(), nullptr);
    InnerBundleInfo info;
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->multiUserIdsSet_.insert(userId_);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_.clear();
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[BUNDLE_NAME] = info;
    DestroyAppCloneParam param;
    auto res = bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, installer, true, param);
    EXPECT_EQ(ERR_APPEXECFWK_CLONE_UNINSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID, res);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_012
 * @tc.name: ProcessCloneBundleUninstall
 * @tc.desc: Test ProcessCloneBundleUninstall()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_012, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    ASSERT_NE(DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr(), nullptr);
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    std::string key = Constants::FILE_UNDERLINE + std::to_string(userId_);
    info.innerBundleUserInfos_.emplace(key, userInfo);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[BUNDLE_NAME] = info;
    DestroyAppCloneParam param;
    auto res = bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, installer, true, param);
    EXPECT_EQ(ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_CLONED, res);
}

/**
 * @tc.number: BmsBundleCloneInstallerTest_013
 * @tc.name: ProcessCloneBundleUninstall
 * @tc.desc: Test ProcessCloneBundleUninstall()
 */
HWTEST_F(BmsBundleCloneInstallerTest, BmsBundleCloneInstallerTest_013, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    InnerBundleCloneInfo cloneInfo;
    userInfo.cloneInfos.emplace(std::to_string(installer), cloneInfo);
    std::string key = Constants::FILE_UNDERLINE + std::to_string(userId_);
    info.innerBundleUserInfos_.emplace(key, userInfo);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[BUNDLE_NAME] = info;
    auto ptr = std::make_shared<BundleDataStorageRdb>();
    ASSERT_NE(ptr, nullptr);
    ptr->rdbDataManager_ = nullptr;
    auto dataStorage = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->dataStorage_;
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->dataStorage_ = ptr;
    DestroyAppCloneParam param;
    auto res = bundleCloneInstall_->ProcessCloneBundleUninstall(BUNDLE_NAME, userId_, installer, true, param);
    EXPECT_EQ(ERR_APPEXECFWK_CLONE_UNINSTALL_INTERNAL_ERROR, res);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->dataStorage_ = dataStorage;
}

/**
 * @tc.number: GetAssetAccessGroups_0100
 * @tc.name: test GetAssetAccessGroups
 * @tc.desc: test GetAssetAccessGroups of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, GetAssetAccessGroups_0100, Function | SmallTest | Level1)
{
    std::string bundleName = "bundlename";
    std::string bundleName1 = "testBundleName1";
    std::string asset = "asset1";
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    applicationInfo.assetAccessGroups.push_back(asset);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[bundleName] = innerBundleInfo;
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(bundleCloneInstall_->GetAssetAccessGroups(bundleName), "asset1");
    EXPECT_EQ(bundleCloneInstall_->GetAssetAccessGroups(bundleName1), "");
}

/**
 * @tc.number: GetDeveloperId_0100
 * @tc.name: test GetDeveloperId
 * @tc.desc: test GetDeveloperId of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, GetDeveloperId_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.developerId_ = "testDeveloperId";
    std::string bundleName1 = "testBundleName1";
    std::string bundleName = "testBundleName";
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[bundleName] = innerBundleInfo;
    SetInnerBundleInfo(bundleName);
    ASSERT_NE(bundleCloneInstall_, nullptr);
    EXPECT_EQ(bundleCloneInstall_->GetDeveloperId(bundleName), "testDeveloperId");
    EXPECT_EQ(bundleCloneInstall_->GetDeveloperId(bundleName1), "");
}

/**
 * @tc.number: RemoveEl5Dir_0100
 * @tc.name: test RemoveEl5Dir
 * @tc.desc: test RemoveEl5Dir of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, RemoveEl5Dir_0100, Function | SmallTest | Level1)
{
    InnerBundleUserInfo userInfo;
    int32_t appIndex = 1;
    int32_t userId = 1;
    bundleCloneInstall_->RemoveEl5Dir(userInfo, userId, appIndex);
    EXPECT_EQ(userInfo.cloneInfos.find(std::to_string(appIndex)), userInfo.cloneInfos.end());

    InnerBundleCloneInfo InnerBundleCloneInfotest;
    appIndex = 100;
    std::string key = std::to_string(appIndex);
    userInfo.cloneInfos.insert({key, InnerBundleCloneInfotest});
    bundleCloneInstall_->RemoveEl5Dir(userInfo, userId, appIndex);
    EXPECT_NE(userInfo.cloneInfos.find(std::to_string(appIndex)), userInfo.cloneInfos.end());
}

/**
 * @tc.number: CreateEl5Dir_0100
 * @tc.name: test CreateEl5Dir
 * @tc.desc: test CreateEl5Dir of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, CreateEl5Dir_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    int32_t uid = 0;
    int32_t userId = 0;
    int32_t appIndex = 0;
    bundleCloneInstall_->CreateEl5Dir(innerBundleInfo, uid, userId, appIndex);
    EXPECT_EQ(innerBundleInfo.GetBundleName(), "");

    RequestPermission requestPermission;
    requestPermission.name = ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "testname";
    innerModuleInfo.bundlePermissions.AddPermission(requestPermission);
    innerBundleInfo.innerModuleInfos_.try_emplace("test", innerModuleInfo);
    bundleCloneInstall_->CreateEl5Dir(innerBundleInfo, uid, userId, appIndex);
    EXPECT_EQ(bundleCloneInstall_->GetDataMgr(), ERR_OK);
}

/**
 * @tc.number: UninstallDebugAppSandbox_0100
 * @tc.name: test UninstallDebugAppSandbox
 * @tc.desc: test UninstallDebugAppSandbox of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, UninstallDebugAppSandbox_0100, Function | SmallTest | Level1)
{
    std::string bundleName = "testBundleName";
    int32_t uid = 0;
    int32_t appIndex = 0;
    InnerBundleInfo innerBundleInfo;
    OHOS::AppExecFwk::ApplicationInfo ApplicationInfo_;
    ApplicationInfo_.appProvisionType = OHOS::AppExecFwk::Constants::APP_PROVISION_TYPE_DEBUG;
    innerBundleInfo.SetBaseApplicationInfo(ApplicationInfo_);
    std::string key = "debug";
    std::string value = "y";
    OHOS::system::SetParameter(key, value);
    bundleCloneInstall_->UninstallDebugAppSandbox(bundleName, uid, appIndex, innerBundleInfo);
    EXPECT_EQ(innerBundleInfo.GetBaseApplicationInfo().appProvisionType,
        OHOS::AppExecFwk::Constants::APP_PROVISION_TYPE_DEBUG);
}

/**
 * @tc.number: RecoverHapToken_0100
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, RecoverHapToken_0100, Function | SmallTest | Level1)
{
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo info;
    bundleCloneInstall_->dataMgr_ = nullptr;
    auto res = bundleCloneInstall_->RecoverHapToken(userId_, 1, accessTokenIdEx, info, "");
    EXPECT_FALSE(res);
    bundleCloneInstall_->dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    EXPECT_NE(bundleCloneInstall_->dataMgr_, nullptr);
}

/**
 * @tc.number: RecoverHapToken_0200
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, RecoverHapToken_0200, Function | SmallTest | Level1)
{
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo info;
    auto res = bundleCloneInstall_->RecoverHapToken(userId_, 1, accessTokenIdEx, info, "");
    EXPECT_FALSE(res);
}

/**
 * @tc.number: RecoverHapToken_0300
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, RecoverHapToken_0300, Function | SmallTest | Level1)
{
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    std::string key = std::to_string(userId_) + "_" + std::to_string(2);
    uninstallBundleInfo.userInfos[key] = uninstallDataUserInfo;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstallBundleInfo));

    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo info;
    auto res = bundleCloneInstall_->RecoverHapToken(userId_, 1, accessTokenIdEx, info, "");
    EXPECT_FALSE(res);
    EXPECT_TRUE(dataMgr->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 2));
}

/**
 * @tc.number: RecoverHapToken_0400
 * @tc.name: test RecoverHapToken
 * @tc.desc: test RecoverHapToken of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, RecoverHapToken_0400, Function | SmallTest | Level1)
{
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    std::string key = std::to_string(userId_) + "_" + std::to_string(1);
    uninstallBundleInfo.userInfos[key] = uninstallDataUserInfo;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstallBundleInfo));

    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo info;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    auto res = bundleCloneInstall_->RecoverHapToken(userId_, 1, accessTokenIdEx, info, "");
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the uninstall-record recovery path is closed by design —
        // the reserved AT identity is re-adopted through InitToken instead,
        // so the record-based recovery never reports success.
        EXPECT_FALSE(res);
    } else {
        EXPECT_TRUE(res);
    }
    EXPECT_TRUE(dataMgr->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 1));
}

/**
 * @tc.number: UninstallBundleInfo_CloneIdentity_0100
 * @tc.name: test clone uninstall identity storage
 * @tc.desc: clone key record keeps developerId and assetAccessGroups
*/
HWTEST_F(BmsBundleCloneInstallerTest, UninstallBundleInfo_CloneIdentity_0100, Function | SmallTest | Level1)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string key = std::to_string(userId_) + "_" + std::to_string(1);
    UninstallBundleInfo uninstallBundleInfo;
    uninstallBundleInfo.developerId = "cloneDeveloper";
    uninstallBundleInfo.assetAccessGroups.push_back("cloneGroup");
    uninstallBundleInfo.userInfos[key] = UninstallDataUserInfo();
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstallBundleInfo));

    UninstallBundleInfo storedInfo;
    ASSERT_TRUE(dataMgr->GetUninstallBundleInfo(BUNDLE_NAME, storedInfo));
    EXPECT_EQ(storedInfo.developerId, "cloneDeveloper");
    ASSERT_EQ(storedInfo.assetAccessGroups.size(), 1);
    EXPECT_EQ(storedInfo.assetAccessGroups[0], "cloneGroup");
    EXPECT_TRUE(dataMgr->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 1));
}

/**
 * @tc.number: DeleteUninstallCloneBundleInfo_0100
 * @tc.name: test DeleteUninstallCloneBundleInfo
 * @tc.desc: test DeleteUninstallCloneBundleInfo of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, DeleteUninstallCloneBundleInfo_0100, Function | SmallTest | Level1)
{
    bundleCloneInstall_->dataMgr_ = nullptr;
    auto res = bundleCloneInstall_->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 1);
    EXPECT_FALSE(res);
    bundleCloneInstall_->dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    EXPECT_NE(bundleCloneInstall_->dataMgr_, nullptr);
}

/**
 * @tc.number: DeleteUninstallCloneBundleInfo_0200
 * @tc.name: test DeleteUninstallCloneBundleInfo
 * @tc.desc: test DeleteUninstallCloneBundleInfo of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, DeleteUninstallCloneBundleInfo_0200, Function | SmallTest | Level1)
{
    auto res = bundleCloneInstall_->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 1);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: DeleteUninstallCloneBundleInfo_0300
 * @tc.name: test DeleteUninstallCloneBundleInfo
 * @tc.desc: test DeleteUninstallCloneBundleInfo of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, DeleteUninstallCloneBundleInfo_0300, Function | SmallTest | Level1)
{
    bundleCloneInstall_->existBeforeKeepDataApp_ = true;
    auto res = bundleCloneInstall_->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 1);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: DeleteUninstallCloneBundleInfo_0400
 * @tc.name: test DeleteUninstallCloneBundleInfo
 * @tc.desc: test DeleteUninstallCloneBundleInfo of BundleCloneInstaller
*/
HWTEST_F(BmsBundleCloneInstallerTest, DeleteUninstallCloneBundleInfo_0400, Function | SmallTest | Level1)
{
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    std::string key = std::to_string(userId_) + "_" + std::to_string(1);
    uninstallBundleInfo.userInfos[key] = uninstallDataUserInfo;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstallBundleInfo));

    bundleCloneInstall_->existBeforeKeepDataApp_ = true;
    auto res = bundleCloneInstall_->DeleteUninstallCloneBundleInfo(BUNDLE_NAME, userId_, 1);
    EXPECT_TRUE(res);
}

namespace {
constexpr const char *TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
constexpr const char *TEST_ISPCMODE_PARAM = "persist.bms.ispcmode";
constexpr const char *TEST_MAINMODE_PARAM = "persist.bms.mainmode";

void EnableDualModeSecondary()
{
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_2IN1));
    OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_TABLET));
}

void EnableDualModePrimary()
{
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_TABLET));
    OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_TABLET));
}
} // namespace

/**
 * @tc.number: CloneInstall_SecondaryMode_DiffPackage_Rejected_0100
 * @tc.name: Clone install rejected in secondary mode with different-package host app
 * @tc.desc: 1. Set up a different-package host app
 *           2. Enable secondary mode
 *           3. Verify ProcessCloneBundleInstall returns ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE
 */
HWTEST_F(BmsBundleCloneInstallerTest, CloneInstall_SecondaryMode_DiffPackage_Rejected_0100,
    Function | SmallTest | Level1)
{
    SetBundleDataMgr();
    SetInnerBundleInfoWithPolicy(BUNDLE_NAME, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    SetUserIdToDataMgr(installer);
    EnableDualModeSecondary();

    int32_t appIndex = 0;
    EXPECT_EQ(bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex),
        ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE);
}

/**
 * @tc.number: CloneInstall_PrimaryMode_DiffPackage_NotRejected_0100
 * @tc.name: Clone install proceeds in primary mode with different-package host app
 * @tc.desc: 1. Set up a different-package host app
 *           2. Enable primary mode (not secondary)
 *           3. Verify ProcessCloneBundleInstall does NOT return
 *            ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE
 */
HWTEST_F(BmsBundleCloneInstallerTest, CloneInstall_PrimaryMode_DiffPackage_NotRejected_0100,
    Function | SmallTest | Level1)
{
    SetBundleDataMgr();
    SetInnerBundleInfoWithPolicy(BUNDLE_NAME, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    SetUserIdToDataMgr(installer);
    EnableDualModePrimary();

    int32_t appIndex = 0;
    auto ret = bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex);
    EXPECT_NE(ret, ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE);
}

/**
 * @tc.number: CloneInstall_SecondaryMode_NonDiffPackage_NotRejected_0100
 * @tc.name: Clone install proceeds in secondary mode with same-package host app
 * @tc.desc: 1. Set up a same-package (non-different-package) host app
 *           2. Enable secondary mode
 *           3. Verify ProcessCloneBundleInstall does NOT return
 *            ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE
 */
HWTEST_F(BmsBundleCloneInstallerTest, CloneInstall_SecondaryMode_NonDiffPackage_NotRejected_0100,
    Function | SmallTest | Level1)
{
    SetBundleDataMgr();
    SetInnerBundleInfoWithPolicy(BUNDLE_NAME, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    SetUserIdToDataMgr(installer);
    EnableDualModeSecondary();

    int32_t appIndex = 0;
    auto ret = bundleCloneInstall_->ProcessCloneBundleInstall(BUNDLE_NAME, installer, appIndex);
    EXPECT_NE(ret, ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE);
}

/**
 * @tc.number: ResetInstallProperties_ClearOldAppIds_001
 * @tc.name: test ResetInstallProperties clears the clone oldAppIds
 * @tc.desc: 1.consecutive clone operations on the same installer do not carry the previous
 *           bundle's appId history into the next uninstall event
 */
HWTEST_F(BmsBundleCloneInstallerTest, ResetInstallProperties_ClearOldAppIds_001, TestSize.Level1)
{
    ASSERT_NE(bundleCloneInstall_, nullptr);
    // Residue from an earlier clone operation on the same installer.
    bundleCloneInstall_->oldAppIds_ = {"staleOldAppId"};
    bundleCloneInstall_->ResetInstallProperties();
    EXPECT_TRUE(bundleCloneInstall_->oldAppIds_.empty());
}

/**
 * @tc.number: CloneInstall_SerializedWithBundleLock_0100
 * @tc.name: CloneInstall_SerializedWithBundleLock
 * @tc.desc: While a thread holds the per-bundle lock like the regular install
 *           commit section does, InstallCloneApp must not complete before the
 *           lock is released after the bug11 fix.
 */
HWTEST_F(BmsBundleCloneInstallerTest, CloneInstall_SerializedWithBundleLock_0100,
    Function | SmallTest | Level1)
{
    SetInnerBundleInfo(BUNDLE_NAME);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    // Refresh installer's dataMgr_ member: the createCloneDataDirGuard callback
    // references it; after the per-case fixture rebuild the member is empty and
    // the install flow would crash on return without this refresh
    EXPECT_EQ(bundleCloneInstall_->GetDataMgr(), ERR_OK);
 
    std::atomic<bool> lockHeld { false };
    const auto start = std::chrono::steady_clock::now();
 
    // Child thread: hold the per-bundle lock for the hold duration, simulating
    // the regular install commit section (the same lock as base_bundle_installer)
    std::thread lockHolder([&dataMgr, &lockHeld] {
        std::lock_guard<std::mutex> lock(dataMgr->GetBundleMutex(BUNDLE_NAME));
        lockHeld.store(true);
        std::this_thread::sleep_for(std::chrono::milliseconds(TEST_HOLD_LOCK_MS));
    });
    // Wait for lock acquisition (bounded, to avoid blocking forever)
    for (int i = 0; i < 50 && !lockHeld.load(); i++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_TRUE(lockHeld.load());
 
    // With the fix, the clone flow takes the per-bundle lock first and cannot
    // complete until it is released
    int32_t appIndex = 1;
    ErrCode ret = bundleCloneInstall_->InstallCloneApp(BUNDLE_NAME, TEST_USER_ID, appIndex);
    // Take the completion time before join: join itself waits for the holder to
    // sleep the full 300ms, which would inflate the elapsed time and mask the
    // failure on an unfixed build
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    lockHolder.join();
 
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR);
    EXPECT_GE(elapsedMs, static_cast<int64_t>(TEST_HOLD_LOCK_MS));
}
 
/**
 * @tc.number: UninstallAllCloneApps_NoSelfDeadlock_UnderBundleLock_0100
 * @tc.name: UninstallAllCloneApps_NoSelfDeadlock_UnderBundleLock
 * @tc.desc: Base uninstall calls UninstallAllCloneApps while holding the
 *           per-bundle lock; the internal entry must not re-enter the same
 *           mutex after the bug11 fix. Watchdog timeout means self-deadlock.
 */
HWTEST_F(BmsBundleCloneInstallerTest, UninstallAllCloneApps_NoSelfDeadlock_UnderBundleLock_0100,
    Function | SmallTest | Level1)
{
    SetInnerBundleInfo(BUNDLE_NAME);
    ScopeGuard deleteGuard([this] { DeleteBundle(BUNDLE_NAME); });
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    // Same as case 1: refresh dataMgr_ to avoid null deref in uninstall guard callbacks
    EXPECT_EQ(bundleCloneInstall_->GetDataMgr(), ERR_OK);
 
    int32_t appIndex = 1;
    bundleCloneInstall_->InstallCloneApp(BUNDLE_NAME, TEST_USER_ID, appIndex);
 
    std::atomic<bool> finished { false };
    ErrCode result = ERR_OK;
    std::thread worker([this, &dataMgr, &result, &finished] {
        // Simulate base uninstall: cascade-uninstall all clones while holding the per-bundle lock
        std::lock_guard<std::mutex> lock(dataMgr->GetBundleMutex(BUNDLE_NAME));
        result = bundleCloneInstall_->UninstallAllCloneApps(BUNDLE_NAME, true, false, TEST_USER_ID);
        finished.store(true);
    });
    for (int i = 0; i < 100 && !finished.load(); i++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_TRUE(finished.load());
    worker.join();
    // The preceding InstallCloneApp writes no clone entry due to missing installd,
    // so cloneInfos is empty and the cascade loop returns ERR_OK without iterating;
    // the core check is no self-deadlock (watchdog)
    EXPECT_EQ(result, ERR_OK);
}
}
