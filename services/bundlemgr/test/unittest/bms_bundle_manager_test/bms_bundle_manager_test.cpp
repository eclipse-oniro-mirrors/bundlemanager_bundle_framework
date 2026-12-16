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
#define private public
#define protected public

#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "accesstoken_kit.h"
#include "bundle_backup_service.h"
#include "bundle_info.h"
#include "bundle_file_util.h"
#include "bundle_constants.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_service.h"
#include "bundle_resource_rdb.h"
#include "bundle_verify_mgr.h"
#include "directory_ex.h"
#include "install_param.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "inner_bundle_info.h"
#include "mime_type_mgr.h"
#include "mock_status_receiver.h"
#include "parameters.h"
#include "preinstall_data_storage_rdb.h"
#include "scope_guard.h"
#include "shortcut_data_storage_rdb.h"
#include "system_bundle_installer.h"
#include "want.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS::AppExecFwk;
using OHOS::DelayedSingleton;

namespace OHOS {
namespace {
const std::string SYSTEMFIEID_NAME = "com.query.test";
const std::string SYSTEMFIEID_BUNDLE = "system_module.hap";
const std::string BUNDLE_NAME = "com.example.l3jsdemo";
const std::string RESOURCE_ROOT_PATH = "/data/test/resource/bms/install_bundle/";
const std::string INVALID_PATH = "/install_bundle/";
const std::string RIGHT_BUNDLE = "right.hap";
const std::string INVALID_BUNDLE = "nonfile.hap";
const std::string WRONG_BUNDLE_NAME = "wrong_bundle_name.ha";
const std::string BUNDLE_DATA_DIR = "/data/app/el2/100/base/com.example.l3jsdemo";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const int32_t USERID = 100;
const int32_t FLAG = 0;
const int32_t WRONG_UID = -1;
const int32_t WAIT_TIME = 2; // init mocked bms
const std::string BUNDLE_BACKUP_TEST = "backup.hap";
const std::string BUNDLE_PREVIEW_TEST = "preview.hap";
const std::string BUNDLE_THUMBNAIL_TEST = "thumbnail.hap";
const std::string BUNDLE_BACKUP_NAME = "com.example.backuptest";
const std::string ABILITY_BACKUP_NAME = "com.example.backuptest.entry.MainAbility";
const std::string BUNDLE_PREVIEW_NAME = "com.example.previewtest";
const std::string BUNDLE_THUMBNAIL_NAME = "com.example.thumbnailtest";

// SPM ON prerequisite: the mocked access-token boundary is fed the trusted
// per-hap sign info for every hap the suite installs. Each provision mirrors
// the REAL profile the hap is signed with (sceneProject/signature/*.p7b:
// all are os_integration / system_core / hos_system_app); the appId and
// appIdentifier are captured from the hap itself (the same local verify the
// preinstall/keep-data cross-checks use), so the SPM-derived identity matches
// the locally verified one by construction.
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// The AT-allocated uid must fall inside USERID's uid segment.
constexpr int32_t TEST_SPM_UID = USERID * Constants::BASE_USER_RANGE + 102;

void RegisterSpmTrustedProvision(const std::string &hapFileName, const std::string &bundleName)
{
    Security::Verify::HapVerifyResult verifyResult;
    std::string appId;
    std::string appIdentifier;
    if (BundleVerifyMgr::HapVerify(RESOURCE_ROOT_PATH + hapFileName, verifyResult, true) == ERR_OK) {
        appId = verifyResult.GetProvisionInfo().appId;
        appIdentifier = verifyResult.GetProvisionInfo().bundleInfo.appIdentifier;
    }
    const std::string provision = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        bundleName, "os_integration", false, "hos_system_app", "system_core", appIdentifier);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(hapFileName, provision, appId);
}

void SetUpSpmTrustedSignInfoForTest()
{
    RegisterSpmTrustedProvision(RIGHT_BUNDLE, BUNDLE_NAME);
    RegisterSpmTrustedProvision(BUNDLE_BACKUP_TEST, BUNDLE_BACKUP_NAME);
    RegisterSpmTrustedProvision(BUNDLE_PREVIEW_TEST, BUNDLE_PREVIEW_NAME);
    RegisterSpmTrustedProvision(BUNDLE_THUMBNAIL_TEST, BUNDLE_THUMBNAIL_NAME);
    RegisterSpmTrustedProvision(SYSTEMFIEID_BUNDLE, SYSTEMFIEID_NAME);
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}

// Leftover persistent state of this suite's bundles must be wiped before the
// first install (records persisted by earlier runs store the app id the REAL
// signature derived — a mocked provision deriving a different one fails the
// keep-data / app-identifier comparisons with INCONSISTENT_SIGNATURE). The
// full INSTALL_START -> UNINSTALL_START -> UNINSTALL_SUCCESS chain wipes BOTH
// the in-memory info and the RDB row; the suite never keeps data, so a clean
// state is the only behavior it has ever asserted.
void ClearSpmLeftoverUninstallRecordsForTest()
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    for (const auto &bundleName : std::vector<std::string> {BUNDLE_NAME, BUNDLE_BACKUP_NAME,
        BUNDLE_PREVIEW_NAME, BUNDLE_THUMBNAIL_NAME, SYSTEMFIEID_NAME}) {
        InnerBundleInfo leftoverInfo;
        if (dataMgr->FetchInnerBundleInfo(bundleName, leftoverInfo)) {
            dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
            dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
            dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);
        }
        dataMgr->DeleteUninstallBundleInfo(bundleName, USERID);
    }
}
const std::string MODULE_NAME = "entry";
const std::string EXTENSION_ABILITY_NAME = "extensionAbility_A";
const std::string TYPE_001 = "type001";
const std::string TYPE_002 = "VIDEO";
const std::string TEST_BUNDLE_NAME = "bundleName";
const std::string OVER_MAX_SIZE(4097, 'x');
const std::string ABILITY_NAME = "com.example.l3jsdemo.entry.EntryAbility";
const std::string EMPTY_STRING = "";
const std::string MENU_VALUE = "value";
constexpr const char* TYPE_ONLY_MATCH_WILDCARD = "reserved/wildcard";
const size_t NUMBER_ONE = 1;
const uint32_t BUNDLE_BACKUP_VERSION = 1000000;
const uint32_t BUNDLE_BACKUP_LABEL_ID = 16777218;
const uint32_t BUNDLE_BACKUP_ICON_ID = 16777221;
const std::string CALLER_NAME_UT = "ut";
const std::string DEVICETYPE = "deviceType";
const int32_t APPINDEX = 10;
constexpr const char* ACTION_VIEW_DATA = "ohos.want.action.viewData";
const std::string FILE_URI = "file";
const int32_t INVALID_USERID = -1;
constexpr const char* DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE = "Cover";
constexpr const char *TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
}  // namespace

class BmsBundleManagerTest : public testing::Test {
public:
    BmsBundleManagerTest();
    ~BmsBundleManagerTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    bool InstallSystemBundle(const std::string &filePath) const;
    ErrCode InstallThirdPartyBundle(const std::string &filePath) const;
    ErrCode UpdateThirdPartyBundle(const std::string &filePath) const;
    ErrCode UnInstallBundle(const std::string &bundleName) const;
    void CheckFileExist() const;
    void CheckFileNonExist() const;
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    const std::shared_ptr<BundleInstallerManager> GetBundleInstallerManager() const;
    void StopInstalldService() const;
    void StopBundleService();
    void CreateInstallerManager();
    void ClearBundleInfo();
    void ClearDataMgr();
    void ResetDataMgr();
    void ClearConnectAbilityMgr();
    void ResetConnectAbilityMgr();

private:
    std::shared_ptr<BundleInstallerManager> manager_ = nullptr;
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundleManagerTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleManagerTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundleManagerTest::BmsBundleManagerTest()
{}

BmsBundleManagerTest::~BmsBundleManagerTest()
{}

bool BmsBundleManagerTest::InstallSystemBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.copyHapToInstallPath = false;
    return installer->InstallSystemBundle(
        filePath, installParam, Constants::AppType::SYSTEM_APP) == ERR_OK;
}

ErrCode BmsBundleManagerTest::InstallThirdPartyBundle(const std::string &filePath) const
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
    installParam.withCopyHaps = true;
    bool result = installer->Install(filePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleManagerTest::UpdateThirdPartyBundle(const std::string &filePath) const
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
    installParam.withCopyHaps = true;
    bool result = installer->Install(filePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleManagerTest::UnInstallBundle(const std::string &bundleName) const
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
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

void BmsBundleManagerTest::SetUpTestCase()
{
    // SPM stays ON (its device default): feed the mocked access-token boundary
    // with the trusted sign answer for every hap the suite installs, so the
    // installs pass the real SPM verification chain instead of failing closed
    // on the empty default mock. Nothing in this binary resets the mock
    // control variables afterwards.
    SetUpSpmTrustedSignInfoForTest();
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    // Drop the leftover keep-data uninstall records / stale installed rows of
    // this suite's bundles before the first install (the persisted data is
    // loaded above).
    ClearSpmLeftoverUninstallRecordsForTest();
    bundleMgrService_->InitHidumpHelper();
}

void BmsBundleManagerTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
    sleep(1);
}

void BmsBundleManagerTest::SetUp()
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
    // The mocked InstalldClient::ClearSessionProvisionCache is a counting
    // stub, so the real session provision cache inside the process-wide
    // InstalldHostImpl keeps the entry of the PREVIOUS test case's install
    // under the same shared session id. The next install of a DIFFERENT
    // bundle would then hit that stale entry in GetResolvedApl and fail the
    // apl cross-check — drop the cache entry before every case.
    if (installdService_->hostImpl_ != nullptr) {
        installdService_->hostImpl_->ClearSessionProvisionCache(TEST_SPM_SESSION_ID);
    }
}

void BmsBundleManagerTest::TearDown()
{
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
}

void BmsBundleManagerTest::CheckFileExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleCodeExist, 0) << "the bundle code dir does not exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0) << "the bundle data dir does not exists: " << BUNDLE_DATA_DIR;
}

void BmsBundleManagerTest::CheckFileNonExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_NE(bundleCodeExist, 0) << "the bundle code dir exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0) << "the bundle data dir exists: " << BUNDLE_DATA_DIR;
}

const std::shared_ptr<BundleDataMgr> BmsBundleManagerTest::GetBundleDataMgr() const
{
    EXPECT_NE(bundleMgrService_->GetDataMgr(), nullptr);
    return bundleMgrService_->GetDataMgr();
}

const std::shared_ptr<BundleInstallerManager> BmsBundleManagerTest::GetBundleInstallerManager() const
{
    return manager_;
}

void BmsBundleManagerTest::ClearDataMgr()
{
    bundleMgrService_->dataMgr_ = nullptr;
}

void BmsBundleManagerTest::ResetDataMgr()
{
    bundleMgrService_->dataMgr_ = std::make_shared<BundleDataMgr>();
    EXPECT_NE(bundleMgrService_->dataMgr_, nullptr);
}

void BmsBundleManagerTest::ClearConnectAbilityMgr()
{
    bundleMgrService_->connectAbilityMgr_.clear();
}

void BmsBundleManagerTest::ResetConnectAbilityMgr()
{
    auto ptr = bundleMgrService_->GetConnectAbility();
    EXPECT_FALSE(bundleMgrService_->connectAbilityMgr_.empty());
}

void BmsBundleManagerTest::StopInstalldService() const
{
    if (installdService_->IsServiceReady()) {
        installdService_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

void BmsBundleManagerTest::StopBundleService()
{
    if (bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStop();
        bundleMgrService_.reset();
    }
}

void BmsBundleManagerTest::CreateInstallerManager()
{
    if (manager_ != nullptr) {
        return;
    }
    manager_ = std::make_shared<BundleInstallerManager>();
    EXPECT_NE(nullptr, manager_);
}

void BmsBundleManagerTest::ClearBundleInfo()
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

/**
 * @tc.number: BundleStreamInstallerHostImpl_0100
 * @tc.name: test Init
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0100, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    const std::vector<std::string> originHapPaths;
    bool ret = impl.Init(installParam, statusReceiver, originHapPaths);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0200
 * @tc.name: test UnInit
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0200, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    impl.installParam_.sharedBundleDirPaths = {"pata1", "path2"};
    InstallParam installParam;
    impl.UnInit();
    EXPECT_EQ(impl.installParam_.sharedBundleDirPaths.empty(), false);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0300
 * @tc.name: test UnInit
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0300, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    impl.installParam_.sharedBundleDirPaths = {"pata1", "path2"};
    impl.UnInit();
    EXPECT_EQ(impl.installParam_.sharedBundleDirPaths.empty(), false);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0400
 * @tc.name: test Install
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0400, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    impl.receiver_ = statusReceiver;
    bool ret = impl.Install();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0500
 * @tc.name: test CreateStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0500, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    int ret = impl.CreateStream(BUNDLE_NAME);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0600
 * @tc.name: test CreateSharedBundleStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0600, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    impl.installParam_.sharedBundleDirPaths.push_back(OVER_MAX_SIZE);
    auto ret = impl.CreateSharedBundleStream(BUNDLE_NAME, USERID);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0700
 * @tc.name: test CreateSharedBundleStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0700, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    bool ret = impl.Install();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0800
 * @tc.name: test CreateStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0800, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    std::string hapName = BUNDLE_NAME;
    auto ret = impl.CreateStream(hapName);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0900
 * @tc.name: test CreateStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_0900, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    impl.isInstallSharedBundlesOnly_ = false;
    auto ret = impl.Install();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_1000
 * @tc.name: test Init
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_1000, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    InstallParam installParam;
    installParam.parameters[ServiceConstants::ENTERPRISE_MANIFEST] = "";
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    const std::vector<std::string> originHapPaths;
    bool ret = impl.Init(installParam, statusReceiver, originHapPaths);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_1100
 * @tc.name: test Init
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_1100, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    InstallParam installParam;
    installParam.parameters[ServiceConstants::ENTERPRISE_MANIFEST] = "manifest.json";
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    const std::vector<std::string> originHapPaths;
    bool ret = impl.Init(installParam, statusReceiver, originHapPaths);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_1200
 * @tc.name: test Install
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_1200, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    impl.receiver_ = statusReceiver;
    impl.installParam_.isSelfUpdate = true;
    bool ret = impl.Install();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_1300
 * @tc.name: test CreateStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_1300, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    impl.receiver_ = statusReceiver;
    impl.isInstallSharedBundlesOnly_ = false;
    auto ret = impl.Install();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_1400
 * @tc.name: test CreateStream
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, BundleStreamInstallerHostImpl_1400, Function | SmallTest | Level0)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    impl.receiver_ = statusReceiver;
    impl.installParam_.parameters[InstallParam::RENAME_INSTALL_KEY] = "true";
    auto ret = impl.Install();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: QueryExtensionAbilityInfosV9_0100
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool stateChanged = false;
    ErrCode result = dataMgr->SetApplicationEnabled(BUNDLE_BACKUP_NAME, 0, true, CALLER_NAME_UT, USERID, stateChanged);
    EXPECT_EQ(result, ERR_OK);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_BACKUP_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::BACKUP);
    }
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfosV9_0200
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfosV9_0300
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0300, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_BACKUP_NAME, EXTENSION_ABILITY_NAME, "");
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(infos.size(), NUMBER_ONE);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfosV9_0400
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0400, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_BACKUP_NAME, EXTENSION_ABILITY_NAME, MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_0500
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0500, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_PREVIEW_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_0600
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0600, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_PREVIEW_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);

    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_0700
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0700, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_PREVIEW_NAME, EXTENSION_ABILITY_NAME, "");
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_0800
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0800, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_PREVIEW_NAME, EXTENSION_ABILITY_NAME, MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_0900
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_0900, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1000
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1000, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);

    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1100
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, EXTENSION_ABILITY_NAME, "");
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1200
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, EXTENSION_ABILITY_NAME, MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1300
 * @tc.desc: 1.query extensionAbilityInfos with invalid userId
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    int32_t userId = -1;
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, userId, infos);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1400
 * @tc.desc: 1.query extensionAbilityInfos with not exist action
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1400, Function | SmallTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.not.exist.xxx");
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_NE(result, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1500
 * @tc.desc: 1.explicit query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1500, Function | SmallTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "extensionAbility_A", "");
    want.SetElement(elementName);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    int32_t flags =
        static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA);
    result = dataMgr->QueryExtensionAbilityInfosV9(want, flags, USERID, infos);
    EXPECT_EQ(result, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1600
 * @tc.desc: 1.explicit query extensionAbilityInfos, which not exists
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1600, Function | SmallTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "NotExist", "");
    want.SetElement(elementName);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_NE(result, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1700
 * @tc.desc: 1.query extensionAbilityInfos with empty want
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1700, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1800
 * @tc.desc: 1.query extensionAbilityInfos in all scope
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1800, Function | SmallTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_1900
 * @tc.desc: 1.query extensionAbilityInfos with more than one target
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_1900, Function | SmallTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.hello");
    want.AddEntity("entity.hello");
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfosV9_2000
 * @tc.desc: 1.query extensionAbilityInfos with flags
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfosV9_2000, Function | SmallTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.hello");
    want.AddEntity("entity.hello");
    int32_t flags =
        static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA);
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode result = dataMgr->QueryExtensionAbilityInfosV9(want, flags, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    ElementName elementName("", BUNDLE_BACKUP_NAME, "", "");
    want.SetElement(elementName);
    result = dataMgr->QueryExtensionAbilityInfosV9(want, flags, USERID, infos);
    EXPECT_EQ(result, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_0100
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.query ability infos
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0100, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);

    std::vector<AbilityInfo> AbilityInfo;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, AbilityInfo);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_0200
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.query ability infos with invalid userId
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0200, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    int32_t userId = -1;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, userId, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfosV9_0300
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.query ability infos with not exist action
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0300, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.not.exist.xxx");
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfosV9_0400
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.explicit query ability infos
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0400, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "MainAbility", "");
    want.SetElement(elementName);

    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_METADATA) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE);
    ret = dataMgr->QueryAbilityInfosV9(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_0500
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.explicit query ability infos, which not exists
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0500, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "NotExist", "");
    want.SetElement(elementName);

    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfosV9_0600
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.query ability infos with empty want
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0600, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfosV9_0700
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.implicit query ability infos in all scope
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0700, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");

    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_0800
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.implicit query ability infos with more than one target
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0800, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.hello");
    want.AddEntity("entity.hello");

    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    ElementName elementName("", BUNDLE_BACKUP_NAME, "", "");
    want.SetElement(elementName);
    ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_0900
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.implicit query ability infos with flags
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_0900, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.hello");
    want.AddEntity("entity.hello");

    std::vector<AbilityInfo> abilityInfos;
    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_METADATA) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE);
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    ElementName elementName("", BUNDLE_BACKUP_NAME, "", "");
    want.SetElement(elementName);
    ret = dataMgr->QueryAbilityInfosV9(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_1000
 * @tc.name: test QueryAbilityInfosV9
 * @tc.desc: 1.query ability infos failed
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_1000, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", "");

    std::vector<AbilityInfo> AbilityInfo;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, AbilityInfo);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_1100
 * @tc.name: test QueryAbilityInfosV9
 * @tc.desc: 1.query ability infos failed
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_1100, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", "", "", "");

    std::vector<AbilityInfo> AbilityInfo;
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, 0, USERID, AbilityInfo);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfosV9_1200
 * @tc.name: test QueryAbilityInfosV9 proxy
 * @tc.desc: 1.implicit query ability infos with flags GET_ABILITY_INFO_WITH_SKILL_URI
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_1200, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.hello");
    want.AddEntity("entity.hello");

    std::vector<AbilityInfo> abilityInfos;
    int32_t flags = static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL_URI);
    ErrCode ret = dataMgr->QueryAbilityInfosV9(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    ElementName elementName("", BUNDLE_BACKUP_NAME, "", "");
    want.SetElement(elementName);
    ret = dataMgr->QueryAbilityInfosV9(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(abilityInfos[0].skillUri.size(), 1);
    EXPECT_EQ(abilityInfos[0].skillUri[0].scheme, "");
    EXPECT_EQ(abilityInfos[0].skillUri[0].host, "example.com");
    EXPECT_EQ(abilityInfos[0].skillUri[0].port, "80");
    EXPECT_EQ(abilityInfos[0].skillUri[0].path, "path");
    EXPECT_EQ(abilityInfos[0].skillUri[0].type, "");
    EXPECT_EQ(abilityInfos[0].skillUri[0].linkFeature, "test");
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetApplicationInfoV9_0100
 * @tc.name: test GetApplicationInfoV9 proxy
 * @tc.desc: 1.query ability infos
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationInfoV9_0100, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;

    ApplicationInfo appInfo;
    auto ret = dataMgr->GetApplicationInfoV9(BUNDLE_BACKUP_NAME, 0, USERID, appInfo);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetApplicationInfoV9_0100
 * @tc.name: test GetApplicationInfoV9 proxy
 * @tc.desc: 1.query ability infos failed by empty bundle name
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationInfoV9_0200, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    ApplicationInfo appInfo;
    auto ret = dataMgr->GetApplicationInfoV9("", 0, USERID, appInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetApplicationInfosV9_0100
 * @tc.name: test GetApplicationInfosV9 proxy
 * @tc.desc: 1.query ability infos success
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationInfosV9_0100, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::vector<ApplicationInfo> appInfos;
    auto ret = dataMgr->GetApplicationInfosV9(0, USERID, appInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: FindAbilityInfoV9_0100
 * @tc.name: test FindAbilityInfoV9 proxy
 * @tc.desc: 1.find ability info success
 */
HWTEST_F(BmsBundleManagerTest, FindAbilityInfoV9_0100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerAbilityInfo innerAbilityInfo;
    std::string bundleName = "com.example.test";
    std::string moduleName = "module";
    std::string abilityName = "mainAbility";
    innerAbilityInfo.bundleName = bundleName;
    innerAbilityInfo.moduleName = moduleName;
    innerAbilityInfo.name = abilityName;
    info.InsertAbilitiesInfo("key", innerAbilityInfo);
    auto ret = info.FindAbilityInfoV9("", "");
    EXPECT_EQ(ret, std::nullopt);

    ret = info.FindAbilityInfoV9(moduleName, abilityName);
    EXPECT_EQ((*ret).bundleName, "com.example.test");
}

/**
 * @tc.number: GetApplicationInfosV9_0200
 * @tc.name: Test GetApplicationInfoV9
 * @tc.desc: 1.Test the GetApplicationInfoV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationInfosV9_0200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    auto permissionFlag =
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION);
    int32_t allUserId = Constants::ALL_USERID;
    auto ret = info.GetApplicationInfoV9(permissionFlag, allUserId, appInfo);
    EXPECT_NE(ret, ERR_OK);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "entry";
    innerModuleInfo.modulePath = "/data/app/el1/bundle/public/com.ohos.test";
    innerModuleInfo.isModuleJson = true;
    std::vector<Metadata> data;
    Metadata data1;
    data1.name = "ohos.extension.forms";
    data.emplace_back(data1);
    innerModuleInfo.metadata = data;
    info.InsertInnerModuleInfo("module", innerModuleInfo);
    int32_t notExistUserId = ServiceConstants::NOT_EXIST_USERID;
    ret = info.GetApplicationInfoV9(permissionFlag, notExistUserId, appInfo);
    EXPECT_EQ(ret, ERR_OK);
    auto metaDataFlag =
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_METADATA);
    ret = info.GetApplicationInfoV9(metaDataFlag, notExistUserId, appInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckFilePath_0001
 * @tc.name: Test CheckFilePath
 * @tc.desc: 1.Test the CheckFilePath
 */
HWTEST_F(BmsBundleManagerTest, CheckFilePath_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    const int64_t fileSize = -1;
    const std::vector<std::string> bundlePaths;
    std::vector<std::string> realPaths;
    std::vector<std::string> hapFileList;
    bool res = BundleFileUtil::CheckFilePath(bundlePaths, realPaths);
    bool res1 = BundleFileUtil::CheckFileType("", "");
    bool res2 = BundleFileUtil::CheckFileName(OVER_MAX_SIZE);
    bool res3 = BundleFileUtil::CheckFileSize("data/test", fileSize);
    bool res4 = BundleFileUtil::GetHapFilesFromBundlePath("", hapFileList);
    bool res5 = BundleFileUtil::GetHapFilesFromBundlePath(
        "/data/service/el2/100/hmdfs/account/data/com.example.backuptest", hapFileList);
    EXPECT_EQ(res, false);
    EXPECT_EQ(res1, false);
    EXPECT_EQ(res2, false);
    EXPECT_EQ(res3, false);
    EXPECT_EQ(res4, false);
    EXPECT_EQ(res5, true);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: bundleInfosFalse_0001
 * @tc.name: test QueryLauncherAbilityInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0001, Function | SmallTest | Level1)
{
    AAFwk::Want want;
    std::vector<AbilityInfo> abilityInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->QueryLauncherAbilityInfos(want, 100, abilityInfos) == ERR_OK;
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0002
 * @tc.name: test ImplicitQueryAbilityInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0002, Function | SmallTest | Level1)
{
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<AbilityInfo> abilityInfos;
    int32_t appIndex = 1;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->ImplicitQueryAbilityInfos(
        want, 0, 100, abilityInfos, appIndex);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0003
 * @tc.name: test QueryAbilityInfoByUri
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0003, Function | SmallTest | Level1)
{
    AbilityInfo abilityInfo;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->QueryAbilityInfoByUri(
        ServiceConstants::DATA_ABILITY_URI_PREFIX, 100, abilityInfo);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0004
 * @tc.name: test QueryAbilityInfosByUri
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0004, Function | SmallTest | Level1)
{
    std::vector<AbilityInfo> abilityInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->QueryAbilityInfosByUri(
        ServiceConstants::DATA_ABILITY_URI_PREFIX, abilityInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0005
 * @tc.name: test GetApplicationInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0005, Function | SmallTest | Level1)
{
    std::vector<ApplicationInfo> appInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetApplicationInfos(
        0, USERID, appInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0006
 * @tc.name: test GetApplicationInfosV9
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0006, Function | SmallTest | Level1)
{
    std::vector<ApplicationInfo> appInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode testRet = GetBundleDataMgr()->GetApplicationInfosV9(
        0, USERID, appInfos);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0007
 * @tc.name: test GetBundleInfosByMetaData
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0007, Function | SmallTest | Level1)
{
    std::vector<BundleInfo> Info;
    std::string metaData = "data/test";
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetBundleInfosByMetaData(
        metaData, Info);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0008
 * @tc.name: test GetBundleInfosByMetaData
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0008, Function | SmallTest | Level1)
{
    std::vector<BundleInfo> Info;
    std::string metaData = "data/test";
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetBundleInfosByMetaData(
        metaData, Info);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0009
 * @tc.name: test ImplicitQueryAbilityInfosV9
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0009, Function | SmallTest | Level1)
{
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<AbilityInfo> abilityInfos;
    int32_t appIndex = 1;
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode testRet = GetBundleDataMgr()->ImplicitQueryAbilityInfosV9(
        want, 0, 100, abilityInfos, appIndex);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0010
 * @tc.name: test GetBundleList
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0010, Function | SmallTest | Level1)
{
    std::vector<std::string> info;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetBundleList(
        info, USERID);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0011
 * @tc.name: test GetBundleInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0011, Function | SmallTest | Level1)
{
    std::vector<BundleInfo> bundleInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetBundleInfos(
        0, bundleInfos, USERID);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0012
 * @tc.name: test GetAllBundleInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0012, Function | SmallTest | Level1)
{
    std::vector<BundleInfo> bundleInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetAllBundleInfos(
        0, bundleInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0013
 * @tc.name: test GetBundleInfosV9
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0013, Function | SmallTest | Level1)
{
    std::vector<BundleInfo> bundleInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode testRet = GetBundleDataMgr()->GetBundleInfosV9(
        0, bundleInfos, USERID);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0014
 * @tc.name: test GetInnerBundleInfoByUid
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0014, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode testRet = GetBundleDataMgr()->GetInnerBundleInfoByUid(
        2, innerBundleInfo);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_INVALID_UID);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0015
 * @tc.name: test QueryKeepAliveBundleInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0015, Function | SmallTest | Level1)
{
    std::vector<BundleInfo> bundleInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->QueryKeepAliveBundleInfos(
        bundleInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0016
 * @tc.name: test GetHapModuleInfo
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0016, Function | SmallTest | Level1)
{
    AbilityInfo abilityInfo;
    HapModuleInfo hapModuleInfo;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetHapModuleInfo(
        abilityInfo, hapModuleInfo, USERID);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0017
 * @tc.name: test GetInnerBundleInfoWithFlags
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0017, Function | SmallTest | Level1)
{
    const InnerBundleInfo* info = nullptr;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetInnerBundleInfoWithFlags(
        TEST_BUNDLE_NAME, 0, info, USERID);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: GetInnerBundleInfoWithFlags2_0001
 * @tc.name: test GetInnerBundleInfoWithFlags
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, GetInnerBundleInfoWithFlags2_0001, Function | SmallTest | Level1)
{
    bool testRet = GetBundleDataMgr()->GetInnerBundleInfoWithFlags(
        TEST_BUNDLE_NAME, 0, USERID);
    EXPECT_EQ(testRet, false);
}

/**
 * @tc.number: GetInnerBundleInfoWithFlags2_0002
 * @tc.name: test GetInnerBundleInfoWithFlagsForAms
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, GetInnerBundleInfoWithFlags2_0002, Function | SmallTest | Level1)
{
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetInnerBundleInfoWithFlags(
        TEST_BUNDLE_NAME, 0, USERID);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0018
 * @tc.name: test GetInnerBundleInfoWithFlagsV9
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0018, Function | SmallTest | Level1)
{
    const InnerBundleInfo* info = nullptr;
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode testRet = GetBundleDataMgr()->GetInnerBundleInfoWithFlagsV9(
        TEST_BUNDLE_NAME, 0, info, USERID);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0019
 * @tc.name: test GetInnerBundleInfoWithBundleFlagsV9
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0019, Function | SmallTest | Level1)
{
    const InnerBundleInfo* info = nullptr;
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode testRet = GetBundleDataMgr()->GetInnerBundleInfoWithBundleFlagsV9(
        TEST_BUNDLE_NAME, 0, info, USERID);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0020
 * @tc.name: test GetAllFormsInfo
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0020, Function | SmallTest | Level1)
{
    std::vector<FormInfo> formInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetAllFormsInfo(
        formInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0021
 * @tc.name: test GetFormsInfoByModule
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0021, Function | SmallTest | Level1)
{
    std::vector<FormInfo> formInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetFormsInfoByModule(
        TEST_BUNDLE_NAME, "moduleName", formInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0022
 * @tc.name: test GetFormsInfoByApp
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0022, Function | SmallTest | Level1)
{
    std::vector<FormInfo> formInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetFormsInfoByApp(
        TEST_BUNDLE_NAME, formInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0023
 * @tc.name: test GetAllCommonEventInfo
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0023, Function | SmallTest | Level1)
{
    std::string eventKey = "eventKey";
    std::vector<CommonEventInfo> commonEventInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetAllCommonEventInfo(
        eventKey, commonEventInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0024
 * @tc.name: test GetFormsInfoByApp
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0024, Function | SmallTest | Level1)
{
    std::vector<FormInfo> formInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetFormsInfoByApp(
        TEST_BUNDLE_NAME, formInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0025
 * @tc.name: test GetInnerBundleUserInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0025, Function | SmallTest | Level1)
{
    std::vector<FormInfo> formInfos;
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetInnerBundleUserInfos(
        TEST_BUNDLE_NAME, innerBundleUserInfos);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0026
 * @tc.name: test GetDebugBundleList
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0026, Function | SmallTest | Level1)
{
    std::vector<std::string> info;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->GetDebugBundleList(info, USERID);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0027
 * @tc.name: test QueryExtensionAbilityInfoByUri
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0027, Function | SmallTest | Level1)
{
    ExtensionAbilityInfo extensionAbilityInfo;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->QueryExtensionAbilityInfoByUri(
        "dataability://com.example.hiworld.himusic.UserADataAbility", USERID, extensionAbilityInfo);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: bundleInfosFalse_0029
 * @tc.name: test IsPreInstallApp
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, bundleInfosFalse_0029, Function | SmallTest | Level1)
{
    bool testRet = GetBundleDataMgr()->IsPreInstallApp("");
    EXPECT_EQ(testRet, false);
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    testRet = hostImpl->IsPreInstallApp("");
    EXPECT_EQ(testRet, false);
}

/**
 * @tc.number: SkillFalse_0001
 * @tc.name: test MatchUriAndType
 * @tc.desc: 1.system run normally
 *           2.uris is empty
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0001, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    skill.uris.clear();
    bool ret = skill.MatchUriAndType("uriString", "type");
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: SkillFalse_0002
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.uris is empty
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0002, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "scheme";
    skillUri.host = "hovst";
    skillUri.port = "port";
    skillUri.path = "";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    bool ret = skill.MatchUri("uriString", skillUri);
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: SkillFalse_0003
 * @tc.name: test MatchType
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0003, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    bool ret = skill.MatchType("*/*", "");
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: SkillFalse_0004
 * @tc.name: test MatchType
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0004, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    bool ret = skill.MatchType(TYPE_ONLY_MATCH_WILDCARD, "*/*");
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: SkillFalse_0005
 * @tc.name: test MatchMimeType
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0005, Function | SmallTest | Level1)
{
    struct Skill skill;
    bool ret = skill.MatchMimeType(".notatype");
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: SkillFalse_0006
 * @tc.name: test MatchMimeType
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0006, Function | SmallTest | Level1)
{
    struct Skill skill;
    bool ret = skill.MatchMimeType(".jpg");
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: SkillFalse_0007
 * @tc.name: test MatchMimeType
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0007, Function | SmallTest | Level1)
{
    struct Skill skill;
    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);
    bool ret = skill.MatchMimeType(".jpg");
    EXPECT_EQ(true, ret);
}

/**
 * @tc.number: SkillFalse_0008
 * @tc.name: test MatchMimeType
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0008, Function | SmallTest | Level1)
{
    struct Skill skill;
    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);
    size_t matchUriIndex = 1;
    bool ret = skill.MatchMimeType(".jpg", matchUriIndex);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(matchUriIndex, 0);
}

/**
 * @tc.number: SkillFalse_0009
 * @tc.name: test MatchUriAndType with mailto uri
 * @tc.desc: 1.system run normally
 *           2.mailto is an opaque uri, its suffix must not be used to infer mime type
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0009, Function | SmallTest | Level1)
{
    // the reported case : action is viewData, uri is mailto:support@xxx.cc, the skill
    // configures no scheme and configures the utd of .cc as the type
    std::vector<std::string> utdVector;
    ASSERT_TRUE(MimeTypeMgr::GetUtdVectorByUri("mailto:support@xxx.cc", utdVector));
    ASSERT_FALSE(utdVector.empty());
    struct Skill skill;
    SkillUri skillUri;
    skillUri.type = utdVector[0];
    skill.uris.emplace_back(skillUri);
    EXPECT_EQ(false, skill.MatchUriAndType("mailto:support@xxx.cc", ""));

    // the same case while the skill configures a mime type instead of a utd
    struct Skill imageSkill;
    SkillUri imageSkillUri;
    imageSkillUri.type = "image/*";
    imageSkill.uris.emplace_back(imageSkillUri);
    EXPECT_EQ(false, imageSkill.MatchUriAndType("mailto:support@xxx.jpg", ""));
}

/**
 * @tc.number: SkillFalse_0010
 * @tc.name: test MatchUriAndType with mailto uri and matchUriIndex
 * @tc.desc: 1.system run normally
 *           2.matchUriIndex is not modified when not matched
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0010, Function | SmallTest | Level1)
{
    struct Skill skill;
    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);
    size_t matchUriIndex = 1;
    EXPECT_EQ(false, skill.MatchUriAndType("mailto:support@xxx.jpg", "", matchUriIndex));
    EXPECT_EQ(matchUriIndex, 1);
}

/**
 * @tc.number: SkillFalse_0011
 * @tc.name: test MatchUriAndType, mailto prefix is not over matched
 * @tc.desc: 1.system run normally
 *           2.only the exact lower case prefix mailto: is treated as the mailto scheme
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0011, Function | SmallTest | Level1)
{
    struct Skill skill;
    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);
    EXPECT_EQ(true, skill.MatchUriAndType("mailto.jpg", ""));
    EXPECT_EQ(true, skill.MatchUriAndType("mailtoxxx.jpg", ""));
    EXPECT_EQ(true, skill.MatchUriAndType("MailTo:support@xxx.jpg", ""));
}

/**
 * @tc.number: SkillFalse_0012
 * @tc.name: test MatchUriAndType, file path is not affected
 * @tc.desc: 1.system run normally
 *           2.file path with or without colon still matches by suffix
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0012, Function | SmallTest | Level1)
{
    struct Skill skill;
    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);
    EXPECT_EQ(true, skill.MatchUriAndType("/data/test/a.jpg", ""));
    EXPECT_EQ(true, skill.MatchUriAndType("/data/te:st/a.jpg", ""));
    // uri with :// keeps the original behaviour
    EXPECT_EQ(false, skill.MatchUriAndType("file:///data/test/a.jpg", ""));
}

/**
 * @tc.number: SkillFalse_0013
 * @tc.name: test MatchUriAndType, skill uri with mailto scheme configured
 * @tc.desc: 1.system run normally
 *           2.the mail application which declares scheme mailto still matches
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0013, Function | SmallTest | Level1)
{
    struct Skill skill;
    SkillUri skillUri;
    skillUri.scheme = "mailto";
    skill.uris.emplace_back(skillUri);
    EXPECT_EQ(true, skill.MatchUriAndType("mailto:support@xxx.jpg", ""));
    EXPECT_EQ(true, skill.MatchUriAndType("mailto:support@xxx.cc", ""));
    // MatchUri lowers the scheme, so the configured scheme is matched case insensitively
    EXPECT_EQ(true, skill.MatchUriAndType("MailTo:support@xxx.cc", ""));
}

/**
 * @tc.number: SkillFalse_0014
 * @tc.name: test Match with mailto uri
 * @tc.desc: 1.system run normally
 *           2.the reported scenario, action viewData with a mailto uri
*/
HWTEST_F(BmsBundleManagerTest, SkillFalse_0014, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("ohos.want.action.viewData");
    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);

    AAFwk::Want want;
    want.SetAction("ohos.want.action.viewData");
    want.SetUri("mailto:support@xxx.jpg");
    EXPECT_EQ(false, skill.Match(want));

    want.SetUri("/data/test/a.jpg");
    EXPECT_EQ(true, skill.Match(want));
}

/**
 * @tc.number: MatchUri_0100
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.skill uri not has host.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0100, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "myscheme";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString = "mySCHEME";
    bool ret = skill.MatchUri(uriString, skillUri);
    EXPECT_EQ(true, ret);

    std::string uriString1 = "mySCHEME:";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "mySCHEME:/";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "mySCHEME://";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "myscheme";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "myscheme:";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "myscheme:/";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "myscheme://";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);

    std::string uriString9 = "MYSCHEME:";
    bool ret9 = skill.MatchUri(uriString9, skillUri);
    EXPECT_EQ(true, ret9);

    std::string uriString10 = "MYSCHEME:/";
    bool ret10 = skill.MatchUri(uriString10, skillUri);
    EXPECT_EQ(true, ret10);

    std::string uriString11 = "MYSCHEME://";
    bool ret11 = skill.MatchUri(uriString11, skillUri);
    EXPECT_EQ(true, ret11);
}

/**
 * @tc.number: MatchUri_0200
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.skill uri not has host.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0200, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "MYSCHEME";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString = "mySCHEME";
    bool ret = skill.MatchUri(uriString, skillUri);
    EXPECT_EQ(true, ret);

    std::string uriString1 = "mySCHEME:";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "mySCHEME:/";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "mySCHEME://";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "myscheme";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "myscheme:";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "myscheme:/";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "myscheme://";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);

    std::string uriString9 = "MYSCHEME:";
    bool ret9 = skill.MatchUri(uriString9, skillUri);
    EXPECT_EQ(true, ret9);

    std::string uriString10 = "MYSCHEME:/";
    bool ret10 = skill.MatchUri(uriString10, skillUri);
    EXPECT_EQ(true, ret10);

    std::string uriString11 = "MYSCHEME://";
    bool ret11 = skill.MatchUri(uriString11, skillUri);
    EXPECT_EQ(true, ret11);
}

/**
 * @tc.number: MatchUri_0300
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.skill uri not has host.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0300, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "MYscheme";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString = "mySCHEME";
    bool ret = skill.MatchUri(uriString, skillUri);
    EXPECT_EQ(true, ret);

    std::string uriString1 = "mySCHEME:";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "mySCHEME:/";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "mySCHEME://";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "myscheme";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "myscheme:";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "myscheme:/";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "myscheme://";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);

    std::string uriString9 = "MYSCHEME:";
    bool ret9 = skill.MatchUri(uriString9, skillUri);
    EXPECT_EQ(true, ret9);

    std::string uriString10 = "MYSCHEME:/";
    bool ret10 = skill.MatchUri(uriString10, skillUri);
    EXPECT_EQ(true, ret10);

    std::string uriString11 = "MYSCHEME://";
    bool ret11 = skill.MatchUri(uriString11, skillUri);
    EXPECT_EQ(true, ret11);
}

/**
 * @tc.number: MatchUri_0400
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0400, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "myscheme";
    skillUri.host = "www.test.host";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString1 = "myscheme://www.test.host:888/test";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "MYSCHEME://www.test.host:888/test";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "myscheme://WWW.TEST.HOST:888/test";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "mySCHEME://WWW.TEST.HOST:888/test";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "mySCHEME://WWW.test.HOST:888/test";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME://WWW.test.HOST:888/test";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);
}

/**
 * @tc.number: MatchUri_0500
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0500, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "MYSCHEME";
    skillUri.host = "www.test.host";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString1 = "myscheme://www.test.host:888/test";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "MYSCHEME://www.test.host:888/test";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "myscheme://WWW.TEST.HOST:888/test";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "mySCHEME://WWW.TEST.HOST:888/test";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "mySCHEME://WWW.test.HOST:888/test";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME://WWW.test.HOST:888/test";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);
}

/**
 * @tc.number: MatchUri_0600
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0600, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "MYSCHEME";
    skillUri.host = "WWW.TEST.HOST";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString1 = "myscheme://www.test.host:888/test";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "MYSCHEME://www.test.host:888/test";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "myscheme://WWW.TEST.HOST:888/test";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "mySCHEME://WWW.TEST.HOST:888/test";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "mySCHEME://WWW.test.HOST:888/test";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME://WWW.test.HOST:888/test";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);
}

/**
 * @tc.number: MatchUri_0700
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0700, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "myscheme";
    skillUri.host = "WWW.TEST.HOST";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString1 = "myscheme://www.test.host:888/test";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "MYSCHEME://www.test.host:888/test";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "myscheme://WWW.TEST.HOST:888/test";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "mySCHEME://WWW.TEST.HOST:888/test";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "mySCHEME://WWW.test.HOST:888/test";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME://WWW.test.HOST:888/test";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);
}

/**
 * @tc.number: MatchUri_0800
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0800, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "mySCHEME";
    skillUri.host = "www.test.HOST";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString1 = "myscheme://www.test.host:888/test";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "MYSCHEME://www.test.host:888/test";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "myscheme://WWW.TEST.HOST:888/test";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "mySCHEME://WWW.TEST.HOST:888/test";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "mySCHEME://WWW.test.HOST:888/test";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME://WWW.test.HOST:888/test";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);
}

/**
 * @tc.number: MatchUri_0900
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_0900, Function | SmallTest | Level1)
{
    struct Skill skill;
    skill.actions.emplace_back("action001");
    SkillUri skillUri;
    skillUri.scheme = "myscheme";
    skillUri.host = "www.test.HOST";
    skillUri.port = "888";
    skillUri.path = "test";
    skillUri.pathStartWith = "";
    skillUri.pathRegex = "";
    std::string uriString1 = "myscheme://www.test.host:888/test";
    bool ret1 = skill.MatchUri(uriString1, skillUri);
    EXPECT_EQ(true, ret1);

    std::string uriString2 = "MYSCHEME://www.test.host:888/test";
    bool ret2 = skill.MatchUri(uriString2, skillUri);
    EXPECT_EQ(true, ret2);

    std::string uriString3 = "myscheme://WWW.TEST.HOST:888/test";
    bool ret3 = skill.MatchUri(uriString3, skillUri);
    EXPECT_EQ(true, ret3);

    std::string uriString4 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret4 = skill.MatchUri(uriString4, skillUri);
    EXPECT_EQ(true, ret4);

    std::string uriString5 = "MYSCHEME://WWW.TEST.HOST:888/test";
    bool ret5 = skill.MatchUri(uriString5, skillUri);
    EXPECT_EQ(true, ret5);

    std::string uriString6 = "mySCHEME://WWW.TEST.HOST:888/test";
    bool ret6 = skill.MatchUri(uriString6, skillUri);
    EXPECT_EQ(true, ret6);

    std::string uriString7 = "mySCHEME://WWW.test.HOST:888/test";
    bool ret7 = skill.MatchUri(uriString7, skillUri);
    EXPECT_EQ(true, ret7);

    std::string uriString8 = "MYSCHEME://WWW.test.HOST:888/test";
    bool ret8 = skill.MatchUri(uriString8, skillUri);
    EXPECT_EQ(true, ret8);
}

/**
 * @tc.number: MatchUri_1000
 * @tc.name: test MatchUri
 * @tc.desc: 1.system run normally
 *           2.test scheme and host case-sensitivity match.
*/
HWTEST_F(BmsBundleManagerTest, MatchUri_1000, Function | SmallTest | Level1)
{
    SkillUri skillUri;
    skillUri.scheme = "myscheme";
    skillUri.host = "www.test.com/testPath";
    std::string uriString = "myscheme://www.test.com/testPath";
    struct Skill skill;
    bool ret = skill.MatchUri(uriString, skillUri);
    EXPECT_EQ(true, ret);
}

/**
 * @tc.number: InnerBundleInfoFalse_0001
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0001, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleInfo newInfo;
    bool ret = info.AddModuleInfo(newInfo);
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: InnerBundleInfoFalse_0002
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0002, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bool ret = info.GetBundleInfo(0, bundleInfo, Constants::INVALID_USERID);
    EXPECT_EQ(false, ret);
}

/**
 * @tc.number: InnerBundleInfoFalse_0003
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0003, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    int32_t flags = 0;
    ErrCode ret = info.GetBundleInfoV9(flags, bundleInfo, Constants::INVALID_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: InnerBundleInfoFalse_0004
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0004, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    int32_t flags = 0;
    ErrCode ret = info.GetBundleInfo(flags, bundleInfo, 100);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfoFalse_0005
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0005, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.isNewVersion_ = true;
    std::string metaData = "metaData";
    bool ret = info.CheckSpecialMetaData(metaData);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfoFalse_0006
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0006, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::vector<ShortcutInfo> shortcutInfos;
    info.GetShortcutInfos(shortcutInfos);
    EXPECT_EQ(shortcutInfos.size(), 0);
}

/**
 * @tc.number: InnerBundleInfoFalse_0007
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0007, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    bool isEnable;
    ErrCode ret = info.IsAbilityEnabledV9(abilityInfo, ServiceConstants::NOT_EXIST_USERID, isEnable);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfoFalse_0008
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0008, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    bool isEnable;
    ErrCode ret = info.IsAbilityEnabledV9(abilityInfo, USERID, isEnable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfoFalse_0009
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0009, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    bool isEnabled = true;
    ErrCode ret = info.SetAbilityEnabled(
        Constants::MODULE_NAME, Constants::ABILITY_NAME, isEnabled, ServiceConstants::NOT_EXIST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfoFalse_0010
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0010, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.innerBundleUserInfos_.clear();
    bool enabled = true;
    ErrCode ret = info.SetApplicationEnabled(enabled, CALLER_NAME_UT, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfoFalse_0011
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0011, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    bool ret = info.IsUserExistModule("invailed", USERID);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfoFalse_0013
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0013, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string packageName = "packageName";
    info.innerBundleUserInfos_.clear();
    std::string ret = info.GetModuleNameByPackage(packageName);
    std::string ret1 = info.GetModuleTypeByPackage(packageName);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
    EXPECT_EQ(ret1, Constants::EMPTY_STRING);
}

/**
 * @tc.number: InnerBundleInfoFalse_0014
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0014, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string requestPackage;
    info.innerBundleUserInfos_.clear();
    std::string cpuAbi = "";
    std::string nativeLibraryPath = "";
    bool ret = info.FetchNativeSoAttrs(requestPackage, cpuAbi, nativeLibraryPath);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfoFalse_0015
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1.system run normally
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfoFalse_0015, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    bool ret = info.IsLibIsolated("");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleMgrHostImpl_0100
 * @tc.name: test GetBundleInfosV9 proxy
 * @tc.desc: 1.query bundle infos success
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0100, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    int32_t flags = 0;
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();

    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = hostImpl->GetBundleInfosV9(
        flags, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleMgrHostImpl_0200
 * @tc.name: test CheckIsSystemAppByUid proxy
 * @tc.desc: 1.CheckIsSystemAppByUid failed
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0200, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();

    bool ret = hostImpl->CheckIsSystemAppByUid(WRONG_UID);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleMgrHostImpl_0300
 * @tc.name: test QueryAbilityInfos proxy
 * @tc.desc: 1.query ability infos success
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0300, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    int32_t flags = 0;

    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<AbilityInfo> abilityInfos;
    bool ret = hostImpl->QueryAbilityInfos(
        want, abilityInfos);
    EXPECT_EQ(ret, false);
    std::vector<AbilityInfo> abilityInfos1;
    ret = hostImpl->QueryAbilityInfos(
        want, flags, USERID, abilityInfos1);
    EXPECT_EQ(ret, true);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleMgrHostImpl_0400
 * @tc.name: test QueryAllAbilityInfos proxy
 * @tc.desc: 1.query ability infos success
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0400, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    int32_t flags = 0;

    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<AbilityInfo> abilityInfos;
    bool ret = hostImpl->QueryAllAbilityInfos(
        want, USERID, abilityInfos);
    EXPECT_EQ(ret, true);
    std::vector<AbilityInfo> abilityInfos1;
    ret = hostImpl->QueryAbilityInfosV9(
        want, flags, USERID, abilityInfos1);
    EXPECT_EQ(ret, false);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleMgrHostImpl_0500
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.query ability infos success
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0500, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<std::u16string> args;
    int fd = 2;
    int res = hostImpl->Dump(fd, args);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: BundleMgrHostImpl_0600
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.query ability infos success
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0600, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::set<int32_t> ret = hostImpl->GetExistsCommonUserIs();
    EXPECT_EQ(ret.size(), 1);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ret = hostImpl->GetExistsCommonUserIs();
    EXPECT_EQ(ret.size(), 0);
}

/**
 * @tc.number: BundleMgrHostImpl_0700
 * @tc.name: BundleMgrHostImpl
 * @tc.desc: 1.Test the interface of ConvertResourcePath
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0700, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    int32_t appIndex = -1;
    BundleInfo info;
    ErrCode ret = hostImpl->GetSandboxBundleInfo("", appIndex, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);

    ret = hostImpl->GetSandboxBundleInfo(TEST_BUNDLE_NAME, appIndex, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);

    appIndex = 1 + Constants::MAX_SANDBOX_APP_INDEX;
    ret = hostImpl->GetSandboxBundleInfo(TEST_BUNDLE_NAME, appIndex, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);

    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ret = hostImpl->GetSandboxBundleInfo(
        TEST_BUNDLE_NAME, appIndex, Constants::INVALID_USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INVALID_USER_ID);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ret = hostImpl->GetSandboxBundleInfo(TEST_BUNDLE_NAME, appIndex, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INTERNAL_ERROR);
}

/**
 * @tc.number: BundleMgrHostImpl_0900
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.query infos failed by data mgr is empty
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_0900, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    int32_t flags = 0;
    ApplicationInfo appInfo;
    std::vector<ApplicationInfo> appInfos;

    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool retBool = hostImpl->GetApplicationInfo("", flags, USERID, appInfo);
    EXPECT_EQ(retBool, false);

    ErrCode retCode = hostImpl->GetApplicationInfoV9("", flags, USERID, appInfo);
    EXPECT_EQ(retCode, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    retBool = hostImpl->GetApplicationInfos(flags, USERID, appInfos);
    EXPECT_EQ(retBool, false);

    retCode = hostImpl->GetApplicationInfosV9(flags, USERID, appInfos);
    EXPECT_EQ(retCode, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: BundleMgrHostImpl_5000
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.test GetSandboxDataDir
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_5000, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string sandboxDataDir;
    ErrCode retCode = hostImpl->GetSandboxDataDir(TEST_BUNDLE_NAME, -1, sandboxDataDir);
    EXPECT_EQ(retCode, ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
}

/**
 * @tc.number: BundleMgrHostImpl_5100
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.test GetSandboxDataDir
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_5100, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string sandboxDataDir;
    ErrCode retCode = hostImpl->GetSandboxDataDir(TEST_BUNDLE_NAME, 0, sandboxDataDir);
    EXPECT_EQ(retCode, ERR_OK);
}

/**
 * @tc.number: BundleMgrHostImpl_5200
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.test GetAppIdByBundleName
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_5200, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string ret = hostImpl->GetAppIdByBundleName("", USERID);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);

    ret = hostImpl->GetAppIdByBundleName(BUNDLE_NAME, -1);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);

    auto dataMgr = GetBundleDataMgr();
    InnerBundleInfo info;
    dataMgr->bundleInfos_.try_emplace(BUNDLE_NAME, info);
    ret = hostImpl->GetAppIdByBundleName(BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: BundleMgrHostImpl_5300
 * @tc.name: test BundleMgrHostImpl
 * @tc.desc: 1.test GetAppType
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_5300, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string ret = hostImpl->GetAppType("");
    EXPECT_EQ(ret, Constants::EMPTY_STRING);

    auto dataMgr = GetBundleDataMgr();
    InnerBundleInfo info;
    dataMgr->bundleInfos_.try_emplace(BUNDLE_NAME, info);
    ret = hostImpl->GetAppType(BUNDLE_NAME);
    EXPECT_EQ(ret, "third-party");
}

/**
 * @tc.number: BundleMgrHostImpl_5400
 * @tc.name: test IsDebuggableApplication
 * @tc.desc: 1.test IsDebuggableApplication
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrHostImpl_5400, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    bool isDebuggable = false;
    ErrCode ret = hostImpl->IsDebuggableApplication("", isDebuggable);
    EXPECT_EQ(ret, ERR_OK);

    ret = hostImpl->IsDebuggableApplication("ohos.global.systemres", isDebuggable);
    EXPECT_EQ(ret, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    InnerBundleInfo info;
    dataMgr->bundleInfos_.try_emplace(BUNDLE_NAME, info);
    ret = hostImpl->IsDebuggableApplication(BUNDLE_NAME, isDebuggable);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAbilityInfos_0100
 * @tc.name: test GetAbilityInfos
 * @tc.desc: 1.get ability not exist
 */
HWTEST_F(BmsBundleManagerTest, GetAbilityInfos_0100, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    int32_t flags = static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION);
    std::string uri = "https://www.example.com";
    std::vector<AbilityInfo> abilityInfos;
    ErrCode retCode = hostImpl->GetAbilityInfos(uri, flags, abilityInfos);
    EXPECT_EQ(retCode, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: GetAbilityInfos_0200
 * @tc.name: test GetAbilityInfos
 * @tc.desc: 1.enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleManagerTest, GetAbilityInfos_0200, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    int32_t flags = static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION);
    std::string uri = "https://www.example.com";
    std::vector<AbilityInfo> abilityInfos;
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    EXPECT_EQ(DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_, nullptr);
    ErrCode retCode = hostImpl->GetAbilityInfos(uri, flags, abilityInfos);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    EXPECT_EQ(retCode, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: GetAbilityLabelInfo_0001
 * @tc.name: GetAbilityLabelInfo_0001
 * @tc.desc: Test GetAbilityLabelInfo with valid ability info
 */
HWTEST_F(BmsBundleManagerTest, GetAbilityLabelInfo_0001, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    BundleResourceRdb resourceRdb;
    ResourceInfo resourceInfo;
    resourceInfo.bundleName_ = "bundleName";
    resourceInfo.moduleName_ = "moduleName";
    resourceInfo.abilityName_ = "abilityName";
    resourceInfo.label_ = "label";
    resourceInfo.icon_ = "icon";
    resourceInfo.foreground_.emplace_back(1);
    resourceInfo.background_.emplace_back(2);
    bool ans = resourceRdb.AddResourceInfo(resourceInfo);

    std::vector<AbilityInfo> abilityInfos;
    AbilityInfo info;
    info.bundleName = resourceInfo.bundleName_;
    info.name = resourceInfo.abilityName_;
    info.appIndex = 0;
    abilityInfos.push_back(info);
    int32_t currentUserId = AccountHelper::GetCurrentActiveUserId();
    setuid(currentUserId * Constants::BASE_USER_RANGE);

    hostImpl->GetAbilityLabelInfo(abilityInfos);
    setuid(Constants::ROOT_UID);
    EXPECT_EQ(abilityInfos[0].label, resourceInfo.label_);
    resourceRdb.DeleteResourceInfo(resourceInfo.GetKey());
}

/**
 * @tc.number: GetAbilityLabelInfo_0002
 * @tc.name: GetAbilityLabelInfo_0002
 * @tc.desc: Test GetAbilityLabelInfo with empty ability info vector
 */
HWTEST_F(BmsBundleManagerTest, GetAbilityLabelInfo_0002, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<AbilityInfo> abilityInfos;
    AbilityInfo info;
    info.bundleName = "bundleName";
    info.name = "abilityName";
    info.appIndex = 0;
    abilityInfos.push_back(info);

    hostImpl->GetAbilityLabelInfo(abilityInfos);
    EXPECT_EQ(abilityInfos[0].label, "bundleName");
}

/**
 * @tc.number: GetApplicationLabelInfo_0001
 * @tc.name: GetApplicationLabelInfo_0001
 * @tc.desc: Test GetApplicationLabelInfo with valid application info
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabelInfo_0001, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    BundleResourceRdb resourceRdb;
    ResourceInfo resourceInfo;
    resourceInfo.bundleName_ = "bundleName";
    resourceInfo.label_ = "label";
    bool ans = resourceRdb.AddResourceInfo(resourceInfo);

    std::vector<AbilityInfo> abilityInfos;
    AbilityInfo info;
    info.applicationInfo.bundleName = resourceInfo.bundleName_;
    info.applicationInfo.name = "appName";
    info.applicationInfo.appIndex = 0;
    abilityInfos.push_back(info);

    hostImpl->GetApplicationLabelInfo(abilityInfos);
    EXPECT_EQ(abilityInfos[0].applicationInfo.label, resourceInfo.label_);
    resourceRdb.DeleteResourceInfo(resourceInfo.GetKey());
}

/**
 * @tc.number: GetApplicationLabelInfo_0002
 * @tc.name: GetApplicationLabelInfo_0002
 * @tc.desc: Test GetApplicationLabelInfo with empty application name
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabelInfo_0002, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<AbilityInfo> abilityInfos;
    AbilityInfo info;
    info.applicationInfo.bundleName = "bundleName";
    info.applicationInfo.name = "";
    info.applicationInfo.appIndex = 0;
    abilityInfos.push_back(info);

    hostImpl->GetApplicationLabelInfo(abilityInfos);
    EXPECT_EQ(abilityInfos[0].applicationInfo.label, "");
}

/**
 * @tc.number: BundleBackupService_0100
 * @tc.name: test OnExtension restore with legacy v1 array
 * @tc.desc: 1.restore v1 array format succeeds (shortcut-only path)
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0100, Function | MediumTest | Level1)
{
    const std::string tmpFile = "/data/local/tmp/bms_backup_v1_test.conf";
    std::ofstream ofs(tmpFile, std::ios::trunc);
    ofs << "[]";
    ofs.close();
    int32_t fd = open(tmpFile.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteFileDescriptor(fd));
    std::string extension = "restore";
    // Note: OnRestore closes the fd internally, do not close it here.
    int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    EXPECT_EQ(ret, ERR_OK);
    (void)remove(tmpFile.c_str());
}

/**
 * @tc.number: BundleBackupService_0101
 * @tc.name: test OnExtension restore rejects unsupported version
 * @tc.desc: 1.version 3 object rejected with INVALID_JSON_STRUCTURE
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0101, Function | MediumTest | Level1)
{
    const std::string tmpFile = "/data/local/tmp/bms_backup_v3_test.conf";
    std::ofstream ofs(tmpFile, std::ios::trunc);
    ofs << "{\"version\":3,\"shortcuts\":[],\"enterpriseResignCerts\":[]}";
    ofs.close();
    int32_t fd = open(tmpFile.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteFileDescriptor(fd));
    std::string extension = "restore";
    int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE);
    (void)remove(tmpFile.c_str());
}

/**
 * @tc.number: BundleBackupService_0102
 * @tc.name: test OnExtension backup then restore round trip
 * @tc.desc: 1.backup produces the v3 marker-array conf; restoring it succeeds
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0102, Function | MediumTest | Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::string extension = "backup";
    int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    EXPECT_EQ(ret, ERR_OK);
    const std::string backupFile = "/data/service/el1/public/bms/bundle_manager_service/backup_config.conf";
    // The written file must be a v3 marker array, not the v2 object. Read it before the
    // restore, because the restore removes the file after loading it.
    std::ifstream ifs(backupFile);
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    nlohmann::json parsed = nlohmann::json::parse(content, nullptr, false);
    ASSERT_FALSE(parsed.is_discarded());
    ASSERT_TRUE(parsed.is_array());
    auto service = DelayedSingleton<BundleBackupService>::GetInstance();
    ASSERT_NE(service, nullptr);
    EXPECT_TRUE(service->IsBackupVersionMarker(parsed.at(0)));
    int32_t fd = open(backupFile.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    MessageParcel restoreData;
    MessageParcel restoreReply;
    ASSERT_TRUE(restoreData.WriteFileDescriptor(fd));
    extension = "restore";
    ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, restoreData, restoreReply);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BundleBackupService_0300
 * @tc.name: test OnExtension restore with v3 marker-array envelope
 * @tc.desc: 1.marker + shortcut + wrapped cert + unknown element: shortcuts restore to
 *           RDB (content-level assertion), unknown element dropped, ERR_OK
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0300, Function | MediumTest | Level1)
{
    const std::string tmpFile = "/data/local/tmp/bms_backup_v3_marker_test.conf";
    std::ofstream ofs(tmpFile, std::ios::trunc);
    ofs << "[{\"__version__\":3},"
        << "{\"BUNDLE_NAME\":\"com.example.restore.test\",\"SHORTCUT_ID\":\"id1\","
        << "\"USER_ID\":100,\"APP_INDEX\":0,\"SHORTCUT_INFO\":{}},"
        << "{\"enterpriseResignCerts\":{\"userId\":100,\"certificateAlias\":\"a.cer\","
        << "\"certificateContent\":\"QUJD\"}},"
        << "{\"unknownElement\":\"forward-compat-drop\"}]";
    ofs.close();
    int32_t fd = open(tmpFile.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteFileDescriptor(fd));
    std::string extension = "restore";
    // Note: OnRestore closes the fd internally, do not close it here.
    int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    EXPECT_EQ(ret, ERR_OK);
    (void)remove(tmpFile.c_str());
    // Content-level assertion: a whole-segment silent drop would also return ERR_OK
    // (UpdateAllShortcuts([]) == true), so the restored row must be checked in the RDB.
    const std::string bundleName = "com.example.restore.test";
    ShortcutDataStorageRdb storage;
    nlohmann::json rows = nlohmann::json::array();
    EXPECT_TRUE(storage.GetAllTableDataToJson(rows));
    bool found = false;
    for (const auto &row : rows) {
        if (row.is_object() && row.contains(ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY) &&
            row.at(ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY).is_string() &&
            row.at(ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY).get<std::string>() == bundleName &&
            row.contains(ServiceConstants::BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY) &&
            row.at(ServiceConstants::BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY).is_string() &&
            row.at(ServiceConstants::BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY).get<std::string>() == "id1") {
            found = true;
            break;
        }
    }
    EXPECT_TRUE(found);
    EXPECT_TRUE(storage.DeleteDesktopShortcutInfo(bundleName, Constants::START_USERID, 0));
}

/**
 * @tc.number: BundleBackupService_0301
 * @tc.name: test OnExtension restore rejects duplicate version markers
 * @tc.desc: 1.two marker elements rejected with INVALID_JSON_STRUCTURE
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0301, Function | MediumTest | Level1)
{
    const std::string tmpFile = "/data/local/tmp/bms_backup_v3_dup_marker_test.conf";
    std::ofstream ofs(tmpFile, std::ios::trunc);
    ofs << "[{\"__version__\":3},{\"__version__\":3}]";
    ofs.close();
    int32_t fd = open(tmpFile.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteFileDescriptor(fd));
    std::string extension = "restore";
    int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE);
    (void)remove(tmpFile.c_str());
}

/**
 * @tc.number: BundleBackupService_0302
 * @tc.name: test OnExtension restore rejects unsupported marker versions
 * @tc.desc: 1.marker version 4, a value beyond the int32 range and a negative value are
 *           all rejected with INVALID_JSON_STRUCTURE
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0302, Function | MediumTest | Level1)
{
    const std::string tmpFile = "/data/local/tmp/bms_backup_v4_marker_test.conf";
    const std::string rejectedVersions[] = {"4", "18446744073709551615", "-1"};
    for (const auto &version : rejectedVersions) {
        std::ofstream ofs(tmpFile, std::ios::trunc);
        ofs << "[{\"__version__\":" << version << "}]";
        ofs.close();
        int32_t fd = open(tmpFile.c_str(), O_RDONLY);
        ASSERT_GE(fd, 0);
        MessageParcel data;
        MessageParcel reply;
        ASSERT_TRUE(data.WriteFileDescriptor(fd));
        std::string extension = "restore";
        int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
        EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE) << "version: " << version;
    }
    (void)remove(tmpFile.c_str());
}

/**
 * @tc.number: BundleBackupService_0303
 * @tc.name: test SplitBackupArray routing and the five-key guard
 * @tc.desc: 1.marker/shortcut/cert/unknown routing, cert unwrapped from its element;
 *           2.guard negative matrix; 3.old-device replay: only the shortcut survives
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0303, Function | MediumTest | Level1)
{
    auto service = DelayedSingleton<BundleBackupService>::GetInstance();
    ASSERT_NE(service, nullptr);
    ASSERT_NE(service->dataMgr_, nullptr);
    nlohmann::json marker = nlohmann::json::object();
    marker[ServiceConstants::BACKUP_MARKER_VERSION_KEY] = ServiceConstants::BACKUP_MARKER_FORMAT_VERSION;
    nlohmann::json shortcut = {
        {ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY, "com.example.route.test"},
        {ServiceConstants::BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY, "id1"},
        {ServiceConstants::BACKUP_SHORTCUT_ENTRY_USER_ID_KEY, 100},
        {ServiceConstants::BACKUP_SHORTCUT_ENTRY_APP_INDEX_KEY, 0},
        {ServiceConstants::BACKUP_SHORTCUT_ENTRY_INFO_KEY, nlohmann::json::object()},
    };
    nlohmann::json cert = {
        {ServiceConstants::BACKUP_CERT_USER_ID_KEY, 100},
        {ServiceConstants::BACKUP_CERT_ALIAS_KEY, "a.cer"},
        {ServiceConstants::BACKUP_CERT_CONTENT_KEY, "QUJD"},
    };
    nlohmann::json certElement = nlohmann::json::object();
    certElement[ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY] = cert;
    // A cert element whose wrapper has the wrong type must be treated as unknown.
    nlohmann::json brokenCertElement = nlohmann::json::object();
    brokenCertElement[ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY] = "not-an-object";
    nlohmann::json array = nlohmann::json::array({marker, shortcut, certElement, brokenCertElement,
        nlohmann::json {{"unknownElement", "drop"}}});
    nlohmann::json shortcuts;
    nlohmann::json certs;
    service->SplitBackupArray(array, shortcuts, certs);
    ASSERT_EQ(shortcuts.size(), static_cast<size_t>(1));
    EXPECT_EQ(shortcuts.at(0).at(ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY).get<std::string>(),
        "com.example.route.test");
    ASSERT_EQ(certs.size(), static_cast<size_t>(1));
    EXPECT_EQ(certs.at(0).at(ServiceConstants::BACKUP_CERT_ALIAS_KEY).get<std::string>(), "a.cer");

    // Five-key guard negative matrix: each required key missing, and one wrong type.
    EXPECT_FALSE(service->IsValidShortcutBackupEntry(nlohmann::json("scalar")));
    const std::string keys[] = {
        ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY,
        ServiceConstants::BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY,
        ServiceConstants::BACKUP_SHORTCUT_ENTRY_USER_ID_KEY,
        ServiceConstants::BACKUP_SHORTCUT_ENTRY_APP_INDEX_KEY,
        ServiceConstants::BACKUP_SHORTCUT_ENTRY_INFO_KEY,
    };
    for (const auto &key : keys) {
        nlohmann::json broken = shortcut;
        broken.erase(key);
        EXPECT_FALSE(service->IsValidShortcutBackupEntry(broken));
    }
    nlohmann::json wrongType = shortcut;
    wrongType[ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY] = 123;
    EXPECT_FALSE(service->IsValidShortcutBackupEntry(wrongType));

    // Old-device replay: an old FilterShortcutJson erases every element without a
    // BUNDLE_NAME string key (marker/cert/unknown) and keeps the shortcut.
    nlohmann::json replay = array;
    service->dataMgr_->FilterShortcutJson(replay);
    ASSERT_EQ(replay.size(), static_cast<size_t>(1));
    EXPECT_EQ(replay.at(0).at(ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY).get<std::string>(),
        "com.example.route.test");
}

/**
 * @tc.number: BundleBackupService_0304
 * @tc.name: test OnBackup writes the v3 marker-array envelope
 * @tc.desc: 1.the output is an array whose first element is the version marker;
 *           2.every other element is a valid shortcut element or a wrapped cert element
 */
HWTEST_F(BmsBundleManagerTest, BundleBackupService_0304, Function | MediumTest | Level1)
{
    auto service = DelayedSingleton<BundleBackupService>::GetInstance();
    ASSERT_NE(service, nullptr);
    nlohmann::json backup = nlohmann::json::object();
    service->OnBackup(backup);
    ASSERT_TRUE(backup.is_array());
    ASSERT_GE(backup.size(), static_cast<size_t>(1));
    ASSERT_TRUE(service->IsBackupVersionMarker(backup.at(0)));
    EXPECT_EQ(backup.at(0).at(ServiceConstants::BACKUP_MARKER_VERSION_KEY).get<int32_t>(),
        ServiceConstants::BACKUP_MARKER_FORMAT_VERSION);
    for (size_t i = 1; i < backup.size(); ++i) {
        EXPECT_TRUE(service->IsValidShortcutBackupEntry(backup.at(i)) ||
            service->IsEnterpriseCertBackupEntry(backup.at(i))) << "unexpected element at " << i;
        EXPECT_FALSE(service->IsBackupVersionMarker(backup.at(i)));
    }
}

/**
 * @tc.number: GetApplicationLabelInfo_0003
 * @tc.name: GetApplicationLabelInfo_0003
 * @tc.desc: Test GetApplicationLabelInfo with empty bundle name
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabelInfo_0003, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<AbilityInfo> abilityInfos;
    AbilityInfo info;
    info.applicationInfo.bundleName = "bundleName";
    info.applicationInfo.name = "appName";
    info.applicationInfo.appIndex = 0;
    abilityInfos.push_back(info);

    hostImpl->GetApplicationLabelInfo(abilityInfos);
    EXPECT_EQ(abilityInfos[0].applicationInfo.label, info.applicationInfo.bundleName);
}

/**
 * @tc.number: BundleMgrService_0100
 * @tc.name: test BundleMgrService
 * @tc.desc: 1.test OnExtension
 */
HWTEST_F(BmsBundleManagerTest, BundleMgrService_0100, Function | MediumTest | Level1)
{
    std::string extension = "backup";
    MessageParcel data;
    MessageParcel reply;
    int32_t ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    #ifdef USE_EXTENSION_DATA
    EXPECT_EQ(ret, 0);
    #else
    EXPECT_EQ(ret, 0);
    #endif
    extension = "restore";
    ret = DelayedSingleton<BundleMgrService>::GetInstance()->OnExtension(extension, data, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER);
}

/**
 * @tc.number: ReportDataPartitionUsageEvent_0100
 * @tc.name: test ReportDataPartitionUsageEvent
 * @tc.desc: 1.test ReportDataPartitionUsageEvent
 */
HWTEST_F(BmsBundleManagerTest, ReportDataPartitionUsageEvent_0100, Function | MediumTest | Level1)
{
    EventReport::ReportDataPartitionUsageEvent();
    std::string path1 = "/data";
    auto ret = BundleFileUtil::IsReportDataPartitionUsageEvent(path1);
    EXPECT_FALSE(ret);
    std::string path2 = "dataErrorTest";
    ret = BundleFileUtil::IsReportDataPartitionUsageEvent(path2);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetPluginHapModuleInfo_0001
 * @tc.name: test GetPluginHapModuleInfo
 * @tc.desc: 1.test GetPluginHapModuleInfo
 */
HWTEST_F(BmsBundleManagerTest, GetPluginHapModuleInfo_0001, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string hostBundleName = "test";
    std::string pluginBundleName = "plugin";
    std::string pluginModuleName = "module";
    int32_t userId = 10;
    HapModuleInfo hapModuleInfo;
    auto ret = hostImpl->GetPluginHapModuleInfo(hostBundleName, pluginBundleName,
        pluginModuleName, userId, hapModuleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetBundleInfosV9_0001
 * @tc.name: test GetBundleInfosV9 proxy
 * @tc.desc: 1.query bundle infos success
 */
HWTEST_F(BmsBundleManagerTest, GetBundleInfosV9_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret1 = hostImpl->GetBundleInfosV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT), bundleInfos, USERID);
    EXPECT_EQ(ret1, ERR_OK);

    ErrCode ret2 = hostImpl->GetBundleInfosV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT), bundleInfos, USERID);
    EXPECT_EQ(ret2, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetBundleInfoV9_0003
 * @tc.name: test GetBundleInfoV9 proxy
 * @tc.desc: 1.query bundle info success
 */
HWTEST_F(BmsBundleManagerTest, GetBundleInfoV9_0003, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    BundleInfo bundleInfo;
    ErrCode ret1 = hostImpl->GetBundleInfoV9(BUNDLE_BACKUP_NAME,
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ENTRY_MODULE), bundleInfo, USERID);
    EXPECT_EQ(bundleInfo.hapModuleInfos.size(), 1);
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].moduleType, ModuleType::ENTRY);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: ImplicitQueryAbilityInfosWithDefault_0001
 * @tc.name: test ImplicitQueryAbilityInfosWithDefault in HostImpl
 * @tc.desc: 1.system run normally
 *           2.want param is empty
 */
HWTEST_F(BmsBundleManagerTest, ImplicitQueryAbilityInfosWithDefault_0001, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string fileType = "general.general";
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfos;
    AAFwk::Want want;
    want.SetType(fileType);
    want.SetAction(ACTION_VIEW_DATA);
    want.SetUri(FILE_URI);
    ErrCode ret = hostImpl->ImplicitQueryAbilityInfosWithDefault(want, launcherAbilityResourceInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_INFO_NOT_FOUND);
}

/**
 * @tc.number: ImplicitQueryAbilityInfosWithDefault_0002
 * @tc.name: test ImplicitQueryAbilityInfosWithDefault in HostImpl
 * @tc.desc: 1.dataMgr is null
 */
HWTEST_F(BmsBundleManagerTest, ImplicitQueryAbilityInfosWithDefault_0002, Function | SmallTest | Level0)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();

    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    std::string fileType = "text/html";
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfos;
    AAFwk::Want want;
    want.SetType(fileType);
    want.SetAction(ACTION_VIEW_DATA);
    want.SetUri(FILE_URI);
    ErrCode ret = hostImpl->ImplicitQueryAbilityInfosWithDefault(want, launcherAbilityResourceInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
    EXPECT_EQ(launcherAbilityResourceInfos.size(), 0);
}

/**
 * @tc.number: QueryAbilityInfosV9_3000
 * @tc.name: test QueryAbilityInfosV9
 * @tc.desc: 1.explicit query ability infos
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfosV9_3000, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "MainAbility", "");
    want.SetElement(elementName);

    std::vector<AbilityInfo> abilityInfos;

    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_EXCLUDE_EXT);
    ErrCode ret = localBundleMgrHostImpl->QueryAbilityInfosV9(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfo_1000
 * @tc.name: test QueryAbilityInfo
 * @tc.desc: 1.explicit query ability info
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfo_1000, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "MainAbility", "");
    want.SetElement(elementName);

    AbilityInfo abilityInfo;

    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_EXCLUDE_EXT);
    ErrCode ret = localBundleMgrHostImpl->QueryAbilityInfo(want, flags, INVALID_USERID, abilityInfo);
    EXPECT_EQ(ret, false);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryAbilityInfos_1000
 * @tc.name: test QueryAbilityInfos
 * @tc.desc: 1.explicit query ability infos
 */
HWTEST_F(BmsBundleManagerTest, QueryAbilityInfos_1000, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "MainAbility", "");
    want.SetElement(elementName);

    std::vector<AbilityInfo> abilityInfos;

    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_EXCLUDE_EXT);
    ErrCode ret = localBundleMgrHostImpl->QueryAbilityInfos(want, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, true);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BatchQueryAbilityInfos_1000
 * @tc.name: test BatchQueryAbilityInfos_
 * @tc.desc: 1.explicit query ability infos
 */
HWTEST_F(BmsBundleManagerTest, BatchQueryAbilityInfos_1000, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "MainAbility", "");
    want.SetElement(elementName);

    std::vector<AbilityInfo> abilityInfos;

    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_EXCLUDE_EXT);
    ErrCode ret = localBundleMgrHostImpl->BatchQueryAbilityInfos({want}, flags, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: ImplicitQueryInfos_1000
 * @tc.name: test ImplicitQueryInfos
 * @tc.desc: 1.explicit query ability infos
 */
HWTEST_F(BmsBundleManagerTest, ImplicitQueryInfos_1000, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);
    AAFwk::Want want;
    ElementName elementName("", BUNDLE_BACKUP_NAME, "MainAbility", "");
    want.SetElement(elementName);

    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool findDefaultApp = false;
    int32_t flags =
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_EXCLUDE_EXT);
    ErrCode ret = localBundleMgrHostImpl->ImplicitQueryInfos(want, flags, USERID, true, abilityInfos,
        extensionInfos, findDefaultApp);
    EXPECT_EQ(ret, false);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetBundleInfo_0001
 * @tc.name: test GetBundleInfo
 * @tc.desc: 1.query bundle info success
 */
HWTEST_F(BmsBundleManagerTest, GetBundleInfo_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = hostImpl->GetBundleInfo(BUNDLE_BACKUP_NAME, flags, bundleInfo, USERID);
    EXPECT_EQ(ret, true);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetBundleInfoV9_0001
 * @tc.name: test GetBundleInfoV9
 * @tc.desc: 1.query bundle info success
 */
HWTEST_F(BmsBundleManagerTest, GetBundleInfoV9_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = hostImpl->GetBundleInfoV9(BUNDLE_BACKUP_NAME, flags, bundleInfo, USERID);
    EXPECT_EQ(ret, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BatchGetBundleInfo_0001
 * @tc.name: test BatchGetBundleInfo
 * @tc.desc: 1.query bundle info success
 */
HWTEST_F(BmsBundleManagerTest, BatchGetBundleInfo_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<BundleInfo> bundleInfos;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = hostImpl->BatchGetBundleInfo({BUNDLE_BACKUP_NAME}, flags, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetBundleInfos_0001
 * @tc.name: test GetBundleInfos
 * @tc.desc: 1.query bundle infos success
 */
HWTEST_F(BmsBundleManagerTest, GetBundleInfos_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<BundleInfo> bundleInfos;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = hostImpl->GetBundleInfos(flags, bundleInfos, USERID);
    EXPECT_EQ(ret, true);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetBundleInfosV9_0002
 * @tc.name: test GetBundleInfosV9
 * @tc.desc: 1.query bundle infos v9 success
 */
HWTEST_F(BmsBundleManagerTest, GetBundleInfosV9_0002, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::vector<BundleInfo> bundleInfos;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = hostImpl->GetBundleInfosV9(flags, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetCloneBundleInfoExt_0001
 * @tc.name: test GetCloneBundleInfoExt
 * @tc.desc: 1.query bundle infos success
 */
HWTEST_F(BmsBundleManagerTest, GetCloneBundleInfoExt_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = hostImpl->GetCloneBundleInfoExt(BUNDLE_BACKUP_NAME, flags, 0, INVALID_USERID, bundleInfo);
    EXPECT_NE(ret, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetPluginExtensionInfo_0100
 * @tc.name: test GetPluginExtensionInfo
 * @tc.desc: get dataMgr success, bundle not found
 */
HWTEST_F(BmsBundleManagerTest, GetPluginExtensionInfo_0100, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string hostBundleName = "test";;
    AAFwk::Want want;
    int32_t userId = 0;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->GetPluginExtensionInfo(hostBundleName, want, userId, extensionInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetPluginExtensionInfo_0200
 * @tc.name: test GetPluginExtensionInfo
 * @tc.desc: test is not bundle self calling
 */
HWTEST_F(BmsBundleManagerTest, GetPluginExtensionInfo_0200, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    auto dataMgr = hostImpl->GetDataMgrFromService();
    EXPECT_NE(dataMgr, nullptr);
    setuid(Constants::FOUNDATION_UID);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    int32_t userId = dataMgr->GetUserIdByUid(callingUid);
    std::string hostBundleName = "test";;
    AAFwk::Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->GetPluginExtensionInfo(hostBundleName, want, userId, extensionInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    setuid(Constants::ROOT_UID);
}

/**
 * @tc.number: BundleUtil_0001
 * @tc.name: Test CheckFilePath
 * @tc.desc: 1.Test the CheckFilePath
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0001, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    std::string realPath;
    ErrCode res = BundleUtil::CheckFilePath(bundlePath, realPath);
    EXPECT_EQ(res, ERR_OK);

    bundlePath += "bundle.hsp";
    res = BundleUtil::CheckFilePath(bundlePath, realPath);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL);

    bundlePath += "bundle.hqf";
    res = BundleUtil::CheckFilePath(bundlePath, realPath);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL);

    bundlePath += "bundle.sig";
    res = BundleUtil::CheckFilePath(bundlePath, realPath);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL);

    bundlePath = RESOURCE_ROOT_PATH;
    res = BundleUtil::CheckFilePath(bundlePath, realPath);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleUtil_0002
 * @tc.name: Test IsExistDirNoLog
 * @tc.desc: 1.Test the IsExistDirNoLog
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0002, Function | MediumTest | Level1)
{
    std::string bundlePath;
    bool res = BundleUtil::IsExistDirNoLog(bundlePath);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: BundleUtil_0003
 * @tc.name: Test IsPathInformationConsistent
 * @tc.desc: 1.Test the IsPathInformationConsistent
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0003, Function | MediumTest | Level1)
{
    std::string bundlePath;
    int32_t uid = -1;
    int32_t gid = -1;
    bool res = BundleUtil::IsPathInformationConsistent(bundlePath, uid, gid);
    EXPECT_EQ(res, false);

    bundlePath = "testPath";
    res = BundleUtil::IsPathInformationConsistent(bundlePath, uid, gid);
    EXPECT_EQ(res, false);

    bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    res = BundleUtil::IsPathInformationConsistent(bundlePath, uid, gid);
    EXPECT_EQ(res, false);

    uid = getuid();
    res = BundleUtil::IsPathInformationConsistent(bundlePath, uid, gid);
    EXPECT_EQ(res, false);

    gid = getgid();
    uid = -1;
    res = BundleUtil::IsPathInformationConsistent(bundlePath, uid, gid);
    EXPECT_EQ(res, false);

    uid = getuid();
    res = BundleUtil::IsPathInformationConsistent(bundlePath, uid, gid);
    EXPECT_EQ(res, true);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleUtil_0004
 * @tc.name: Test CalculateFileSize
 * @tc.desc: 1.Test the CalculateFileSize
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0004, Function | MediumTest | Level1)
{
    std::string bundlePath;
    int64_t res = BundleUtil::CalculateFileSize(bundlePath);
    EXPECT_EQ(res, 0);
}

/**
 * @tc.number: BundleUtil_0005
 * @tc.name: Test RenameFile
 * @tc.desc: 1.Test the RenameFile
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0005, Function | MediumTest | Level1)
{
    std::string oldPath = RESOURCE_ROOT_PATH + "source.txt";
    std::string newPath = RESOURCE_ROOT_PATH + "test.txt";
    std::string content = "test";
    {
        std::ofstream file(newPath);
        ASSERT_TRUE(file.is_open());
        file << content;
        file.close();
    }
    chmod(newPath.c_str(), 0444);
    bool res = BundleUtil::RenameFile(oldPath, newPath);
    EXPECT_EQ(res, false);
    chmod(newPath.c_str(), 0644);

    {
        std::ofstream file1(oldPath);
        ASSERT_TRUE(file1.is_open());
        file1 << content;
        file1.close();
    }
    res = BundleUtil::RenameFile(oldPath, newPath);
    EXPECT_EQ(res, true);
    res = BundleUtil::DeleteDir(oldPath);
    EXPECT_EQ(res, true);
    res = BundleUtil::DeleteDir(newPath);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: BundleUtil_0006
 * @tc.name: Test CreateDir
 * @tc.desc: 1.Test the CreateDir
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0006, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + "test.txt";
    std::string content = "test";
    {
        std::ofstream file(bundlePath);
        ASSERT_TRUE(file.is_open());
        file << content;
        file.close();
    }
    chmod(bundlePath.c_str(), 0644);
    bool res = BundleUtil::CreateDir(bundlePath);
    EXPECT_EQ(res, true);
    res = BundleUtil::DeleteDir(bundlePath);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: BundleUtil_0007
 * @tc.name: Test RevertToRealPath with invalid path or bundleName
 * @tc.desc: 1.Test the RevertToRealPath
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0007, Function | MediumTest | Level1)
{
    std::string sandBoxPath;
    std::string bundleName;
    std::string realPath;
    bool res = BundleUtil::RevertToRealPath(sandBoxPath, bundleName, realPath);
    EXPECT_EQ(res, false);
    res = BundleUtil::RevertToRealPath(sandBoxPath, BUNDLE_NAME, realPath);
    EXPECT_EQ(res, false);
    sandBoxPath = RESOURCE_ROOT_PATH;
    res = BundleUtil::RevertToRealPath(sandBoxPath, bundleName, realPath);
    EXPECT_EQ(res, false);
    res = BundleUtil::RevertToRealPath(sandBoxPath, BUNDLE_NAME, realPath);
    EXPECT_EQ(res, false);

    sandBoxPath =
        std::string(ServiceConstants::APP_INSTALL_SANDBOX_PATH) + std::string(ServiceConstants::SANDBOX_DATA_PATH);
    res = BundleUtil::RevertToRealPath(sandBoxPath, bundleName, realPath);
    EXPECT_EQ(res, false);
    sandBoxPath =
        std::string(ServiceConstants::APP_INSTALL_SANDBOX_PATH) + std::string(ServiceConstants::SANDBOX_DATA_PATH);
    res = BundleUtil::RevertToRealPath(sandBoxPath, BUNDLE_NAME, realPath);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: BundleUtil_0008
 * @tc.name: Test RevertToRealPath
 * @tc.desc: 1.Test the RevertToRealPath
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0008, Function | MediumTest | Level1)
{
    std::string sandBoxPath = RESOURCE_ROOT_PATH;
    std::string bundleName;
    std::string realPath;
    bool res = BundleUtil::RevertToRealPath(sandBoxPath, bundleName, realPath);
    EXPECT_EQ(res, false);
    res = BundleUtil::RevertToRealPath(sandBoxPath, BUNDLE_NAME, realPath);
    EXPECT_EQ(res, false);
    sandBoxPath = sandBoxPath +
        std::string(ServiceConstants::APP_INSTALL_SANDBOX_PATH) + std::string(ServiceConstants::SANDBOX_DATA_PATH);
    res = BundleUtil::RevertToRealPath(sandBoxPath, BUNDLE_NAME, realPath);
    EXPECT_EQ(res, false);
    sandBoxPath =
        std::string(ServiceConstants::APP_INSTALL_SANDBOX_PATH) + std::string(ServiceConstants::SANDBOX_DATA_PATH);
    res = BundleUtil::RevertToRealPath(sandBoxPath, BUNDLE_NAME, realPath);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: BundleUtil_0009
 * @tc.name: Test IsSandBoxPath
 * @tc.desc: 1.Test the IsSandBoxPath
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0009, Function | MediumTest | Level1)
{
    std::string sandBoxPath;
    bool res = BundleUtil::IsSandBoxPath(sandBoxPath);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: BundleUtil_0010
 * @tc.name: Test ExtractGroupIdByDevelopId
 * @tc.desc: 1.Test the ExtractGroupIdByDevelopId
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0010, Function | MediumTest | Level1)
{
    std::string developerId = "test";
    std::string res = BundleUtil::ExtractGroupIdByDevelopId(developerId);
    EXPECT_EQ(res, developerId);
    developerId = ".test";
    res = BundleUtil::ExtractGroupIdByDevelopId(developerId);
    EXPECT_EQ(res, "test");
}

/**
 * @tc.number: BundleUtil_0011
 * @tc.name: Test ExtractNumberFromString
 * @tc.desc: 1.Test the ExtractNumberFromString
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0011, Function | MediumTest | Level1)
{
    nlohmann::json jsonObject;
    std::string key = "test";
    int32_t number = 100;
    jsonObject[key] = number;
    auto res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 0);
    jsonObject[key] = "";
    res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 0);
    std::string longString(Constants::MAX_JSON_STRING_LENGTH + 1, 'a');
    jsonObject[key] = longString;
    res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 0);

    std::string keyValue = "test";
    jsonObject[key] = keyValue;
    res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 0);
    keyValue = "test:";
    jsonObject[key] = keyValue;
    res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 0);
    keyValue = "test:12345";
    jsonObject[key] = keyValue;
    res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 12345);
    keyValue = "test:notNumber";
    jsonObject[key] = keyValue;
    res = BundleUtil::ExtractNumberFromString(jsonObject, key);
    EXPECT_EQ(res, 0);
}

/**
 * @tc.number: BundleUtil_0012
 * @tc.name: Test StrToUint32 when string format is invalid
 * @tc.desc: 1.Test the StrToUint32
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0012, Function | MediumTest | Level1)
{
    std::string str = "";
    uint32_t value;
    bool res = BundleUtil::StrToUint32(str, value);
    EXPECT_FALSE(res);
    str = "test";
    res = BundleUtil::StrToUint32(str, value);
    EXPECT_FALSE(res);
    
    str = "12 123";
    res = BundleUtil::StrToUint32(str, value);
    EXPECT_FALSE(res);
    str = "123abc";
    res = BundleUtil::StrToUint32(str, value);
    EXPECT_FALSE(res);
    str = "-123";
    res = BundleUtil::StrToUint32(str, value);
    EXPECT_FALSE(res);
    str = "4294967296";
    res = BundleUtil::StrToUint32(str, value);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BundleUtil_0013
 * @tc.name: Test ExtractStringFromJson
 * @tc.desc: 1.Test the ExtractStringFromJson
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0013, Function | MediumTest | Level1)
{
    nlohmann::json jsonObject;
    std::string key = "keyString";
    int32_t number = 0;
    jsonObject[key] = number;
    std::string res = BundleUtil::ExtractStringFromJson(jsonObject, key);
    EXPECT_EQ(res, DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE);
    jsonObject[key] = EMPTY_STRING;
    res = BundleUtil::ExtractStringFromJson(jsonObject, key);
    EXPECT_EQ(res, DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE);
    std::string longString(Constants::MAX_JSON_STRING_LENGTH + 1, 'a');
    jsonObject[key] = longString;
    res = BundleUtil::ExtractStringFromJson(jsonObject, key);
    EXPECT_EQ(res, DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE);
}

/**
 * @tc.number: BundleUtil_0014
 * @tc.name: Test ParseMapFromJson
 * @tc.desc: 1.Test the ParseMapFromJson
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0014, Function | MediumTest | Level1)
{
    std::unordered_map<std::string, std::string> result;
    std::string jsonStr = "";
    result = BundleUtil::ParseMapFromJson(jsonStr);
    EXPECT_EQ(result.size(), 0);

    jsonStr = R"({"key": "value" invalid part})";
    result = BundleUtil::ParseMapFromJson(jsonStr);
    EXPECT_EQ(result.size(), 0);
    
    jsonStr = R"(["item1", "item2", "item3"])";
    result = BundleUtil::ParseMapFromJson(jsonStr);
    EXPECT_EQ(result.size(), 0);
}

/**
 * @tc.number: BundleUtil_0015
 * @tc.name: Test GetEnterpriseReSignatureCert when dir can not be opened
 * @tc.desc: 1.Test the GetEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0015, Function | MediumTest | Level1)
{
    std::vector<std::string> certificateAlias;
    ErrCode result = BundleUtil::GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(certificateAlias.size(), 0);

    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH;
    OHOS::ForceCreateDirectory(certPath);
    std::string content = "test";
    {
        std::ofstream file(certPath + std::to_string(USERID));
        ASSERT_TRUE(file.is_open());
        file << content;
        file.close();
    }
    result = BundleUtil::GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(result, ERR_APPEXECFWK_ENTERPRISE_CERT_OPEN_DIR_FAILED);
    EXPECT_EQ(certificateAlias.size(), 0);
    bool res = BundleUtil::DeleteDir(certPath);
    EXPECT_EQ(res, true);
    
    OHOS::ForceCreateDirectory(certPath + std::to_string(USERID));
    result = BundleUtil::GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(certificateAlias.size(), 0);
    res = BundleUtil::DeleteDir(std::string(ServiceConstants::HAP_COPY_PATH) + "/certificates");
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: BundleUtil_0016
 * @tc.name: Test GetEnterpriseReSignatureCert
 * @tc.desc: 1.Test the GetEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0016, Function | MediumTest | Level1)
{
    std::vector<std::string> certificateAlias;
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + std::to_string(USERID);
    OHOS::ForceCreateDirectory(certPath);
    std::string filePath = certPath + "/file.cer";
    std::string content = "test";
    {
        std::ofstream file(filePath);
        ASSERT_TRUE(file.is_open());
        file << content;
        file.close();
    }

    std::string invalidPath = certPath + "/file.invalid";
    {
        std::ofstream file1(invalidPath);
        ASSERT_TRUE(file1.is_open());
        file1 << content;
        file1.close();
    }
    ErrCode result = BundleUtil::GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(certificateAlias.size(), 1);
    bool res = BundleUtil::DeleteDir(std::string(ServiceConstants::HAP_COPY_PATH) + "/certificates");
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: BundleUtil_0017
 * @tc.name: Test GetPathsToSetContext
 * @tc.desc: 1.Test the GetPathsToSetContext
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0017, Function | MediumTest | Level1)
{
    std::vector<std::string> paths;
    std::string bundleName = BUNDLE_NAME;
    int32_t appIndex = 0;
    int32_t userId = USERID;
    paths = BundleUtil::GetPathsToSetContext(bundleName, userId, appIndex);
    EXPECT_EQ(paths.size(), 11);
    EXPECT_EQ(paths[0], BUNDLE_CODE_DIR);

    appIndex = 1;
    paths = BundleUtil::GetPathsToSetContext(bundleName, userId, appIndex);
    EXPECT_EQ(paths.size(), 10);
}

/**
 * @tc.number: BundleUtil_0018
 * @tc.name: Test CheckFilePath
 * @tc.desc: 1.Test the CheckFilePath
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0018, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    const int64_t fileSize = -1;
    ErrCode res = BundleUtil::CheckFileSize(bundlePath, fileSize);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleUtil_0019
 * @tc.name: Test CheckSystemSize
 * @tc.desc: 1.Test the CheckSystemSize
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0019, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    std::string diskPath = "/data/notExist";
    bool res = BundleUtil::CheckSystemSize(bundlePath, diskPath);
    EXPECT_EQ(res, false);

    res = BundleUtil::CheckSystemFreeSize(diskPath, -1);
    EXPECT_EQ(res, false);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: BundleUtil_0020
 * @tc.name: Test CreateInstallTempDir
 * @tc.desc: 1.Test the CreateInstallTempDir
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0020, Function | MediumTest | Level1)
{
    uint32_t installId = 0;
    DirType dirType = DirType::ABC_FILE_DIR;
    std::string res = BundleUtil::CreateInstallTempDir(installId, dirType);
    std::string basePath = std::string(ServiceConstants::HAP_COPY_PATH) + "/";
    EXPECT_TRUE(res.find(basePath + "abc_files") != std::string::npos);

    dirType = DirType::EXT_PROFILE_DIR;
    res = BundleUtil::CreateInstallTempDir(installId, dirType);
    EXPECT_TRUE(res.find(basePath + "ext_profile") != std::string::npos);
    bool result = BundleUtil::DeleteDir(std::string(ServiceConstants::HAP_COPY_PATH) + "/abc_files");
    EXPECT_EQ(result, true);
    result = BundleUtil::DeleteDir(std::string(ServiceConstants::HAP_COPY_PATH) + "/ext_profile");
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundleUtil_0021
 * @tc.name: Test CreateFileDescriptor & CreateFileDescriptorForReadOnly when path is too long
 * @tc.desc: 1.Test the CreateInstallTempDir & CreateFileDescriptorForReadOnly
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0021, Function | MediumTest | Level1)
{
    long long offset = 0;
    std::string longPath(ServiceConstants::PATH_MAX_SIZE + 1, 'a');
    int32_t res = BundleUtil::CreateFileDescriptor(longPath, offset);
    EXPECT_EQ(res, -1);

    res = BundleUtil::CreateFileDescriptorForReadOnly(longPath, offset);
    EXPECT_EQ(res, -1);
}

/**
 * @tc.number: BundleUtil_0022
 * @tc.name: Test CopyFileFast
 * @tc.desc: 1.Test the CopyFileFast
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0022, Function | MediumTest | Level1)
{
    std::string sourcePath = "";
    std::string destPath = "";
    bool needFsync = false;
    bool res = BundleUtil::CopyFileFast(sourcePath, destPath, needFsync);
    EXPECT_FALSE(res);

    sourcePath = "sourcePath";
    res = BundleUtil::CopyFileFast(sourcePath, destPath, needFsync);
    EXPECT_FALSE(res);

    sourcePath = "";
    destPath = "destPath";
    res = BundleUtil::CopyFileFast(sourcePath, destPath, needFsync);
    EXPECT_FALSE(res);

    sourcePath = "sourcePath";
    destPath = "destPath";
    res = BundleUtil::CopyFileFast(sourcePath, destPath, needFsync);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BundleUtil_0023
 * @tc.name: Test GenerateRandomNumbers
 * @tc.desc: 1.Test the GenerateRandomNumbers
 */
HWTEST_F(BmsBundleManagerTest, BundleUtil_0023, Function | MediumTest | Level1)
{
    std::vector<uint8_t> rangeV;
    uint8_t size = 0;
    uint8_t lRange = 0;
    uint8_t rRange = 0;
    rangeV = BundleUtil::GenerateRandomNumbers(size, lRange, rRange);
    EXPECT_EQ(rangeV.size(), 0);
}

/**
 * @tc.number: GetApplicationLabel_0001
 * @tc.name: GetApplicationLabel_0001
 * @tc.desc: Test GetApplicationLabel when dataMgr is nullptr
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabel_0001, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.test";
    int32_t appIndex = 0;
    std::string label;

    // Save current DataMgr and register empty one using RegisterDataMgr
    std::shared_ptr<BundleDataMgr> empty;
    auto savedDataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(empty);

    ErrCode ret = hostImpl->GetApplicationLabel(bundleName, appIndex, label);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    // Restore DataMgr
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(savedDataMgr);
}

/**
 * @tc.number: GetApplicationLabel_0002
 * @tc.name: GetApplicationLabel_0002
 * @tc.desc: Test GetApplicationLabel when bundle not installed
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabel_0002, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.not.exist";
    int32_t appIndex = 0;
    std::string label;
    ErrCode ret = hostImpl->GetApplicationLabel(bundleName, appIndex, label);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetApplicationLabel_0003
 * @tc.name: GetApplicationLabel_0003
 * @tc.desc: Test GetApplicationLabel when BundleResourceProxy is nullptr
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabel_0003, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.test";
    int32_t appIndex = 0;
    std::string label;
    // BundleResourceProxy is nullptr in test environment
    ErrCode ret = hostImpl->GetApplicationLabel(bundleName, appIndex, label);
    // When BundleResourceProxy is nullptr, should return ERR_APPEXECFWK_SERVICE_NOT_READY
    // But since bundle is not installed, it will return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST first
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetApplicationLabel_0004
 * @tc.name: GetApplicationLabel_0004
 * @tc.desc: Test GetApplicationLabel with appIndex for clone app
 */
HWTEST_F(BmsBundleManagerTest, GetApplicationLabel_0004, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.test";
    int32_t appIndex = 1;  // clone app index
    std::string label;
    ErrCode ret = hostImpl->GetApplicationLabel(bundleName, appIndex, label);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetInstalledBundleList_0100
 * @tc.name: test GetInstalledBundleList without permission
 * @tc.desc: 1. system running normally
 *           2. test GetInstalledBundleList permission denied
 */
HWTEST_F(BmsBundleManagerTest, GetInstalledBundleList_0100, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = hostImpl->GetInstalledBundleList(flags, userId, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetInstalledBundleList_0200
 * @tc.name: test GetInstalledBundleList with empty data mgr
 * @tc.desc: 1. system running normally
' *           2. test GetInstalledBundleList when dataMgr is nullptr
 */
HWTEST_F(BmsBundleManagerTest, GetInstalledBundleList_0200, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = hostImpl->GetInstalledBundleList(flags, userId, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetInstalledBundleList_0300
 * @tc.name: test GetInstalledBundleList with negative userId
 * @tc.desc: 1. system running normally
 *           2. test GetInstalledBundleList error handling
 */
HWTEST_F(BmsBundleManagerTest, GetInstalledBundleList_0400, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    uint32_t flags = 0;
    int32_t userId = -1;
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = hostImpl->GetInstalledBundleList(flags, userId, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: SetBundleFirstLaunch_0001
 * @tc.name: test SetBundleFirstLaunch permission denied
 * @tc.desc: 1.calling uid is not foundation uid
 *           2.return ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsBundleManagerTest, SetBundleFirstLaunch_0001, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.test";
    int32_t userId = Constants::DEFAULT_USERID;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;

    // Set uid to non-foundation uid to trigger permission denied
    setuid(Constants::ROOT_UID);
    ErrCode ret = hostImpl->SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: SetBundleFirstLaunch_0002
 * @tc.name: test SetBundleFirstLaunch bundle not exist
 * @tc.desc: 1.calling uid is foundation uid
 *           2.bundle not exist
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleManagerTest, SetBundleFirstLaunch_0002, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    auto dataMgr = hostImpl->GetDataMgrFromService();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "com.example.not.exist";
    int32_t userId = Constants::DEFAULT_USERID;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;

    dataMgr->AddUserId(userId);
    // Set uid to foundation uid
    setuid(Constants::FOUNDATION_UID);
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
    ErrCode ret = hostImpl->SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    setuid(Constants::ROOT_UID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetBundleFirstLaunch_0003
 * @tc.name: test SetBundleFirstLaunch with invalid userId
 * @tc.desc: 1.calling uid is foundation uid
 *           2.userId is invalid
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleManagerTest, SetBundleFirstLaunch_0003, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.test";
    int32_t userId = Constants::INVALID_USERID;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;

    // Set uid to foundation uid
    setuid(Constants::FOUNDATION_UID);
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
    ErrCode ret = hostImpl->SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    setuid(Constants::ROOT_UID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetBundleFirstLaunch_0004
 * @tc.name: test SetBundleFirstLaunch with nullptr dataMgr
 * @tc.desc: 1.calling uid is foundation uid
 *           2.dataMgr is nullptr
 *           3.return ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleManagerTest, SetBundleFirstLaunch_0004, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    std::string bundleName = "com.example.test";
    int32_t userId = Constants::INVALID_USERID;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;
    ClearDataMgr();

    // Set uid to foundation uid
    setuid(Constants::FOUNDATION_UID);
    ErrCode ret = hostImpl->SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    setuid(Constants::ROOT_UID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    ResetDataMgr();
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0100
 * @tc.name: test QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfoByUriOptimal_0100, Function | SmallTest | Level1)
{
    ExtensionAbilityInfo extensionAbilityInfo;
    GetBundleDataMgr()->bundleInfos_.clear();
    bool testRet = GetBundleDataMgr()->QueryExtensionAbilityInfoByUriOptimal(
        "dataability://com.example.hiworld.himusic.UserADataAbility", USERID, extensionAbilityInfo);
    EXPECT_EQ(testRet, false);
    EXPECT_EQ(GetBundleDataMgr()->bundleInfos_.empty(), true);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0200
 * @tc.name: test QueryExtensionAbilityInfoByUriOptimal via hostImpl
 * @tc.desc: 1.system run normally
 *           2.call hostImpl directly
*/
HWTEST_F(BmsBundleManagerTest, QueryExtensionAbilityInfoByUriOptimal_0200, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ExtensionAbilityInfo extensionAbilityInfo;
    bool retBool = hostImpl->QueryExtensionAbilityInfoByUriOptimal("", USERID, extensionAbilityInfo);
    EXPECT_EQ(retBool, false);
}

static InnerBundleInfo CreateDefaultInnerBundleInfo(const std::string &bundleName, int32_t userId)
{
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    ApplicationInfo appInfo;
    appInfo.name = bundleName;
    appInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = userId;
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);

    return innerBundleInfo;
}

/**
 * @tc.number: InnerBundleInfo_GetUid_WithCliSandbox_0100
 * @tc.name: test InnerBundleInfo::GetUid with CLI sandbox app
 * @tc.desc: 1.system run normally
 *           2.test GetUid with CLI sandbox app index
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfo_GetUid_WithCliSandbox_0100, Function | SmallTest | Level1)
{
    auto innerBundleInfo = CreateDefaultInnerBundleInfo(BUNDLE_NAME, USERID);

    // Add CLI sandbox info
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    userInfo.uid = 200100;

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN;
    sandboxInfo.uid = 201000;
    sandboxInfo.accessTokenId = 12345;
    std::string key = InnerBundleUserInfo::AppIndexToKey(sandboxInfo.appIndex);
    userInfo.sandboxInfos[key] = sandboxInfo;

    innerBundleInfo.AddInnerBundleUserInfo(userInfo);

    // Test GetUid with CLI sandbox app index
    int32_t uid = innerBundleInfo.GetUid(USERID, ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN);
    EXPECT_EQ(uid, 201000);
}

/**
 * @tc.number: InnerBundleInfo_GetUid_WithCliSandbox_0200
 * @tc.name: test InnerBundleInfo::GetUid with non-existent CLI sandbox app
 * @tc.desc: 1.system run normally
 *           2.test GetUid with non-existent CLI sandbox app index
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfo_GetUid_WithCliSandbox_0200, Function | SmallTest | Level1)
{
    auto innerBundleInfo = CreateDefaultInnerBundleInfo(BUNDLE_NAME, USERID);

    // Add CLI sandbox info
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    userInfo.uid = 200100;

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN;
    sandboxInfo.uid = 201000;
    sandboxInfo.accessTokenId = 12345;
    std::string key = InnerBundleUserInfo::AppIndexToKey(sandboxInfo.appIndex);
    userInfo.sandboxInfos[key] = sandboxInfo;

    innerBundleInfo.AddInnerBundleUserInfo(userInfo);

    // Test GetUid with non-existent CLI sandbox app index
    int32_t uid = innerBundleInfo.GetUid(USERID, ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN + 1);
    EXPECT_EQ(uid, Constants::INVALID_UID);
}

/**
 * @tc.number: InnerBundleInfo_GetUid_WithCliSandbox_0300
 * @tc.name: test InnerBundleInfo::GetUid with clone app and CLI sandbox
 * @tc.desc: 1.system run normally
 *           2.test GetUid checks clone app before CLI sandbox
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfo_GetUid_WithCliSandbox_0300, Function | SmallTest | Level1)
{
    auto innerBundleInfo = CreateDefaultInnerBundleInfo(BUNDLE_NAME, USERID);

    // Add both clone app and CLI sandbox info with same appIndex
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    userInfo.uid = 200100;

    // Add clone app info
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN;
    cloneInfo.uid = 201100;
    std::string cloneKey = std::to_string(cloneInfo.appIndex);
    userInfo.cloneInfos[cloneKey] = cloneInfo;

    // Add CLI sandbox info with same appIndex (should not happen in practice, but for testing)
    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN;
    sandboxInfo.uid = 201000;
    sandboxInfo.accessTokenId = 12345;
    std::string sandboxKey = InnerBundleUserInfo::AppIndexToKey(sandboxInfo.appIndex);
    userInfo.sandboxInfos[sandboxKey] = sandboxInfo;

    innerBundleInfo.AddInnerBundleUserInfo(userInfo);

    // Test GetUid - should return clone app UID (checked first)
    int32_t uid = innerBundleInfo.GetUid(USERID, ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN);
    EXPECT_EQ(uid, 201100);
}

/**
 * @tc.number: InnerBundleInfo_GetUid_WithCliSandbox_0400
 * @tc.name: test CLI sandbox app index range constants
 * @tc.desc: 1.system run normally
 *           2.verify CLI_SANDBOX_APP_INDEX_MIN and MAX constants
*/
HWTEST_F(BmsBundleManagerTest, InnerBundleInfo_GetUid_WithCliSandbox_0400, Function | SmallTest | Level1)
{
    // Verify CLI sandbox app index range constants
    EXPECT_GE(ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN, 2000);
    EXPECT_LE(ServiceConstants::CLI_SANDBOX_APP_INDEX_MAX, 3000);
    EXPECT_LT(ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN, ServiceConstants::CLI_SANDBOX_APP_INDEX_MAX);

    // Verify the range does not overlap with clone app index range
    EXPECT_GT(ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN, ServiceConstants::CLONE_APP_INDEX_MAX);
}
} // OHOS