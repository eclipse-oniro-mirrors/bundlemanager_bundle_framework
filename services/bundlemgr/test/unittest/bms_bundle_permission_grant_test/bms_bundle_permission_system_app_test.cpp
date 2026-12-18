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

#define private public

#include <fstream>
#include <gtest/gtest.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "app_control_manager_host_impl.h"
#include "bundle_info.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "bundle_stream_installer_host_impl.h"
#include "bundle_verify_mgr.h"
#include "default_app_host_impl.h"
#include "inner_bundle_info.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "mock_clean_cache.h"
#include "mock_bundle_status.h"
#include "mock_status_receiver.h"
#include "parameter.h"
#include "parameters.h"
#include "permission_define.h"
#include "scope_guard.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::Security;
void SetSystemAppFalseForTest(bool value);
void SetVerifyUninstallPermission(bool value);
void SetVerifyCallingBundleSdkVersionForTestFalse(bool value);
void SetUserFromShellForTest(bool value);
void SetIsSelfCalling(bool value);
void SetIsShellTokenType(bool value);
void SetVerifyCallingPermissionForTest(bool value);
void SetIsCallingUidValid(bool value);
void ResetTestValues();
void SetGetCallingUid(int32_t uid);
void ResetCallingUid();
void SetNativeTokenTypeForTest(bool value);
void SetIsNativeTokenTypeOnlyForTest(bool value);
void SetCheckUserForegroundForTest(bool value);
void SetPermissionResultForTest(const std::string &permissionName, bool granted);
void SetVerifyCliToolInstallOnlyForTest(bool value);
void SetVerifyCliToolInstallForTest(bool value);
void SetIsBundleSelfCallingWithIndexForTest(bool value);

namespace OHOS {
namespace {
const std::string BUNDLE_NAME = "bundlName";
const std::string TEST_BUNDLE_NAME = "com.test.HspBundleName";
const std::string ABILITY_NAME = "abilityName";
const std::string MOUDLE_NAME = "moduleName";
const std::string APPID = "appId";
const std::string HAP_FILE_PATH = "/data/test/resource/bms/permission_bundle/";
const std::string DEFAULT_APP_VIDEO = "VIDEO";
const int32_t USERID = 100;
// user 105 never exists in the os account service, so the caller of uid
// 21000001 is never an admin user whatever the running environment is
const int32_t NON_ADMIN_USERID = 105;
const int32_t NON_ADMIN_CALLING_UID = 21000001;
const int32_t FLAGS = 0;
const int32_t UID = 0;
const int32_t APP_INDEX = 0;
const int32_t WAIT_TIME = 2; // init mocked bms
}  // namespace

class BmsBundlePermissionSyetemAppFalseTest : public testing::Test {
public:
    BmsBundlePermissionSyetemAppFalseTest();
    ~BmsBundlePermissionSyetemAppFalseTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    void StartInstalldService() const;
    void StartBundleService();
private:
    std::shared_ptr<BundleMgrHostImpl> bundleMgrHostImpl_ = std::make_unique<BundleMgrHostImpl>();
    std::shared_ptr<BundleInstallerHost> bundleInstallerHost_ = std::make_unique<BundleInstallerHost>();
    sptr<IBundleInstaller> GetInstallerProxy();
    sptr<BundleMgrProxy> GetBundleMgrProxy();
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundlePermissionSyetemAppFalseTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundlePermissionSyetemAppFalseTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundlePermissionSyetemAppFalseTest::BmsBundlePermissionSyetemAppFalseTest()
{}

BmsBundlePermissionSyetemAppFalseTest::~BmsBundlePermissionSyetemAppFalseTest()
{}

void BmsBundlePermissionSyetemAppFalseTest::SetUpTestCase()
{
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
}

void BmsBundlePermissionSyetemAppFalseTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsBundlePermissionSyetemAppFalseTest::SetUp()
{
    StartInstalldService();
}

void BmsBundlePermissionSyetemAppFalseTest::TearDown()
{}

void BmsBundlePermissionSyetemAppFalseTest::StartInstalldService() const
{
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

void BmsBundlePermissionSyetemAppFalseTest::StartBundleService()
{
    if (!bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStart();
        std::this_thread::sleep_for(std::chrono::seconds(WAIT_TIME));
    }
}

const std::shared_ptr<BundleDataMgr> BmsBundlePermissionSyetemAppFalseTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

sptr<IBundleInstaller> BmsBundlePermissionSyetemAppFalseTest::GetInstallerProxy()
{
    sptr<IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    if (!bundleMgrProxy) {
        APP_LOGE("bundle mgr proxy is nullptr.");
        return nullptr;
    }

    sptr<IBundleInstaller> installerProxy = bundleMgrProxy->GetBundleInstaller();
    if (!installerProxy) {
        APP_LOGE("fail to get bundle installer proxy");
        return nullptr;
    }

    APP_LOGI("get bundle installer proxy success.");
    return installerProxy;
}

sptr<BundleMgrProxy> BmsBundlePermissionSyetemAppFalseTest::GetBundleMgrProxy()
{
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (!systemAbilityManager) {
        APP_LOGE("fail to get system ability mgr.");
        return nullptr;
    }

    sptr<IRemoteObject> remoteObject = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (!remoteObject) {
        APP_LOGE("fail to get bundle manager proxy.");
        return nullptr;
    }

    APP_LOGI("get bundle manager proxy success.");
    return iface_cast<BundleMgrProxy>(remoteObject);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0100
 * @tc.name: test GetApplicationInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetApplicationInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0100, Function | SmallTest | Level0)
{
    ApplicationInfo appInfo;
    bool ret = bundleMgrHostImpl_->GetApplicationInfo(BUNDLE_NAME, FLAGS, USERID, appInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0200
 * @tc.name: test GetApplicationInfoV9 of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetApplicationInfoV9 false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0200, Function | SmallTest | Level0)
{
    ApplicationInfo appInfo;
    ErrCode ret = bundleMgrHostImpl_->GetApplicationInfoV9(BUNDLE_NAME, FLAGS, USERID, appInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0300
 * @tc.name: test GetApplicationInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetApplicationInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0300, Function | SmallTest | Level0)
{
    std::vector<ApplicationInfo> appInfos;
    bool ret = bundleMgrHostImpl_->GetApplicationInfos(FLAGS, USERID, appInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0400
 * @tc.name: test GetApplicationInfosV9 of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetApplicationInfosV9 false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0400, Function | SmallTest | Level0)
{
    std::vector<ApplicationInfo> appInfos;
    ErrCode ret = bundleMgrHostImpl_->GetApplicationInfosV9(FLAGS, USERID, appInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0500
 * @tc.name: test GetBundleInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetBundleInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0500, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    bool ret = bundleMgrHostImpl_->GetBundleInfo(BUNDLE_NAME, FLAGS, bundleInfo, USERID);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0600
 * @tc.name: test CleanBundleCacheFilesAutomatic of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. CleanBundleCacheFilesAutomatic false by cacheSize is 0
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0600, Function | SmallTest | Level0)
{
    uint64_t cacheSize = 0;
    ErrCode ret = bundleMgrHostImpl_->CleanBundleCacheFilesAutomatic(cacheSize);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0800
 * @tc.name: test GetBundlePackInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetBundlePackInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0800, Function | SmallTest | Level0)
{
    BundlePackInfo bundlePackInfo;
    ErrCode ret = bundleMgrHostImpl_->GetBundlePackInfo(BUNDLE_NAME, FLAGS, bundlePackInfo, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0900
 * @tc.name: test GetBundleInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetBundleInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0900, Function | SmallTest | Level0)
{
    std::vector<BundleInfo> bundleInfos;
    bool ret = bundleMgrHostImpl_->GetBundleInfos(FLAGS, bundleInfos, USERID);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1000
 * @tc.name: test GetBundleInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetBundleInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1000, Function | SmallTest | Level0)
{
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = bundleMgrHostImpl_->GetBundleInfosV9(FLAGS, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1200
 * @tc.name: test QueryAbilityInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryAbilityInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1200, Function | SmallTest | Level0)
{
    Want want;
    AbilityInfo abilityInfo;
    bool ret = bundleMgrHostImpl_->QueryAbilityInfo(want, FLAGS, USERID, abilityInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1300
 * @tc.name: test QueryAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1300, Function | SmallTest | Level0)
{
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    bool ret = bundleMgrHostImpl_->QueryAbilityInfos(want, FLAGS, USERID, abilityInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1400
 * @tc.name: test QueryAbilityInfosV9 of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryAbilityInfosV9 false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1400, Function | SmallTest | Level0)
{
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = bundleMgrHostImpl_->QueryAbilityInfosV9(want, FLAGS, USERID, abilityInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1500
 * @tc.name: test QueryAllAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryAllAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1500, Function | SmallTest | Level0)
{
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    bool ret = bundleMgrHostImpl_->QueryAllAbilityInfos(want, USERID, abilityInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1600
 * @tc.name: test QueryAbilityInfoByUri of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryAbilityInfoByUri false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1600, Function | SmallTest | Level0)
{
    AbilityInfo abilityInfo;
    bool ret = bundleMgrHostImpl_->QueryAbilityInfoByUri(BUNDLE_NAME, abilityInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1700
 * @tc.name: test QueryAbilityInfoByUri of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryAbilityInfoByUri false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1700, Function | SmallTest | Level0)
{
    AbilityInfo abilityInfo;
    bool ret = bundleMgrHostImpl_->QueryAbilityInfoByUri(BUNDLE_NAME, USERID, abilityInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1800
 * @tc.name: test GetAbilityLabel of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAbilityLabel false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1800, Function | SmallTest | Level0)
{
    std::string ret = bundleMgrHostImpl_->GetAbilityLabel(BUNDLE_NAME, ABILITY_NAME);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_1900
 * @tc.name: test GetAbilityLabel of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAbilityLabel false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_1900, Function | SmallTest | Level0)
{
    std::string label;
    ErrCode ret = bundleMgrHostImpl_->GetAbilityLabel(BUNDLE_NAME, MOUDLE_NAME, ABILITY_NAME, label);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2000
 * @tc.name: test GetBundleArchiveInfoV9 of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetBundleArchiveInfoV9 false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2000, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    ErrCode ret = bundleMgrHostImpl_->GetBundleArchiveInfoV9(HAP_FILE_PATH, FLAGS, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2100
 * @tc.name: test GetLaunchWantForBundle of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetLaunchWantForBundle false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2100, Function | SmallTest | Level0)
{
    Want want;
    ErrCode ret = bundleMgrHostImpl_->GetLaunchWantForBundle(BUNDLE_NAME, want, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2200
 * @tc.name: test GetPermissionDef of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetPermissionDef false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2200, Function | SmallTest | Level0)
{
    PermissionDef permissionDef;
    ErrCode ret = bundleMgrHostImpl_->GetPermissionDef(BUNDLE_NAME, permissionDef);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2300
 * @tc.name: test CleanBundleCacheFiles of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. CleanBundleCacheFiles false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2300, Function | SmallTest | Level0)
{
    sptr<MockCleanCache> cleanCache = new (std::nothrow) MockCleanCache();
    ErrCode ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2400
 * @tc.name: test IsModuleRemovable of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. IsModuleRemovable false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2400, Function | SmallTest | Level0)
{
    bool isRemovable = false;
    ErrCode ret = bundleMgrHostImpl_->IsModuleRemovable(BUNDLE_NAME, MOUDLE_NAME, isRemovable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2500
 * @tc.name: test SetModuleUpgradeFlag of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. SetModuleUpgradeFlag false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2500, Function | SmallTest | Level0)
{
    bool upgradeFlag = false;
    ErrCode ret = bundleMgrHostImpl_->SetModuleUpgradeFlag(BUNDLE_NAME, MOUDLE_NAME, upgradeFlag);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: SetModuleRemovable_0100
 * @tc.name: test SetModuleRemovable of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. SetModuleRemovable false by non-system app
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, SetModuleRemovable_0100, Function | SmallTest | Level0)
{
    bool isEnable = false;
    bool ret = bundleMgrHostImpl_->SetModuleRemovable(BUNDLE_NAME, MOUDLE_NAME, isEnable);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0100
 * @tc.name: test SetExtNameOrMIMEToApp of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. SetExtNameOrMIMEToApp failed by non-system app
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, SetExtNameOrMIMEToApp_0100, Function | SmallTest | Level0)
{
    ErrCode ret = bundleMgrHostImpl_->SetExtNameOrMIMEToApp(BUNDLE_NAME, MOUDLE_NAME, ABILITY_NAME, "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0100
 * @tc.name: test DelExtNameOrMIMEToApp of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. DelExtNameOrMIMEToApp failed by non-system app
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, DelExtNameOrMIMEToApp_0100, Function | SmallTest | Level0)
{
    ErrCode ret = bundleMgrHostImpl_->DelExtNameOrMIMEToApp(BUNDLE_NAME, MOUDLE_NAME, ABILITY_NAME, "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2600
 * @tc.name: test SetApplicationEnabled of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. SetApplicationEnabled false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2600, Function | SmallTest | Level0)
{
    bool isEnable = false;
    ErrCode ret = bundleMgrHostImpl_->SetApplicationEnabled(BUNDLE_NAME, isEnable, USERID, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2700
 * @tc.name: test SetAbilityEnabled of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. SetAbilityEnabled false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2700, Function | SmallTest | Level0)
{
    bool isEnable = false;
    AbilityInfo abilityInfo;
    ErrCode ret = bundleMgrHostImpl_->SetAbilityEnabled(abilityInfo, isEnable, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2800
 * @tc.name: test GetShortcutInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetShortcutInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2800, Function | SmallTest | Level0)
{
    std::vector<ShortcutInfo> shortcutInfos;
    bool ret = bundleMgrHostImpl_->GetShortcutInfos(BUNDLE_NAME, USERID, shortcutInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_2900
 * @tc.name: test GetShortcutInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetShortcutInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_2900, Function | SmallTest | Level0)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bundleMgrHostImpl_->GetShortcutInfoV9(BUNDLE_NAME, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3000
 * @tc.name: test QueryExtensionAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3000, Function | SmallTest | Level0)
{
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool ret = bundleMgrHostImpl_->QueryExtensionAbilityInfos(want, FLAGS, USERID, extensionInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3100
 * @tc.name: test QueryExtensionAbilityInfosV9 of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfosV9 false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3100, Function | SmallTest | Level0)
{
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    ErrCode ret = bundleMgrHostImpl_->QueryExtensionAbilityInfosV9(want, FLAGS, USERID, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    ret = bundleMgrHostImpl_->QueryExtensionAbilityInfosV9(
        want, ExtensionAbilityType::FORM, FLAGS, USERID, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3200
 * @tc.name: test QueryExtensionAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3200, Function | SmallTest | Level0)
{
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool ret = bundleMgrHostImpl_->QueryExtensionAbilityInfos(
        want, ExtensionAbilityType::FORM, FLAGS, USERID, extensionInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3300
 * @tc.name: test QueryExtensionAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3300, Function | SmallTest | Level0)
{
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool ret = bundleMgrHostImpl_->QueryExtensionAbilityInfos(
        want, ExtensionAbilityType::FORM, FLAGS, USERID, extensionInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3400
 * @tc.name: test QueryExtensionAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3400, Function | SmallTest | Level0)
{
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool ret = bundleMgrHostImpl_->QueryExtensionAbilityInfos(ExtensionAbilityType::FORM, USERID, extensionInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3500
 * @tc.name: test QueryExtensionAbilityInfoByUri of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfoByUri false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3500, Function | SmallTest | Level0)
{
    ExtensionAbilityInfo extensionAbilityInfo;
    bool ret = bundleMgrHostImpl_->QueryExtensionAbilityInfoByUri(HAP_FILE_PATH, USERID, extensionAbilityInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3600
 * @tc.name: test GetAppIdByBundleName of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAppIdByBundleName false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3600, Function | SmallTest | Level0)
{
    std::string ret = bundleMgrHostImpl_->GetAppIdByBundleName(BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3700
 * @tc.name: test GetAppType of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAppType false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3700, Function | SmallTest | Level0)
{
    std::string ret = bundleMgrHostImpl_->GetAppType(BUNDLE_NAME);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3800
 * @tc.name: test GetUidByBundleName of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetUidByBundleName false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3800, Function | SmallTest | Level0)
{
    int ret = bundleMgrHostImpl_->GetUidByBundleName(BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, Constants::INVALID_UID);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_3900
 * @tc.name: test ImplicitQueryInfoByPriority of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. ImplicitQueryInfoByPriority false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_3900, Function | SmallTest | Level0)
{
    Want want;
    AbilityInfo abilityInfo;
    ExtensionAbilityInfo extensionInfo;
    bool ret = bundleMgrHostImpl_->ImplicitQueryInfoByPriority(want, FLAGS, USERID, abilityInfo, extensionInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4000
 * @tc.name: test ImplicitQueryInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. ImplicitQueryInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4000, Function | SmallTest | Level0)
{
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool findDefaultApp = false;
    bool ret = bundleMgrHostImpl_->ImplicitQueryInfos(want, FLAGS, USERID, true, abilityInfos, extensionInfos,
        findDefaultApp);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4100
 * @tc.name: test GetIconById of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetIconById false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4100, Function | SmallTest | Level0)
{
    uint32_t resId = 0;
    uint32_t density = 0;
    std::string ret = bundleMgrHostImpl_->GetIconById(BUNDLE_NAME, MOUDLE_NAME, resId, density, USERID);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4200
 * @tc.name: test GetSandboxAbilityInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetSandboxAbilityInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4200, Function | SmallTest | Level0)
{
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4300
 * @tc.name: test GetSandboxExtAbilityInfos of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetSandboxExtAbilityInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4300, Function | SmallTest | Level0)
{
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxExtAbilityInfos(want, appIndex, FLAGS, USERID, infos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4400
 * @tc.name: test GetAppProvisionInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4400, Function | SmallTest | Level0)
{
    AppProvisionInfo appProvisionInfo;
    ErrCode ret = bundleMgrHostImpl_->GetAppProvisionInfo(BUNDLE_NAME, USERID, appProvisionInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}
/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4500
 * @tc.name: test GetAllSharedBundleInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAllSharedBundleInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4500, Function | SmallTest | Level0)
{
    std::vector<SharedBundleInfo> sharedBundles;
    ErrCode ret = bundleMgrHostImpl_->GetAllSharedBundleInfo(sharedBundles);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4600
 * @tc.name: test GetSharedBundleInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetSharedBundleInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4600, Function | SmallTest | Level0)
{
    std::vector<SharedBundleInfo> sharedBundles;
    ErrCode ret = bundleMgrHostImpl_->GetSharedBundleInfo(BUNDLE_NAME, MOUDLE_NAME, sharedBundles);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4700
 * @tc.name: test GetSandboxHapModuleInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetSandboxHapModuleInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4700, Function | SmallTest | Level0)
{
    std::unique_ptr<uint8_t[]> mediaDataPtr;
    size_t len = 0;
    ErrCode ret = bundleMgrHostImpl_->GetMediaData(BUNDLE_NAME, MOUDLE_NAME, ABILITY_NAME, mediaDataPtr, len, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4800
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4800, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->Install(HAP_FILE_PATH, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8900
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8900, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    bool ret = bundleInstallerHost_->Install(HAP_FILE_PATH, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9000
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9000, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    bool ret = bundleInstallerHost_->Install(HAP_FILE_PATH, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9100
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(true);
    SetUserFromShellForTest(true);
    SetIsSelfCalling(true);
    SetVerifyCallingPermissionForTest(false);
    SetVerifyCallingPermissionForTest(false);
    bool ret = bundleInstallerHost_->Install(HAP_FILE_PATH, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_4900
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_4900, Function | SmallTest | Level0)
{
    InstallParam installParam;
    std::vector<std::string> bundleFilePaths;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9200
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9200, Function | SmallTest | Level0)
{
    InstallParam installParam;
    std::vector<std::string> bundleFilePaths;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9300
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9300, Function | SmallTest | Level0)
{
    InstallParam installParam;
    std::vector<std::string> bundleFilePaths;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9400
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9400, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    std::vector<std::string> bundleFilePaths;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(true);
    SetUserFromShellForTest(true);
    SetIsSelfCalling(true);
    SetVerifyCallingPermissionForTest(false);
    SetVerifyCallingPermissionForTest(false);
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5000
 * @tc.name: test InstallByBundleName of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallByBundleName false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5000, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->InstallByBundleName(BUNDLE_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5100
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. CreateStreamInstaller false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> ret = bundleInstallerHost_->CreateStreamInstaller(
        installParam, receiver, originHapPaths);
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5200
 * @tc.name: test DestoryBundleStreamInstaller of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DestoryBundleStreamInstaller false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5200, Function | SmallTest | Level0)
{
    uint32_t streamInstallerId = 0;
    bool ret = bundleInstallerHost_->DestoryBundleStreamInstaller(streamInstallerId);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5300
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5300, Function | SmallTest | Level0)
{
    UninstallParam uninstallParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->Uninstall(uninstallParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5400
 * @tc.name: test Recover of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Recover false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5400, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->Recover(BUNDLE_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5500
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5500, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9500
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9500, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9600
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9600, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5600
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5600, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, ABILITY_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9700
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9700, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, ABILITY_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9800
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9800, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, ABILITY_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9900
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9900, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[Constants::VERIFY_UNINSTALL_RULE_KEY] = "true";
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetIsShellTokenType(false);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    SetVerifyUninstallPermission(true);
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, ABILITY_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5700
 * @tc.name: test QueryLauncherAbilityInfos
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5700, Function | SmallTest | Level1)
{
    AAFwk::Want want;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode testRet = bundleMgrHostImpl_->QueryLauncherAbilityInfos(want, USERID, abilityInfos);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5800
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1.SetDisposedStatus test
 *           2.GetDisposedStatus test
 *           3.DeleteDisposedStatus test
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5800, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    Want want;
    ErrCode res = impl->SetDisposedStatus(APPID, want, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    res = impl->GetDisposedStatus(APPID, want, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    res = impl->DeleteDisposedStatus(APPID, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    DisposedRuleConfiguration disposedRuleConfiguration;
    disposedRuleConfiguration.appId = APPID;
    disposedRuleConfiguration.appIndex = APP_INDEX;
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    disposedRuleConfigurations.push_back(disposedRuleConfiguration);

    res = impl->SetDisposedRules(disposedRuleConfigurations, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    res = impl->DeleteDisposedRules(disposedRuleConfigurations, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_5900
 * @tc.name: test GetSpecifiedDistributionType
 * @tc.desc: 1.system run normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_5900, Function | SmallTest | Level1)
{
    std::string specifiedDistributionType;
    ErrCode ret = bundleMgrHostImpl_->GetSpecifiedDistributionType("", specifiedDistributionType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6000
 * @tc.name: test GetAdditionalInfo
 * @tc.desc: 1.system run normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6000, Function | SmallTest | Level1)
{
    std::string additionalInfo;
    ErrCode ret = bundleMgrHostImpl_->GetAdditionalInfo("", additionalInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6100
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->Install(HAP_FILE_PATH, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6200
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Install false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6200, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    std::vector<std::string> bundleFilePaths;
    bundleFilePaths.push_back(HAP_FILE_PATH);
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6300
 * @tc.name: test Recover of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Recover false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6300, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->Recover(BUNDLE_NAME, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6400
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6400, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6500
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6500, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, "", installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6600
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. Uninstall false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6600, Function | SmallTest | Level0)
{
    UninstallParam uninstallParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->Uninstall(uninstallParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6700
 * @tc.name: test InstallByBundleName of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallByBundleName false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6700, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->InstallByBundleName(BUNDLE_NAME, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6800
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. CreateStreamInstaller false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6800, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> ret = bundleInstallerHost_->CreateStreamInstaller(
        installParam, statusReceiver, originHapPaths);
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0001
 * @tc.name: test InstallSandboxApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallSandboxApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0001, Function | SmallTest | Level0)
{
    int32_t dlpType = 1;
    int32_t appIndex = 1;
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallSandboxApp(BUNDLE_NAME, dlpType, USERID, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0002
 * @tc.name: test UninstallSandboxApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallSandboxApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0002, Function | SmallTest | Level0)
{
    int32_t appIndex = 1;
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->UninstallSandboxApp(BUNDLE_NAME, appIndex, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0003
 * @tc.name: test InstallPlugin of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallPlugin false by pluginFilePaths empty
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0003, Function | SmallTest | Level0)
{
    std::vector<std::string> pluginFilePaths;
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    ErrCode ret = bundleInstallerHost_->InstallPlugin(BUNDLE_NAME, pluginFilePaths,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_FILEPATH_INVALID);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0004
 * @tc.name: test InstallPlugin of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallPlugin false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0004, Function | SmallTest | Level0)
{
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("pluginPath1");
    pluginFilePaths.emplace_back("pluginPath2");
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallPlugin(BUNDLE_NAME, pluginFilePaths,
        installPluginParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0005
 * @tc.name: test InstallPlugin of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallPlugin false by no support plugin
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0005, Function | SmallTest | Level0)
{
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("pluginPath1");
    pluginFilePaths.emplace_back("pluginPath2");
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    SetSystemAppFalseForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_SUPPORT_PLUGIN, "false");
    ErrCode ret = bundleInstallerHost_->InstallPlugin(BUNDLE_NAME, pluginFilePaths,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DEVICE_NOT_SUPPORT_PLUGIN);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_SUPPORT_PLUGIN);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0006
 * @tc.name: test InstallPlugin of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallPlugin false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0006, Function | SmallTest | Level0)
{
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("pluginPath1");
    pluginFilePaths.emplace_back("pluginPath2");
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    SetSystemAppFalseForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_SUPPORT_PLUGIN, "true");
    SetVerifyCallingPermissionForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallPlugin(BUNDLE_NAME, pluginFilePaths,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_SUPPORT_PLUGIN);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0007
 * @tc.name: test UninstallPlugin of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallPlugin false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0007, Function | SmallTest | Level0)
{
    std::string pluginBundleName = "pluginBundleName";
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->UninstallPlugin(BUNDLE_NAME, pluginBundleName,
        installPluginParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0008
 * @tc.name: test UninstallPlugin of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallPlugin false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0008, Function | SmallTest | Level0)
{
    std::string pluginBundleName = "pluginBundleName";
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode ret = bundleInstallerHost_->UninstallPlugin(BUNDLE_NAME, pluginBundleName,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0009
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. CreateStreamInstaller false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0009, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    std::vector<std::string> originHapPaths;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    sptr<IBundleStreamInstaller> ret = bundleInstallerHost_->CreateStreamInstaller(
        installParam, statusReceiver, originHapPaths);
    bool result = ret == nullptr;
    EXPECT_EQ(result, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0010
 * @tc.name: test UpdateBundleForSelf of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UpdateBundleForSelf false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0010, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFilePaths;
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(false);
    bool ret = bundleInstallerHost_->UpdateBundleForSelf(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0011
 * @tc.name: test UpdateBundleForSelf of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UpdateBundleForSelf false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0011, Function | SmallTest | Level0)
{
    std::vector<std::string> bundleFilePaths;
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(true);
    bool ret = bundleInstallerHost_->UpdateBundleForSelf(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(ret, true);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_6900
 * @tc.name: test InstallSandboxApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallSandboxApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_6900, Function | SmallTest | Level0)
{
    InstallParam installParam;
    int32_t dlpType = 0;
    int32_t appIndex = 1;
    ErrCode ret = bundleInstallerHost_->InstallSandboxApp(BUNDLE_NAME, dlpType, USERID, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);

    dlpType = 1;
    ret = bundleInstallerHost_->InstallSandboxApp("", dlpType, USERID, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);

    dlpType = 7;
    ret = bundleInstallerHost_->InstallSandboxApp(BUNDLE_NAME, dlpType, USERID, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);

    ret = bundleInstallerHost_->InstallSandboxApp("", dlpType, USERID, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7000
 * @tc.name: test QueryAbilityInfosByUri
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7000, Function | SmallTest | Level1)
{
    std::vector<AbilityInfo> abilityInfos;
    bool testRet = bundleMgrHostImpl_->QueryAbilityInfosByUri("", abilityInfos);
    EXPECT_EQ(testRet, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7100
 * @tc.name: test GetBundleArchiveInfo
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7100, Function | SmallTest | Level1)
{
    BundleInfo bundleInfo;
    bool ret = bundleMgrHostImpl_->GetBundleArchiveInfo(HAP_FILE_PATH, FLAGS, bundleInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7200
 * @tc.name: test GetBundleArchiveInfoBySandBoxPath
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7200, Function | SmallTest | Level1)
{
    BundleInfo bundleInfo;
    ErrCode ret = bundleMgrHostImpl_->GetBundleArchiveInfoBySandBoxPath(HAP_FILE_PATH, FLAGS, bundleInfo, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7300
 * @tc.name: test CleanBundleDataFiles of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. CleanBundleDataFiles false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7300, Function | SmallTest | Level0)
{
    bool ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7300
 * @tc.name: test IsApplicationEnabled of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. IsApplicationEnabled false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7400, Function | SmallTest | Level0)
{
    bool isEnable = false;
    ErrCode ret = bundleMgrHostImpl_->IsApplicationEnabled(BUNDLE_NAME, isEnable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7500
 * @tc.name: test IsAbilityEnabled of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. IsAbilityEnabled false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7500, Function | SmallTest | Level0)
{
    AbilityInfo abilityInfo;
    bool isEnable = false;
    ErrCode ret = bundleMgrHostImpl_->IsAbilityEnabled(abilityInfo, isEnable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7600
 * @tc.name: test GetBundleInstaller of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetBundleInstaller false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7600, Function | SmallTest | Level0)
{
    sptr<IBundleInstaller> ret = bundleMgrHostImpl_->GetBundleInstaller();
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7700
 * @tc.name: test GetAbilityInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAbilityInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7700, Function | SmallTest | Level0)
{
    AbilityInfo abilityInfo;
    bool ret = bundleMgrHostImpl_->GetAbilityInfo(
        BUNDLE_NAME, MOUDLE_NAME, ABILITY_NAME, abilityInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7800
 * @tc.name: test GetSharedBundleInfoBySelf of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetSharedBundleInfoBySelf false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7800, Function | SmallTest | Level0)
{
    SharedBundleInfo sharedBundleInfo;
    ErrCode ret = bundleMgrHostImpl_->GetSharedBundleInfoBySelf(BUNDLE_NAME, sharedBundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_7900
 * @tc.name: test GetDefaultApplication
 * @tc.desc: 1. GetDefaultApplication failed
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_7900, Function | SmallTest | Level1)
{
    BundleInfo bundleInfo;
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    dataMgr->multiUserIdsSet_.insert(USERID);
    ErrCode ret = DefaultAppMgr::GetInstance().GetDefaultApplication(
        USERID, DEFAULT_APP_VIDEO, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8000
 * @tc.name: test SetDefaultApplication
 * @tc.desc: 1. SetDefaultApplication failed
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8000, Function | SmallTest | Level1)
{
    Element element;
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    dataMgr->multiUserIdsSet_.insert(USERID);
    ErrCode ret = DefaultAppMgr::GetInstance().SetDefaultApplication(
        USERID, DEFAULT_APP_VIDEO, element);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8100
 * @tc.name: test ResetDefaultApplication
 * @tc.desc: 1. ResetDefaultApplication failed
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8100, Function | SmallTest | Level1)
{
    BundleInfo bundleInfo;
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    dataMgr->multiUserIdsSet_.insert(USERID);
    ErrCode ret = DefaultAppMgr::GetInstance().ResetDefaultApplication(
        USERID, DEFAULT_APP_VIDEO);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8200
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1.SetDisposedStatus test
 *           2.GetDisposedStatus test
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8200, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    DisposedRule rule;
    ErrCode res = impl->SetDisposedRule(APPID, rule, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    res = impl->GetDisposedRule(APPID, rule, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8300
 * @tc.name: test SetAdditionalInfo
 * @tc.desc: 1. system running normally
 *           2. SetAdditionalInfo false by not system api.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8300, Function | SmallTest | Level1)
{
    std::string additionalInfo;
    ErrCode ret = bundleMgrHostImpl_->SetAdditionalInfo("", additionalInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8400
 * @tc.name: test UninstallAndRecover of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallAndRecover false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8400, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bool ret = bundleInstallerHost_->UninstallAndRecover(BUNDLE_NAME, installParam, receiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8500
 * @tc.name: test UninstallAndRecover of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallAndRecover false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8500, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    bool ret = bundleInstallerHost_->UninstallAndRecover(BUNDLE_NAME, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0012
 * @tc.name: test UninstallAndRecover of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallAndRecover false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0012, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[Constants::VERIFY_UNINSTALL_FORCED_KEY] = "true";
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(true);
    SetIsSelfCalling(true);
    bool ret = bundleInstallerHost_->UninstallAndRecover(BUNDLE_NAME, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0013
 * @tc.name: test UninstallAndRecover of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallAndRecover true
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0013, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[Constants::VERIFY_UNINSTALL_FORCED_KEY] = "false";
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(statusReceiver, nullptr);
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(true);
    SetIsSelfCalling(true);
    bool ret = bundleInstallerHost_->UninstallAndRecover(BUNDLE_NAME, installParam, statusReceiver);
    EXPECT_EQ(ret, true);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0014
 * @tc.name: test InstallCloneApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallCloneApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0014, Function | SmallTest | Level0)
{
    int32_t userId = 100;
    int32_t appIndex = 0;
    bundleInstallerHost_->Init();
    OHOS::system::SetParameter(ServiceConstants::IS_APP_CLONE_DISABLE, "false");
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallCloneApp(BUNDLE_NAME, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_APP_CLONE_DISABLE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0015
 * @tc.name: test InstallCloneApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallCloneApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0015, Function | SmallTest | Level0)
{
    int32_t userId = 100;
    int32_t appIndex = 0;
    bundleInstallerHost_->Init();
    OHOS::system::SetParameter(ServiceConstants::IS_APP_CLONE_DISABLE, "false");
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallCloneApp(BUNDLE_NAME, userId, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_APP_CLONE_DISABLE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0016
 * @tc.name: test UninstallCloneApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallCloneApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0016, Function | SmallTest | Level0)
{
    DestroyAppCloneParam destroyAppCloneParam;
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->UninstallCloneApp(BUNDLE_NAME, USERID, APP_INDEX, destroyAppCloneParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0017
 * @tc.name: test UninstallCloneApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallCloneApp false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0017, Function | SmallTest | Level0)
{
    DestroyAppCloneParam destroyAppCloneParam;
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode ret = bundleInstallerHost_->UninstallCloneApp(BUNDLE_NAME, USERID, APP_INDEX, destroyAppCloneParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0018
 * @tc.name: test UninstallCloneApp of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. UninstallCloneApp false by appIndex invalid
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0018, Function | SmallTest | Level0)
{
    DestroyAppCloneParam destroyAppCloneParam;
    int32_t appIndex = 7;
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode ret = bundleInstallerHost_->UninstallCloneApp(BUNDLE_NAME, USERID, appIndex, destroyAppCloneParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0019
 * @tc.name: test InstallExisted of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallExisted false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0019, Function | SmallTest | Level0)
{
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallExisted(BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0020
 * @tc.name: test InstallExisted of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. InstallExisted false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0020, Function | SmallTest | Level0)
{
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode ret = bundleInstallerHost_->InstallExisted(BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0021
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by certAlias empty
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0021, Function | SmallTest | Level0)
{
    std::string certAlias = "";
    std::string certContent = "certContent";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0022
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by certContent empty
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0022, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0023
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by less max size
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0023, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "certContent";
    uint32_t size = 1 * 1024 * 1000;
    for (uint32_t i = 0; i < size; ++i) {
        certContent.push_back('i');
    }
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0024
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by less max size
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0024, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "certContent";
    uint32_t size = 256;
    for (uint32_t i = 0; i < size; ++i) {
        certAlias.push_back('i');
    }
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0025
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by userId invaild
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0025, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "certContent";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID + 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0026
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0026, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "certContent";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(false);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PERMISSION_DENIED);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0027
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0027, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "certContent";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "false");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_DEVICE_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0028
 * @tc.name: test AddEnterpriseResignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. AddEnterpriseResignCert false by param error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0028, Function | SmallTest | Level0)
{
    std::string certAlias = "certAlias";
    std::string certContent = "certContent";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    ErrCode ret = bundleInstallerHost_->AddEnterpriseResignCert(certAlias, certContent, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0029
 * @tc.name: test DeleteEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteEnterpriseReSignatureCert false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0029, Function | SmallTest | Level0)
{
    std::string certificateAlias = "certificateAlias";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(false);
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->DeleteEnterpriseReSignatureCert(certificateAlias, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0030
 * @tc.name: test DeleteEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteEnterpriseReSignatureCert false by certificateAlias empty
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0030, Function | SmallTest | Level0)
{
    std::string certificateAlias = "";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->DeleteEnterpriseReSignatureCert(certificateAlias, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0031
 * @tc.name: test DeleteEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteEnterpriseReSignatureCert false by certificateAlias less max size
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0031, Function | SmallTest | Level0)
{
    std::string certificateAlias = "certificateAlias";
    uint32_t size = 256;
    for (uint32_t i = 0; i < size; ++i) {
        certificateAlias.push_back('i');
    }
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->DeleteEnterpriseReSignatureCert(certificateAlias, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0032
 * @tc.name: test DeleteEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteEnterpriseReSignatureCert false by userId invalid
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0032, Function | SmallTest | Level0)
{
    std::string certificateAlias = "certificateAlias";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->DeleteEnterpriseReSignatureCert(certificateAlias, USERID - 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0033
 * @tc.name: test DeleteEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteEnterpriseReSignatureCert false by userId not have
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0033, Function | SmallTest | Level0)
{
    std::string certificateAlias = "certificateAlias";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->RemoveUserId(USERID);
    ErrCode ret = bundleInstallerHost_->DeleteEnterpriseReSignatureCert(certificateAlias, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0034
 * @tc.name: test DeleteEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteEnterpriseReSignatureCert false by file is not cer
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0034, Function | SmallTest | Level0)
{
    std::string certificateAlias = "certificateAlias";
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->DeleteEnterpriseReSignatureCert(certificateAlias, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0035
 * @tc.name: test GetEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCert false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0035, Function | SmallTest | Level0)
{
    std::vector<std::string> certificateAlias;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(false);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PERMISSION_DENIED);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0036
 * @tc.name: test GetEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCert false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0036, Function | SmallTest | Level0)
{
    std::vector<std::string> certificateAlias;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "false");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_DEVICE_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0037
 * @tc.name: test GetEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCert false by param error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0037, Function | SmallTest | Level0)
{
    std::vector<std::string> certificateAlias;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCert(USERID - 1, certificateAlias);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0038
 * @tc.name: test GetEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCert false by param error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0038, Function | SmallTest | Level0)
{
    std::vector<std::string> certificateAlias;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->RemoveUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0039
 * @tc.name: test GetEnterpriseReSignatureCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCert false by get cert error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0039, Function | SmallTest | Level0)
{
    std::vector<std::string> certificateAlias;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCert(USERID, certificateAlias);
    EXPECT_EQ(ret, ERR_OK);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9910
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9910, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(false);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID, certInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PERMISSION_DENIED);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9920
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo false by not enterprise device
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9920, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "false");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID, certInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_DEVICE_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9930
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo false by param error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9930, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID - 1, certInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9940
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo false by param error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9940, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->RemoveUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID, certInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9950
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo success with no cert
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9950, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID, certInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(certInfos.size(), 0);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

namespace {
// Self-signed EC P-256 certificate in DER format, subject: O=TestEnterpriseOrg, CN=testorg.cer.
// Same certificate material as TEST_CERT_DER in bms_installd_host_test.cpp.
const unsigned char VM_VALID_CERT_DER[] = {
    0x30, 0x82, 0x01, 0xb9, 0x30, 0x82, 0x01, 0x5f, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x14, 0x59, 0x46, 0x0a, 0xd7, 0x63, 0x64, 0x79, 0x35, 0x27,
    0x47, 0xb5, 0xbd, 0x15, 0x9d, 0x09, 0xa9, 0xd5, 0xc1, 0x21, 0x33, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x32, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x11,
    0x54, 0x65, 0x73, 0x74, 0x45, 0x6e, 0x74, 0x65, 0x72, 0x70, 0x72, 0x69,
    0x73, 0x65, 0x4f, 0x72, 0x67, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x6f, 0x72, 0x67, 0x2e,
    0x63, 0x65, 0x72, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x31,
    0x30, 0x30, 0x38, 0x35, 0x39, 0x32, 0x34, 0x5a, 0x17, 0x0d, 0x32, 0x37,
    0x31, 0x31, 0x31, 0x30, 0x30, 0x38, 0x35, 0x39, 0x32, 0x34, 0x5a, 0x30,
    0x32, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x11,
    0x54, 0x65, 0x73, 0x74, 0x45, 0x6e, 0x74, 0x65, 0x72, 0x70, 0x72, 0x69,
    0x73, 0x65, 0x4f, 0x72, 0x67, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x6f, 0x72, 0x67, 0x2e,
    0x63, 0x65, 0x72, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x75, 0xb7, 0xe2, 0x8b, 0x70, 0xc1,
    0x8a, 0x3b, 0x67, 0x92, 0x47, 0x45, 0xef, 0xda, 0xbc, 0x3d, 0x65, 0x3c,
    0xe1, 0xe6, 0xec, 0x4e, 0x66, 0x9e, 0xf3, 0x66, 0x4c, 0x34, 0x9a, 0xe2,
    0x7e, 0x14, 0x62, 0x70, 0xeb, 0x80, 0x1c, 0x9f, 0x1a, 0xc5, 0x20, 0x6b,
    0xe6, 0x81, 0x3c, 0x2e, 0xd3, 0xb4, 0xda, 0xbf, 0x9e, 0xe9, 0x2a, 0x2c,
    0x9c, 0x83, 0xf9, 0x18, 0x5a, 0x6e, 0x41, 0xd8, 0x2d, 0xae, 0xa3, 0x53,
    0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
    0x14, 0xfa, 0xbd, 0x96, 0x2e, 0x0a, 0x08, 0xe4, 0xed, 0x81, 0xd8, 0xa7,
    0x0c, 0xf5, 0x8c, 0x47, 0x5d, 0x03, 0x57, 0xa9, 0x5f, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xfa, 0xbd,
    0x96, 0x2e, 0x0a, 0x08, 0xe4, 0xed, 0x81, 0xd8, 0xa7, 0x0c, 0xf5, 0x8c,
    0x47, 0x5d, 0x03, 0x57, 0xa9, 0x5f, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03,
    0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xd6, 0x19, 0x75, 0xaf, 0x21,
    0x00, 0x12, 0x99, 0x6a, 0x5a, 0x90, 0x05, 0x4c, 0xbc, 0xc7, 0x7d, 0x80,
    0xe0, 0x87, 0x46, 0xbc, 0xdf, 0x72, 0x7e, 0x1c, 0x86, 0x8f, 0xd3, 0x6b,
    0xfb, 0x56, 0x91, 0x02, 0x20, 0x7d, 0x61, 0x81, 0x44, 0xd7, 0x8e, 0x37,
    0x37, 0x6a, 0xb0, 0x8a, 0x00, 0x96, 0xb9, 0x7d, 0xb6, 0xe1, 0x04, 0x90,
    0x63, 0xc5, 0xb6, 0x89, 0xfe, 0x0a, 0xb1, 0x19, 0x4f, 0x76, 0xfd, 0x79,
    0xc2
};
// VM_VALID_CERT_DER notAfter: 2027-11-10 08:59:24 UTC, in milliseconds.
const int64_t VM_VALID_CERT_NOT_AFTER_MS = 1825837164000LL;
const std::string VM_VALID_CERT_ORG = "TestEnterpriseOrg";
const std::string VM_VALID_CERT_NAME = "valid.cer";
const std::string VM_INVALID_CERT_NAME = "invalid.cer";
const std::string VM_INVALID_CERT_CONTENT = "not a real certificate";

std::string GetEnterpriseCertDir()
{
    return std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH +
        std::to_string(USERID);
}

void MakeEnterpriseCertDir(const std::string &certDir)
{
    std::string currentDir;
    for (const char c : certDir) {
        currentDir.push_back(c);
        if (c == '/') {
            mkdir(currentDir.c_str(), S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH);
        }
    }
    mkdir(certDir.c_str(), S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH);
}

bool WriteEnterpriseCertFile(const std::string &fileName, const void *data, size_t size)
{
    std::string certDir = GetEnterpriseCertDir();
    MakeEnterpriseCertDir(certDir);
    std::ofstream certFile(certDir + ServiceConstants::PATH_SEPARATOR + fileName,
        std::ios::binary | std::ios::trunc);
    if (!certFile.is_open()) {
        return false;
    }
    certFile.write(static_cast<const char *>(data), static_cast<std::streamsize>(size));
    return certFile.good();
}

void RemoveEnterpriseCertFile(const std::string &fileName)
{
    std::string certDir = GetEnterpriseCertDir();
    unlink((certDir + ServiceConstants::PATH_SEPARATOR + fileName).c_str());
    rmdir(certDir.c_str());
}
} // namespace

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9960
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo success with valid and invalid certs,
 *              invalid cert skipped (VM-9)
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9960, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    EXPECT_TRUE(WriteEnterpriseCertFile(VM_VALID_CERT_NAME, VM_VALID_CERT_DER, sizeof(VM_VALID_CERT_DER)));
    EXPECT_TRUE(WriteEnterpriseCertFile(VM_INVALID_CERT_NAME, VM_INVALID_CERT_CONTENT.c_str(),
        VM_INVALID_CERT_CONTENT.size()));
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID, certInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(certInfos.size(), 1);
    if (certInfos.size() == 1) {
        EXPECT_EQ(certInfos[0].certAlias, VM_VALID_CERT_NAME);
        EXPECT_EQ(certInfos[0].enterpriseName, VM_VALID_CERT_ORG);
        EXPECT_EQ(certInfos[0].notAfter, VM_VALID_CERT_NOT_AFTER_MS);
    }
    RemoveEnterpriseCertFile(VM_VALID_CERT_NAME);
    RemoveEnterpriseCertFile(VM_INVALID_CERT_NAME);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9970
 * @tc.name: test GetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. GetEnterpriseReSignatureCertInfo success with all invalid certs,
 *              return empty list (VM-10)
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9970, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    EXPECT_TRUE(WriteEnterpriseCertFile(VM_INVALID_CERT_NAME, VM_INVALID_CERT_CONTENT.c_str(),
        VM_INVALID_CERT_CONTENT.size()));
    ErrCode ret = bundleInstallerHost_->GetEnterpriseReSignatureCertInfo(USERID, certInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(certInfos.size(), 0);
    RemoveEnterpriseCertFile(VM_INVALID_CERT_NAME);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_9980
 * @tc.name: test HandleGetEnterpriseReSignatureCertInfo of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. HandleGetEnterpriseReSignatureCertInfo reads userId from the request
 *              parcel and writes errcode, size and certInfo list to reply in order
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_9980, Function | SmallTest | Level0)
{
    std::vector<EnterpriseCertInfo> certInfos;
    bundleInstallerHost_->Init();
    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    EXPECT_TRUE(WriteEnterpriseCertFile(VM_VALID_CERT_NAME, VM_VALID_CERT_DER, sizeof(VM_VALID_CERT_DER)));
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteInt32(USERID));
    ErrCode ret = bundleInstallerHost_->HandleGetEnterpriseReSignatureCertInfo(data, reply);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    EXPECT_EQ(reply.ReadInt32(), 1);
    std::unique_ptr<EnterpriseCertInfo> certInfo(reply.ReadParcelable<EnterpriseCertInfo>());
    EXPECT_NE(certInfo, nullptr);
    if (certInfo != nullptr) {
        EXPECT_EQ(certInfo->certAlias, VM_VALID_CERT_NAME);
        EXPECT_EQ(certInfo->enterpriseName, VM_VALID_CERT_ORG);
        EXPECT_EQ(certInfo->notAfter, VM_VALID_CERT_NOT_AFTER_MS);
    }
    RemoveEnterpriseCertFile(VM_VALID_CERT_NAME);
    ResetTestValues();
    OHOS::system::RemoveParameter(ServiceConstants::IS_ENTERPRISE_DEVICE);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0040
 * @tc.name: test DeleteReSignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteReSignCert false by param error
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0040, Function | SmallTest | Level0)
{
    bundleInstallerHost_->Init();
    ErrCode ret = bundleInstallerHost_->DeleteReSignCert(USERID - 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0041
 * @tc.name: test DeleteReSignCert of BundleInstallerHost
 * @tc.desc: 1. system running normally
 *           2. DeleteReSignCert false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0041, Function | SmallTest | Level0)
{
    bundleInstallerHost_->Init();
    SetIsCallingUidValid(false);
    ErrCode ret = bundleInstallerHost_->DeleteReSignCert(USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8600
 * @tc.name: test GetLauncherAbilityInfoSync
 * @tc.desc: 1.system run normally
 *           2.bundleInfos is empty
*/
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8600, Function | SmallTest | Level1)
{
    std::vector<AbilityInfo> abilityInfos;
    ErrCode testRet = bundleMgrHostImpl_->GetLauncherAbilityInfoSync("", USERID, abilityInfos);
    EXPECT_NE(testRet, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8700
 * @tc.name: test GetShortcutInfoByAppIndex of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetShortcutInfoByAppIndex false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8700, Function | SmallTest | Level0)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bundleMgrHostImpl_->GetShortcutInfoByAppIndex(BUNDLE_NAME, APP_INDEX, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    EXPECT_TRUE(shortcutInfos.empty());
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8800
 * @tc.name: test GetAllAppProvisionInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAllAppProvisionInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8800, Function | SmallTest | Level0)
{
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllAppProvisionInfo(USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8801
 * @tc.name: test GetAppProvisionInfoInDevice of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAppProvisionInfoInDevice false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8801, Function | SmallTest | Level0)
{
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAppProvisionInfoInDevice(BUNDLE_NAME, USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_8802
 * @tc.name: test GetAllAppProvisionInfoInDevice of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAllAppProvisionInfoInDevice false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_8802, Function | SmallTest | Level0)
{
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllAppProvisionInfoInDevice(USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_getInstall
 * @tc.name: test GetAllAppInstallExtendedInfo of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. GetAllAppProvisionInfo false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_getInstall, Function | SmallTest | Level0)
{
    std::vector<AppInstallExtendedInfo> appInstallExtendedInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllAppInstallExtendedInfo(appInstallExtendedInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: InstallByBundleNameTest
 * @tc.name: test InstallByBundleName of IBundleInstaller
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, InstallByBundleNameTest, Function | SmallTest | Level0)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    ASSERT_NE(installerProxy, nullptr);
    InstallParam installParam;
    auto result = installerProxy->InstallByBundleName("", installParam, nullptr);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: UninstallAndRecoverTest
 * @tc.name: test UninstallAndRecover of IBundleInstaller
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, UninstallAndRecoverTest, Function | SmallTest | Level0)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    ASSERT_NE(installerProxy, nullptr);
    InstallParam installParam;
    auto result = installerProxy->UninstallAndRecover("", installParam, nullptr);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: InstallCloneAppTest
 * @tc.name: test InstallCloneApp of IBundleInstaller
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, InstallCloneAppTest, Function | SmallTest | Level0)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    ASSERT_NE(installerProxy, nullptr);
    int32_t appIndex = 1;
    auto result = installerProxy->InstallCloneApp("", USERID, appIndex);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: QueryLauncherAbilityInfosTest
 * @tc.name: test QueryLauncherAbilityInfosTest of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, QueryLauncherAbilityInfosTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    Want want;
    want.SetElementName(BUNDLE_NAME, ABILITY_NAME);
    std::vector<AbilityInfo> abilityInfos;
    auto result = bundleMgrProxy->QueryLauncherAbilityInfos(want, USERID, abilityInfos);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: GetLauncherAbilityInfoSyncTest
 * @tc.name: test GetLauncherAbilityInfoSync of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, GetLauncherAbilityInfoSyncTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    std::vector<AbilityInfo> abilityInfos;
    auto result = bundleMgrProxy->GetLauncherAbilityInfoSync(BUNDLE_NAME, USERID, abilityInfos);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: CopyApTest
 * @tc.name: test CopyAp of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CopyApTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    std::vector<std::string> res;
    auto result = bundleMgrProxy->CopyAp("", false, res);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: GetCloneBundleInfoTest
 * @tc.name: test GetCloneBundleInfo of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, GetCloneBundleInfoTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    BundleInfo bundleInfo;
    auto result = bundleMgrProxy->GetCloneBundleInfo("", FLAGS, FLAGS, bundleInfo, USERID);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: CleanBundleCacheFilesAutomaticTest
 * @tc.name: test CleanBundleCacheFilesAutomatic of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CleanBundleCacheFilesAutomaticTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    uint64_t cacheSize = 0;
    CleanType cleanType = CleanType::CACHE_SPACE;
    std::optional<uint64_t> cleanedSize;
    auto result = bundleMgrProxy->CleanBundleCacheFilesAutomatic(cacheSize, cleanType, cleanedSize);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0101
 * @tc.name: test CleanBundleCacheByInodeCount of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. CleanBundleCacheByInodeCount false by dataMgr nullptr
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0101, Function | SmallTest | Level0)
{
    uint64_t cleanCacheSize = 0;
    int32_t appIndex = 1;
    std::vector<std::string> moduleNames = {"entry1", "entry2"};
    std::shared_ptr<BundleDataMgr> dataMgrImpl = nullptr;
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(dataMgrImpl);
    bool ret = bundleMgrHostImpl_->CleanBundleCacheByInodeCount(BUNDLE_NAME, USERID, appIndex,
        moduleNames, cleanCacheSize);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0102
 * @tc.name: test CleanBundleCacheByInodeCount of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. CleanBundleCacheByInodeCount false by uid empty
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0102, Function | SmallTest | Level0)
{
    std::string bundleName = "";
    int32_t userId = 100;
    uint64_t cleanCacheSize = 0;
    int32_t appIndex = 1;
    std::vector<std::string> moduleNames = {"entry1", "entry2"};
    std::shared_ptr<BundleDataMgr> dataMgrImpl = std::make_unique<BundleDataMgr>();
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(dataMgrImpl);
    bool ret = bundleMgrHostImpl_->CleanBundleCacheByInodeCount(bundleName, userId, appIndex,
        moduleNames, cleanCacheSize);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: GetAllBundleInfoByDeveloperIdTest
 * @tc.name: test GetAllBundleInfoByDeveloperId of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, GetAllBundleInfoByDeveloperIdTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    std::string developerId = "testDev";
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    auto result = bundleMgrProxy->GetAllBundleInfoByDeveloperId(developerId, bundleInfos, userId);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: MigrateData_0100
 * @tc.name: test MigrateData
 * @tc.desc: 1. system running normally
 *           2. MigrateData false by not system api.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, MigrateData_0100, Function | SmallTest | Level1)
{
    std::vector<std::string> sourcePaths;
    std::string destPath;
    ErrCode ret = bundleMgrHostImpl_->MigrateData(sourcePaths, destPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: GetAllPluginInfo_0001
 * @tc.name: test GetAllPluginInfo
 * @tc.desc: 1. system running normally
 *           2. GetAllPluginInfo false by not system api.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, GetAllPluginInfo_0001, Function | SmallTest | Level1)
{
    std::vector<PluginBundleInfo> pluginBundleInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllPluginInfo("", 100, pluginBundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: GetDeveloperIdsTest
 * @tc.name: test GetDeveloperIds of BundleMgrProxy
 * @tc.desc: system running normally
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, GetDeveloperIdsTest, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ASSERT_NE(bundleMgrProxy, nullptr);
    std::string appDistributionType = "none";
    std::vector<std::string> developerIdList;
    int32_t userId = 100;
    auto result = bundleMgrProxy->GetDeveloperIds(appDistributionType, developerIdList, userId);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0042
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. AddAppInstallControlRule test
 *           2. AddAppInstallControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0042, Function | SmallTest | Level1)
{
    std::vector<std::string> appIds;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    ErrCode res = impl->AddAppInstallControlRule(appIds, AppInstallControlRuleType::DISALLOWED_UNINSTALL, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0043
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteAppInstallControlRule test
 *           2. DeleteAppInstallControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0043, Function | SmallTest | Level1)
{
    std::vector<std::string> appIds;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    ErrCode res = impl->DeleteAppInstallControlRule(AppInstallControlRuleType::DISALLOWED_UNINSTALL, appIds, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0044
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteAppInstallControlRule test
 *           2. DeleteAppInstallControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0044, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    ErrCode res = impl->DeleteAppInstallControlRule(AppInstallControlRuleType::DISALLOWED_UNINSTALL, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0045
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetAppInstallControlRule test
 *           2. GetAppInstallControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0045, Function | SmallTest | Level1)
{
    std::vector<std::string> appIds;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    ErrCode res = impl->GetAppInstallControlRule(AppInstallControlRuleType::DISALLOWED_UNINSTALL, USERID, appIds);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0046
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. AddAppRunningControlRule test
 *           2. AddAppRunningControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0046, Function | SmallTest | Level1)
{
    std::vector<AppRunningControlRule> controlRules;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    ErrCode res = impl->AddAppRunningControlRule(controlRules, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0047
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteAppRunningControlRule test
 *           2. DeleteAppRunningControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0047, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    ErrCode res = impl->DeleteAppRunningControlRule(USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0048
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetAppRunningControlRule test
 *           2. GetAppRunningControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0048, Function | SmallTest | Level1)
{
    AppRunningControlRuleResult controlRuleResult;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->GetAppRunningControlRule(BUNDLE_NAME, USERID, controlRuleResult);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0049
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetAppRunningControlRule test
 *           2. GetAppRunningControlRule false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0049, Function | SmallTest | Level1)
{
    AppRunningControlRuleResult controlRuleResult;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->GetAppRunningControlRule(BUNDLE_NAME, USERID, controlRuleResult);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0050
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. AddAppJumpControlRule test
 *           2. AddAppJumpControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0050, Function | SmallTest | Level1)
{
    std::vector<AppJumpControlRule> controlRules;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->AddAppJumpControlRule(controlRules, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0051
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteAppJumpControlRule test
 *           2. DeleteAppJumpControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0051, Function | SmallTest | Level1)
{
    std::vector<AppJumpControlRule> controlRules;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->DeleteAppJumpControlRule(controlRules, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0052
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteRuleByCallerBundleName test
 *           2. DeleteRuleByCallerBundleName false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0052, Function | SmallTest | Level1)
{
    const std::string callerBundleName = "callerBundleName";
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->DeleteRuleByCallerBundleName(callerBundleName, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0053
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetAppJumpControlRule test
 *           2. GetAppJumpControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0053, Function | SmallTest | Level1)
{
    std::string callerBundleName = "callerBundleName";
    std::string targetBundleName = "callerBundleName";
    AppJumpControlRule controlRule;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->GetAppJumpControlRule(callerBundleName, targetBundleName, USERID, controlRule);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0054
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetDisposedStatus test
 *           2. SetDisposedStatus false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0054, Function | SmallTest | Level1)
{
    std::string appId;
    Want want;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->SetDisposedStatus(appId, want, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0055
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteDisposedStatus test
 *           2. DeleteDisposedStatus false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0055, Function | SmallTest | Level1)
{
    std::string appId;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->DeleteDisposedStatus(appId, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0056
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedStatus test
 *           2. GetDisposedStatus false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0056, Function | SmallTest | Level1)
{
    std::string appId;
    Want want;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedStatus(appId, want, USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0057
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. UpdateAppControlledInfo test
 *           2. UpdateAppControlledInfo false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0057, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetAppIdentifier("appId4");
    innerBundleInfo.baseBundleInfo_->appId = "appId5";
    impl->dataMgr_->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    std::string key = BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(AppExecFwk::Constants::ALL_USERID);
    impl->dataMgr_->bundleInfos_.at(BUNDLE_NAME).innerBundleUserInfos_.emplace(key, userInfo);
    std::vector<std::string> modifyAppIds;
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    impl->UpdateAppControlledInfo(USERID, modifyAppIds);
    EXPECT_TRUE(userInfo.isRemovable);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0058
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRule test
 *           2. GetDisposedRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0058, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRule(appId, rule, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0059
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRules test
 *           2. GetDisposedRules false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0059, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRules(userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0060
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRules test
 *           2. GetDisposedRules false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0060, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->GetDisposedRules(userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0061
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRules test
 *           2. GetDisposedRules false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0061, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRules(userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0062
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetDisposedRule test
 *           2. SetDisposedRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0062, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t userId = 100;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->SetDisposedRule(appId, rule, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0063
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetAbilityRunningControlRule test
 *           2. GetAbilityRunningControlRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0063, Function | SmallTest | Level1)
{
    std::string bundleName = "bundleName";
    int32_t userId = 100;
    std::vector<DisposedRule> disposedRules;
    int32_t appIndex = 0;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    ErrCode res = impl->GetAbilityRunningControlRule(bundleName, userId, disposedRules, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0064
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRuleForCloneApp test
 *           2. GetDisposedRuleForCloneApp false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0064, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t appIndex = 0;
    int32_t userId = 100;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRuleForCloneApp(appId, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0065
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRuleForCloneApp test
 *           2. GetDisposedRuleForCloneApp false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0065, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t appIndex = 0;
    int32_t userId = 100;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->GetDisposedRuleForCloneApp(appId, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0066
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRuleForCloneApp test
 *           2. GetDisposedRuleForCloneApp false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0066, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRuleForCloneApp(appId, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0067
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetDisposedRuleForCloneApp test
 *           2. SetDisposedRuleForCloneApp false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0067, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->SetDisposedRuleForCloneApp(appId, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0068
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetDisposedRuleForCloneApp test
 *           2. SetDisposedRuleForCloneApp false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0068, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->SetDisposedRuleForCloneApp(appId, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0069
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetDisposedRuleForCloneApp test
 *           2. SetDisposedRuleForCloneApp false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0069, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    DisposedRule rule;
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->SetDisposedRuleForCloneApp(appId, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0070
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteDisposedRuleForCloneApp test
 *           2. DeleteDisposedRuleForCloneApp false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0070, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->DeleteDisposedRuleForCloneApp(appId, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0071
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteDisposedRuleForCloneApp test
 *           2. DeleteDisposedRuleForCloneApp false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0071, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->DeleteDisposedRuleForCloneApp(appId, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0072
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteDisposedRuleForCloneApp test
 *           2. DeleteDisposedRuleForCloneApp false appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0072, Function | SmallTest | Level1)
{
    std::string appId = "appId";
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->DeleteDisposedRuleForCloneApp(appId, appIndex, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0073
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetUninstallDisposedRule test
 *           2. GetUninstallDisposedRule false no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0073, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    UninstallDisposedRule rule;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetUninstallDisposedRule(appIdentifier, appIndex, userId, rule);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0074
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetUninstallDisposedRule test
 *           2. GetUninstallDisposedRule false no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0074, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    UninstallDisposedRule rule;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->GetUninstallDisposedRule(appIdentifier, appIndex, userId, rule);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0075
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetUninstallDisposedRule test
 *           2. GetUninstallDisposedRule false appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0075, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    UninstallDisposedRule rule;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetUninstallDisposedRule(appIdentifier, appIndex, userId, rule);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0076
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetUninstallDisposedRule test
 *           2. SetUninstallDisposedRule false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0076, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    UninstallDisposedRule rule;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->SetUninstallDisposedRule(appIdentifier, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0077
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetUninstallDisposedRule test
 *           2. SetUninstallDisposedRule false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0077, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    UninstallDisposedRule rule;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->SetUninstallDisposedRule(appIdentifier, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0078
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetUninstallDisposedRule test
 *           2. SetUninstallDisposedRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0078, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = -2;
    UninstallDisposedRule rule;
    rule.want = std::make_shared<AAFwk::Want>();
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    SetNativeTokenTypeForTest(true);
    ErrCode res = impl->SetUninstallDisposedRule(appIdentifier, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0079
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. SetUninstallDisposedRule test
 *           2. SetUninstallDisposedRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0079, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    UninstallDisposedRule rule;
    rule.want = std::make_shared<AAFwk::Want>();
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    SetNativeTokenTypeForTest(true);
    ErrCode res = impl->SetUninstallDisposedRule(appIdentifier, rule, appIndex, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0080
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteUninstallDisposedRule test
 *           2. DeleteUninstallDisposedRule false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0080, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->DeleteUninstallDisposedRule(appIdentifier, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0081
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteUninstallDisposedRule test
 *           2. DeleteUninstallDisposedRule false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0081, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->DeleteUninstallDisposedRule(appIdentifier, appIndex, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0082
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteUninstallDisposedRule test
 *           2. DeleteUninstallDisposedRule false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0082, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = 100;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->DeleteUninstallDisposedRule(appIdentifier, appIndex, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0083
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. DeleteUninstallDisposedRule test
 *           2. DeleteUninstallDisposedRule OK.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0083, Function | SmallTest | Level1)
{
    std::string appIdentifier = "appIdentifier";
    int32_t appIndex = 1;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->DeleteUninstallDisposedRule(appIdentifier, appIndex, userId);
    EXPECT_EQ(res, ERR_OK);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0084
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRulesBySetter test
 *           2. GetDisposedRulesBySetter false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0084, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRulesBySetter("name", 0, userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0085
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRulesBySetter test
 *           2. GetDisposedRulesBySetter false by no permission.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0085, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ErrCode res = impl->GetDisposedRulesBySetter("name", 0, userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0086
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRules test
 *           2. GetDisposedRules false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0086, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    impl->appControlManager_ = nullptr;
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRulesBySetter("name", 0, userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0087
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRules test
 *           2. GetDisposedRules false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0087, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRulesBySetter("name", 0, userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_OK);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0088
 * @tc.name: test AppControlManagerHostImpl
 * @tc.desc: 1. GetDisposedRules test
 *           2. GetDisposedRules false by appControlManager_ nullptr.
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0088, Function | SmallTest | Level1)
{
    std::vector<DisposedRuleConfiguration> disposedRuleConfigurations;
    int32_t userId = -2;
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ASSERT_NE(impl, nullptr);
    int32_t uid = 20000001;
    impl->callingNameMap_[uid] = "uid";
    SetGetCallingUid(5523);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ErrCode res = impl->GetDisposedRulesBySetter("name", 1, userId, disposedRuleConfigurations);
    EXPECT_EQ(res, ERR_OK);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0089
 * @tc.name: test GetLaunchWantForBundle of BundleMgrHostImpl
 * @tc.desc: GetLaunchWantForBundle false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0089, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    Want want;
    ErrCode ret = bundleMgrHostImpl_->GetLaunchWantForBundle(BUNDLE_NAME, want, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0090
 * @tc.name: test GetLaunchWantForBundle of BundleMgrHostImpl
 * @tc.desc: GetLaunchWantForBundle false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0090, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    SetVerifyCallingPermissionForTest(false);
    Want want;
    ErrCode ret = bundleMgrHostImpl_->GetLaunchWantForBundle(BUNDLE_NAME, want, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0091
 * @tc.name: test GetShortcutInfoByAbility of BundleMgrHostImpl
 * @tc.desc: GetShortcutInfoByAbility false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0091, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    std::vector<ShortcutInfo> shortcutInfos;
    auto testRet = bundleMgrHostImpl_->GetShortcutInfoByAbility(BUNDLE_NAME, MOUDLE_NAME, ABILITY_NAME,
        USERID, APP_INDEX, shortcutInfos);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0092
 * @tc.name: test GetBundleInodeCount of BundleMgrHostImpl
 * @tc.desc: GetBundleInodeCount false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0092, Function | SmallTest | Level0)
{
    SetVerifyCallingPermissionForTest(false);
    SetIsSelfCalling(true);
    uint64_t inodeCount = 0;
    ErrCode ret = bundleMgrHostImpl_->GetBundleInodeCount(BUNDLE_NAME, APP_INDEX, USERID, inodeCount);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0093
 * @tc.name: test QueryDataGroupInfos of BundleMgrHostImpl
 * @tc.desc: QueryDataGroupInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0093, Function | SmallTest | Level0)
{
    SetVerifyCallingPermissionForTest(false);
    std::vector<DataGroupInfo> infos;
    bool ret = bundleMgrHostImpl_->QueryDataGroupInfos(BUNDLE_NAME, USERID, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0094
 * @tc.name: test GetAllPreinstalledApplicationInfos of BundleMgrHostImpl
 * @tc.desc: GetAllPreinstalledApplicationInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0094, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllPreinstalledApplicationInfos(preinstalledApplicationInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0095
 * @tc.name: test GetAllPreinstalledApplicationInfos of BundleMgrHostImpl
 * @tc.desc: GetAllPreinstalledApplicationInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0095, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllPreinstalledApplicationInfos(preinstalledApplicationInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0096
 * @tc.name: test GetAllNewPreinstalledApplicationInfos of BundleMgrHostImpl
 * @tc.desc: GetAllNewPreinstalledApplicationInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0096, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllNewPreinstalledApplicationInfos(preinstalledApplicationInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0097
 * @tc.name: test GetAllNewPreinstalledApplicationInfos of BundleMgrHostImpl
 * @tc.desc: GetAllNewPreinstalledApplicationInfos false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0097, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = bundleMgrHostImpl_->GetAllNewPreinstalledApplicationInfos(preinstalledApplicationInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0098
 * @tc.name: test GetAllBundleNames of BundleMgrHostImpl
 * @tc.desc: GetAllBundleNames false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0098, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    std::vector<std::string> bundleNames;
    uint32_t flags = 0;
    bool withExtBundle = false;
    ErrCode ret = bundleMgrHostImpl_->GetAllBundleNames(flags, USERID, withExtBundle, bundleNames);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0099
 * @tc.name: test GetAllBundleNames of BundleMgrHostImpl
 * @tc.desc: GetAllBundleNames false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0099, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    std::vector<std::string> bundleNames;
    uint32_t flags = 0;
    bool withExtBundle = false;
    ErrCode ret = bundleMgrHostImpl_->GetAllBundleNames(flags, USERID, withExtBundle, bundleNames);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0103
 * @tc.name: test BmsBundleSyetemAppFalseTest of BundleMgrHostImpl
 * @tc.desc: BmsBundleSyetemAppFalseTest true
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0103, Function | SmallTest | Level0)
{
    SetIsNativeTokenTypeOnlyForTest(false);
    ErrCode ret = bundleMgrHostImpl_->CheckAppDisableForbidden(BUNDLE_NAME, USERID, APP_INDEX, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0104
 * @tc.name: test GetAllJsonProfile of BundleMgrHostImpl
 * @tc.desc: GetAllJsonProfile true
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0104, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    std::vector<JsonProfileInfo> profileInfos;
    auto testRet = bundleMgrHostImpl_->GetAllJsonProfile(ProfileType::EASY_GO_PROFILE, USERID, profileInfos);
    EXPECT_EQ(testRet, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0105
 * @tc.name: test GetGroupDir
 * @tc.desc: 1. GetGroupDir failed
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0105, Function | SmallTest | Level1)
{
    SetSystemAppFalseForTest(false);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::string dataGroupId = "data-group-id-1";
    std::string dir;
    auto ret = dataMgr->GetGroupDir(dataGroupId, dir, USERID);
    EXPECT_FALSE(ret);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_0106
 * @tc.name: test GetGroupDir
 * @tc.desc: 1. GetGroupDir failed
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_0106, Function | SmallTest | Level1)
{
    SetNativeTokenTypeForTest(false);
    auto dataMgr = bundleMgrService_->GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::string dataDir;
    auto ret = dataMgr->GetDirByBundleNameAndAppIndex(BUNDLE_NAME, APP_INDEX, dataDir);
    EXPECT_TRUE(ret);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_QueryExtensionAbilityInfoByUriOptimal
 * @tc.name: test QueryExtensionAbilityInfoByUriOptimal of BundleMgrHostImpl
 * @tc.desc: 1. system running normally
 *           2. QueryExtensionAbilityInfoByUriOptimal false by no permission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest,
    BmsBundleSyetemAppFalseTest_QueryExtensionAbilityInfoByUriOptimal, Function | SmallTest | Level0)
{
    ExtensionAbilityInfo extensionAbilityInfo;
    bool ret = bundleMgrHostImpl_->QueryExtensionAbilityInfoByUriOptimal(HAP_FILE_PATH, USERID, extensionAbilityInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: VerifyInstallPermission_0100
 * @tc.name: test VerifyInstallPermission
 * @tc.desc: 1. Test VerifyInstallPermission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, VerifyInstallPermission_0100, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    auto ret = bundleInstallerHost_->VerifyInstallPermission();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    SetSystemAppFalseForTest(true);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    SetIsSelfCalling(true);
    ret = bundleInstallerHost_->VerifyInstallPermission();
    EXPECT_EQ(ret, ERR_OK);

    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    SetIsSelfCalling(true);
    ret = bundleInstallerHost_->VerifyInstallPermission();
    EXPECT_EQ(ret, ERR_OK);

    SetSystemAppFalseForTest(true);
    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    SetIsSelfCalling(true);
    ret = bundleInstallerHost_->VerifyInstallPermission();
    EXPECT_EQ(ret, ERR_OK);
    ResetTestValues();
}

/**
 * @tc.number: Install_0100
 * @tc.name: test Install of BundleInstallerHost
 * @tc.desc: 1. Test Install
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Install_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    SetVerifyCallingPermissionForTest(false);
    bool ret = bundleInstallerHost_->Install(HAP_FILE_PATH, installParam, receiver);
    EXPECT_FALSE(ret);
    ResetTestValues();
}

/**
 * @tc.number: VerifyUninstallPermission_0100
 * @tc.name: test VerifyUninstallPermission of BundleInstallerHost
 * @tc.desc: 1. Test VerifyUninstallPermission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, VerifyUninstallPermission_0100, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    auto ret = bundleInstallerHost_->VerifyUninstallPermission(false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    SetIsSelfCalling(true);
    ret = bundleInstallerHost_->VerifyUninstallPermission(false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    ret = bundleInstallerHost_->VerifyUninstallPermission(true);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    SetVerifyCallingBundleSdkVersionForTestFalse(true);
    SetVerifyUninstallPermission(false);
    ret = bundleInstallerHost_->VerifyUninstallPermission(true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    SetVerifyUninstallPermission(true);
    ret = bundleInstallerHost_->VerifyUninstallPermission(true);
    EXPECT_EQ(ret, ERR_OK);
    ResetTestValues();
}

/**
 * @tc.number: CheckIsDebugAppProvisionType_0100
 * @tc.name: test CheckIsDebugAppProvisionType of BundleInstallerHost
 * @tc.desc: 1. Test CheckIsDebugAppProvisionType
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CheckIsDebugAppProvisionType_0100, Function | SmallTest | Level0)
{
    auto ret = bundleInstallerHost_->CheckIsDebugAppProvisionType(TEST_BUNDLE_NAME, Constants::UNSPECIFIED_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);

    ret = bundleInstallerHost_->CheckIsDebugAppProvisionType(TEST_BUNDLE_NAME, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);

    ret = bundleInstallerHost_->CheckIsDebugAppProvisionType(TEST_BUNDLE_NAME, USERID, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

/**
 * @tc.number: Uninstall_0100
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. Test Uninstall
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Uninstall_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    SetVerifyCallingPermissionForTest(false);
    auto ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiver);
    EXPECT_FALSE(ret);
    ResetTestValues();
}

/**
 * @tc.number: Uninstall_0200
 * @tc.name: test Uninstall of BundleInstallerHost
 * @tc.desc: 1. Test Uninstall
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Uninstall_0200, Function | SmallTest | Level0)
{
    UninstallParam uninstallParam;
    sptr<IStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    bundleInstallerHost_->Init();
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    SetVerifyCallingPermissionForTest(false);
    auto ret = bundleInstallerHost_->Uninstall(uninstallParam, receiver);
    EXPECT_FALSE(ret);

    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiver);
    EXPECT_TRUE(ret);
    ResetTestValues();
}

/**
 * @tc.number: VerifyCreateStreamInstallerPermission_0100
 * @tc.name: test VerifyCreateStreamInstallerPermission of BundleInstallerHost
 * @tc.desc: 1. Test VerifyCreateStreamInstallerPermission
 */
HWTEST_F(
    BmsBundlePermissionSyetemAppFalseTest, VerifyCreateStreamInstallerPermission_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    InstallParam verifiedInstallParam;
    SetSystemAppFalseForTest(false);
    auto ret = bundleInstallerHost_->VerifyCreateStreamInstallerPermission(installParam, verifiedInstallParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    ret = bundleInstallerHost_->VerifyCreateStreamInstallerPermission(installParam, verifiedInstallParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    SetVerifyCallingPermissionForTest(true);
    ret = bundleInstallerHost_->VerifyCreateStreamInstallerPermission(installParam, verifiedInstallParam);
    EXPECT_EQ(ret, ERR_OK);
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_0100
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost
 * @tc.desc: 1. Test CreateStreamInstaller
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    std::vector<std::string> originHapPaths;
    bundleInstallerHost_->Init();
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(false);
    sptr<IBundleStreamInstaller> ret =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_EQ(ret, nullptr);
    ResetTestValues();
}

/**
 * @tc.number: VerifyDestoryBundleStreamInstallerPermission_0100
 * @tc.name: test VerifyDestoryBundleStreamInstallerPermission of BundleInstallerHost
 * @tc.desc: 1. Test VerifyDestoryBundleStreamInstallerPermission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, VerifyDestoryBundleStreamInstallerPermission_0100,
    Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    auto ret = bundleInstallerHost_->VerifyDestoryBundleStreamInstallerPermission();
    EXPECT_FALSE(ret);
    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(false);
    SetIsSelfCalling(false);
    ret = bundleInstallerHost_->VerifyDestoryBundleStreamInstallerPermission();
    EXPECT_FALSE(ret);
    SetIsSelfCalling(true);
    SetVerifyCallingPermissionForTest(true);
    ret = bundleInstallerHost_->VerifyDestoryBundleStreamInstallerPermission();
    EXPECT_TRUE(ret);
    ResetTestValues();
}

/**
 * @tc.number: DestoryBundleStreamInstaller_0100
 * @tc.name: test DestoryBundleStreamInstaller of BundleInstallerHost
 * @tc.desc: 1. Test DestoryBundleStreamInstaller
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, DestoryBundleStreamInstaller_0100, Function | SmallTest | Level0)
{
    uint32_t streamInstallerId = 0;
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(false);
    auto ret = bundleInstallerHost_->DestoryBundleStreamInstaller(streamInstallerId);
    EXPECT_FALSE(ret);
    ResetTestValues();
}

/**
 * @tc.number: CheckInstallDowngradeParam_0100
 * @tc.name: test CheckInstallDowngradeParam of BundleInstallerHost
 * @tc.desc: 1. Test CheckInstallDowngradeParam
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CheckInstallDowngradeParam_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    SetVerifyCallingPermissionForTest(false);
    auto ret = bundleInstallerHost_->CheckInstallDowngradeParam(installParam);
    EXPECT_FALSE(ret);
    ResetTestValues();
}

/**
 * @tc.number: VerifyCleanBundleCacheFilesPermission_0100
 * @tc.name: test VerifyCleanBundleCacheFilesPermission of BundleMgrHostImpl
 * @tc.desc: 1. Test VerifyCleanBundleCacheFilesPermission
 */
HWTEST_F(
    BmsBundlePermissionSyetemAppFalseTest, VerifyCleanBundleCacheFilesPermission_0100, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(false);
    bool isCheckDebugApp = false;
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    auto ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_FALSE(ret);

    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_TRUE(ret);

    SetVerifyCallingPermissionForTest(false);
    ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_TRUE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_TRUE(ret);

    SetSystemAppFalseForTest(false);
    ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_FALSE(ret);

    SetVerifyCallingPermissionForTest(true);
    ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_TRUE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = bundleMgrHostImpl_->VerifyCleanBundleCacheFilesPermission(BUNDLE_NAME, APP_INDEX, isCheckDebugApp);
    EXPECT_FALSE(ret);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: CleanBundleCacheFiles_0100
 * @tc.name: test CleanBundleCacheFiles of BundleMgrHostImpl
 * @tc.desc: 1. Test CleanBundleCacheFiles
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CleanBundleCacheFiles_0100, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    sptr<MockCleanCache> cleanCache = new (std::nothrow) MockCleanCache();
    auto ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetVerifyCallingPermissionForTest(false);
    ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    SetSystemAppFalseForTest(true);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    SetVerifyCallingPermissionForTest(true);
    SetUserFromShellForTest(false);
    ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    SetSystemAppFalseForTest(false);
    ret = bundleMgrHostImpl_->CleanBundleCacheFiles(BUNDLE_NAME, cleanCache, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: VerifyCleanBundleDataFilesPermission_0100
 * @tc.name: test VerifyCleanBundleDataFilesPermission of BundleMgrHostImpl
 * @tc.desc: 1. Test VerifyCleanBundleDataFilesPermission
 */
HWTEST_F(
    BmsBundlePermissionSyetemAppFalseTest, VerifyCleanBundleDataFilesPermission_0100, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCallingPermissionForTest(false);
    bool isCheckDebugApp = false;
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    auto ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_FALSE(ret);

    SetSystemAppFalseForTest(true);
    SetVerifyCallingPermissionForTest(true);
    ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_TRUE(ret);

    SetVerifyCallingPermissionForTest(false);
    ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_FALSE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_FALSE(ret);

    SetSystemAppFalseForTest(false);
    ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_FALSE(ret);

    SetVerifyCallingPermissionForTest(true);
    ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_TRUE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = bundleMgrHostImpl_->VerifyCleanBundleDataFilesPermission(isCheckDebugApp);
    EXPECT_FALSE(ret);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: CleanBundleDataFiles_0100
 * @tc.name: test CleanBundleDataFiles of BundleMgrHostImpl
 * @tc.desc: 1. Test CleanBundleDataFiles
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CleanBundleDataFiles_0100, Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    auto ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME);
    EXPECT_FALSE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetVerifyCallingPermissionForTest(false);
    ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME);
    EXPECT_FALSE(ret);

    SetSystemAppFalseForTest(true);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME);
    EXPECT_FALSE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME);
    EXPECT_FALSE(ret);

    SetVerifyCallingPermissionForTest(true);
    SetUserFromShellForTest(false);
    ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME);
    EXPECT_FALSE(ret);

    SetSystemAppFalseForTest(false);
    ret = bundleMgrHostImpl_->CleanBundleDataFiles(BUNDLE_NAME);
    EXPECT_FALSE(ret);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: CheckIsDebugAppProvisionType_0200
 * @tc.name: test CheckIsDebugAppProvisionType of BundleMgrHostImpl
 * @tc.desc: 1. Test CheckIsDebugAppProvisionType
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CheckIsDebugAppProvisionType_0200, Function | SmallTest | Level0)
{
    auto ret = bundleMgrHostImpl_->CheckIsDebugAppProvisionType(BUNDLE_NAME, true);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    ret = bundleMgrHostImpl_->CheckIsDebugAppProvisionType(BUNDLE_NAME, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: CompileProcessAOT_0100
 * @tc.name: test CompileProcessAOT of BundleMgrHostImpl
 * @tc.desc: 1. Test CompileProcessAOT
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CompileProcessAOT_0100, Function | SmallTest | Level0)
{
    std::string compileMode = "testCompileMode";
    std::vector<std::string> compileResults;
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    // non-system app with privileged permission can not bypass system api check
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    SetVerifyCallingPermissionForTest(true);
    auto ret = bundleMgrHostImpl_->CompileProcessAOT(BUNDLE_NAME, compileMode, false, compileResults);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    // developer mode on, but no ALLOW_USE_BM permission
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetVerifyCallingPermissionForTest(false);
    ret = bundleMgrHostImpl_->CompileProcessAOT(BUNDLE_NAME, compileMode, false, compileResults);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    // developer mode on with ALLOW_USE_BM permission, non-debug app can not compile
    SetVerifyCallingPermissionForTest(true);
    ret = bundleMgrHostImpl_->CompileProcessAOT(BUNDLE_NAME, compileMode, false, compileResults);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: CompileReset_0100
 * @tc.name: test CompileReset of BundleMgrHostImpl
 * @tc.desc: 1. Test CompileReset
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CompileReset_0100, Function | SmallTest | Level0)
{
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    // non-system app with privileged permission can not bypass system api check
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    SetVerifyCallingPermissionForTest(true);
    auto ret = bundleMgrHostImpl_->CompileReset(BUNDLE_NAME, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    // developer mode on, but no ALLOW_USE_BM permission
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetVerifyCallingPermissionForTest(false);
    ret = bundleMgrHostImpl_->CompileReset(BUNDLE_NAME, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);

    // developer mode on with ALLOW_USE_BM permission, non-debug app can not reset
    SetVerifyCallingPermissionForTest(true);
    ret = bundleMgrHostImpl_->CompileReset(BUNDLE_NAME, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: VerifyCreateStreamPermission_0100
 * @tc.name: test VerifyCreateStreamPermission of BundleStreamInstallerHostImpl
 * @tc.desc: 1. Test VerifyCreateStreamPermission
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, VerifyCreateStreamPermission_0100, Function | SmallTest | Level0)
{
    BundleStreamInstallerHostImpl installerHostImpl(0, 0);
    SetVerifyCallingPermissionForTest(false);
    auto ret = installerHostImpl.VerifyCreateStreamPermission();
    EXPECT_FALSE(ret);

    SetVerifyCallingPermissionForTest(true);
    ret = installerHostImpl.VerifyCreateStreamPermission();
    EXPECT_TRUE(ret);

    SetVerifyCallingPermissionForTest(false);
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = installerHostImpl.VerifyCreateStreamPermission();
    EXPECT_FALSE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = installerHostImpl.VerifyCreateStreamPermission();
    EXPECT_FALSE(ret);

    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = installerHostImpl.VerifyCreateStreamPermission();
    EXPECT_TRUE(ret);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = installerHostImpl.VerifyCreateStreamPermission();
    EXPECT_TRUE(ret);
    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: CreateStream_0100
 * @tc.name: test CreateStream of BundleStreamInstallerHostImpl
 * @tc.desc: 1. Test CreateStream
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStream_0100, Function | SmallTest | Level0)
{
    BundleStreamInstallerHostImpl installerHostImpl(0, 0);
    std::string bundleName;
    auto ret = installerHostImpl.CreateStream(bundleName);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    SetVerifyCallingPermissionForTest(false);
    ret = installerHostImpl.CreateStream(bundleName);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);
    ResetTestValues();
}

/**
 * @tc.number: CreateSharedBundleStream_0100
 * @tc.name: test CreateSharedBundleStream of BundleStreamInstallerHostImpl
 * @tc.desc: 1. Test CreateSharedBundleStream
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateSharedBundleStream_0100, Function | SmallTest | Level0)
{
    BundleStreamInstallerHostImpl installerHostImpl(0, 0);
    SetVerifyCallingPermissionForTest(false);
    auto ret = installerHostImpl.CreateSharedBundleStream(BUNDLE_NAME, APP_INDEX);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    SetVerifyCallingPermissionForTest(true);
    ret = installerHostImpl.CreateSharedBundleStream(BUNDLE_NAME, APP_INDEX);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    SetVerifyCallingPermissionForTest(false);
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = installerHostImpl.CreateSharedBundleStream(BUNDLE_NAME, APP_INDEX);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = installerHostImpl.CreateSharedBundleStream(BUNDLE_NAME, APP_INDEX);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    SetVerifyCallingPermissionForTest(true);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    ret = installerHostImpl.CreateSharedBundleStream(BUNDLE_NAME, APP_INDEX);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    ret = installerHostImpl.CreateSharedBundleStream(BUNDLE_NAME, APP_INDEX);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);

    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetTestValues();
}

/**
 * @tc.number: IsAcrossUser_0001
 * @tc.name: test IsAcrossUser of BundleInstallerHost
 * @tc.desc: 1. unspecified user is never across user; all user applies to every
 *              user and user 0 and user 1 are reserved system users, so they
 *              are always across user
 *           2. the user same as the calling user is not across user
 *           3. the user different from the calling user is across user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, IsAcrossUser_0001, Function | SmallTest | Level0)
{
    bundleInstallerHost_->Init();
    // the default calling uid 20000001 belongs to user 100
    ResetCallingUid();
    EXPECT_FALSE(bundleInstallerHost_->IsAcrossUser(Constants::UNSPECIFIED_USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(Constants::ALL_USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(Constants::DEFAULT_USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(Constants::U1));
    EXPECT_FALSE(bundleInstallerHost_->IsAcrossUser(USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(USERID + 1));

    // the calling uid 5523 belongs to user 0
    SetGetCallingUid(5523);
    EXPECT_FALSE(bundleInstallerHost_->IsAcrossUser(Constants::UNSPECIFIED_USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(Constants::ALL_USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(Constants::DEFAULT_USERID));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(Constants::U1));
    EXPECT_TRUE(bundleInstallerHost_->IsAcrossUser(USERID));
    ResetCallingUid();
}

/**
 * @tc.number: Install_IsAcrossUser_0100
 * @tc.name: test Install of BundleInstallerHost with ALLOW_USE_BM and across user
 * @tc.desc: 1. developer mode and ALLOW_USE_BM are enabled
 *           2. Install false when the specified user is across from the calling user
 *           3. Install true when the specified user is the same as the calling user
 *           4. the calling user is a user that never exists in the os account
 *              service, so it is never an admin user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Install_IsAcrossUser_0100, Function | SmallTest | Level0)
{
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetPermissionResultForTest(Constants::PERMISSION_ALLOW_USE_BM, true);
    InstallParam installParam;
    // the calling uid 21000001 belongs to user 105, user 101 is across from the calling user
    installParam.userId = USERID + 1;
    std::vector<std::string> bundleFilePaths;
    bundleInstallerHost_->Init();
    SetUserFromShellForTest(true);
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    // user 0 and user 1 are reserved system users, requests targeting them are
    // across user and rejected for the non-admin calling user
    installParam.userId = Constants::DEFAULT_USERID;
    sptr<MockStatusReceiver> receiverSystemUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiverSystemUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverSystemUser->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    installParam.userId = Constants::U1;
    sptr<MockStatusReceiver> receiverU1(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiverU1);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverU1->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    // all user applies the install to every user, the request is across user
    // and rejected for the non-admin calling user
    installParam.userId = Constants::ALL_USERID;
    sptr<MockStatusReceiver> receiverAllUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiverAllUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverAllUser->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    // the specified user is the same as the calling user, install task is created
    installParam.userId = NON_ADMIN_USERID;
    sptr<MockStatusReceiver> receiverSameUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiverSameUser);
    EXPECT_TRUE(ret);
    // the bundle file paths are empty, the asynchronous install task always fails
    EXPECT_NE(receiverSameUser->GetResultCode(), ERR_OK);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    sptr<MockStatusReceiver> receiverWithoutDevMode(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiverWithoutDevMode);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverWithoutDevMode->GetResultCode(), ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: Uninstall_IsAcrossUser_0100
 * @tc.name: test Uninstall of BundleInstallerHost with ALLOW_USE_BM and across user
 * @tc.desc: 1. developer mode and ALLOW_USE_BM are enabled
 *           2. Uninstall false when the specified user is across from the calling user
 *           3. Uninstall passes the across user check when the specified user
 *              is the same as the calling user
 *           4. Uninstall false when the bundle is a driver bundle, the host flow
 *              fails at the debug app provision type check and the cross-user
 *              restriction is applied in the uninstall task
 *           5. the calling user is a user that never exists in the os account
 *              service, so it is never an admin user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Uninstall_IsAcrossUser_0100, Function | SmallTest | Level0)
{
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetPermissionResultForTest(Constants::PERMISSION_ALLOW_USE_BM, true);
    InstallParam installParam;
    // the calling uid 21000001 belongs to user 105, user 101 is across from the calling user
    installParam.userId = USERID + 1;
    bundleInstallerHost_->Init();
    SetUserFromShellForTest(true);
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    bool ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    // user 0 and user 1 are reserved system users, requests targeting them are
    // across user and rejected for the non-admin calling user
    installParam.userId = Constants::DEFAULT_USERID;
    sptr<MockStatusReceiver> receiverSystemUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverSystemUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverSystemUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    installParam.userId = Constants::U1;
    sptr<MockStatusReceiver> receiverU1(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverU1);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverU1->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    // all user applies the uninstall to every user, the request is across user
    // and rejected for the non-admin calling user
    installParam.userId = Constants::ALL_USERID;
    sptr<MockStatusReceiver> receiverAllUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverAllUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverAllUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    // the specified user is the same as the calling user, the across user check is passed
    // and the flow fails at the debug app provision type check
    installParam.userId = NON_ADMIN_USERID;
    sptr<MockStatusReceiver> receiverSameUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverSameUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverSameUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);

    // the user is not specified, the across user check is passed and the user is
    // resolved from the calling uid, the flow fails at the debug app provision type check
    installParam.userId = Constants::UNSPECIFIED_USERID;
    sptr<MockStatusReceiver> receiverUnspecifiedUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverUnspecifiedUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverUnspecifiedUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);

    // a driver bundle is no longer rejected by a dedicated host check for the
    // non-admin calling user; the cross-user restriction is applied in the
    // uninstall task, and the host flow fails at the debug app provision type
    // check because the driver bundle has no user info for the calling user
    InnerBundleInfo driverInfo;
    InnerExtensionInfo driverExtensionInfo;
    driverExtensionInfo.type = ExtensionAbilityType::DRIVER;
    driverInfo.InsertExtensionInfo("driver", driverExtensionInfo);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = driverInfo;
    installParam.userId = NON_ADMIN_USERID;
    sptr<MockStatusReceiver> receiverDriver(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverDriver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverDriver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    sptr<MockStatusReceiver> receiverWithoutDevMode(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(BUNDLE_NAME, installParam, receiverWithoutDevMode);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverWithoutDevMode->GetResultCode(), ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: UninstallParam_IsAcrossUser_0100
 * @tc.name: test Uninstall with UninstallParam of BundleInstallerHost and across user
 * @tc.desc: 1. developer mode and ALLOW_USE_BM are enabled
 *           2. Uninstall false when the specified user is across from the calling user
 *           3. Uninstall false when the specified user is all user or a reserved
 *              system user
 *           4. Uninstall passes the across user check when the specified user
 *              is the same as the calling user
 *           5. Uninstall false when the bundle is a driver bundle, because it
 *              is not a debug provision type bundle
 *           6. the calling user is a user that never exists in the os account
 *              service, so it is never an admin user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, UninstallParam_IsAcrossUser_0100, Function | SmallTest | Level0)
{
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetPermissionResultForTest(Constants::PERMISSION_ALLOW_USE_BM, true);
    SetVerifyUninstallPermission(false);
    UninstallParam uninstallParam;
    uninstallParam.bundleName = BUNDLE_NAME;
    // the calling uid 21000001 belongs to user 105, user 101 is across from the calling user
    uninstallParam.userId = USERID + 1;
    bundleInstallerHost_->Init();
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    bool ret = bundleInstallerHost_->Uninstall(uninstallParam, receiver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    // all user and the reserved system users are across user for the non-admin
    // calling user, the requests are rejected
    uninstallParam.userId = Constants::ALL_USERID;
    sptr<MockStatusReceiver> receiverAllUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiverAllUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverAllUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    uninstallParam.userId = Constants::DEFAULT_USERID;
    sptr<MockStatusReceiver> receiverSystemUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiverSystemUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverSystemUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    uninstallParam.userId = Constants::U1;
    sptr<MockStatusReceiver> receiverU1(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiverU1);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverU1->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);

    // the specified user is the same as the calling user, the across user check is passed
    // and the flow fails at the debug app provision type check
    uninstallParam.userId = NON_ADMIN_USERID;
    sptr<MockStatusReceiver> receiverSameUser(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiverSameUser);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverSameUser->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);

    // a driver bundle is no longer rejected by a dedicated host check for the
    // non-admin calling user, and the host flow fails at the debug app provision
    // type check because the driver bundle is not a debug provision type bundle
    InnerBundleInfo driverInfo;
    InnerExtensionInfo driverExtensionInfo;
    driverExtensionInfo.type = ExtensionAbilityType::DRIVER;
    driverInfo.InsertExtensionInfo("driver", driverExtensionInfo);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = driverInfo;
    uninstallParam.userId = NON_ADMIN_USERID;
    sptr<MockStatusReceiver> receiverDriver(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiverDriver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverDriver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_PERMISSION_DENIED);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    sptr<MockStatusReceiver> receiverWithoutDevMode(new (std::nothrow) MockStatusReceiver());
    ret = bundleInstallerHost_->Uninstall(uninstallParam, receiverWithoutDevMode);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiverWithoutDevMode->GetResultCode(), ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_IsAcrossUser_0100
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost with ALLOW_USE_BM and across user
 * @tc.desc: 1. developer mode and ALLOW_USE_BM are enabled
 *           2. CreateStreamInstaller returns nullptr when the specified user
 *              is across from the calling user
 *           3. the calling user is a user that never exists in the os account
 *              service, so it is never an admin user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_IsAcrossUser_0100,
    Function | SmallTest | Level0)
{
    auto isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    SetPermissionResultForTest(Constants::PERMISSION_ALLOW_USE_BM, true);
    InstallParam installParam;
    // the calling uid 21000001 belongs to user 105, user 101 is across from the calling user
    installParam.userId = USERID + 1;
    bundleInstallerHost_->Init();
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_EQ(streamInstaller, nullptr);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    sptr<MockStatusReceiver> receiverWithoutDevMode(new (std::nothrow) MockStatusReceiver());
    streamInstaller = bundleInstallerHost_->CreateStreamInstaller(installParam, receiverWithoutDevMode, originHapPaths);
    EXPECT_EQ(streamInstaller, nullptr);
    EXPECT_EQ(receiverWithoutDevMode->GetResultCode(), ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);

    if (isDeveloperMode) {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "true");
    } else {
        OHOS::system::SetParameter(ServiceConstants::DEVELOPERMODE_STATE, "false");
    }
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: SetDefaultApplicationForCustom_0100
 * @tc.name: test SetDefaultApplicationForCustom
 * @tc.desc: 1. skip the uid check when MANAGE_EDM_POLICY is granted
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, SetDefaultApplicationForCustom_0100, Function | SmallTest | Level1)
{
    ResetTestValues();
    SetPermissionResultForTest(ServiceConstants::PERMISSION_MANAGE_EDM_POLICY, true);
    auto hostImpl = std::make_unique<DefaultAppHostImpl>();
    AAFwk::Want want;
    auto res = hostImpl->SetDefaultApplicationForCustom(USERID, DEFAULT_APP_VIDEO, want);
    EXPECT_NE(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: Install_CliToolUserForeground_0100
 * @tc.name: test Install of BundleInstallerHost with ALLOW_INSTALL_DEBUG_HAP only and background user
 * @tc.desc: 1. caller holds ALLOW_INSTALL_DEBUG_HAP only
 *           2. Install false when the specified user is not foreground user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Install_CliToolUserForeground_0100, Function | SmallTest | Level0)
{
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(false);
    InstallParam installParam;
    installParam.userId = USERID;
    std::vector<std::string> bundleFilePaths;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_CliToolUserForeground_0100
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost with ALLOW_INSTALL_DEBUG_HAP only and
 *           background user
 * @tc.desc: 1. caller holds ALLOW_INSTALL_DEBUG_HAP only
 *           2. CreateStreamInstaller returns nullptr when the specified user is not foreground user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_CliToolUserForeground_0100,
    Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(false);
    InstallParam installParam;
    installParam.userId = USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_EQ(streamInstaller, nullptr);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: Install_NonSystemCliToolChain_0100
 * @tc.name: test Install of BundleInstallerHost with real non-system CLI tool chain
 * @tc.desc: 1. non-system caller without sdk version exemption, entering via ALLOW_INSTALL_DEBUG_HAP
 *           2. Install false when the specified user is not foreground user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Install_NonSystemCliToolChain_0100,
    Function | SmallTest | Level0)
{
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(false);
    SetVerifyCallingBundleSdkVersionForTestFalse(false);
    SetVerifyCliToolInstallForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(false);
    InstallParam installParam;
    installParam.userId = USERID;
    std::vector<std::string> bundleFilePaths;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_NonSystemCliToolChain_0100
 * @tc.name: test CreateStreamInstaller of BundleInstallerHost with real non-system CLI tool chain
 * @tc.desc: 1. non-system caller entering via ALLOW_INSTALL_DEBUG_HAP
 *           2. CreateStreamInstaller returns nullptr when the specified user is not foreground user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_NonSystemCliToolChain_0100,
    Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCliToolInstallForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(false);
    InstallParam installParam;
    installParam.userId = USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_EQ(streamInstaller, nullptr);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_CliToolUserForeground_0200
 * @tc.name: test CreateStreamInstaller with ALLOW_INSTALL_DEBUG_HAP only and foreground user
 * @tc.desc: 1. non-system caller entering via ALLOW_INSTALL_DEBUG_HAP
 *           2. CreateStreamInstaller succeeds when the specified user is foreground user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_CliToolUserForeground_0200,
    Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCliToolInstallForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(true);
    InstallParam installParam;
    installParam.userId = USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_NE(streamInstaller, nullptr);
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_CliToolUnspecifiedUserId_0100
 * @tc.name: test CreateStreamInstaller with ALLOW_INSTALL_DEBUG_HAP only and unspecified userId
 * @tc.desc: 1. non-system caller entering via ALLOW_INSTALL_DEBUG_HAP without specifying a user
 *           2. CreateStreamInstaller succeeds for unspecified userId
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_CliToolUnspecifiedUserId_0100,
    Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(false);
    SetVerifyCliToolInstallForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(true);
    InstallParam installParam;
    installParam.userId = Constants::UNSPECIFIED_USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_NE(streamInstaller, nullptr);
    ResetTestValues();
}

/**
 * @tc.number: CreateStreamInstaller_RegularHolderNotRestricted_0100
 * @tc.name: test CreateStreamInstaller with INSTALL_BUNDLE holder and background user
 * @tc.desc: 1. caller holds INSTALL_BUNDLE, not the debug-hap-only channel
 *           2. CreateStreamInstaller succeeds even when the specified user is not foreground user
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, CreateStreamInstaller_RegularHolderNotRestricted_0100,
    Function | SmallTest | Level0)
{
    SetSystemAppFalseForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(Constants::PERMISSION_INSTALL_BUNDLE, true);
    SetVerifyCliToolInstallOnlyForTest(false);
    SetCheckUserForegroundForTest(false);
    InstallParam installParam;
    installParam.userId = USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    EXPECT_NE(streamInstaller, nullptr);
    ResetTestValues();
}

/**
 * @tc.number: Install_CliToolUserForeground_0200
 * @tc.name: test Install with ALLOW_INSTALL_DEBUG_HAP only and foreground user
 * @tc.desc: 1. caller holds ALLOW_INSTALL_DEBUG_HAP only
 *           2. Install passes the foreground user restriction when the specified user is foreground
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, Install_CliToolUserForeground_0200,
    Function | SmallTest | Level0)
{
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(true);
    InstallParam installParam;
    installParam.userId = USERID;
    std::vector<std::string> bundleFilePaths;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    bool ret = bundleInstallerHost_->Install(bundleFilePaths, installParam, receiver);
    EXPECT_TRUE(ret);
    ResetTestValues();
}

/**
 * @tc.number: StreamInstall_CliToolFinalJump_0100
 * @tc.name: test stream installer final commit with ALLOW_INSTALL_DEBUG_HAP only and background user
 * @tc.desc: 1. non-system caller holds ALLOW_INSTALL_DEBUG_HAP only, entry passes with
 *              the foreground user
 *           2. user switches to background before the final commit
 *           3. final commit re-enters BundleInstallerHost::Install and is denied by the
 *              foreground-user restriction with PERMISSION_DENIED
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, StreamInstall_CliToolFinalJump_0100,
    Function | SmallTest | Level0)
{
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(false);
    SetVerifyCliToolInstallForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(true);
    InstallParam installParam;
    installParam.userId = USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    ASSERT_NE(streamInstaller, nullptr);
    SetCheckUserForegroundForTest(false);
    bool ret = streamInstaller->Install();
    EXPECT_FALSE(ret);
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    ResetTestValues();
}

/**
 * @tc.number: StreamInstall_CliToolFinalJump_0200
 * @tc.name: test stream installer final commit with ALLOW_INSTALL_DEBUG_HAP only and foreground user
 * @tc.desc: 1. non-system caller holds ALLOW_INSTALL_DEBUG_HAP only
 *           2. final commit passes the foreground-user restriction in
 *              BundleInstallerHost::Install when the specified user stays foreground
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, StreamInstall_CliToolFinalJump_0200,
    Function | SmallTest | Level0)
{
    SetUserFromShellForTest(true);
    SetSystemAppFalseForTest(false);
    SetVerifyCliToolInstallForTest(true);
    SetIsSelfCalling(false);
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, true);
    SetVerifyCliToolInstallOnlyForTest(true);
    SetCheckUserForegroundForTest(true);
    InstallParam installParam;
    installParam.userId = USERID;
    bundleInstallerHost_->Init();
    sptr<MockStatusReceiver> receiver(new (std::nothrow) MockStatusReceiver());
    std::vector<std::string> originHapPaths;
    sptr<IBundleStreamInstaller> streamInstaller =
        bundleInstallerHost_->CreateStreamInstaller(installParam, receiver, originHapPaths);
    ASSERT_NE(streamInstaller, nullptr);
    bool ret = streamInstaller->Install();
    EXPECT_TRUE(ret);
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10000
 * @tc.name: test SetRecoverDisposedRule by AppControlManagerHostImpl
 * @tc.desc: 1.system run normally
 *           2.SetRecoverDisposedRule denied for non-system app
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10000, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    RecoverDisposedRule rule;
    rule.recoverComponentType = RecoverComponentType::EXTENSION;
    rule.priority = 1;
    ErrCode res = impl->SetRecoverDisposedRule(rule, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10100
 * @tc.name: test GetRecoverDisposedRule by AppControlManagerHostImpl
 * @tc.desc: 1.system run normally
 *           2.GetRecoverDisposedRule denied for non-system app
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10100, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    RecoverDisposedRule rule;
    ErrCode res = impl->GetRecoverDisposedRule(USERID, rule);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10200
 * @tc.name: test DeleteRecoverDisposedRule by AppControlManagerHostImpl
 * @tc.desc: 1.system run normally
 *           2.DeleteRecoverDisposedRule denied for non-system app
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10200, Function | SmallTest | Level1)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    ErrCode res = impl->DeleteRecoverDisposedRule(USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10300
 * @tc.name: test SetRecoverDisposedRule across users by AppControlManagerHostImpl
 * @tc.desc: 1.system app with a non-native token operates on another user
 *           2.INTERACT_ACROSS_LOCAL_ACCOUNTS is denied
 *           3.SetRecoverDisposedRule returns ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10300, Function | SmallTest | Level1)
{
    SetSystemAppFalseForTest(true);
    SetNativeTokenTypeForTest(false);
    // the calling uid 21000001 belongs to user 105, user 100 is across from the calling user
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    SetPermissionResultForTest(
        Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS, false);
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    RecoverDisposedRule rule;
    rule.recoverComponentType = RecoverComponentType::EXTENSION;
    rule.priority = 1;
    rule.want = std::make_shared<AAFwk::Want>();
    rule.want->SetBundle(BUNDLE_NAME);
    ErrCode res = impl->SetRecoverDisposedRule(rule, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    ResetCallingUid();
    ResetTestValues();
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10400
 * @tc.name: test SetRecoverDisposedRule bundleName check for a non-native system app
 * @tc.desc: 1.A non-native system app cannot target another bundle
 *           2.A matching bundleName passes validation and reaches the manager check
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10400, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] {
        ResetCallingUid();
        ResetTestValues();
    });
    SetSystemAppFalseForTest(true);
    SetNativeTokenTypeForTest(false);
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    AppControlManagerHostImpl impl;
    ASSERT_NE(impl.dataMgr_, nullptr);
    impl.appControlManager_ = nullptr;
    std::string callerName;
    impl.GetCallerByUid(NON_ADMIN_CALLING_UID, callerName);
    EXPECT_NE(callerName, TEST_BUNDLE_NAME);
    RecoverDisposedRule rule;
    rule.want = std::make_shared<AAFwk::Want>();
    rule.want->SetBundle(TEST_BUNDLE_NAME);
    rule.recoverComponentType = RecoverComponentType::EXTENSION;
    EXPECT_EQ(impl.SetRecoverDisposedRule(rule, Constants::UNSPECIFIED_USERID),
        ERR_BUNDLE_MANAGER_INVALID_RECOVER_RULE);

    rule.want->SetBundle(callerName);
    EXPECT_EQ(impl.SetRecoverDisposedRule(rule, Constants::UNSPECIFIED_USERID), ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10500
 * @tc.name: test recover rule permissions for a native caller
 * @tc.desc: 1.A native caller without disposed-status permissions cannot set, get or delete recover rules
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10500, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetTestValues(); });
    SetSystemAppFalseForTest(true);
    SetNativeTokenTypeForTest(true);
    SetVerifyCallingPermissionForTest(false);
    AppControlManagerHostImpl impl;
    RecoverDisposedRule rule;
    rule.want = std::make_shared<AAFwk::Want>();
    rule.want->SetBundle(TEST_BUNDLE_NAME);
    rule.recoverComponentType = RecoverComponentType::EXTENSION;
    EXPECT_EQ(impl.SetRecoverDisposedRule(rule, USERID), ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(impl.GetRecoverDisposedRule(USERID, rule), ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(impl.DeleteRecoverDisposedRule(USERID), ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10600
 * @tc.name: test GetSandboxAbilityInfo cross-bundle query with GET_BUNDLE_INFO_PRIVILEGED
 * @tc.desc: 1.caller holds GET_BUNDLE_INFO_PRIVILEGED without self-calling
 *           2.the special permission keeps cross-bundle query available
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10600, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED, true);
    SetIsBundleSelfCallingWithIndexForTest(false);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(TEST_BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10700
 * @tc.name: test GetSandboxAbilityInfo cross-bundle query by system app with GET_BUNDLE_INFO
 * @tc.desc: 1.system app holds GET_BUNDLE_INFO without self-calling
 *           2.GET_BUNDLE_INFO with system app identity keeps cross-bundle query available
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10700, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(Constants::PERMISSION_GET_BUNDLE_INFO, true);
    SetSystemAppFalseForTest(true);
    SetIsBundleSelfCallingWithIndexForTest(false);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(TEST_BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10800
 * @tc.name: test GetSandboxAbilityInfo cross-bundle query by non-system app with GET_BUNDLE_INFO
 * @tc.desc: 1.non-system app holds GET_BUNDLE_INFO without self-calling
 *           2.cross-bundle query is denied because GET_BUNDLE_INFO requires system app identity
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10800, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetVerifyCallingPermissionForTest(false);
    SetPermissionResultForTest(Constants::PERMISSION_GET_BUNDLE_INFO, true);
    SetIsBundleSelfCallingWithIndexForTest(false);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(TEST_BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_10900
 * @tc.name: test GetSandboxAbilityInfo self-calling query without permission
 * @tc.desc: 1.non-system app queries its own bundle with matched appIndex and no permission
 *           2.self-calling keeps the query available for third-party apps
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_10900, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetVerifyCallingPermissionForTest(false);
    SetIsBundleSelfCallingWithIndexForTest(true);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_11000
 * @tc.name: test GetSandboxAbilityInfo query without permission and self-calling
 * @tc.desc: 1.non-system app holds no permission and queries another bundle
 *           2.the query is denied by the permission check
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_11000, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetVerifyCallingPermissionForTest(false);
    SetIsBundleSelfCallingWithIndexForTest(false);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(TEST_BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_11100
 * @tc.name: test GetSandboxAbilityInfo cross-user query without INTERACT_ACROSS_LOCAL_ACCOUNTS
 * @tc.desc: 1.self-calling app requests the sandbox info of another user
 *           2.the cross-user request is denied at the entry check
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_11100, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetIsBundleSelfCallingWithIndexForTest(true);
    SetNativeTokenTypeForTest(false);
    // the calling uid 21000001 belongs to user 105, user 100 is across from the calling user
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    SetPermissionResultForTest(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS, false);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS, USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_11200
 * @tc.name: test GetSandboxAbilityInfo fallback chain for DEFAULT_USERID request
 * @tc.desc: 1.caller in user 0 requests DEFAULT_USERID
 *           2.the DEFAULT_USERID and U1 fallback queries are attempted
 *             without extra across-user restriction (public accounts)
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_11200, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetIsBundleSelfCallingWithIndexForTest(true);
    SetNativeTokenTypeForTest(false);
    // the calling uid 0 belongs to user 0, the requested user is the same
    SetGetCallingUid(0);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS,
        Constants::DEFAULT_USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_11300
 * @tc.name: test GetSandboxAbilityInfo same-user fallback chain attempt
 * @tc.desc: 1.non-native self-calling app in user 100 requests its own user
 *           2.fallbacks to DEFAULT_USERID and U1 are both attempted without
 *             across-user permission (public accounts are not restricted)
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_11300, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetIsBundleSelfCallingWithIndexForTest(true);
    SetNativeTokenTypeForTest(false);
    // the calling uid 21000001 belongs to user 105, user 100 is across from the calling user
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    SetPermissionResultForTest(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS, false);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS,
        NON_ADMIN_USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: BmsBundleSyetemAppFalseTest_11400
 * @tc.name: test GetSandboxAbilityInfo fallback chain for native caller
 * @tc.desc: 1.native self-calling caller in user 105 requests its own user
 *           2.fallbacks to DEFAULT_USERID and U1 are both attempted for any
 *             caller (the public accounts are unrestricted, native included)
 */
HWTEST_F(BmsBundlePermissionSyetemAppFalseTest, BmsBundleSyetemAppFalseTest_11400, Function | SmallTest | Level1)
{
    ScopeGuard stateGuard([] { ResetCallingUid(); ResetTestValues(); });
    SetIsBundleSelfCallingWithIndexForTest(true);
    // the calling uid 21000001 belongs to user 105, the requested user is the same
    SetGetCallingUid(NON_ADMIN_CALLING_UID);
    int32_t appIndex = 1 + Constants::INITIAL_SANDBOX_APP_INDEX;
    Want want;
    want.SetBundle(BUNDLE_NAME);
    AbilityInfo info;
    ErrCode ret = bundleMgrHostImpl_->GetSandboxAbilityInfo(want, appIndex, FLAGS,
        NON_ADMIN_USERID, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}
} // OHOS
