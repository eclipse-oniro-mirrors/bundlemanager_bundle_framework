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

#include <gtest/gtest.h>

#include <cstdlib>
#include <cstring>
#include <fstream>

#include "ability_manager_helper.h"
#include "app_log_wrapper.h"
#include "bms_extension_client.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "bundle_spm_manager.h"
#include "event_report.h"
#include "oobe_preload_uninstall_mgr.h"
#include "pre_install_bundle_info.h"
#include "security_audit_reporter.h"
#include "status_receiver_proxy.h"
#include "installd/installd_permission_mgr.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
using namespace OHOS::Security;
using OHOS::DelayedSingleton;

namespace OHOS {
namespace Security {
namespace AccessToken {
    extern int32_t g_updateHapTokenRet;
    extern int32_t g_updateHapTokenCallCount;
    extern int32_t g_spmCheckHapSignInfoSessionId;
    extern int32_t g_spmUpdateHapPolicyRet;
    extern int32_t g_spmFinishInstallRet;
    extern int32_t g_spmUpdatePreAuthorizationListRet;
    extern int32_t g_spmUpdatePreAuthorizationListCallCount;
    extern std::vector<BundlePreAuthorization> g_spmUpdatePreAuthorizationListLastList;
    void ResetSpmKitMockValuesForTest();
}
}
}

namespace OHOS {
namespace {
const int32_t WAIT_TIME = 2; // init mocked bms
const int32_t TOKENID = 100;
const int32_t FLAG = 0;
const uint32_t INSTALLERID = 1;
const std::string BUNDLE_TEMP_NAME = "temp_bundle_name";
const std::string AVAILABLE_TYPE_NORMAL = "normal";
const std::string AVAILABLE_TYPE_MDM = "MDM";
const std::string AVAILABLE_TYPE_EMPTY = "";
const std::string AVAILABLELEVEL_SYSTEM_CORE = "system_core";
const std::string AVAILABLELEVEL_SYSTEM_BASIC = "system_basic";
const std::string BUNDLE_PATH = "test.hap";
const std::string STRING_TYPE = "string";
} // namespace

class BmsServiceStartupTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    void InitBundleMgrServiceForTest();
private:
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsServiceStartupTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

void BmsServiceStartupTest::SetUpTestCase()
{}

void BmsServiceStartupTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsServiceStartupTest::SetUp()
{
    bundleMgrService_->InitBmsParam();
    bundleMgrService_->InitPreInstallExceptionMgr();
}

void BmsServiceStartupTest::InitBundleMgrServiceForTest()
{
    bundleMgrService_ = DelayedSingleton<BundleMgrService>::GetInstance();
    bundleMgrService_->InitBmsParam();
    bundleMgrService_->InitPreInstallExceptionMgr();
}

void BmsServiceStartupTest::TearDown()
{
    DelayedSingleton<BundleMgrService>::DestroyInstance();
}

/**
* @tc.number: GuardAgainst_002
* @tc.name: Guard against install infos lossed strategy
* @tc.desc: 1. ScanAndAnalyzeUserDatas
* @tc.require: issueI56WA0
*/
HWTEST_F(BmsServiceStartupTest, GuardAgainst_002, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::map<std::string, std::vector<InnerBundleUserInfo>> innerBundleUserInfoMaps;
    handler->ScanAndAnalyzeUserDatas(innerBundleUserInfoMaps);
    EXPECT_EQ(true, innerBundleUserInfoMaps.empty());
}

/**
* @tc.number: GuardAgainst_003
* @tc.name: Guard against install infos lossed strategy
* @tc.desc: 1. ScanAndAnalyzeInstallInfos
* @tc.require: issueI56WA0
*/
HWTEST_F(BmsServiceStartupTest, GuardAgainst_003, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;
    handler->ScanAndAnalyzeInstallInfos(installInfos, preInstallParsedInfos);
    EXPECT_EQ(false, installInfos.empty());
}

/**
* @tc.number: PreInstall_001
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. GetBundleDirFromScan
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::list<std::string> bundleDirs;
    handler->GetBundleDirFromScan(bundleDirs);
    EXPECT_EQ(false, bundleDirs.empty());
}

/**
* @tc.number: PreInstall_002
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_002, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    bool ret = handler->LoadPreInstallProFile();
    EXPECT_EQ(true, ret);
    ret = BMSEventHandler::HasPreInstallProfile();
    EXPECT_EQ(true, ret);
}

/**
* @tc.number: ReInstallAllInstallDirApps_001
* @tc.name: test ReInstallAllInstallDirApps
* @tc.desc: 1. test gets SYSTEM_ERROR
*/
HWTEST_F(BmsServiceStartupTest, ReInstallAllInstallDirApps_001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto res = handler->ReInstallAllInstallDirApps();
    EXPECT_EQ(res, ResultCode::SYSTEM_ERROR);
}

/**
* @tc.number: GuardAgainstInstallInfosLossedStrategy_001
* @tc.name: test GuardAgainstInstallInfosLossedStrategy
* @tc.desc: test gets NO_INSTALLED_DATA
*/
HWTEST_F(BmsServiceStartupTest, GuardAgainstInstallInfosLossedStrategy_001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    auto res = handler->GuardAgainstInstallInfosLossedStrategy();
    EXPECT_EQ(res, ResultCode::NO_INSTALLED_DATA);
}

/**
* @tc.number: AnalyzeUserData_001
* @tc.name: test AnalyzeUserData
* @tc.desc: 1. test is failed
*/
HWTEST_F(BmsServiceStartupTest, AnalyzeUserData_001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    int32_t userId = 0;
    const std::string userDataDir = "/data/test";
    const std::string userDataBundleName = "com.user.test";
    const std::string userDataDir1 = "";
    const std::string userDataBundleName1 = "";
    std::map<std::string, std::vector<InnerBundleUserInfo>> userMaps;
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfos.push_back(innerBundleUserInfo);
    userMaps.insert(pair<std::string, std::vector<InnerBundleUserInfo>>("1", innerBundleUserInfos));
    auto res = handler->AnalyzeUserData(userId, userDataDir, userDataBundleName, userMaps);
    EXPECT_FALSE(res);

    res = handler->AnalyzeUserData(userId, userDataDir1, userDataBundleName, userMaps);
    EXPECT_FALSE(res);

    res = handler->AnalyzeUserData(userId, userDataDir, userDataBundleName1, userMaps);
    EXPECT_FALSE(res);

    res = handler->AnalyzeUserData(userId, userDataDir1, userDataBundleName1, userMaps);
    EXPECT_FALSE(res);
}

/**
* @tc.number: CheckHapPaths_0001
* @tc.name: test CheckHapPaths
* @tc.desc: 1. test is valid input
*/
HWTEST_F(BmsServiceStartupTest, CheckHapPaths_0001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::vector<std::string> hapPaths;
    hapPaths.emplace_back("test1.hap");
    hapPaths.emplace_back("test2.ha");
    std::vector<std::string> checkPaths = handler->CheckHapPaths(hapPaths);
    EXPECT_EQ(checkPaths[0], "test1.hap");
}

/**
* @tc.number: CombineBundleInfoAndUserInfo_001
* @tc.name: test CombineBundleInfoAndUserInfo
* @tc.desc: 1. test is failed
*/
HWTEST_F(BmsServiceStartupTest, CombineBundleInfoAndUserInfo_001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    InnerBundleInfo innerBundleInfo;
    std::vector<InnerBundleInfo> innerBundleInfos;
    innerBundleInfos.push_back(innerBundleInfo);
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    installInfos.insert(pair<std::string, std::vector<InnerBundleInfo>>("1", innerBundleInfos));
    InnerBundleUserInfo innerBundleUserInfo;
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    innerBundleUserInfos.push_back(innerBundleUserInfo);
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;
    userInfoMaps.insert(pair<std::string, std::vector<InnerBundleUserInfo>>("1", innerBundleUserInfos));
    auto res = handler->CombineBundleInfoAndUserInfo(installInfos, userInfoMaps);
    EXPECT_FALSE(res);

    std::map<std::string, std::vector<InnerBundleInfo>> installInfos1;
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps1;
    res = handler->CombineBundleInfoAndUserInfo(installInfos1, userInfoMaps);
    EXPECT_FALSE(res);

    res = handler->CombineBundleInfoAndUserInfo(installInfos, userInfoMaps1);
    EXPECT_FALSE(res);

    res = handler->CombineBundleInfoAndUserInfo(installInfos1, userInfoMaps1);
    EXPECT_FALSE(res);
}

/**
* @tc.number: CombineBundleInfoAndUserInfo_002
* @tc.name: test CombineBundleInfoAndUserInfo
* @tc.desc: 1. test empty installinfos and userInfoMaps
*/
HWTEST_F(BmsServiceStartupTest, CombineBundleInfoAndUserInfo_002, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;
    bool res = handler->CombineBundleInfoAndUserInfo(installInfos, userInfoMaps);
    EXPECT_FALSE(res);
}

/**
* @tc.number: OTAInstallSystemBundle_001
* @tc.name: test OTAInstallSystemBundle_001
* @tc.desc: 1. test is failed
*/
HWTEST_F(BmsServiceStartupTest, OTAInstallSystemBundle_001, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::string filePath = "/data/test";
    std::vector<std::string> filePaths;
    filePaths.push_back(filePath);
    std::vector<std::string> filePaths1;
    Constants::AppType appType = Constants::AppType::THIRD_PARTY_APP;
    bool removable = false;
    auto res = handler->OTAInstallSystemBundle(filePaths, appType, removable);
    EXPECT_FALSE(res);
    res = handler->OTAInstallSystemBundle(filePaths1, appType, removable);
    EXPECT_FALSE(res);
}

/**
* @tc.number: PreInstall_003
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_003, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    ResultCode ret = handler->GuardAgainstInstallInfosLossedStrategy();
    EXPECT_EQ(ret, ResultCode::NO_INSTALLED_DATA);
}

/**
* @tc.number: PreInstall_004
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_004, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    std::map<std::string, std::vector<InnerBundleUserInfo>> userMaps;
    ScanResultCode ret = handler->ScanAndAnalyzeUserDatas(userMaps);
    EXPECT_EQ(ret, ScanResultCode::SCAN_NO_DATA);
}

/**
* @tc.number: PreInstall_004
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_005, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    ResultCode ret = handler->ReInstallAllInstallDirApps();
    EXPECT_EQ(ret, ResultCode::SYSTEM_ERROR);
}

/**
* @tc.number: PreInstall_006
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_006, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    std::vector<std::string> bundleDirs;
    handler->GetPreInstallDirFromLoadProFile(bundleDirs);
    EXPECT_EQ(bundleDirs.size(), 0);
}

/**
* @tc.number: PreInstall_007
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_007, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    std::map<std::string, std::vector<InnerBundleInfo>> installInfos;
    std::map<std::string, std::vector<InnerBundleUserInfo>> userInfoMaps;
    bool res = handler->CombineBundleInfoAndUserInfo(installInfos, userInfoMaps);
    EXPECT_EQ(res, false);
    std::map<std::string, PreInstallParsedInfo> preInstallParsedInfos;
    handler->ScanAndAnalyzeInstallInfos(installInfos, preInstallParsedInfos);
    handler->ScanAndAnalyzeUserDatas(userInfoMaps);
    res = handler->CombineBundleInfoAndUserInfo(installInfos, userInfoMaps);
    EXPECT_EQ(res, false);
}

/**
* @tc.number: PreInstall_008
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_008, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    std::vector<std::string> filePaths;
    bool removabl = false;
    bool res = handler->OTAInstallSystemBundle(
        filePaths, Constants::AppType::SYSTEM_APP, removabl);
    EXPECT_EQ(res, false);
}

/**
* @tc.number: PreInstall_009
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_009, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    bool res = handler->IsPreInstallRemovable("");
    EXPECT_EQ(res, false);
}

/**
* @tc.number: PreInstall_0010
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_0010, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    PreBundleConfigInfo preBundleConfigInfo;
    bool res = handler->GetPreInstallCapability(preBundleConfigInfo);
    EXPECT_EQ(res, false);
    preBundleConfigInfo.bundleName = "bundlName";
    res = handler->GetPreInstallCapability(preBundleConfigInfo);
    EXPECT_EQ(res, false);
}

/**
* @tc.number: PreInstall_0011
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. IsPreInstallRemovable
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_0011, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    std::string filePath = "/data/test";
    bool res = handler->IsPreInstallRemovable("");
    EXPECT_EQ(res, false);
    res = handler->IsPreInstallRemovable(filePath);
    EXPECT_EQ(res, false);
}

/**
* @tc.number: PreInstall_0012
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. ParseHapFiles
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_0012, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    handler->ClearPreInstallCache();
    std::string filePath = "/data/test";
    std::unordered_map<std::string, InnerBundleInfo> infos;
    bool res = handler->ParseHapFiles("", infos);
    EXPECT_EQ(res, false);
    res = handler->ParseHapFiles(filePath, infos);
    EXPECT_EQ(res, false);
}

/**
* @tc.number: PreInstall_0013
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_0013, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    InnerBundleInfo info;
    std::list<std::string> scanPathList;
    handler->LoadAllPreInstallBundleInfos();
    handler->ProcessRebootBundleInstall();
    handler->ProcessRebootBundleUninstall();
    handler->ProcessReBootPreBundleProFileInstall();
    handler->InnerProcessRebootBundleInstall(scanPathList, Constants::AppType::SYSTEM_APP);
    handler->ProcessReBootPreBundleProFileInstall();
    handler->SaveInstallInfoToCache(info);
    EXPECT_EQ(info.GetBundleName(), "");
}

/**
* @tc.number: PreInstall_0014
* @tc.name: Preset application whitelist mechanism
* @tc.desc: 1. LoadPreInstallProFile
* @tc.require: issueI56W8O
*/
HWTEST_F(BmsServiceStartupTest, PreInstall_0014, Function | SmallTest | Level0)
{
    std::shared_ptr<BMSEventHandler> handler = std::make_shared<BMSEventHandler>();
    std::vector<std::string> hapPaths;
    std::vector<std::string> res = handler->CheckHapPaths(hapPaths);
    EXPECT_EQ(res.size(), 0);
}

/**
 * @tc.number: BundlePermissionMgr_0100
 * @tc.name: test ConvertPermissionDef
 * @tc.desc: 1.test ConvertPermissionDef of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0100, Function | SmallTest | Level0)
{
    bool res = BundlePermissionMgr::Init();
    EXPECT_EQ(res, true);
    AccessToken::PermissionDef permDef;
    OHOS::AppExecFwk::PermissionDef permissionDef;
    permissionDef.label = "$string: entry_MainAbility";
    BundlePermissionMgr::ConvertPermissionDef(permDef, permissionDef);
    EXPECT_TRUE(permissionDef.label == permDef.label);
}

/**
 * @tc.number: BundlePermissionMgr_0400
 * @tc.name: test VerifyPermission
 * @tc.desc: 1.test VerifyPermission of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0400, Function | SmallTest | Level0)
{
    bool res = BundlePermissionMgr::Init();
    EXPECT_EQ(res, true);
    std::string bundleName;
    std::string permissionName;
    int32_t userId = 100;
    int32_t ret = BundlePermissionMgr::VerifyPermission(bundleName, permissionName, userId);
    EXPECT_EQ(ret, OHOS::ERR_OK);
}

/**
 * @tc.number: BundlePermissionMgr_0500
 * @tc.name: test CheckPermissionInDefaultPermissions
 * @tc.desc: 1.test CheckPermissionInDefaultPermissions of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0500, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    DefaultPermission defaultPermission;
    PermissionInfo info;
    info.name = "default";
    defaultPermission.grantPermission.emplace_back(info);
    auto permissionName = info.name;
    bool userCancellable;
    ret = BundlePermissionMgr::CheckPermissionInDefaultPermissions(
        defaultPermission, permissionName, userCancellable);
    EXPECT_EQ(ret, true);

    permissionName = "";
    ret = BundlePermissionMgr::CheckPermissionInDefaultPermissions(
        defaultPermission, permissionName, userCancellable);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_0600
 * @tc.name: test GetDefaultPermission
 * @tc.desc: 1.test GetDefaultPermission of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0600, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    std::string bundleName = "com.ohos.tes1";
    DefaultPermission permission;
    ret = BundlePermissionMgr::GetDefaultPermission(bundleName, permission);
    EXPECT_EQ(ret, false);
    BundlePermissionMgr::defaultPermissions_.try_emplace("com.ohos.tes1", permission);
    ret = BundlePermissionMgr::GetDefaultPermission(bundleName, permission);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundlePermissionMgr_0700
 * @tc.name: test MatchSignature
 * @tc.desc: 1.test MatchSignature of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0700, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    DefaultPermission defaultPermission;
    PermissionInfo info;
    info.name = "default";
    defaultPermission.grantPermission.emplace_back(info);
    std::string signature = "";
    std::vector<std::string> signatures;
    signatures.insert(signatures.end(), signature);
    ret = BundlePermissionMgr::MatchSignature(defaultPermission, signatures);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_0800
 * @tc.name: test GetHapApiVersion
 * @tc.desc: 1.test Get BundlePermissionMgr of HapApiVersion
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0800, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    ret = BundlePermissionMgr::GetHapApiVersion();
    EXPECT_EQ(ret, Constants::INVALID_API_VERSION);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_TEMP_NAME;
    BundleInfo bundleInfo;
    bundleInfo.versionCode = 1;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_.emplace(
        BUNDLE_TEMP_NAME, innerBundleInfo);
    ret = BundlePermissionMgr::GetHapApiVersion();
    EXPECT_EQ(ret, Constants::INVALID_API_VERSION);
}

/**
 * @tc.number: BundlePermissionMgr_0900
 * @tc.name: test GetAvailableType
 * @tc.desc: 1.test Get BundlePermissionMgr of AvailableType
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_0900, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    auto result = BundlePermissionMgr::GetAvailableType(AVAILABLE_TYPE_EMPTY);
    EXPECT_EQ(ret, AccessToken::ATokenAvailableTypeEnum::NORMAL);

    result = BundlePermissionMgr::GetAvailableType(AVAILABLE_TYPE_NORMAL);
    EXPECT_EQ(ret, AccessToken::ATokenAvailableTypeEnum::NORMAL);
}

/**
 * @tc.number: BundlePermissionMgr_1000
 * @tc.name: test MatchSignature
 * @tc.desc: 1.test MatchSignature of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1000, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    DefaultPermission defaultPermission;
    std::vector<std::string> signatures = { STRING_TYPE };
    ret = BundlePermissionMgr::MatchSignature(defaultPermission, signatures);
    EXPECT_EQ(ret, false);

    defaultPermission.appSignature = { STRING_TYPE };
    ret = BundlePermissionMgr::MatchSignature(defaultPermission, signatures);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundlePermissionMgr_1100
 * @tc.name: test MatchSignature
 * @tc.desc: 1.test MatchSignature of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1100, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    DefaultPermission defaultPermission;
    ret = BundlePermissionMgr::MatchSignature(defaultPermission, STRING_TYPE);
    EXPECT_EQ(ret, false);

    defaultPermission.appSignature = { STRING_TYPE };
    ret = BundlePermissionMgr::MatchSignature(defaultPermission, "");
    EXPECT_EQ(ret, false);

    ret = BundlePermissionMgr::MatchSignature(defaultPermission, STRING_TYPE);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BundlePermissionMgr_1200
 * @tc.name: test IsCallingUidValid
 * @tc.desc: 1.test IsCallingUidValid of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1200, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    ret = BundlePermissionMgr::IsCallingUidValid(callingUid);
    EXPECT_EQ(ret, true);

    callingUid = -100;
    ret = BundlePermissionMgr::IsCallingUidValid(callingUid);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_1300
 * @tc.name: test IsBundleSelfCalling
 * @tc.desc: 1.test IsBundleSelfCalling of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1300, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    ret = BundlePermissionMgr::IsBundleSelfCalling("");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_1400
 * @tc.name: test VerifyCallingBundleSdkVersion
 * @tc.desc: 1.test VerifyCallingBundleSdkVersion of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1400, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    ret = BundlePermissionMgr::VerifyCallingBundleSdkVersion(Constants::INVALID_API_VERSION);
    EXPECT_EQ(ret, false);
}


/**
 * @tc.number: BundlePermissionMgr_1500
 * @tc.name: test IsBundleSelfCalling
 * @tc.desc: 1.test IsBundleSelfCalling of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1500, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    std::string bundleName;
    ret = BundlePermissionMgr::IsBundleSelfCalling(bundleName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_1600
 * @tc.name: test CreateHapInfoParams
 * @tc.desc: 1.test CreateHapInfoParams of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1600, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    int32_t userId = 100;
    int32_t dlpType = 0;
    auto hapInfo = BundlePermissionMgr::CreateHapInfoParams(innerBundleInfo, userId, dlpType);
    EXPECT_EQ(hapInfo.userID, userId);
}

/**
 * @tc.number: BundlePermissionMgr_1700
 * @tc.name: test InitHapToken
 * @tc.desc: 1.test InitHapToken of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1700, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    InnerBundleInfo innerBundleInfo;
    int32_t userId = 0;
    int32_t dlpType = 0;
    Security::AccessToken::AccessTokenIDEx tokenIdeEx;
    Security::AccessToken::HapInfoCheckResult checkResult;

    ret = BundlePermissionMgr::InitHapToken(innerBundleInfo, userId, dlpType, tokenIdeEx, checkResult, "{}");
    EXPECT_EQ(checkResult.permCheckResult.permissionName, "test");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_1800
 * @tc.name: test UpdateHapToken
 * @tc.desc: 1.test UpdateHapToken of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1800, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    int32_t userId = 0;
    InnerBundleInfo innerBundleInfo;
    Security::AccessToken::AccessTokenIDEx tokenIdeEx;
    Security::AccessToken::HapInfoCheckResult checkResult;
    ret = BundlePermissionMgr::UpdateHapToken(tokenIdeEx, innerBundleInfo, userId, checkResult, "{}");
    EXPECT_EQ(checkResult.permCheckResult.permissionName, "test");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_1900
 * @tc.name: test VerifyCallingBundleSdkVersion
 * @tc.desc: 1.test VerifyCallingBundleSdkVersion of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_1900, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    int32_t beginApiVersion = 0;
    ret = BundlePermissionMgr::VerifyCallingBundleSdkVersion(beginApiVersion);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_2000
 * @tc.name: test CreateHapPolicyParam
 * @tc.desc: 1.test CreateHapPolicyParam of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2000, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    auto hapPolicy = BundlePermissionMgr::CreateHapPolicyParam(innerBundleInfo, "{}");
    EXPECT_EQ(hapPolicy.domain, "domain");
}

/**
 * @tc.number: BundlePermissionMgr_2100
 * @tc.name: test GetTokenApl
 * @tc.desc: 1.test GetTokenApl of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2100, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    auto result = BundlePermissionMgr::GetTokenApl(AVAILABLELEVEL_SYSTEM_CORE);
    EXPECT_EQ(result, AccessToken::ATokenAplEnum::APL_SYSTEM_CORE);
    result = BundlePermissionMgr::GetTokenApl(AVAILABLELEVEL_SYSTEM_BASIC);
    EXPECT_EQ(result, AccessToken::ATokenAplEnum::APL_SYSTEM_BASIC);
    std::string apl = "";
    result = BundlePermissionMgr::GetTokenApl(apl);
    EXPECT_EQ(result, AccessToken::ATokenAplEnum::APL_NORMAL);
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_2200
 * @tc.name: test GetPermissionDefList
 * @tc.desc: 1.test GetPermissionDefList of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2200, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    InnerBundleInfo innerBundleInfo;
    std::vector<AccessToken::PermissionDef> permDef = BundlePermissionMgr::GetPermissionDefList(innerBundleInfo);
    EXPECT_EQ(permDef.size(), 0);
}

/**
 * @tc.number: BundlePermissionMgr_2300
 * @tc.name: test GetPermissionStateFullList
 * @tc.desc: 1.test GetPermissionStateFullList of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2300, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    InnerBundleInfo innerBundleInfo;
    std::vector<AccessToken::PermissionStateFull> permFull
        = BundlePermissionMgr::GetPermissionStateFullList(innerBundleInfo);
    EXPECT_EQ(permFull.size(), 0);
}

/**
 * @tc.number: BundlePermissionMgr_2400
 * @tc.name: test GetAllReqPermissionStateFull
 * @tc.desc: 1.test GetAllReqPermissionStateFull of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2400, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    InnerBundleInfo innerBundleInfo;
    AccessToken::AccessTokenID callerToken = 0;
    std::vector<AccessToken::PermissionStateFull> newPermissionState;
    bool result = BundlePermissionMgr::GetAllReqPermissionStateFull(callerToken, newPermissionState);
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_2500
 * @tc.name: test GetPermissionDefList
 * @tc.desc: 1.test AddPermissionUsedRecord of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2500, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    std::string permission = "";
    int32_t successCount = 0;
    int32_t failCount = 0;
    BundlePermissionMgr::AddPermissionUsedRecord(permission, successCount, failCount);
    bool result = BundlePermissionMgr::VerifyRecoverPermission();
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_2600
 * @tc.name: test VerifyRecoverPermission
 * @tc.desc: 1.test VerifyRecoverPermission of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2600, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    bool result = BundlePermissionMgr::VerifyRecoverPermission();
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_2700
 * @tc.name: test VerifyUninstallPermission
 * @tc.desc: 1.test VerifyUninstallPermission of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2700, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    bool result = BundlePermissionMgr::VerifyUninstallPermission();
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_2800
 * @tc.name: test IsSelfCalling
 * @tc.desc: 1.test IsSelfCalling of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2800, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    bool result = BundlePermissionMgr::IsSelfCalling();
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: BundlePermissionMgr_2900
 * @tc.name: test IsCallingUidValid
 * @tc.desc: 1.test IsCallingUidValid of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_2900, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    int32_t uid = 100;
    bool result = BundlePermissionMgr::IsCallingUidValid(uid);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: BundlePermissionMgr_3000
 * @tc.name: test IsCallingUidValid
 * @tc.desc: 1.test VerifyCallingUid of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3000, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    bool result = BundlePermissionMgr::VerifyCallingUid();
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_3100
 * @tc.name: test IsNativeTokenType
 * @tc.desc: 1.test IsNativeTokenType of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3100, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    bool result = BundlePermissionMgr::IsNativeTokenType();
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_3200
 * @tc.name: test IsSystemApp
 * @tc.desc: 1.test IsSystemApp of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3200, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    bool result = BundlePermissionMgr::IsSystemApp();
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: BundlePermissionMgr_3300
 * @tc.name: test ClearUserGrantedPermissionState
 * @tc.desc: 1.test ClearUserGrantedPermissionState of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3300, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    AccessToken::AccessTokenID tokenId = 100;
    int32_t result = BundlePermissionMgr::ClearUserGrantedPermissionState(tokenId);
    EXPECT_EQ(result, 0);
}

/**
 * @tc.number: BundlePermissionMgr_3400
 * @tc.name: test DeleteAccessTokenId
 * @tc.desc: 1.test DeleteAccessTokenId of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3400, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    AccessToken::AccessTokenID tokenId = 100;
    int32_t result = BundlePermissionMgr::DeleteAccessTokenId(tokenId, false);
    EXPECT_EQ(result, 0);
}

/**
 * @tc.number: BundlePermissionMgr_3500
 * @tc.name: test GetPermissionDefList
 * @tc.desc: 1.test GetPermissionDefList of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3500, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    RequestPermission reqPermission;
    innerModuleInfo.bundlePermissions.AddPermission(reqPermission);
    innerBundleInfo.innerModuleInfos_
        .emplace(innerBundleInfo.currentPackage_, innerModuleInfo);
    std::vector<AccessToken::PermissionDef> permDef = BundlePermissionMgr::GetPermissionDefList(innerBundleInfo);
    EXPECT_EQ(permDef.size(), 0);
}

/**
 * @tc.number: BundlePermissionMgr_3600
 * @tc.name: test GetPermissionDefList
 * @tc.desc: 1.test GetPermissionDefList of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3600, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);

    DefaultPermission permission;
    permission.appSignature.push_back("appSignature1");
    permission.appSignature.push_back("appSignature2");
    const std::string signature = "appSignature1";
    bool result = BundlePermissionMgr::MatchSignature(permission, signature);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: BundlePermissionMgr_3700
 * @tc.name: test GetPermissionDefList
 * @tc.desc: 1.test GetPermissionDefList of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3700, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);

    bool result = BundlePermissionMgr::IsShellTokenType();
    EXPECT_FALSE(result);
}

/**
 * @tc.number: BundlePermissionMgr_3800
 * @tc.name: test IsBundleSelfCalling
 * @tc.desc: 1.test IsBundleSelfCalling of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3800, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    ret = BundlePermissionMgr::IsBundleSelfCalling("", 0);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_3900
 * @tc.name: test IsBundleSelfCalling
 * @tc.desc: 1.test IsBundleSelfCalling of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_3900, Function | SmallTest | Level0)
{
    bool ret = BundlePermissionMgr::Init();
    std::string bundleName;
    ret = BundlePermissionMgr::IsBundleSelfCalling(bundleName, 0);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundlePermissionMgr_4000
 * @tc.name: test GetPermissionStateFullList
 * @tc.desc: 1.test GetPermissionStateFullList of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_4000, Function | SmallTest | Level0)
{
    int32_t ret = BundlePermissionMgr::Init();
    EXPECT_EQ(ret, true);
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    RequestPermission reqPermission;
    reqPermission.name = "name";
    reqPermission.requiredFeature = "requiredFeature";
    innerModuleInfo.bundlePermissions.AddPermission(reqPermission);
    std::string moduleName = "moduleName";
    innerBundleInfo.InsertInnerModuleInfo(moduleName, innerModuleInfo);
    std::vector<AccessToken::PermissionStateFull> permFull
        = BundlePermissionMgr::GetPermissionStateFullList(innerBundleInfo);
    EXPECT_EQ(permFull.size(), 1);
    EXPECT_EQ(permFull[0].permissionName, "name");
    EXPECT_EQ(permFull[0].feature, "requiredFeature");
}

/**
 * @tc.number: BundleStateStorage_0100
 * @tc.name: test SaveBundleStateStorage
 * @tc.desc: 1.test SaveBundleStateStorage of BundleStateStorage
 */
HWTEST_F(BmsServiceStartupTest, BundleStateStorage_0100, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    BundleUserInfo info;
    int32_t userId = -1;
    bool ret = bundleStateStorage.SaveBundleStateStorage("", userId, info);
    EXPECT_EQ(ret, false);
    ret = bundleStateStorage.SaveBundleStateStorage("com.ohos.tes1", userId, info);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleStateStorage_0200
 * @tc.name: round-trip state storage with a bundleName containing underscores
 * @tc.desc: Save / Get / LoadAll / Delete for a bundleName like
 *           "com.example.my_test_app". Before the rfind fix, KeyToNameAndUserId
 *           split the key on every '_' and silently dropped entries whose
 *           bundleName contained an underscore, so LoadAllBundleStateData could
 *           never return them.
 */
HWTEST_F(BmsServiceStartupTest, BundleStateStorage_0200, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    bundleStateStorage.HasBundleUserInfoJsonDb();

    const std::string bundleName = "com.example.my_test_app";
    const int32_t userId = 100;
    BundleUserInfo inInfo;
    inInfo.enabled = false;
    inInfo.userId = userId;
    inInfo.setEnabledCaller = "unittest_caller";
    inInfo.disabledAbilities = {"com.example.my_test_app.MainAbility"};

    bool ret = bundleStateStorage.SaveBundleStateStorage(bundleName, userId, inInfo);
    EXPECT_TRUE(ret);

    BundleUserInfo outInfo;
    ret = bundleStateStorage.GetBundleStateStorage(bundleName, userId, outInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(outInfo.enabled, inInfo.enabled);
    EXPECT_EQ(outInfo.userId, inInfo.userId);
    EXPECT_EQ(outInfo.setEnabledCaller, inInfo.setEnabledCaller);
    EXPECT_EQ(outInfo.disabledAbilities.size(), inInfo.disabledAbilities.size());
    if (!outInfo.disabledAbilities.empty()) {
        EXPECT_EQ(outInfo.disabledAbilities[0], inInfo.disabledAbilities[0]);
    }

    std::map<std::string, std::map<int32_t, BundleUserInfo>> infos;
    ret = bundleStateStorage.LoadAllBundleStateData(infos);
    EXPECT_TRUE(ret);
    auto it = infos.find(bundleName);
    EXPECT_NE(it, infos.end());
    if (it != infos.end()) {
        EXPECT_NE(it->second.find(userId), it->second.end());
    }

    ret = bundleStateStorage.DeleteBundleState(bundleName, userId);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BundleStateStorage_0300
 * @tc.name: round-trip state storage with a regular bundleName (no underscore)
 * @tc.desc: Regression coverage for the rfind-based key parsing — the no-underscore
 *           case must continue to parse correctly after the fix.
 */
HWTEST_F(BmsServiceStartupTest, BundleStateStorage_0300, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    bundleStateStorage.HasBundleUserInfoJsonDb();

    const std::string bundleName = "com.example.regularapp";
    const int32_t userId = 101;
    BundleUserInfo inInfo;
    inInfo.enabled = false;
    inInfo.userId = userId;
    inInfo.setEnabledCaller = "unittest_caller";

    bool ret = bundleStateStorage.SaveBundleStateStorage(bundleName, userId, inInfo);
    EXPECT_TRUE(ret);

    BundleUserInfo outInfo;
    ret = bundleStateStorage.GetBundleStateStorage(bundleName, userId, outInfo);
    EXPECT_TRUE(ret);
    EXPECT_EQ(outInfo.enabled, inInfo.enabled);
    EXPECT_EQ(outInfo.userId, inInfo.userId);

    std::map<std::string, std::map<int32_t, BundleUserInfo>> infos;
    ret = bundleStateStorage.LoadAllBundleStateData(infos);
    EXPECT_TRUE(ret);
    auto it = infos.find(bundleName);
    EXPECT_NE(it, infos.end());

    ret = bundleStateStorage.DeleteBundleState(bundleName, userId);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BundleStateStorage_0400
 * @tc.name: two underscore-containing bundleNames coexist under different userIds
 * @tc.desc: Each (bundleName, userId) maps to a distinct key. Verify the parser
 *           recovers both entries correctly when both names contain underscores
 *           and one name is a prefix of the other.
 */
HWTEST_F(BmsServiceStartupTest, BundleStateStorage_0400, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    bundleStateStorage.HasBundleUserInfoJsonDb();

    const std::string bundleNameA = "com.example.my_test_app";
    const std::string bundleNameB = "com.example.my_test_app_extra";
    const int32_t userIdA = 100;
    const int32_t userIdB = 100;
    BundleUserInfo infoA;
    infoA.enabled = false;
    infoA.userId = userIdA;
    infoA.setEnabledCaller = "callerA";
    BundleUserInfo infoB;
    infoB.enabled = true;
    infoB.userId = userIdB;
    infoB.setEnabledCaller = "callerB";

    EXPECT_TRUE(bundleStateStorage.SaveBundleStateStorage(bundleNameA, userIdA, infoA));
    EXPECT_TRUE(bundleStateStorage.SaveBundleStateStorage(bundleNameB, userIdB, infoB));

    std::map<std::string, std::map<int32_t, BundleUserInfo>> infos;
    EXPECT_TRUE(bundleStateStorage.LoadAllBundleStateData(infos));
    EXPECT_NE(infos.find(bundleNameA), infos.end());
    EXPECT_NE(infos.find(bundleNameB), infos.end());

    BundleUserInfo outA;
    EXPECT_TRUE(bundleStateStorage.GetBundleStateStorage(bundleNameA, userIdA, outA));
    EXPECT_EQ(outA.setEnabledCaller, "callerA");
    BundleUserInfo outB;
    EXPECT_TRUE(bundleStateStorage.GetBundleStateStorage(bundleNameB, userIdB, outB));
    EXPECT_EQ(outB.setEnabledCaller, "callerB");

    EXPECT_TRUE(bundleStateStorage.DeleteBundleState(bundleNameA, userIdA));
    EXPECT_TRUE(bundleStateStorage.DeleteBundleState(bundleNameB, userIdB));
}

/**
 * @tc.number: BmsParam_0100
 * @tc.name: test GetBmsParam
 * @tc.desc: 1.test GetBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0100, Function | SmallTest | Level0)
{
    BmsParam param;
    std::string value = "";
    bool ret = param.GetBmsParam("", value);
    EXPECT_EQ(ret, false);
    param.rdbDataManager_.reset();
    ret = param.GetBmsParam("bms_param", value);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsParam_0200
 * @tc.name: test SaveBmsParam
 * @tc.desc: 1.test SaveBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0200, Function | SmallTest | Level0)
{
    BmsParam param;
    bool ret = param.SaveBmsParam("bms_param", "bms_value");
    EXPECT_EQ(ret, true);
    ret = param.SaveBmsParam("", "bms_value");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BmsParam_0300
 * @tc.name: test GetBmsParam
 * @tc.desc: 1.test GetBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0300, Function | SmallTest | Level0)
{
    BmsParam param;

    std::string key;
    std::string value;
    bool ret = param.GetBmsParam(key, value);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsParam_0400
 * @tc.name: test SaveBmsParam
 * @tc.desc: 1.test SaveBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0400, Function | SmallTest | Level0)
{
    BmsParam param;

    std::string paramKeyInfo;
    std::string paramValueInfo;
    bool ret = param.SaveBmsParam(paramKeyInfo, paramValueInfo);
    EXPECT_FALSE(ret);

    paramKeyInfo = "key";
    paramValueInfo = "val";
    param.rdbDataManager_ = nullptr;
    ret = param.SaveBmsParam(paramKeyInfo, paramValueInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BmsParam_0500
 * @tc.name: test DeleteBmsParam
 * @tc.desc: 1.test DeleteBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0500, Function | SmallTest | Level0)
{
    BmsParam param;

    std::string key;
    bool ret = param.DeleteBmsParam(key);
    EXPECT_FALSE(ret);

    key = "key";
    param.rdbDataManager_ = nullptr;
    ret = param.DeleteBmsParam(key);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: ConvertPermissionDef_0100
 * @tc.name: test ConvertPermissionDef
 * @tc.desc: 1.test ConvertPermissionDef of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, ConvertPermissionDef_0100, Function | SmallTest | Level0)
{
    bool res = BundlePermissionMgr::Init();
    EXPECT_EQ(res, true);
    AccessToken::PermissionDef permDef;
    OHOS::AppExecFwk::DefinePermission definePermission;
    definePermission.grantMode = Profile::DEFINEPERMISSION_GRANT_MODE_SYSTEM_GRANT;
    BundlePermissionMgr::ConvertPermissionDef(permDef, definePermission, BUNDLE_TEMP_NAME);
    EXPECT_EQ(permDef.grantMode, AccessToken::GrantMode::SYSTEM_GRANT);
}

/**
 * @tc.number: ConvertPermissionDef_0200
 * @tc.name: test ConvertPermissionDef
 * @tc.desc: 1.test ConvertPermissionDef of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, ConvertPermissionDef_0200, Function | SmallTest | Level0)
{
    bool res = BundlePermissionMgr::Init();
    EXPECT_EQ(res, true);
    AccessToken::PermissionDef permDef;
    OHOS::AppExecFwk::DefinePermission definePermission;
    definePermission.grantMode = Profile::DEFINEPERMISSION_PROVISION_ENABLE;
    BundlePermissionMgr::ConvertPermissionDef(permDef, definePermission, BUNDLE_TEMP_NAME);
    EXPECT_EQ(permDef.grantMode, AccessToken::GrantMode::USER_GRANT);
}

/**
 * @tc.number: ConvertPermissionDef_0300
 * @tc.name: test ConvertPermissionDef
 * @tc.desc: 1.test ConvertPermissionDef of BundlePermissionMgr
 */
HWTEST_F(BmsServiceStartupTest, ConvertPermissionDef_0300, Function | SmallTest | Level0)
{
    bool res = BundlePermissionMgr::Init();
    EXPECT_EQ(res, true);
    AccessToken::PermissionDef permDef;
    OHOS::AppExecFwk::DefinePermission definePermission;
    definePermission.grantMode = Profile::DEFINEPERMISSION_GRANT_MODE_MANUAL_SETTINGS;
    BundlePermissionMgr::ConvertPermissionDef(permDef, definePermission, BUNDLE_TEMP_NAME);
    EXPECT_EQ(permDef.grantMode, AccessToken::GrantMode::MANUAL_SETTINGS);
}

/**
* @tc.number: PreInstallExceptionMgr_0001
* @tc.name: test PreInstallExceptionMgr
* @tc.desc: 1. test is valid input
*/
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0001, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    bool ret = preInstallExceptionMgr != nullptr;
    EXPECT_EQ(ret, true);

    ret = (bundleMgrService_->GetBmsParam() != nullptr);
    EXPECT_EQ(ret, true);

    std::set<std::string> oldExceptionPaths;
    std::set<std::string> oldExceptionBundleNames;
    std::set<std::string> exceptionAppServicePaths;
    std::set<std::string> exceptionAppServiceBundleNames;
    std::set<std::string> exceptionSharedPaths;
    preInstallExceptionMgr->GetAllPreInstallExceptionInfo(oldExceptionPaths, oldExceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);

    preInstallExceptionMgr->ClearAll();
    std::set<std::string> exceptionPaths;
    std::set<std::string> exceptionBundleNames;
    ret = preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    EXPECT_EQ(ret, false);

    preInstallExceptionMgr->SavePreInstallExceptionBundleName(BUNDLE_TEMP_NAME);
    preInstallExceptionMgr->SavePreInstallExceptionPath(BUNDLE_PATH);
    preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    preInstallExceptionMgr->DeletePreInstallExceptionBundleName(BUNDLE_TEMP_NAME);
    preInstallExceptionMgr->DeletePreInstallExceptionPath(BUNDLE_PATH);
    ret = preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    EXPECT_EQ(ret, false);

    if (oldExceptionPaths.size() > 0) {
        for (const auto &pathIter : oldExceptionPaths) {
            preInstallExceptionMgr->SavePreInstallExceptionPath(pathIter);
        }
    }

    if (oldExceptionBundleNames.size() > 0) {
        for (const auto &bundleNameIter : oldExceptionBundleNames) {
            preInstallExceptionMgr->SavePreInstallExceptionPath(bundleNameIter);
        }
    }
}

/**
* @tc.number: PreInstallExceptionMgr_0002
* @tc.name: test PreInstallExceptionMgr
* @tc.desc: 1. test LoadPreInstallExceptionInfosFromDb
*/
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0002, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);

    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    bool ret = preInstallExceptionMgr != nullptr;
    EXPECT_EQ(ret, true);

    ret = preInstallExceptionMgr->LoadPreInstallExceptionInfosFromDb();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: CreateStream_0100
 * @tc.name: CreateStream
 * @tc.desc: CreateStream when param is empty.
 */
HWTEST_F(BmsServiceStartupTest, CreateStream_0100, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    auto res = impl.CreateStream("");
    EXPECT_EQ(res, Constants::DEFAULT_STREAM_FD);
}

/**
 * @tc.number: CreateStream_0200
 * @tc.name: CreateSignatureFileStream
 * @tc.desc: CreateSignatureFileStream when param is empty.
 */
HWTEST_F(BmsServiceStartupTest, CreateStream_0200, Function | SmallTest | Level1)
{
    uint32_t installerId = 1;
    int32_t installedUid = 100;
    BundleStreamInstallerHostImpl impl(installerId, installedUid);
    std::string name = "test";
    auto res = impl.CreateSignatureFileStream(name, "");
    EXPECT_EQ(res, Constants::DEFAULT_STREAM_FD);

    res = impl.CreateSignatureFileStream("", name);
    EXPECT_EQ(res, Constants::DEFAULT_STREAM_FD);

    res = impl.CreateSignatureFileStream(name, name);
    EXPECT_EQ(res, Constants::DEFAULT_STREAM_FD);
}

/**
 * @tc.number: Marshalling_0100
 * @tc.name: Marshalling
 * @tc.desc: test Marshalling of DisposedRule
 */
HWTEST_F(BmsServiceStartupTest, Marshalling_0100, Function | SmallTest | Level1)
{
    DisposedRule rule;
    std::vector<ElementName> elementList;
    ElementName elementName(STRING_TYPE, STRING_TYPE, STRING_TYPE, STRING_TYPE);
    elementList.emplace_back(elementName);
    Parcel parcel;
    bool res = rule.Marshalling(parcel);
    EXPECT_EQ(res, true);

    auto ptr = rule.Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    delete(ptr);
}

/**
 * @tc.number: Marshalling_0200
 * @tc.name: Marshalling
 * @tc.desc: test Marshalling of BundlePackInfo
 */
HWTEST_F(BmsServiceStartupTest, Marshalling_0200, Function | SmallTest | Level1)
{
    BundlePackInfo info;
    Parcel parcel;
    bool res = info.Marshalling(parcel);
    EXPECT_EQ(res, true);

    auto ptr = info.Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    delete(ptr);
}

/**
 * @tc.number: Marshalling_0300
 * @tc.name: Marshalling
 * @tc.desc: test Marshalling of BmsExperienceRule
 */
HWTEST_F(BmsServiceStartupTest, Marshalling_0300, Function | SmallTest | Level1)
{
    BmsExperienceRule rule;
    Parcel parcel;
    bool res = rule.Marshalling(parcel);
    EXPECT_EQ(res, true);

    auto ptr = rule.Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    delete(ptr);
}

/**
 * @tc.number: Marshalling_0400
 * @tc.name: Marshalling
 * @tc.desc: test Marshalling of BmsCallerInfo
 */
HWTEST_F(BmsServiceStartupTest, Marshalling_0400, Function | SmallTest | Level1)
{
    BmsCallerInfo info;
    Parcel parcel;
    bool res = info.Marshalling(parcel);
    EXPECT_EQ(res, true);

    auto ptr = info.Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    delete(ptr);
}

/**
 * @tc.number: CheckConnectService_0100
 * @tc.name: CheckConnectService
 * @tc.desc: test CheckConnectService of BmsEcologicalRuleMgrServiceClient
 */
HWTEST_F(BmsServiceStartupTest, CheckConnectService_0100, Function | SmallTest | Level1)
{
    std::shared_ptr<BmsEcologicalRuleMgrServiceClient> client =
        DelayedSingleton<BmsEcologicalRuleMgrServiceClient>::GetInstance();
    ASSERT_NE(client, nullptr);
    bool ret = client->CheckConnectService();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: QueryFreeInstallExperience_0100
 * @tc.name: QueryFreeInstallExperience
 * @tc.desc: test QueryFreeInstallExperience of BmsEcologicalRuleMgrServiceClient
 */
HWTEST_F(BmsServiceStartupTest, QueryFreeInstallExperience_0100, Function | SmallTest | Level1)
{
    std::shared_ptr<BmsEcologicalRuleMgrServiceClient> client =
        DelayedSingleton<BmsEcologicalRuleMgrServiceClient>::GetInstance();
    ASSERT_NE(client, nullptr);
    Want want;
    BmsCallerInfo callerInfo;
    BmsExperienceRule rule;
    auto ret = client->QueryFreeInstallExperience(want, callerInfo, rule);
    EXPECT_EQ(ret, OHOS::AppExecFwk::IBmsEcologicalRuleMgrService::ErrCode::ERR_FAILED);
}

/**
 * @tc.number: QueryFreeInstallExperience_0200
 * @tc.name: QueryFreeInstallExperience
 * @tc.desc: test QueryFreeInstallExperience of BmsEcologicalRuleMgrServiceProxy
 */
HWTEST_F(BmsServiceStartupTest, QueryFreeInstallExperience_0200, Function | SmallTest | Level1)
{
    BmsEcologicalRuleMgrServiceProxy proxy(nullptr);
    Want want;
    BmsCallerInfo callerInfo;
    BmsExperienceRule rule;
    auto ret = proxy.QueryFreeInstallExperience(want, callerInfo, rule);
    EXPECT_EQ(AppExecFwk::BmsEcologicalRuleMgrServiceProxy::ERR_FAILED, ret);
}

/**
 * @tc.number: BatchQueryAbilityInfosTest
 * @tc.name: BatchQueryAbilityInfos
 * @tc.desc: test BatchQueryAbilityInfos of BmsExtensionClient
 */
HWTEST_F(BmsServiceStartupTest, BatchQueryAbilityInfosTest, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);

    Want want;
    std::vector<Want> wants = { want };
    std::vector<AbilityInfo> abilityInfos;
    auto ret = bmsExtensionClient->BatchQueryAbilityInfos(wants, FLAG, FLAG, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfoTest
 * @tc.name: QueryAbilityInfo
 * @tc.desc: test QueryAbilityInfoTest of BmsExtensionClient
 */
HWTEST_F(BmsServiceStartupTest, QueryAbilityInfoTest, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);

    Want want;
    AbilityInfo abilityInfo;
    auto ret = bmsExtensionClient->QueryAbilityInfo(want, FLAG, FLAG, abilityInfo, false);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleInfosTest
 * @tc.name: GetBundleInfos
 * @tc.desc: test GetBundleInfos of BmsExtensionClient
 */
HWTEST_F(BmsServiceStartupTest, GetBundleInfosTest, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);

    std::vector<BundleInfo> bundleInfos;
    auto ret1 = bmsExtensionClient->GetBundleInfos(FLAG, bundleInfos, FLAG, false);
    EXPECT_NE(ret1, ERR_OK);

    BundleInfo info;
    auto ret2 = bmsExtensionClient->GetBundleInfo(STRING_TYPE, FLAG, info, FLAG, false);
    EXPECT_NE(ret2, ERR_OK);
}

/**
 * @tc.number: BatchGetBundleInfoTest
 * @tc.name: BatchGetBundleInfo
 * @tc.desc: test BatchGetBundleInfo of BmsExtensionClient
 */
HWTEST_F(BmsServiceStartupTest, BatchGetBundleInfoTest, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);

    std::vector<std::string> bundleNames;
    std::vector<BundleInfo> bundleInfos;
    auto ret = bmsExtensionClient->BatchGetBundleInfo(bundleNames, FLAG, bundleInfos, false);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ImplicitQueryAbilityInfosTest
 * @tc.name: ImplicitQueryAbilityInfos
 * @tc.desc: test ImplicitQueryAbilityInfos of BmsExtensionClient
 */
HWTEST_F(BmsServiceStartupTest, ImplicitQueryAbilityInfosTest, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);

    Want want;
    std::vector<AbilityInfo> abilityInfos;
    auto ret = bmsExtensionClient->ImplicitQueryAbilityInfos(want, FLAG, FLAG, abilityInfos, false);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: BmsParam_0600
 * @tc.name: GetBmsParam
 * @tc.desc: test GetBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0600, Function | MediumTest | Level1)
{
    BmsParam param;

    std::string key;
    std::string value = "value";
    bool ret = param.GetBmsParam(key, value);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsParam_0700
 * @tc.name: SaveBmsParam
 * @tc.desc: test SaveBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0700, Function | MediumTest | Level1)
{
    BmsParam param;

    std::string paramKeyInfo = "key";
    std::string paramValueInfo = "value";
    bool ret = param.SaveBmsParam(paramKeyInfo, paramValueInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BmsParam_0800
 * @tc.name: SaveBmsParam
 * @tc.desc: test SaveBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0800, Function | MediumTest | Level1)
{
    BmsParam param;

    std::string paramKeyInfo;
    std::string paramValueInfo;
    bool ret = param.SaveBmsParam(paramKeyInfo, paramValueInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsParam_0900
 * @tc.name: DeleteBmsParam
 * @tc.desc: test DeleteBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_0900, Function | MediumTest | Level1)
{
    BmsParam param;

    std::string key = "key";
    bool ret = param.DeleteBmsParam(key);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BmsParam_1000
 * @tc.name: DeleteBmsParam
 * @tc.desc: test DeleteBmsParam of BmsParam
 */
HWTEST_F(BmsServiceStartupTest, BmsParam_1000, Function | MediumTest | Level1)
{
    BmsParam param;

    std::string key;
    bool ret = param.DeleteBmsParam(key);
    EXPECT_FALSE(ret);
}

/**
* @tc.number: PreInstallExceptionMgr_0003
* @tc.name: test PreInstallExceptionMgr
* @tc.desc: 1. test GetAllPreInstallExceptionInfo
*/
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0003, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(preInstallExceptionMgr, nullptr);

    std::string bundleDir;
    std::string bundleName;

    preInstallExceptionMgr->SavePreInstallExceptionPath(bundleDir);
    preInstallExceptionMgr->SavePreInstallExceptionBundleName(bundleName);

    std::set<std::string> exceptionPaths;
    std::set<std::string> exceptionBundleNames;
    std::set<std::string> exceptionAppServicePaths;
    std::set<std::string> exceptionAppServiceBundleNames;
    std::set<std::string> exceptionSharedPaths;
    bool ret = preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    EXPECT_FALSE(ret);
}

/**
* @tc.number: PreInstallExceptionMgr_0004
* @tc.name: test PreInstallExceptionMgr
* @tc.desc: 1. test GetAllPreInstallExceptionInfo
*/
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0004, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(preInstallExceptionMgr, nullptr);

    std::string bundleDir = "/data";
    std::string bundleName = "com.acts.example";

    preInstallExceptionMgr->SavePreInstallExceptionPath(bundleDir);
    preInstallExceptionMgr->SavePreInstallExceptionBundleName(bundleName);

    std::set<std::string> exceptionPaths;
    std::set<std::string> exceptionBundleNames;
    std::set<std::string> exceptionAppServicePaths;
    std::set<std::string> exceptionAppServiceBundleNames;
    std::set<std::string> exceptionSharedPaths;
    bool ret = preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    EXPECT_FALSE(ret);
}

/**
* @tc.number: PreInstallExceptionMgr_0005
* @tc.name: test PreInstallExceptionMgr
* @tc.desc: 1. test GetAllPreInstallExceptionInfo
*/
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0005, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(preInstallExceptionMgr, nullptr);

    std::string bundleDir;
    std::string bundleName;

    preInstallExceptionMgr->DeletePreInstallExceptionPath(bundleDir);
    preInstallExceptionMgr->DeletePreInstallExceptionBundleName(bundleName);
    std::set<std::string> exceptionPaths;
    std::set<std::string> exceptionBundleNames;
    std::set<std::string> exceptionAppServicePaths;
    std::set<std::string> exceptionAppServiceBundleNames;
    std::set<std::string> exceptionSharedPaths;
    bool ret = preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    EXPECT_FALSE(ret);
}

/**
* @tc.number: PreInstallExceptionMgr_0006
* @tc.name: test PreInstallExceptionMgr
* @tc.desc: 1. test GetAllPreInstallExceptionInfo
*/
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0006, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(preInstallExceptionMgr, nullptr);

    std::string bundleDir = "/data";
    std::string bundleName = "com.acts.example";

    preInstallExceptionMgr->DeletePreInstallExceptionPath(bundleDir);
    preInstallExceptionMgr->DeletePreInstallExceptionBundleName(bundleName);
    std::set<std::string> exceptionPaths;
    std::set<std::string> exceptionBundleNames;
    std::set<std::string> exceptionAppServicePaths;
    std::set<std::string> exceptionAppServiceBundleNames;
    std::set<std::string> exceptionSharedPaths;
    bool ret = preInstallExceptionMgr->GetAllPreInstallExceptionInfo(exceptionPaths, exceptionBundleNames,
        exceptionAppServicePaths, exceptionAppServiceBundleNames, exceptionSharedPaths);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: OnRemoteSaDied_0100
 * @tc.name: OnRemoteSaDied
 * @tc.desc: test OnRemoteSaDied of BmsEcologicalRuleMgrServiceClient
 */
HWTEST_F(BmsServiceStartupTest, OnRemoteSaDied_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BmsEcologicalRuleMgrServiceClient> client =
        DelayedSingleton<BmsEcologicalRuleMgrServiceClient>::GetInstance();
    ASSERT_NE(client, nullptr);
    client->bmsEcologicalRuleMgrServiceProxy_ = nullptr;
    client->OnRemoteSaDied(nullptr);
    ASSERT_NE(client->bmsEcologicalRuleMgrServiceProxy_, nullptr);
}

/**
 * @tc.number: OnRemoteDied_0100
 * @tc.name: OnRemoteDied
 * @tc.desc: test OnRemoteSaDied of BmsEcologicalRuleMgrServiceClient
 */
HWTEST_F(BmsServiceStartupTest, OnRemoteDied_0100, Function | SmallTest | Level0)
{
    BmsEcologicalRuleMgrServiceDeathRecipient recipient;
    std::shared_ptr<BmsEcologicalRuleMgrServiceClient> client =
        DelayedSingleton<BmsEcologicalRuleMgrServiceClient>::GetInstance();
    ASSERT_NE(client, nullptr);
    client->bmsEcologicalRuleMgrServiceProxy_ = nullptr;
    recipient.OnRemoteDied(nullptr);
    ASSERT_NE(client->bmsEcologicalRuleMgrServiceProxy_, nullptr);
}

/**
 * @tc.number: ReadFromParcel_0100
 * @tc.name: ReadFromParcel
 * @tc.desc: test ReadFromParcel of BmsCallerInfo
 */
HWTEST_F(BmsServiceStartupTest, ReadFromParcel_0100, Function | SmallTest | Level0)
{
    BmsCallerInfo info;
    Parcel parcel;
    bool res = info.ReadFromParcel(parcel);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: OnFinished_0100
 * @tc.name: OnFinished
 * @tc.desc: test OnFinished of StatusReceiverProxy
 */
HWTEST_F(BmsServiceStartupTest, OnFinished_0100, Function | SmallTest | Level0)
{
    StatusReceiverProxy proxy(nullptr);
    std::string resultMsg;
    proxy.OnFinished(INSTALLERID, resultMsg);
    EXPECT_EQ(AppExecFwk::IStatusReceiver::ERR_UNKNOWN, proxy.resultCode_);
}

/**
 * @tc.number: CloseStreamInstaller_0100
 * @tc.name: CloseStreamInstaller
 * @tc.desc: test CloseStreamInstaller of StatusReceiverProxy
 */
HWTEST_F(BmsServiceStartupTest, CloseStreamInstaller_0100, Function | SmallTest | Level0)
{
    StatusReceiverProxy proxy(nullptr);
    proxy.streamInstallerId_ = 1;
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleInstaller();
    proxy.CloseStreamInstaller(INSTALLERID);
    EXPECT_EQ(0, proxy.streamInstallerId_);
}

/**
 * @tc.number: SetStreamInstallId_0100
 * @tc.name: SetStreamInstallId
 * @tc.desc: test SetStreamInstallId of StatusReceiverProxy
 */
HWTEST_F(BmsServiceStartupTest, SetStreamInstallId_0100, Function | SmallTest | Level0)
{
    StatusReceiverProxy proxy(nullptr);
    proxy.SetStreamInstallId(INSTALLERID);
    EXPECT_EQ(INSTALLERID, proxy.streamInstallerId_);
}

/**
 * @tc.number: SavePreInstallExceptionAppServiceBundleName_0100
 * @tc.name: test PreInstallExceptionMgr
 * @tc.desc: 1. test SavePreInstallExceptionAppServiceBundleName
 */
HWTEST_F(BmsServiceStartupTest, SavePreInstallExceptionAppServiceBundleName_0100, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(bundleMgrService_, nullptr);
    preInstallExceptionMgr->exceptionAppServiceBundleNames_.clear();
    preInstallExceptionMgr->SavePreInstallExceptionAppServiceBundleName(BUNDLE_TEMP_NAME);
    EXPECT_NE(preInstallExceptionMgr->exceptionAppServiceBundleNames_.find(BUNDLE_TEMP_NAME),
              preInstallExceptionMgr->exceptionAppServiceBundleNames_.end());
}

/**
 * @tc.number: DeletePreInstallExceptionAppServiceBundleName_0100
 * @tc.name: test PreInstallExceptionMgr
 * @tc.desc: 1. test DeletePreInstallExceptionAppServiceBundleName
 */
HWTEST_F(BmsServiceStartupTest, DeletePreInstallExceptionAppServiceBundleName_0100, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(bundleMgrService_, nullptr);
    preInstallExceptionMgr->DeletePreInstallExceptionAppServiceBundleName(BUNDLE_TEMP_NAME);
    EXPECT_EQ(preInstallExceptionMgr->exceptionAppServiceBundleNames_.find(BUNDLE_TEMP_NAME),
              preInstallExceptionMgr->exceptionAppServiceBundleNames_.end());
}

/**
 * @tc.number: SavePreInstallExceptionAppServicePath_0100
 * @tc.name: test PreInstallExceptionMgr
 * @tc.desc: 1. test SavePreInstallExceptionAppServicePath
 */
HWTEST_F(BmsServiceStartupTest, SavePreInstallExceptionAppServicePath_0100, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(bundleMgrService_, nullptr);
    preInstallExceptionMgr->exceptionAppServicePaths_.clear();
    preInstallExceptionMgr->SavePreInstallExceptionAppServicePath(BUNDLE_TEMP_NAME);
    EXPECT_NE(preInstallExceptionMgr->exceptionAppServicePaths_.find(BUNDLE_TEMP_NAME),
              preInstallExceptionMgr->exceptionAppServicePaths_.end());
}

/**
 * @tc.number: DeletePreInstallExceptionAppServicePath_0100
 * @tc.name: test PreInstallExceptionMgr
 * @tc.desc: 1. test DeletePreInstallExceptionAppServicePath
 */
HWTEST_F(BmsServiceStartupTest, DeletePreInstallExceptionAppServicePath_0100, Function | SmallTest | Level0)
{
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(bundleMgrService_, nullptr);
    preInstallExceptionMgr->DeletePreInstallExceptionAppServiceBundleName(BUNDLE_TEMP_NAME);
    EXPECT_EQ(preInstallExceptionMgr->exceptionAppServicePaths_.find(BUNDLE_TEMP_NAME),
              preInstallExceptionMgr->exceptionAppServicePaths_.end());
}

/**
 * @tc.number: VerifyCallingPermission_0100
 * @tc.name: test InstalldPermissionMgr
 * @tc.desc: 1.Test the VerifyCallingPermission
 */
HWTEST_F(BmsServiceStartupTest, VerifyCallingPermission_0100, Function | SmallTest | Level0)
{
    InstalldPermissionMgr mgr;
    int32_t uid = 2465;
    auto ret = mgr.VerifyCallingPermission(uid);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: PreInstallExceptionMgr_0008
 * @tc.name: test SavePreInstallExceptionSharedBundlePath
 * @tc.desc: 1. empty path early return
 *           2. save and duplicate save
 */
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0008, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(preInstallExceptionMgr, nullptr);

    preInstallExceptionMgr->ClearAll();
    preInstallExceptionMgr->SavePreInstallExceptionSharedBundlePath("");
    EXPECT_TRUE(preInstallExceptionMgr->exceptionSharedBundlePaths_.empty());

    const std::string sharedPath = "/data/test/shared_bundle";
    preInstallExceptionMgr->SavePreInstallExceptionSharedBundlePath(sharedPath);
    EXPECT_EQ(preInstallExceptionMgr->exceptionSharedBundlePaths_.count(sharedPath), 1U);

    preInstallExceptionMgr->SavePreInstallExceptionSharedBundlePath(sharedPath);
    EXPECT_EQ(preInstallExceptionMgr->exceptionSharedBundlePaths_.size(), 1U);

    preInstallExceptionMgr->DeletePreInstallExceptionSharedBundlePath(sharedPath);
    EXPECT_TRUE(preInstallExceptionMgr->exceptionSharedBundlePaths_.empty());
    preInstallExceptionMgr->ClearAll();
}

/**
 * @tc.number: PreInstallExceptionMgr_0009
 * @tc.name: test LoadPreInstallExceptionInfosFromDb with invalid json
 * @tc.desc: 1. save invalid json to bms param
 *           2. LoadPreInstallExceptionInfosFromDb returns false
 */
HWTEST_F(BmsServiceStartupTest, PreInstallExceptionMgr_0009, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    ASSERT_NE(bundleMgrService_, nullptr);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    ASSERT_NE(preInstallExceptionMgr, nullptr);
    auto bmsPara = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsPara, nullptr);

    preInstallExceptionMgr->ClearAll();
    bmsPara->SaveBmsParam("PreInstallExceptionMgr", "invalid json");
    bool ret = preInstallExceptionMgr->LoadPreInstallExceptionInfosFromDb();
    EXPECT_FALSE(ret);
    bmsPara->DeleteBmsParam("PreInstallExceptionMgr");
}

/**
 * @tc.number: EventReport_ProcessIsIntercepted_0100
 * @tc.name: test ProcessIsIntercepted with intercepted error code
 * @tc.desc: 1. errCode is in INTERCEPTED_ERROR_CODE_SET
 *           2. isIntercepted is set to true
 */
HWTEST_F(BmsServiceStartupTest, EventReport_ProcessIsIntercepted_0100, Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.errCode = ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED;
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_TRUE(result.isIntercepted);
}

/**
 * @tc.number: EventReport_ProcessIsIntercepted_0200
 * @tc.name: test ProcessIsIntercepted with non-intercepted error code
 * @tc.desc: 1. errCode is not in INTERCEPTED_ERROR_CODE_SET
 *           2. isIntercepted remains unchanged
 */
HWTEST_F(BmsServiceStartupTest, EventReport_ProcessIsIntercepted_0200, Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.errCode = ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    eventInfo.isIntercepted = false;
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_FALSE(result.isIntercepted);
}

/**
 * @tc.number: SecurityAuditReport_InterceptedErrorCodes_0100
 * @tc.name: test ProcessIsIntercepted with all 8 intercepted error codes
 * @tc.desc: each error code in INTERCEPTED_ERROR_CODE_SET sets isIntercepted=true
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_InterceptedErrorCodes_0100, Function | SmallTest | Level0)
{
    std::vector<ErrCode> interceptedCodes = {
        ERR_APPEXECFWK_INSTALL_SELF_UPDATE_NOT_MDM,
        ERR_APP_DISTRIBUTION_TYPE_NOT_ALLOW_INSTALL,
        ERR_APPEXECFWK_INSTALL_ENTERPRISE_BUNDLE_NOT_ALLOWED,
        ERR_BUNDLE_MANAGER_CODE_SIGNATURE_DELIVERY_FILE_FAILED,
        ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL,
        ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL,
        ERR_APPEXECFWK_INSTALL_EXISTED_ENTERPRISE_BUNDLE_NOT_ALLOWED,
    };
    for (const auto& code : interceptedCodes) {
        EventInfo eventInfo;
        eventInfo.errCode = code;
        EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
        EXPECT_TRUE(result.isIntercepted) << "errCode=" << code << " should be intercepted";
    }
}

/**
 * @tc.number: SecurityAuditReport_SendBundleSystemEvent_Intercepted_0100
 * @tc.name: test SendBundleSystemEvent with intercepted error code
 * @tc.desc: intercepted error triggers security audit (best-effort) and completes without crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_SendBundleSystemEvent_Intercepted_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
    eventInfo.startTime = 1000;
    eventInfo.endTime = 2000;
    EventReport::SendBundleSystemEvent(BundleEventType::INSTALL, eventInfo);
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_TRUE(result.isIntercepted);
}

/**
 * @tc.number: SecurityAuditReport_SendBundleSystemEvent_Intercepted_Uninstall_0100
 * @tc.name: test SendBundleSystemEvent with uninstall intercepted error code
 * @tc.desc: uninstall intercepted error triggers security audit and completes without crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_SendBundleSystemEvent_Intercepted_Uninstall_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL;
    eventInfo.startTime = 1000;
    eventInfo.endTime = 2000;
    EventReport::SendBundleSystemEvent(BundleEventType::UNINSTALL, eventInfo);
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_TRUE(result.isIntercepted);
}

/**
 * @tc.number: SecurityAuditReport_SendBundleSystemEvent_NotIntercepted_0100
 * @tc.name: test SendBundleSystemEvent with non-intercepted error code
 * @tc.desc: non-intercepted failure does not trigger security audit, completes without crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_SendBundleSystemEvent_NotIntercepted_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    EventReport::SendBundleSystemEvent(BundleEventType::INSTALL, eventInfo);
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_FALSE(result.isIntercepted);
}

/**
 * @tc.number: SecurityAuditReport_SendBundleSystemEvent_Success_0100
 * @tc.name: test SendBundleSystemEvent with ERR_OK
 * @tc.desc: success does not trigger security audit, completes without crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_SendBundleSystemEvent_Success_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_OK;
    EventReport::SendBundleSystemEvent(BundleEventType::INSTALL, eventInfo);
    EXPECT_EQ(eventInfo.errCode, ERR_OK);
}

/**
 * @tc.number: SecurityAuditReport_Report_BestEffort_0100
 * @tc.name: test SecurityAuditReporter::Report best-effort when security guard unavailable
 * @tc.desc: ReportSecurityInfoAsync returns non-zero (no permission/SA unavailable) → best-effort, no crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_Report_BestEffort_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
    eventInfo.startTime = 1000;
    eventInfo.endTime = 2000;
    SecurityAuditReporter::Report(BundleEventType::INSTALL, eventInfo);
    SUCCEED();
}

/**
 * @tc.number: SecurityAuditReport_ReportToSecurityAudit_Intercepted_0100
 * @tc.name: test ReportToSecurityAudit with intercepted event via SendBundleSystemEvent
 * @tc.desc: intercepted install event triggers security audit path and HiSysEvent unchanged
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_ReportToSecurityAudit_Intercepted_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED;
    eventInfo.startTime = 1000;
    eventInfo.endTime = 2000;
    EventReport::SendBundleSystemEvent(BundleEventType::INSTALL, eventInfo);
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_TRUE(result.isIntercepted);
    EXPECT_EQ(result.errCode, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
    EXPECT_EQ(result.bundleName, BUNDLE_TEMP_NAME);
    EXPECT_EQ(result.userId, 100);
}

/**
 * @tc.number: SecurityAuditReporter_GetEventId_0100
 * @tc.name: test GetEventId with all four bundle event types
 * @tc.desc: INSTALL/UNINSTALL/UPDATE/RECOVER each map to the correct eventId
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReporter_GetEventId_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(SecurityAuditReporter::GetEventId(BundleEventType::INSTALL), 0x18000100);
    EXPECT_EQ(SecurityAuditReporter::GetEventId(BundleEventType::UNINSTALL), 0x18000101);
    EXPECT_EQ(SecurityAuditReporter::GetEventId(BundleEventType::UPDATE), 0x18000102);
    EXPECT_EQ(SecurityAuditReporter::GetEventId(BundleEventType::RECOVER), 0x18000103);
}

/**
 * @tc.number: SecurityAuditReporter_GetEventId_0200
 * @tc.name: test GetEventId default fallback
 * @tc.desc: UNKNOW and QUICK_FIX fall back to the INSTALL eventId
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReporter_GetEventId_0200, Function | SmallTest | Level0)
{
    EXPECT_EQ(SecurityAuditReporter::GetEventId(BundleEventType::UNKNOW), 0x18000100);
    EXPECT_EQ(SecurityAuditReporter::GetEventId(BundleEventType::QUICK_FIX), 0x18000100);
}

/**
 * @tc.number: SecurityAuditReporter_BuildContent_0100
 * @tc.name: test BuildContent contains content/eventId/metadata entries
 * @tc.desc: content has bundleName/callingBundleName/callingUid/timestamp_utc and metadata values are fixed
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReporter_BuildContent_0100, Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = "com.example.test";
    eventInfo.callingBundleName = "com.caller.test";
    eventInfo.callingUid = 200;
    std::string content = SecurityAuditReporter::BuildContent(BundleEventType::INSTALL, eventInfo);
    EXPECT_NE(content.find("\"content\":"), std::string::npos);
    EXPECT_NE(content.find("\"bundleName\":\"com.example.test\""), std::string::npos);
    EXPECT_NE(content.find("\"callingBundleName\":\"com.caller.test\""), std::string::npos);
    EXPECT_NE(content.find("\"callingUid\":200"), std::string::npos);
    EXPECT_NE(content.find("\"timestamp_utc\":"), std::string::npos);
    EXPECT_NE(content.find("\"eventId\":" + std::to_string(0x18000100)), std::string::npos);
    EXPECT_NE(content.find("\"metadata\":"), std::string::npos);
    EXPECT_NE(content.find("\"version\":\"\""), std::string::npos);
    EXPECT_NE(content.find("\"date\":\"\""), std::string::npos);
    EXPECT_NE(content.find("\"deviceId\":\"\""), std::string::npos);
    EXPECT_NE(content.find("\"userId\":0"), std::string::npos);
    EXPECT_NE(content.find("\"eventType\":0"), std::string::npos);
    EXPECT_EQ(content.find("\"PNAMEID\""), std::string::npos);
    EXPECT_EQ(content.find("\"ERROR_CODE\""), std::string::npos);
    EXPECT_EQ(content.find("\"IS_INTERCEPTED\""), std::string::npos);
}

/**
 * @tc.number: SecurityAuditReporter_BuildContent_0200
 * @tc.name: test BuildContent eventId for each bundle event type
 * @tc.desc: UNINSTALL/UPDATE/RECOVER map to 0x18000101/0x18000102/0x18000103 in the content
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReporter_BuildContent_0200, Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = "com.example.test";
    std::string content = SecurityAuditReporter::BuildContent(BundleEventType::UNINSTALL, eventInfo);
    EXPECT_NE(content.find("\"eventId\":" + std::to_string(0x18000101)), std::string::npos);
    content = SecurityAuditReporter::BuildContent(BundleEventType::UPDATE, eventInfo);
    EXPECT_NE(content.find("\"eventId\":" + std::to_string(0x18000102)), std::string::npos);
    content = SecurityAuditReporter::BuildContent(BundleEventType::RECOVER, eventInfo);
    EXPECT_NE(content.find("\"eventId\":" + std::to_string(0x18000103)), std::string::npos);
}

/**
 * @tc.number: SecurityAuditReporter_BuildContent_0300
 * @tc.name: test BuildContent timestamp_utc is a millisecond timestamp
 * @tc.desc: timestamp_utc is a positive epoch millisecond value convertible to UTC time
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReporter_BuildContent_0300, Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = "com.example.test";
    std::string content = SecurityAuditReporter::BuildContent(BundleEventType::INSTALL, eventInfo);
    size_t pos = content.find("\"timestamp_utc\":");
    ASSERT_NE(pos, std::string::npos);
    int64_t timestamp = std::atoll(content.c_str() + pos + strlen("\"timestamp_utc\":"));
    EXPECT_GT(timestamp, 0);
}

/**
 * @tc.number: SecurityAuditReport_SendBundleSystemEvent_Intercepted_Update_0100
 * @tc.name: test SendBundleSystemEvent with update intercepted error code
 * @tc.desc: update intercepted error triggers security audit path and completes without crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_SendBundleSystemEvent_Intercepted_Update_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_APPEXECFWK_INSTALL_SELF_UPDATE_NOT_MDM;
    eventInfo.startTime = 1000;
    eventInfo.endTime = 2000;
    EventReport::SendBundleSystemEvent(BundleEventType::UPDATE, eventInfo);
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_TRUE(result.isIntercepted);
}

/**
 * @tc.number: SecurityAuditReport_SendBundleSystemEvent_Intercepted_Recover_0100
 * @tc.name: test SendBundleSystemEvent with recover intercepted error code
 * @tc.desc: recover intercepted error triggers security audit path and completes without crash
 */
HWTEST_F(BmsServiceStartupTest, SecurityAuditReport_SendBundleSystemEvent_Intercepted_Recover_0100,
    Function | SmallTest | Level0)
{
    EventInfo eventInfo;
    eventInfo.bundleName = BUNDLE_TEMP_NAME;
    eventInfo.userId = 100;
    eventInfo.errCode = ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
    eventInfo.startTime = 1000;
    eventInfo.endTime = 2000;
    EventReport::SendBundleSystemEvent(BundleEventType::RECOVER, eventInfo);
    EventInfo result = EventReport::ProcessIsIntercepted(eventInfo);
    EXPECT_TRUE(result.isIntercepted);
}

/**
 * @tc.number: OobePreloadUninstallMgr_AddPendingBundle_0100
 * @tc.name: test AddPendingBundle with invalid params
 * @tc.desc: empty bundleName or negative userId → returns false
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_AddPendingBundle_0100, Function | SmallTest | Level0)
{
    OobePreloadUninstallMgr mgr;
    EXPECT_FALSE(mgr.AddPendingBundle("", 100));
    EXPECT_FALSE(mgr.AddPendingBundle(BUNDLE_TEMP_NAME, -1));
}

/**
 * @tc.number: OobePreloadUninstallMgr_RemovePendingBundle_0100
 * @tc.name: test RemovePendingBundle bundle not exist
 * @tc.desc: bundle not in pending list → returns true
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_RemovePendingBundle_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
    OobePreloadUninstallMgr mgr;
    EXPECT_TRUE(mgr.RemovePendingBundle("com.example.not.exist", 100));
}

/**
 * @tc.number: OobePreloadUninstallMgr_GetPendingBundles_0100
 * @tc.name: test GetPendingBundles with invalid json
 * @tc.desc: invalid json in bms param → returns empty map
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_GetPendingBundles_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->SaveBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES", "invalid json");
    OobePreloadUninstallMgr mgr;
    auto pending = mgr.GetPendingBundles();
    EXPECT_TRUE(pending.empty());
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
}

/**
 * @tc.number: OobePreloadUninstallMgr_GetPendingBundles_0200
 * @tc.name: test LoadPendingBundlesLocked with non-object json
 * @tc.desc: value is a valid bare JSON string → GetPendingBundles returns empty without crash
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_GetPendingBundles_0200, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->SaveBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES", "\"tampered_string_value\"");
    OobePreloadUninstallMgr mgr;
    auto pending = mgr.GetPendingBundles();
    EXPECT_TRUE(pending.empty());
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
}

/**
 * @tc.number: OobePreloadUninstallMgr_GetPendingBundles_0300
 * @tc.name: test LoadPendingBundlesLocked with non-array map values
 * @tc.desc: value is a JSON object with string values instead of int arrays → returns empty without crash
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_GetPendingBundles_0300, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->SaveBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES",
        "{\"com.example.app\": \"not_an_array\"}");
    OobePreloadUninstallMgr mgr;
    auto pending = mgr.GetPendingBundles();
    EXPECT_TRUE(pending.empty());
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
}

/**
 * @tc.number: OobePreloadUninstallMgr_GetPendingBundles_0400
 * @tc.name: test LoadPendingBundlesLocked with json array
 * @tc.desc: value is a valid JSON array → returns empty without crash
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_GetPendingBundles_0400, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->SaveBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES", "[1, 2, 3]");
    OobePreloadUninstallMgr mgr;
    auto pending = mgr.GetPendingBundles();
    EXPECT_TRUE(pending.empty());
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
}

/**
 * @tc.number: OobePreloadUninstallMgr_GetPendingBundles_0500
 * @tc.name: test LoadPendingBundlesLocked with mixed-type map values
 * @tc.desc: one valid array entry mixed with a non-array entry → rejected entirely, returns empty
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_GetPendingBundles_0500, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->SaveBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES",
        "{\"com.example.ok\": [100], \"com.example.bad\": \"not_array\"}");
    OobePreloadUninstallMgr mgr;
    auto pending = mgr.GetPendingBundles();
    EXPECT_TRUE(pending.empty());
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
}

/**
 * @tc.number: OobePreloadUninstallMgr_GetPendingBundles_0600
 * @tc.name: test LoadPendingBundlesLocked with array of non-number items
 * @tc.desc: array values contain string elements → rejected, returns empty
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_GetPendingBundles_0600, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    auto bmsParam = bundleMgrService_->GetBmsParam();
    ASSERT_NE(bmsParam, nullptr);
    bmsParam->SaveBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES",
        "{\"com.example.app\": [\"str1\", \"str2\"]}");
    OobePreloadUninstallMgr mgr;
    auto pending = mgr.GetPendingBundles();
    EXPECT_TRUE(pending.empty());
    bmsParam->DeleteBmsParam("OOBE_PENDING_PRELOAD_UNINSTALL_BUNDLES");
}

/**
 * @tc.number: OobePreloadUninstallMgr_AddRemovePendingBundle_0100
 * @tc.name: test AddPendingBundle and RemovePendingBundle round trip
 * @tc.desc: add then remove pending bundle successfully
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_AddRemovePendingBundle_0100, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    OobePreloadUninstallMgr mgr;
    const std::string bundleName = "com.example.oobe.pending";
    const int32_t userId = 100;
    EXPECT_TRUE(mgr.AddPendingBundle(bundleName, userId));
    auto pending = mgr.GetPendingBundles();
    EXPECT_NE(pending.find(bundleName), pending.end());
    EXPECT_TRUE(mgr.RemovePendingBundle(bundleName, userId));
    pending = mgr.GetPendingBundles();
    EXPECT_EQ(pending.find(bundleName), pending.end());
}

/**
 * @tc.number: PreInstallBundleInfo_FromJson_0100
 * @tc.name: test PreInstallBundleInfo FromJson missing bundleName
 * @tc.desc: required bundleName missing → parse fails
 */
HWTEST_F(BmsServiceStartupTest, PreInstallBundleInfo_FromJson_0100, Function | SmallTest | Level0)
{
    PreInstallBundleInfo info;
    nlohmann::json jsonObject;
    jsonObject["versionCode"] = 1;
    auto ret = info.FromJson(jsonObject);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PreInstallBundleInfo_ToString_0100
 * @tc.name: test PreInstallBundleInfo ToString round trip fields
 * @tc.desc: ToString contains bundleName after set
 */
HWTEST_F(BmsServiceStartupTest, PreInstallBundleInfo_ToString_0100, Function | SmallTest | Level0)
{
    PreInstallBundleInfo info;
    info.SetBundleName(BUNDLE_TEMP_NAME);
    info.SetVersionCode(100);
    std::string jsonStr = info.ToString();
    EXPECT_NE(jsonStr.find(BUNDLE_TEMP_NAME), std::string::npos);
}

/**
 * @tc.number: OobePreloadUninstallMgr_AddPendingBundle_0200
 * @tc.name: test AddPendingBundle bmsParam null
 * @tc.desc: bmsParam is nullptr → LoadPendingBundlesLocked fails → returns false
 */
HWTEST_F(BmsServiceStartupTest, OobePreloadUninstallMgr_AddPendingBundle_0200, Function | SmallTest | Level0)
{
    InitBundleMgrServiceForTest();
    OobePreloadUninstallMgr mgr;
    auto bundleMgrService = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedBmsParam = bundleMgrService->bmsParam_;
    bundleMgrService->bmsParam_ = nullptr;
    EXPECT_FALSE(mgr.AddPendingBundle(BUNDLE_TEMP_NAME, 100));
    bundleMgrService->bmsParam_ = savedBmsParam;
}

/**
 * @tc.number: PreInstallBundleInfo_CalculateHapTotalSize_0100
 * @tc.name: test CalculateHapTotalSize with empty bundlePaths
 * @tc.desc: empty bundlePaths → hapTotalSize remains 0
 */
HWTEST_F(BmsServiceStartupTest, PreInstallBundleInfo_CalculateHapTotalSize_0100, Function | SmallTest | Level0)
{
    PreInstallBundleInfo info;
    info.CalculateHapTotalSize();
    EXPECT_EQ(info.GetHapTotalSize(), 0);
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0100
 * @tc.name: test RefreshPreAuthorizationForOTA with empty permissions
 * @tc.desc: 1.Test RefreshPreAuthorizationForOTA when defaultPermissions_ is empty
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0100,
    Function | SmallTest | Level0)
{
    // Initialize BundleDataMgr first
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();

    // Initialize permission manager
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    // Clear default permissions to test empty case
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.clear();
    }

    // Call RefreshPreAuthorizationForOTA - should return true for empty permissions
    ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
    EXPECT_TRUE(ret);

    // Cleanup
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0200
 * @tc.name: test RefreshPreAuthorizationForOTA with permissions
 * @tc.desc: 1.Test RefreshPreAuthorizationForOTA when defaultPermissions_ has entries
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0200,
    Function | SmallTest | Level0)
{
    // Initialize BundleDataMgr first
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();

    // Initialize permission manager
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    // Add a test permission
    DefaultPermission perm;
    perm.bundleName = "com.test.refreshota";
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);

    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace("com.test.refreshota", perm);
    }

    // Call RefreshPreAuthorizationForOTA - should process the permission
    // FetchInnerBundleInfo will fail for the non-installed bundle, so the
    // bundle is filtered out before any AT-side push and no batch call
    // happens (the AT side would skip a tokenless bundle anyway).
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
    EXPECT_TRUE(ret);
    if (BundleSpmManager::IsEnabled()) {
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 0);
    } else {
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 0);
    }
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();

    // Cleanup
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0400
  * @tc.name: test RefreshPreAuthorizationForOTA with installed bundle main token
  * @tc.desc: SPM ON: the installed bundle is pushed once through the batch
  *           interface with the default permission's name and
  *           userCancelable flag (no per-token UpdateHapToken);
  *           SPM OFF: the main token is refreshed through the legacy
  *           UpdateHapToken passthrough
  */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0400,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.main";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetBundleCheckBySpm(true);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // One batch push for the bundle, no per-token legacy refresh.
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 1);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 0);
        const auto &lastList = OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListLastList;
        ASSERT_EQ(lastList.size(), static_cast<size_t>(1));
        EXPECT_EQ(lastList[0].bundleName, bundleName);
        ASSERT_EQ(lastList[0].preAuthorizationInfo.size(), static_cast<size_t>(1));
        EXPECT_EQ(lastList[0].preAuthorizationInfo[0].permissionName, "ohos.permission.TEST");
        EXPECT_TRUE(lastList[0].preAuthorizationInfo[0].userCancelable);
    } else {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 1);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 0);
    }

    dataMgr->bundleInfos_.erase(bundleName);
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0700
 * @tc.name: test RefreshPreAuthorizationForOTA with bundle not checked by spm
 * @tc.desc: the checkBySpm migration-state gate no longer applies (it was
 *           removed with the switch to the batch interface): SPM ON pushes
 *           the checkBySpm=false bundle through the batch interface too
 *           (the AT side only touches tokens that exist); SPM OFF keeps the
 *           legacy passthrough refresh for the stock bundle
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0700,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.unchecked";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // The migration-state gate is gone: the bundle is pushed (whether its
        // tokens exist is the AT side's concern).
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 1);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 0);
    } else {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 1);
    }

    dataMgr->bundleInfos_.erase(bundleName);
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0800
 * @tc.name: test RefreshPreAuthorizationForOTA with batch push failure
 * @tc.desc: SPM ON: a failing UpdatePreAuthorizationList batch makes the
 *           function return false (no session/commit is involved anymore);
 *           SPM OFF: the commit is a passthrough, the refresh succeeds
 *           through the legacy UpdateHapToken
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0800,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.commitfail";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetBundleCheckBySpm(true);
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = "entry";
    moduleInfo.hapPath = "/data/app/el1/bundle/public/commitfail/entry.hap";
    info.innerModuleInfos_["entry"] = moduleInfo;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    if (BundleSpmManager::IsEnabled()) {
        // The AT side rejects/fails the batch: the function reports failure.
        OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListRet = -1;
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_FALSE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 1);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 0);
    } else {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 1);
    }

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    dataMgr->bundleInfos_.erase(bundleName);
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0500
 * @tc.name: test RefreshPreAuthorizationForOTA with clone and sandbox tokens
 * @tc.desc: SPM ON: the clone and sandbox tokens are covered by ONE bundle
 *           batch push (the AT side scans its own token table, BMS no
 *           longer walks the derived token lists); SPM OFF: clone and
 *           sandbox tokens of the installed bundle are refreshed through
 *           the legacy passthrough
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0500,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.derived";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetBundleCheckBySpm(true);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenIdEx = 0;
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = 100;
    cloneInfo.appIndex = 1;
    cloneInfo.accessTokenId = 0x11111111;
    userInfo.cloneInfos["1"] = cloneInfo;
    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = 100;
    sandboxInfo.appIndex = 2001;
    sandboxInfo.accessTokenId = 0x22222222;
    userInfo.sandboxInfos["2001"] = sandboxInfo;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // One bundle-level push covers the main, clone and sandbox tokens on
        // the AT side; BMS never walks the derived token lists.
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 1);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 0);
        const auto &lastList = OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListLastList;
        ASSERT_EQ(lastList.size(), static_cast<size_t>(1));
        EXPECT_EQ(lastList[0].bundleName, bundleName);
    } else {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 2);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 0);
    }

    dataMgr->bundleInfos_.erase(bundleName);
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0600
 * @tc.name: test RefreshPreAuthorizationForOTA refresh failure
 * @tc.desc: SPM ON: a failing UpdatePreAuthorizationList push makes the
 *           function return false; SPM OFF: a failing UpdateHapToken makes
 *           the function return false
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0600,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.fail";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetBundleCheckBySpm(true);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    if (BundleSpmManager::IsEnabled()) {
        OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListRet = -1;
    } else {
        OHOS::Security::AccessToken::g_updateHapTokenRet = -1;
        OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    }
    ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
    EXPECT_FALSE(ret);

    dataMgr->bundleInfos_.erase(bundleName);
    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0900
 * @tc.name: test RefreshPreAuthorizationForOTA batch chunking
 * @tc.desc: SPM ON: 2049 pushable bundles exceed the AT-side 2048-bundle
 *           single-call cap: the push is chunked into two calls (2048 + 1)
 *           and both succeed; SPM OFF: the legacy path is per-token, no
 *           batch calls happen
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0900,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    constexpr size_t TOTAL_BUNDLES = 2049; // one over the 2048 single-call cap
    constexpr size_t LAST_BATCH_SIZE = 1;
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        for (size_t i = 0; i < TOTAL_BUNDLES; ++i) {
            const std::string bundleName = "com.test.refreshota.chunk" + std::to_string(i);
            DefaultPermission perm;
            perm.bundleName = bundleName;
            PermissionInfo permInfo;
            permInfo.name = "ohos.permission.TEST";
            permInfo.userCancellable = true;
            perm.grantPermission.push_back(permInfo);
            BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);

            InnerBundleInfo info;
            info.baseApplicationInfo_->bundleName = bundleName;
            InnerBundleUserInfo userInfo;
            userInfo.bundleName = bundleName;
            userInfo.bundleUserInfo.userId = 100;
            info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE +
                std::to_string(100)] = userInfo;
            dataMgr->bundleInfos_[bundleName] = info;
        }
    }

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 2);
        // The mock records the LAST call: the second chunk carries the
        // trailing bundle only.
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListLastList.size(),
            LAST_BATCH_SIZE);
    } else {
        // The legacy path refreshes per (bundle, user): no token ids are
        // recorded, so every token is skipped and the result stays true.
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 0);
    }

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    dataMgr->bundleInfos_.clear();
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_1100
 * @tc.name: test RefreshPreAuthorizationForOTA with empty grant list
 * @tc.desc: SPM ON: an installed bundle whose default permission entry has an
 *           EMPTY grantPermission list yields an empty pre-authorization and
 *           is filtered out — the AT-side kit rejects any entry with an
 *           empty list by failing the WHOLE batch, so the exclusion is a
 *           hard contract, not an optimization; SPM OFF: the legacy path
 *           still refreshes the token (the empty list only empties the
 *           pre-authorization inside the rebuilt policy)
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_1100,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.emptygrant";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    // grantPermission intentionally left empty.
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // Nothing pushable: no batch call with an invalid empty entry.
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 0);
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListLastList.size(),
            static_cast<size_t>(0));
    } else {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // The legacy path refreshes the token regardless of the default
        // permission's content: the empty grant list only empties the
        // pre-authorization INSIDE the rebuilt policy, the UpdateHapToken
        // call itself still happens.
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 1);
    }

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    dataMgr->bundleInfos_.erase(bundleName);
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_1000
 * @tc.name: test RefreshPreAuthorizationForOTA with dual-mode temp-only variant
 * @tc.desc: SPM ON: a dual-mode different-package app whose ONLY installed
 *           variant is the secondary one while the device is in primary mode
 *           (post-classification it sits in tempBundleInfos_ under the
 *           original name) is still pushed — its tokens exist on the AT side
 *           keyed by the original name; SPM OFF: the legacy path keeps the
 *           pre-switch behavior and stays blind to the temp-only variant
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_1000,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.tempvariant";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    // Primary-mode device, secondary variant only: bundleInfos_ has no entry,
    // the variant lives in tempBundleInfos_ under the ORIGINAL name.
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetDualModeCloneApp(true);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    info.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE + std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->tempBundleInfos_[bundleName] = info;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // The temp-table fallback resolved the variant: the bundle is pushed
        // by the original name, covering the secondary variant's tokens.
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 1);
        const auto &lastList = OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListLastList;
        ASSERT_EQ(lastList.size(), static_cast<size_t>(1));
        EXPECT_EQ(lastList[0].bundleName, bundleName);
    } else {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // The legacy path is deliberately untouched: FetchInnerBundleInfo
        // misses and the temp-only variant stays invisible to it.
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 0);
    }

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    dataMgr->tempBundleInfos_.erase(bundleName);
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_1200
 * @tc.name: test RefreshPreAuthorizationForOTA with both dual-mode variants
 * @tc.desc: SPM ON: with BOTH same-name different-package variants installed
 *           (active primary in bundleInfos_, secondary in tempBundleInfos_)
 *           exactly ONE bundle-level entry is pushed by the original name —
 *           the AT side covers both variants' tokens with it; SPM OFF: the
 *           legacy path refreshes through the active variant's tokens only
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_1200,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    const std::string bundleName = "com.test.refreshota.bothvariants";
    DefaultPermission perm;
    perm.bundleName = bundleName;
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace(bundleName, perm);
    }

    // Primary-mode device with BOTH variants: the primary variant is active
    // in bundleInfos_, the secondary one is hidden in tempBundleInfos_ — both
    // under the original name.
    InnerBundleInfo primaryInfo;
    primaryInfo.baseApplicationInfo_->bundleName = bundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = 100;
    userInfo.accessTokenId = 0x12345678;
    userInfo.accessTokenIdEx = 0x12345678;
    primaryInfo.innerBundleUserInfos_[bundleName + Constants::FILE_UNDERLINE +
        std::to_string(100)] = userInfo;
    dataMgr->bundleInfos_[bundleName] = primaryInfo;

    InnerBundleInfo secondaryInfo;
    secondaryInfo.baseApplicationInfo_->bundleName = bundleName;
    secondaryInfo.SetDualModeCloneApp(true);
    dataMgr->tempBundleInfos_[bundleName] = secondaryInfo;

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    if (BundleSpmManager::IsEnabled()) {
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // ONE entry per original name — never one per variant.
        EXPECT_EQ(OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListCallCount, 1);
        const auto &lastList = OHOS::Security::AccessToken::g_spmUpdatePreAuthorizationListLastList;
        ASSERT_EQ(lastList.size(), static_cast<size_t>(1));
        EXPECT_EQ(lastList[0].bundleName, bundleName);
    } else {
        OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
        OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
        ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
        EXPECT_TRUE(ret);
        // The legacy path iterates the ACTIVE variant's user infos only: one
        // token refresh, the temp variant stays untouched.
        EXPECT_EQ(OHOS::Security::AccessToken::g_updateHapTokenCallCount, 1);
    }

    OHOS::Security::AccessToken::ResetSpmKitMockValuesForTest();
    OHOS::Security::AccessToken::g_updateHapTokenRet = 0;
    OHOS::Security::AccessToken::g_updateHapTokenCallCount = 0;
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->tempBundleInfos_.erase(bundleName);
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_LockBehavior_0100
 * @tc.name: test BundlePermissionMgr lock behavior
 * @tc.desc: 1.Test that GetDefaultPermission works with shared_lock
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_LockBehavior_0100, Function | SmallTest | Level0)
{
    // Initialize BundleDataMgr first
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();

    // Initialize permission manager
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    // Add a test permission
    DefaultPermission perm;
    perm.bundleName = "com.test.lockbehavior";
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST_LOCK";
    permInfo.userCancellable = false;
    perm.grantPermission.push_back(permInfo);

    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace("com.test.lockbehavior", perm);
    }

    // Get the permission - should work with shared_lock
    DefaultPermission retrievedPerm;
    ret = BundlePermissionMgr::GetDefaultPermission("com.test.lockbehavior", retrievedPerm);
    EXPECT_TRUE(ret);
    EXPECT_EQ(retrievedPerm.bundleName, "com.test.lockbehavior");
    ASSERT_FALSE(retrievedPerm.grantPermission.empty());
    EXPECT_EQ(retrievedPerm.grantPermission[0].name, "ohos.permission.TEST_LOCK");

    // Try to get non-existent permission
    ret = BundlePermissionMgr::GetDefaultPermission("com.nonexistent.bundle", retrievedPerm);
    EXPECT_FALSE(ret);

    // Cleanup
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_RefreshPreAuthorizationForOTA_0300
 * @tc.name: test RefreshPreAuthorizationForOTA with non-empty permissions and dataMgr
 * @tc.desc: 1.Test RefreshPreAuthorizationForOTA when defaultPermissions_ has entries
 *           and dataMgr is available (covers snapshot loop and bundleName iteration)
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_RefreshPreAuthorizationForOTA_0300,
    Function | SmallTest | Level0)
{
    // Initialize BundleDataMgr first
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();

    // Initialize permission manager
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    // Add test permissions to defaultPermissions_ so the non-empty path is taken
    DefaultPermission perm1;
    perm1.bundleName = "com.test.ota.bundle1";
    PermissionInfo permInfo1;
    permInfo1.name = "ohos.permission.TEST_OTA_1";
    permInfo1.userCancellable = true;
    perm1.grantPermission.push_back(permInfo1);

    DefaultPermission perm2;
    perm2.bundleName = "com.test.ota.bundle2";
    PermissionInfo permInfo2;
    permInfo2.name = "ohos.permission.TEST_OTA_2";
    permInfo2.userCancellable = false;
    perm2.grantPermission.push_back(permInfo2);

    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.clear();
        BundlePermissionMgr::defaultPermissions_.try_emplace("com.test.ota.bundle1", perm1);
        BundlePermissionMgr::defaultPermissions_.try_emplace("com.test.ota.bundle2", perm2);
    }

    // Call RefreshPreAuthorizationForOTA - should enter non-empty path, build bundleNames
    // snapshot, and iterate. FetchInnerBundleInfo will fail for non-installed bundles,
    // but the function should complete without crash and return true.
    ret = BundlePermissionMgr::RefreshPreAuthorizationForOTA();
    EXPECT_TRUE(ret);

    // Cleanup
    BundlePermissionMgr::UnInit();
}

/**
 * @tc.number: BundlePermissionMgr_Init_UnInit_ConcurrentSafety_0100
 * @tc.name: test Init and UnInit with pre-populated permissions
 * @tc.desc: 1.Test that Init correctly clears and repopulates defaultPermissions_
 *           under the mutex, and UnInit clears it
 */
HWTEST_F(BmsServiceStartupTest, BundlePermissionMgr_Init_UnInit_ConcurrentSafety_0100,
    Function | SmallTest | Level0)
{
    // Initialize BundleDataMgr first
    DelayedSingleton<BundleMgrService>::GetInstance()->InitBundleDataMgr();

    // Pre-populate defaultPermissions_ to verify Init clears it
    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        DefaultPermission stalePerm;
        stalePerm.bundleName = "com.stale.bundle";
        BundlePermissionMgr::defaultPermissions_.clear();
        BundlePermissionMgr::defaultPermissions_.try_emplace("com.stale.bundle", stalePerm);
        ASSERT_FALSE(BundlePermissionMgr::defaultPermissions_.empty());
    }

    // Init should clear stale entries and repopulate (permissions may be empty in test env)
    bool ret = BundlePermissionMgr::Init();
    EXPECT_TRUE(ret);

    // Verify stale entry was cleared by Init
    {
        std::shared_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        EXPECT_EQ(BundlePermissionMgr::defaultPermissions_.find("com.stale.bundle"),
            BundlePermissionMgr::defaultPermissions_.end());
    }

    // Add a permission and verify GetDefaultPermission works after Init
    DefaultPermission perm;
    perm.bundleName = "com.test.init.uninit";
    PermissionInfo permInfo;
    permInfo.name = "ohos.permission.TEST_INIT";
    permInfo.userCancellable = true;
    perm.grantPermission.push_back(permInfo);

    {
        std::unique_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        BundlePermissionMgr::defaultPermissions_.try_emplace("com.test.init.uninit", perm);
    }

    DefaultPermission retrieved;
    ret = BundlePermissionMgr::GetDefaultPermission("com.test.init.uninit", retrieved);
    EXPECT_TRUE(ret);
    EXPECT_EQ(retrieved.bundleName, "com.test.init.uninit");

    // UnInit should clear all entries
    BundlePermissionMgr::UnInit();
    {
        std::shared_lock lock{BundlePermissionMgr::defaultPermissionsMutex_};
        EXPECT_TRUE(BundlePermissionMgr::defaultPermissions_.empty());
    }
}
/**
 * @tc.number: PreInstallBundleInfo_Compressed_0100
 * @tc.name: test the compressed field of PreInstallBundleInfo
 * @tc.desc: 1. compressed is false by default and kept by SetCompressed
 *           2. compressed survives ToJson and FromJson and is written by ToString
 */
HWTEST_F(BmsServiceStartupTest, PreInstallBundleInfo_Compressed_0100, Function | SmallTest | Level0)
{
    const std::string archivePath = "/preload/app/com.example.compressed/entry.hap.zst";
    PreInstallBundleInfo info;
    EXPECT_FALSE(info.IsCompressed());
    info.SetBundleName(BUNDLE_TEMP_NAME);
    info.SetVersionCode(1);
    info.AddBundlePath(archivePath);
    info.SetCompressed(true);
    EXPECT_TRUE(info.IsCompressed());

    nlohmann::json jsonObject;
    info.ToJson(jsonObject);
    ASSERT_TRUE(jsonObject.contains("compressed"));
    EXPECT_TRUE(jsonObject.at("compressed").get<bool>());
    PreInstallBundleInfo parsedInfo;
    EXPECT_EQ(parsedInfo.FromJson(jsonObject), ERR_OK);
    EXPECT_TRUE(parsedInfo.IsCompressed());
    EXPECT_EQ(parsedInfo.GetBundlePaths(), std::vector<std::string> { archivePath });
    EXPECT_NE(info.ToString().find("\"compressed\":true"), std::string::npos);

    info.SetCompressed(false);
    EXPECT_FALSE(info.IsCompressed());
    EXPECT_NE(info.ToString().find("\"compressed\":false"), std::string::npos);
}

/**
 * @tc.number: PreInstallBundleInfo_Compressed_0200
 * @tc.name: test FromJson of the compressed field
 * @tc.desc: 1. a record saved before the field existed is read as not compressed without error
 *           2. a compressed field of a wrong type fails the parse
 */
HWTEST_F(BmsServiceStartupTest, PreInstallBundleInfo_Compressed_0200, Function | SmallTest | Level0)
{
    nlohmann::json oldRecord;
    oldRecord["bundleName"] = BUNDLE_TEMP_NAME;
    oldRecord["versionCode"] = 1;
    oldRecord["bundlePaths"] = std::vector<std::string> { "/preload/app/com.example.plain/entry.hap" };
    PreInstallBundleInfo oldInfo;
    EXPECT_EQ(oldInfo.FromJson(oldRecord), ERR_OK);
    EXPECT_FALSE(oldInfo.IsCompressed());

    oldRecord["compressed"] = "true";
    PreInstallBundleInfo wrongTypeInfo;
    EXPECT_NE(wrongTypeInfo.FromJson(oldRecord), ERR_OK);
    EXPECT_FALSE(wrongTypeInfo.IsCompressed());
}
} // OHOS
