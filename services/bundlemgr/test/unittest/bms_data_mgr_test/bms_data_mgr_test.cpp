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

#include <fstream>
#include <mutex>
#include <set>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <unistd.h>

#include "ability_manager_helper.h"
#include "account_helper.h"
#include "access_token.h"
#include "alternate_icon_info.h"
#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "app_provision_info_manager.h"
#include "bms_extension_data_mgr.h"
#include "bms_extension_test_env.h"
#include "bundle_backup_mgr.h"
#include "bundle_backup_service.h"
#include "bundle_data_storage_interface.h"
#include "bundle_data_mgr.h"
#include "bundle_common_event_mgr.h"
#include "bundle_extractor.h"
#include "bundle_mgr_client.h"
#include "bundle_mgr_client_impl.h"
#include "bundle_mgr_ext_register.h"
#include "bundle_mgr_host_impl.h"
#include "bundle_mgr_service.h"
#include "bundle_service_constants.h"
#include "bundle_spm_manager.h"
#include "common_event_support.h"
#include "dual_mode_helper.h"
#include "first_install_data_mgr/first_install_bundle_info.h"
#include "get_largest_items_callback_host.h"
#include "int_wrapper.h"
#include "json_constants.h"
#include "json_serializer.h"
#include "mem_mgr_client.h"
#include "mime_type_mgr.h"
#include "mock_ipc_skeleton.h"
#include "parameters.h"
#include "parcel.h"
#include "scope_guard.h"
#include "shortcut_data_storage_rdb.h"
#include "shortcut_visible_data_storage_rdb.h"
#include "uninstall_data_mgr_storage_rdb.h"
#include "want_params_wrapper.h"
#include "bms_extension_data_mgr.h"
#include "bundle_mgr_ext.h"
#include "bundle_mgr_ext_register.h"
#include "scope_guard.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
using OHOS::Parcel;
using OHOS::AAFwk::Want;

namespace {
std::mutex g_paramMutex;
}

namespace OHOS {
namespace {
class MockBundleMgrExtForCanOpenLink : public AppExecFwk::BundleMgrExt {
public:
    bool CheckApiInfo(const AppExecFwk::BundleInfo& bundleInfo) override
    {
        return true;
    }
    ErrCode CanOpenLink(const std::string &link, bool &canOpen) override
    {
        canOpen = true;
        return ERR_OK;
    }
};

class MockBundleMgrExtForCanOpenLinkFail : public AppExecFwk::BundleMgrExt {
public:
    bool CheckApiInfo(const AppExecFwk::BundleInfo& bundleInfo) override
    {
        return true;
    }
    ErrCode CanOpenLink(const std::string &link, bool &canOpen) override
    {
        canOpen = false;
        return ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR;
    }
};

const std::string BUNDLE_NAME = "com.example.l3jsdemo";
const std::string APP_NAME = "com.example.l3jsdemo";
const std::string ABILITY_NAME = "com.example.l3jsdemo.MainAbility";
const std::string PACKAGE_NAME = "com.example.l3jsdemo";
const std::string EMPTY_STRING = "";
const std::string MODULE_NAME = "entry";
const std::string DEVICE_ID = "PHONE-001";
const std::string LABEL = "hello";
const std::string DESCRIPTION = "mainEntry";
const std::string ICON_PATH = "/data/data/icon.png";
const std::string KIND = "test";
const AbilityType ABILITY_TYPE = AbilityType::PAGE;
const DisplayOrientation ORIENTATION = DisplayOrientation::PORTRAIT;
const LaunchMode LAUNCH_MODE = LaunchMode::SINGLETON;
const std::string CODE_PATH = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const std::string RESOURCE_PATH = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const std::string LIB_PATH = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const bool VISIBLE = true;
const int32_t USERID = 100;
const std::string ACTION = "action.system.home";
const std::string ENTITY = "entity.system.home";
const std::string ISOLATION_ONLY = "isolationOnly";
constexpr const char* SHARE_ACTION_VALUE = "ohos.want.action.sendData";
constexpr const char* WANT_PARAM_PICKER_SUMMARY = "ability.picker.summary";
constexpr const char* WANT_PARAM_SUMMARY = "summary";
constexpr const char* SUMMARY_TOTAL_COUNT = "totalCount";
const int32_t ICON_ID = 2222;
const std::string HAP_FILE_PATH1 = "/data/test/resource/bms/accesstoken_bundle/bmsAccessTokentest1.hap";
const uint32_t ACCESS_TOKEN_ID = 1765341;
const std::string TOKEN_BUNDLE = "tokenBundle";
constexpr const char *TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
constexpr const char *TEST_ISPCMODE_PARAM = "persist.bms.ispcmode";
constexpr const char *TEST_MAINMODE_PARAM = "persist.bms.mainmode";

// SPM ON: the uid reverse lookup (BundleDataMgr::GetBundleNameAndIndex)
// cross-checks the bundleIdMap_ hit against the persisted user info — an
// InnerBundleInfo without a user info owning the mock caller's uid (20000001,
// userId 100, bundleId 1) fails the cross-check and the AT fallback, so every
// "ForSelf" API returns INVALID_UID instead of resolving the map entry.
// Stamp the user info onto the test bundle before inserting it (the OFF
// path trusts the map alone and is unaffected).
void AddSelfUidUserInfo(InnerBundleInfo &info, const std::string &bundleName)
{
    InnerBundleUserInfo selfUserInfo;
    selfUserInfo.bundleUserInfo.userId = 100;
    selfUserInfo.bundleName = bundleName;
    selfUserInfo.uid = 20000001;
    info.AddInnerBundleUserInfo(selfUserInfo);
}

constexpr const char* MULTI_USER_EVENT_BUNDLE_NAME = "com.example.multiuserevent";
constexpr int32_t EVENT_USER_ID = 100;
constexpr int32_t OTHER_USER_ID_B = 101;
constexpr int32_t OTHER_USER_ID_C = 102;
constexpr int32_t EVENT_USER_UID = 20000100;
constexpr int32_t USER_B_UID = 20000101;
constexpr int32_t USER_C_UID = 20000102;
constexpr uint32_t EVENT_USER_TOKEN_ID = 1765344;
constexpr uint32_t USER_B_TOKEN_ID = 1765345;
constexpr uint32_t USER_C_TOKEN_ID = 1765346;
constexpr const char* WANT_PARAM_ACCESS_TOKEN_ID = "accessTokenId";
constexpr const char* WANT_PARAM_IS_INSTALL_BY_BUNDLE_NAME = "isInstallByBundleName";
constexpr const char* WANT_PARAM_IS_RECOVER = "isRecover";
constexpr const char* WANT_PARAM_TYPE = "type";
constexpr const char* WANT_PARAM_RESULT_CODE = "resultCode";

class BundleEventCallbackCountMock : public IBundleEventCallback {
public:
    BundleEventCallbackCountMock() = default;
    virtual ~BundleEventCallbackCountMock() = default;
    void OnReceiveEvent(const EventFwk::CommonEventData eventData) override
    {
        receiveCount_++;
        const auto &want = eventData.GetWant();
        receivedActions_.push_back(want.GetAction());
        receivedUserIds_.push_back(want.GetIntParam(Constants::USER_ID, Constants::INVALID_USERID));
        receivedUids_.push_back(want.GetIntParam(Constants::UID, 0));
        receivedTokenIds_.push_back(want.GetIntParam(WANT_PARAM_ACCESS_TOKEN_ID, 0));
    }

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    int32_t GetReceiveCount() const
    {
        return receiveCount_;
    }

    const std::vector<std::string> &GetReceivedActions() const
    {
        return receivedActions_;
    }

    const std::vector<int32_t> &GetReceivedUserIds() const
    {
        return receivedUserIds_;
    }

    const std::vector<int32_t> &GetReceivedUids() const
    {
        return receivedUids_;
    }

    const std::vector<int32_t> &GetReceivedTokenIds() const
    {
        return receivedTokenIds_;
    }

private:
    int32_t receiveCount_ = 0;
    std::vector<std::string> receivedActions_;
    std::vector<int32_t> receivedUserIds_;
    std::vector<int32_t> receivedUids_;
    std::vector<int32_t> receivedTokenIds_;
};

InnerBundleInfo BuildMultiUserInnerBundleInfo(const std::string &bundleName,
    const std::vector<int32_t> &userIds)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    applicationInfo.deviceId = DEVICE_ID;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    const std::vector<int32_t> uids = { EVENT_USER_UID, USER_B_UID, USER_C_UID };
    const std::vector<uint32_t> tokenIds = { EVENT_USER_TOKEN_ID, USER_B_TOKEN_ID, USER_C_TOKEN_ID };
    for (size_t i = 0; i < userIds.size(); ++i) {
        InnerBundleUserInfo userInfo;
        userInfo.bundleName = bundleName;
        userInfo.bundleUserInfo.userId = userIds[i];
        userInfo.bundleUserInfo.enabled = true;
        userInfo.uid = uids[i];
        userInfo.accessTokenId = tokenIds[i];
        info.AddInnerBundleUserInfo(userInfo);
    }
    return info;
}

EventFwk::CommonEventData BuildMultiUserEventData(const std::string &action, bool withUserId,
    int32_t appIndex = 0, bool isInstallByBundleName = false, bool isRecover = false,
    int32_t notifyType = static_cast<int32_t>(NotifyType::INSTALL), ErrCode resultCode = ERR_OK)
{
    Want want;
    want.SetAction(action);
    ElementName element;
    element.SetBundleName(MULTI_USER_EVENT_BUNDLE_NAME);
    want.SetElement(element);
    want.SetParam(Constants::BUNDLE_NAME, MULTI_USER_EVENT_BUNDLE_NAME);
    want.SetParam(Constants::APP_INDEX, appIndex);
    want.SetParam(WANT_PARAM_IS_INSTALL_BY_BUNDLE_NAME, isInstallByBundleName);
    want.SetParam(WANT_PARAM_IS_RECOVER, isRecover);
    want.SetParam(WANT_PARAM_TYPE, notifyType);
    want.SetParam(WANT_PARAM_RESULT_CODE, resultCode);
    if (withUserId) {
        want.SetParam(Constants::USER_ID, EVENT_USER_ID);
    }
    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);
    return eventData;
}
}  // namespace

namespace Security {
namespace AccessToken {
    void SetErrCodeForTest(int32_t value);
}
}

class BmsDataMgrTest : public testing::Test {
public:
    BmsDataMgrTest();
    ~BmsDataMgrTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    const std::shared_ptr<BundleDataMgr> GetDataMgr() const;
    AbilityInfo GetDefaultAbilityInfo() const;
    InnerAbilityInfo GetDefaultInnerAbilityInfo() const;
    ShortcutInfo InitShortcutInfo();

private:
    std::shared_ptr<BundleDataMgr> dataMgr_ = std::make_shared<BundleDataMgr>();
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
    std::vector<Skill> CreateSkillsForMatchShareTest();
    AAFwk::Want CreateWantForMatchShareTest(std::map<std::string, int32_t> &utds);
    bool MatchShare(std::map<std::string, int32_t> &utds, std::vector<Skill> &skills);
    void BuildForSetBundleFirstLaunch(const std::string& bundleName, const std::string& userInfoKey,
        const std::string& cloneKey, BundleDataMgr& bundleDataMgr);
};

std::shared_ptr<BundleMgrService> BmsDataMgrTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

BmsDataMgrTest::BmsDataMgrTest()
{}

BmsDataMgrTest::~BmsDataMgrTest()
{}

void BmsDataMgrTest::SetUpTestCase()
{}

void BmsDataMgrTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
    sleep(1);
}


void BmsDataMgrTest::SetUp()
{}

void BmsDataMgrTest::TearDown()
{
    dataMgr_->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

AbilityInfo BmsDataMgrTest::GetDefaultAbilityInfo() const
{
    AbilityInfo abilityInfo;
    abilityInfo.package = PACKAGE_NAME;
    abilityInfo.name = ABILITY_NAME;
    abilityInfo.bundleName = BUNDLE_NAME;
    abilityInfo.applicationName = APP_NAME;
    abilityInfo.deviceId = DEVICE_ID;
    abilityInfo.label = LABEL;
    abilityInfo.description = DESCRIPTION;
    abilityInfo.iconPath = ICON_PATH;
    abilityInfo.visible = VISIBLE;
    abilityInfo.kind = KIND;
    abilityInfo.type = ABILITY_TYPE;
    abilityInfo.orientation = ORIENTATION;
    abilityInfo.launchMode = LAUNCH_MODE;
    abilityInfo.codePath = CODE_PATH;
    abilityInfo.resourcePath = RESOURCE_PATH;
    abilityInfo.libPath = LIB_PATH;
    return abilityInfo;
}

InnerAbilityInfo BmsDataMgrTest::GetDefaultInnerAbilityInfo() const
{
    InnerAbilityInfo abilityInfo;
    abilityInfo.package = PACKAGE_NAME;
    abilityInfo.name = ABILITY_NAME;
    abilityInfo.bundleName = BUNDLE_NAME;
    abilityInfo.applicationName = APP_NAME;
    abilityInfo.deviceId = DEVICE_ID;
    abilityInfo.label = LABEL;
    abilityInfo.description = DESCRIPTION;
    abilityInfo.iconPath = ICON_PATH;
    abilityInfo.visible = VISIBLE;
    abilityInfo.kind = KIND;
    abilityInfo.type = ABILITY_TYPE;
    abilityInfo.orientation = ORIENTATION;
    abilityInfo.launchMode = LAUNCH_MODE;
    abilityInfo.codePath = CODE_PATH;
    abilityInfo.resourcePath = RESOURCE_PATH;
    abilityInfo.libPath = LIB_PATH;
    return abilityInfo;
}

const std::shared_ptr<BundleDataMgr> BmsDataMgrTest::GetDataMgr() const
{
    return dataMgr_;
}

ShortcutInfo BmsDataMgrTest::InitShortcutInfo()
{
    ShortcutInfo shortcutInfos;
    shortcutInfos.id = "id_test1";
    shortcutInfos.bundleName = "com.ohos.hello";
    shortcutInfos.hostAbility = "hostAbility";
    shortcutInfos.icon = "$media:16777224";
    shortcutInfos.label = "shortcutLabel";
    shortcutInfos.disableMessage = "shortcutDisableMessage";
    shortcutInfos.moduleName = "test_entry";
    shortcutInfos.isStatic = true;
    shortcutInfos.isHomeShortcut = true;
    shortcutInfos.isEnables = true;
    return shortcutInfos;
}

InnerBundleInfo CreateAddDynamicShortcutInfosInnerBundleInfo(const ShortcutInfo &shortcutInfo)
{
    std::string bundleName = "com.ohos.hello";
    std::string moduleName = "test_entry";
    std::string hostAbility = "hostAbility";
    std::string shortcutId = "id_test1";
    int32_t userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = moduleName;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    innerBundleInfo.InsertInnerModuleInfo(bundleName, innerModuleInfo);
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = hostAbility;
    innerAbilityInfo.moduleName = moduleName;
    innerBundleInfo.InsertAbilitiesInfo(hostAbility, innerAbilityInfo);
    return innerBundleInfo;
}

namespace
{
// Creates a minimal InnerBundleInfo with one module (MODULE_NAME) installed for START_USERID
// and one configured launch service. Cases extend it (extra users, developerId, more entries)
// before emplacing it into dataMgr under BUNDLE_NAME. The user info is added through
// AddInnerBundleUserInfo so the map key construction matches HasInnerBundleUserInfo lookups.
InnerBundleInfo CreateLaunchServiceTestInnerBundleInfo()
{
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    LaunchService launchService;
    launchService.name = "svc";
    launchService.binaryPath = "/bin/launch_svc";
    launchService.type = LaunchServiceType::DAEMON;
    innerModuleInfo.launchServices.emplace_back(launchService);
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    return innerBundleInfo;
}
}

std::vector<Skill> BmsDataMgrTest::CreateSkillsForMatchShareTest()
{
    std::vector<Skill> skills;

    Skill skill;
    skill.actions.push_back(SHARE_ACTION_VALUE);

    SkillUri uriPng;
    uriPng.scheme = "file";
    uriPng.utd = "general.png";
    uriPng.maxFileSupported = 3;
    skill.uris.push_back(uriPng);

    SkillUri uriImage;
    uriImage.scheme = "file";
    uriImage.utd = "general.image";
    uriImage.maxFileSupported = 6;
    skill.uris.push_back(uriImage);

    SkillUri uriMedia;
    uriMedia.scheme = "file";
    uriMedia.utd = "general.media";
    uriMedia.maxFileSupported = 9;
    skill.uris.push_back(uriMedia);

    skills.push_back(skill);

    return skills;
}

AAFwk::Want BmsDataMgrTest::CreateWantForMatchShareTest(std::map<std::string, int32_t> &utds)
{
    AAFwk::WantParams summaryWp;
    int32_t totalCount = 0;
    for (const auto &pair : utds) {
        totalCount += pair.second;
        summaryWp.SetParam(pair.first, Integer::Box(pair.second));
    }

    AAFwk::WantParams pickerWp;
    pickerWp.SetParam(WANT_PARAM_SUMMARY, AAFwk::WantParamWrapper::Box(summaryWp));
    pickerWp.SetParam(SUMMARY_TOTAL_COUNT, Integer::Box(totalCount));

    AAFwk::WantParams wp;
    wp.SetParam(WANT_PARAM_PICKER_SUMMARY, AAFwk::WantParamWrapper::Box(pickerWp));

    AAFwk::Want want;
    want.SetAction(SHARE_ACTION_VALUE);
    want.SetParams(wp);

    return want;
}

bool BmsDataMgrTest::MatchShare(std::map<std::string, int32_t> &utds, std::vector<Skill> &skills)
{
    auto dataMgr = GetDataMgr();
    AAFwk::Want want = CreateWantForMatchShareTest(utds);
    return dataMgr->MatchShare(want, skills);
}

void BmsDataMgrTest::BuildForSetBundleFirstLaunch(const std::string& bundleName, const std::string& userInfoKey,
    const std::string& cloneKey, BundleDataMgr& bundleDataMgr)
{
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    InnerBundleCloneInfo innerBundleCloneInfo_1;

    innerBundleInfo.baseBundleInfo_->name = bundleName;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.isBundleFirstLaunched = false;
    innerBundleCloneInfo_1.isBundleFirstLaunched = false;

    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto& ibundleInfo = bundleDataMgr.bundleInfos_[bundleName];
    ibundleInfo.innerBundleUserInfos_.emplace(userInfoKey, innerBundleUserInfo);
    auto& userInfo = ibundleInfo.innerBundleUserInfos_[userInfoKey];
    userInfo.cloneInfos.emplace(cloneKey, innerBundleCloneInfo_1);
}

/**
 * @tc.number: UpdateInstallState_0100
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. correct status transfer INSTALL_START->INSTALL_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
}

/**
 * @tc.number: UpdateInstallState_0200
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. correct status transfer INSTALL_START->INSTALL_SUCCESS->UPDATING_START->UPDATING_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
}

/**
 * @tc.number: UpdateInstallState_0300
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. correct status transfer INSTALL_START->INSTALL_SUCCESS->UPDATING_START->UPDATING_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_0400
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. correct status transfer INSTALL_START->INSTALL_SUCCESS->UNINSTALL_START->UNINSTALL_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0400, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
}

/**
 * @tc.number: UpdateInstallState_0500
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. correct status transfer INSTALL_START->INSTALL_SUCCESS->UNINSTALL_START->UNINSTALL_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0500, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
}

/**
 * @tc.number: UpdateInstallState_0600
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_START
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0600, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    EXPECT_TRUE(ret1);
    EXPECT_FALSE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_0700
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->UNINSTALL_START
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0700, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_0800
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->UNINSTALL_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0800, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_FALSE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_0900
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->UNINSTALL_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_0900, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_FALSE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_1000
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->UPDATING_STAR
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1000, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_1100
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->UPDATING_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_FALSE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_1200
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->UPDATING_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
}

/**
 * @tc.number: UpdateInstallState_1300
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->INSTALL_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_1400
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->INSTALL_START
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1400, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_1500
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->INSTALL_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1500, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_1600
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->UNINSTALL_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1600, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_1700
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->UNINSTALL_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1700, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_1800
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->UPDATING_FAIL
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1800, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_FAIL);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_1900
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. NOT correct status transfer INSTALL_START->INSTALL_SUCCESS->UPDATING_SUCCESS
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_1900, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: UpdateInstallState_2000
 * @tc.name: UpdateInstallState
 * @tc.desc: 1. empty bundle name
 *           2. verify function return value
 */
HWTEST_F(BmsDataMgrTest, UpdateInstallState_2000, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState("", InstallState::INSTALL_START);
    EXPECT_FALSE(ret1);
}

/**
 * @tc.number: AddBundleInfo_0100
 * @tc.name: AddBundleInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, AddBundleInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleInfo info1;
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    bool ret3 = dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info1);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: AddBundleInfo_0200
 * @tc.name: AddBundleInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, AddBundleInfo_0200, Function | SmallTest | Level0)
{
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;

    InnerBundleInfo info1;
    BundleInfo bundleInfo1;
    bundleInfo1.name = BUNDLE_NAME;
    bundleInfo1.applicationInfo.name = APP_NAME;
    bundleInfo1.applicationInfo.bundleName = BUNDLE_NAME;
    ApplicationInfo applicationInfo1;
    applicationInfo1.name = BUNDLE_NAME;
    applicationInfo1.bundleName = BUNDLE_NAME;
    applicationInfo1.deviceId = DEVICE_ID;
    info1.SetBaseBundleInfo(bundleInfo1);
    info1.SetBaseApplicationInfo(applicationInfo1);
    info1.AddInnerBundleUserInfo(innerBundleUserInfo);

    InnerBundleInfo info2;
    BundleInfo bundleInfo2;
    bundleInfo2.name = BUNDLE_NAME;
    bundleInfo2.applicationInfo.name = APP_NAME;
    bundleInfo2.applicationInfo.bundleName = BUNDLE_NAME;
    ApplicationInfo applicationInfo2;
    applicationInfo2.name = BUNDLE_NAME;
    applicationInfo2.bundleName = BUNDLE_NAME;
    applicationInfo2.deviceId = DEVICE_ID;
    info2.SetBaseBundleInfo(bundleInfo2);
    info2.SetBaseApplicationInfo(applicationInfo2);
    info2.AddInnerBundleUserInfo(innerBundleUserInfo);

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info1);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
    bool ret5 = dataMgr->UpdateInnerBundleInfo(BUNDLE_NAME, info2, info1);
    bool ret6 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
    EXPECT_TRUE(ret5);
    EXPECT_TRUE(ret6);

    ApplicationInfo appInfo;
    bool ret7 = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, appInfo);
    EXPECT_TRUE(ret7);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: AddBundleInfo_0300
 * @tc.name: AddBundleInfo
 * @tc.desc: 1. scan dir not exist
 *           2. verify scan result file number is 0
 */
HWTEST_F(BmsDataMgrTest, AddBundleInfo_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    InnerBundleInfo info1;
    bool ret = dataMgr->AddInnerBundleInfo("", info);
    bool ret1 = dataMgr->FetchInnerBundleInfo("", info1);
    EXPECT_FALSE(ret);
    EXPECT_FALSE(ret1);
}

/**
 * @tc.number: AddBundleInfo_0400
 * @tc.name: AddBundleInfo
 * @tc.desc: 1. add info to the data manager, then uninstall, then reinstall
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, AddBundleInfo_0400, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret4 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: AddBundleInfo_0500
 * @tc.name: AddBundleInfo
 * @tc.desc: 1. add module info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, AddBundleInfo_0500, Function | SmallTest | Level0)
{
    InnerBundleInfo info1;
    BundleInfo bundleInfo1;
    bundleInfo1.name = BUNDLE_NAME;
    bundleInfo1.applicationInfo.name = APP_NAME;
    bundleInfo1.applicationInfo.bundleName = BUNDLE_NAME;
    ApplicationInfo applicationInfo1;
    applicationInfo1.name = BUNDLE_NAME;
    applicationInfo1.deviceId = DEVICE_ID;
    applicationInfo1.bundleName = BUNDLE_NAME;
    info1.SetBaseBundleInfo(bundleInfo1);
    info1.SetBaseApplicationInfo(applicationInfo1);

    InnerBundleInfo info2;
    BundleInfo bundleInfo2;
    bundleInfo2.name = BUNDLE_NAME;
    bundleInfo2.applicationInfo.name = APP_NAME;
    bundleInfo2.applicationInfo.bundleName = BUNDLE_NAME;
    ApplicationInfo applicationInfo2;
    applicationInfo2.name = BUNDLE_NAME;
    applicationInfo2.deviceId = DEVICE_ID;
    applicationInfo2.bundleName = BUNDLE_NAME;
    info2.SetBaseBundleInfo(bundleInfo2);
    info2.SetBaseApplicationInfo(applicationInfo2);

    InnerBundleInfo info3;
    InnerBundleInfo info4;
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info1);
    bool ret3 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
    bool ret5 = dataMgr->AddNewModuleInfo(BUNDLE_NAME, info2, info1);
    bool ret6 = dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info3);
    bool ret7 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_SUCCESS);
    bool ret8 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
    bool ret9 = dataMgr->RemoveModuleInfo(BUNDLE_NAME, PACKAGE_NAME, info1);
    bool ret10 = dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, info4);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_TRUE(ret4);
    EXPECT_TRUE(ret5);
    EXPECT_TRUE(ret6);
    EXPECT_TRUE(ret7);
    EXPECT_TRUE(ret8);
    EXPECT_TRUE(ret9);
    EXPECT_TRUE(ret10);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);
}

/**
 * @tc.number: GenerateUidAndGid_0100
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is system app
 *           2. generate uid and gid then verify
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppType(Constants::AppType::SYSTEM_APP);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 0;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    ErrCode ret3 = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: GenerateUidAndGid no longer allocates locally — an identity
        // without an AT-allocated uid fails fast instead (the allocation
        // authority moved to the access token service).
        EXPECT_EQ(ret3, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    } else {
        EXPECT_EQ(ret3, ERR_OK);
    }

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GenerateUidAndGid_0200
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is third party app
 *           2. generate uid and gid then verify
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 0;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppType(Constants::AppType::THIRD_SYSTEM_APP);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    ErrCode ret3 = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: GenerateUidAndGid no longer allocates locally — an identity
        // without an AT-allocated uid fails fast instead (the allocation
        // authority moved to the access token service).
        EXPECT_EQ(ret3, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    } else {
        EXPECT_EQ(ret3, ERR_OK);
    }

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GenerateUidAndGid_0300
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is third party app
 *           2. generate uid and gid then verify
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_0300, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 0;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppType(Constants::AppType::THIRD_PARTY_APP);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    ErrCode ret3 = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: GenerateUidAndGid no longer allocates locally — an identity
        // without an AT-allocated uid fails fast instead (the allocation
        // authority moved to the access token service).
        EXPECT_EQ(ret3, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    } else {
        EXPECT_EQ(ret3, ERR_OK);
    }
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GenerateUidAndGid_0400
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is third party app
 *           2. test GenerateUidAndGid failed by empty params
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_0400, Function | SmallTest | Level0)
{
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = "";

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    ErrCode ret = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: QueryAbilityInfo_0100
 * @tc.name: QueryAbilityInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;

    InnerBundleInfo info1;
    BundleInfo bundleInfo1;
    bundleInfo1.name = BUNDLE_NAME;
    bundleInfo1.applicationInfo.name = APP_NAME;
    bundleInfo1.applicationInfo.bundleName = BUNDLE_NAME;
    ApplicationInfo applicationInfo1;
    applicationInfo1.name = BUNDLE_NAME;
    applicationInfo1.bundleName = BUNDLE_NAME;

    InnerAbilityInfo innerAbilityInfo = GetDefaultInnerAbilityInfo();
    info1.SetBaseBundleInfo(bundleInfo1);
    info1.SetBaseApplicationInfo(applicationInfo1);
    info1.InsertAbilitiesInfo(BUNDLE_NAME + PACKAGE_NAME + ABILITY_NAME, innerAbilityInfo);
    info1.AddInnerBundleUserInfo(innerBundleUserInfo);
    info1.SetAbilityEnabled(Constants::EMPTY_STRING, ABILITY_NAME, true, USERID);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    EXPECT_TRUE(ret1);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info1);
    EXPECT_TRUE(ret2);

    Want want;
    ElementName name;
    name.SetAbilityName(ABILITY_NAME);
    name.SetBundleName(BUNDLE_NAME);
    want.SetElement(name);

    AbilityInfo abilityInfo2;
    bool ret3 = dataMgr->QueryAbilityInfo(want, 0, USERID, abilityInfo2);
    EXPECT_TRUE(ret3);

    EXPECT_EQ(abilityInfo2.package, innerAbilityInfo.package);
    EXPECT_EQ(abilityInfo2.name, innerAbilityInfo.name);
    EXPECT_EQ(abilityInfo2.bundleName, innerAbilityInfo.bundleName);
    EXPECT_EQ(abilityInfo2.applicationName, innerAbilityInfo.applicationName);
    EXPECT_EQ(abilityInfo2.deviceId, innerAbilityInfo.deviceId);
    EXPECT_EQ(abilityInfo2.label, innerAbilityInfo.label);
    EXPECT_EQ(abilityInfo2.description, innerAbilityInfo.description);
    EXPECT_EQ(abilityInfo2.iconPath, innerAbilityInfo.iconPath);
    EXPECT_EQ(abilityInfo2.visible, innerAbilityInfo.visible);
    EXPECT_EQ(abilityInfo2.kind, innerAbilityInfo.kind);
    EXPECT_EQ(abilityInfo2.type, innerAbilityInfo.type);
    EXPECT_EQ(abilityInfo2.orientation, innerAbilityInfo.orientation);
    EXPECT_EQ(abilityInfo2.launchMode, innerAbilityInfo.launchMode);
    EXPECT_EQ(abilityInfo2.codePath, innerAbilityInfo.codePath);
    EXPECT_EQ(abilityInfo2.resourcePath, innerAbilityInfo.resourcePath);
    EXPECT_EQ(abilityInfo2.libPath, innerAbilityInfo.libPath);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: QueryAbilityInfo_0200
 * @tc.name: QueryAbilityInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfo_0200, Function | SmallTest | Level0)
{
    Want want;
    ElementName name;
    name.SetAbilityName(ABILITY_NAME);
    want.SetElement(name);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AbilityInfo abilityInfo;
    bool ret = dataMgr->QueryAbilityInfo(want, 0, 0, abilityInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: QueryAbilityInfo_0300
 * @tc.name: QueryAbilityInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfo_0300, Function | SmallTest | Level0)
{
    Want want;
    ElementName element1;
    EXPECT_EQ("///", element1.GetURI());

    element1.SetDeviceID(DEVICE_ID);
    EXPECT_EQ(DEVICE_ID, element1.GetDeviceID());

    element1.SetBundleName(BUNDLE_NAME);
    EXPECT_EQ(BUNDLE_NAME, element1.GetBundleName());

    element1.SetAbilityName(ABILITY_NAME);
    EXPECT_EQ(ABILITY_NAME, element1.GetAbilityName());
    EXPECT_EQ(DEVICE_ID + "/" + BUNDLE_NAME + "//" + ABILITY_NAME, element1.GetURI());

    ElementName element2(DEVICE_ID, BUNDLE_NAME, ABILITY_NAME);
    EXPECT_EQ(DEVICE_ID + "/" + BUNDLE_NAME + "//" + ABILITY_NAME, element2.GetURI());

    bool equal = (element2 == element1);
    EXPECT_TRUE(equal);

    Parcel parcel;
    parcel.WriteParcelable(&element1);
    std::unique_ptr<ElementName> newElement;
    newElement.reset(parcel.ReadParcelable<ElementName>());
    EXPECT_EQ(newElement->GetDeviceID(), element1.GetDeviceID());
    EXPECT_EQ(newElement->GetBundleName(), element1.GetBundleName());
    EXPECT_EQ(newElement->GetAbilityName(), element1.GetAbilityName());

    want.SetElement(element1);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AbilityInfo abilityInfo;
    bool ret = dataMgr->QueryAbilityInfo(want, 0, 0, abilityInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetApplicationInfo_0100
 * @tc.name: GetApplicationInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, GetApplicationInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;

    InnerBundleInfo info1;
    BundleInfo bundleInfo1;
    bundleInfo1.name = BUNDLE_NAME;
    bundleInfo1.applicationInfo.name = APP_NAME;
    bundleInfo1.applicationInfo.bundleName = BUNDLE_NAME;
    ApplicationInfo applicationInfo1;
    applicationInfo1.name = BUNDLE_NAME;
    applicationInfo1.bundleName = BUNDLE_NAME;
    info1.SetBaseBundleInfo(bundleInfo1);
    info1.SetBaseApplicationInfo(applicationInfo1);
    info1.AddInnerBundleUserInfo(innerBundleUserInfo);

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info1);

    ApplicationInfo appInfo;
    bool ret3 = dataMgr->GetApplicationInfo(APP_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, appInfo);
    std::string name = appInfo.name;
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_TRUE(ret3);
    EXPECT_EQ(name, APP_NAME);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GetApplicationInfo_0200
 * @tc.name: GetApplicationInfo
 * @tc.desc: 1. add info to the data manager
 *           2. query data then verify
 */
HWTEST_F(BmsDataMgrTest, GetApplicationInfo_0200, Function | SmallTest | Level0)
{
    ApplicationInfo appInfo;
    appInfo.name = APP_NAME;
    appInfo.bundleName = BUNDLE_NAME;
    appInfo.deviceId = DEVICE_ID;

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    ApplicationInfo appInfo3;
    bool ret = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, appInfo3);
    EXPECT_FALSE(ret);

    EXPECT_NE(appInfo.name, appInfo3.name);
    EXPECT_NE(appInfo.bundleName, appInfo3.bundleName);
    EXPECT_NE(appInfo.deviceId, appInfo3.deviceId);
}

/**
 * @tc.number: BundleStateStorage_0100
 * @tc.name: Test DeleteBundleState, a param is error
 * @tc.desc: 1.Test the DeleteBundleState of BundleStateStorage
*/
HWTEST_F(BmsDataMgrTest, BundleStateStorage_0100, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    bool ret = bundleStateStorage.DeleteBundleState("", USERID);
    EXPECT_EQ(ret, false);
    ret = bundleStateStorage.DeleteBundleState(BUNDLE_NAME, -1);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleStateStorage_0200
 * @tc.name: Test GetBundleStateStorage, a param is error
 * @tc.desc: 1.Test the GetBundleStateStorage of BundleStateStorage
*/
HWTEST_F(BmsDataMgrTest, BundleStateStorage_0200, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    BundleUserInfo bundleUserInfo;
    bundleStateStorage.GetBundleStateStorage(BUNDLE_NAME, USERID, bundleUserInfo);
    bool ret = bundleStateStorage.GetBundleStateStorage(
        "", USERID, bundleUserInfo);
    EXPECT_EQ(ret, false);
    ret = bundleStateStorage.GetBundleStateStorage(
        BUNDLE_NAME, -1, bundleUserInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleStateStorage_0300
 * @tc.name: test LoadAllBundleStateDataFromJson with invalid key
 * @tc.desc: 1. json key cannot be parsed to bundleName and userId
 *           2. return false because infos is empty
 */
HWTEST_F(BmsDataMgrTest, BundleStateStorage_0300, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    nlohmann::json jsonObject = nlohmann::json::object({
        {"invalidkey", nlohmann::json::object({{"enabled", true}, {"userId", USERID}})}
    });
    std::map<std::string, std::map<int32_t, BundleUserInfo>> infos;
    bool ret = bundleStateStorage.LoadAllBundleStateDataFromJson(jsonObject, infos);
    EXPECT_FALSE(ret);
    EXPECT_TRUE(infos.empty());
}

/**
 * @tc.number: BundleStateStorage_0400
 * @tc.name: test LoadAllBundleStateDataFromJson with discarded json
 * @tc.desc: 1. json is discarded
 *           2. return false
 */
HWTEST_F(BmsDataMgrTest, BundleStateStorage_0400, Function | SmallTest | Level0)
{
    BundleStateStorage bundleStateStorage;
    nlohmann::json jsonObject = nlohmann::json::parse("{invalid", nullptr, false);
    std::map<std::string, std::map<int32_t, BundleUserInfo>> infos;
    bool ret = bundleStateStorage.LoadAllBundleStateDataFromJson(jsonObject, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AbilityManager_0100
 * @tc.name: Test GetBundleStateStorage, a param is error
 * @tc.desc: 1.Test the GetBundleStateStorage of BundleStateStorage
*/
HWTEST_F(BmsDataMgrTest, AbilityManager_0100, Function | SmallTest | Level0)
{
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    bool res = AbilityManagerHelper::UninstallApplicationProcesses("", 0);
    EXPECT_EQ(res, true);
#endif
}

/**
 * @tc.number: AbilityManager_0200
 * @tc.name: test IsRunning
 * @tc.desc: 1.test IsRunning of AbilityManagerHelper
 */
HWTEST_F(BmsDataMgrTest, AbilityManager_0200, Function | SmallTest | Level0)
{
    AbilityManagerHelper helper;
    int failed = -1;
    int ret = helper.IsRunning("");
    EXPECT_EQ(ret, failed);
    ret = helper.IsRunning("com.ohos.tes1");
    EXPECT_EQ(ret, failed);
}

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
/**
 * @tc.number: GetFreeInstallModules_0100
 * @tc.name: test GetFreeInstallModules
 * @tc.desc: 1.test GetFreeInstallModules of BundleDataMgr
 */
HWTEST_F(BmsDataMgrTest, GetFreeInstallModules_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    std::map<std::string, std::vector<std::string>> freeInstallModules;
    bool ret = dataMgr->GetFreeInstallModules(freeInstallModules);
    EXPECT_EQ(ret, false);
    InnerBundleInfo info1;
    dataMgr->bundleInfos_.try_emplace("com.ohos.tes1", info1);
    ret = dataMgr->GetFreeInstallModules(freeInstallModules);
    EXPECT_EQ(ret, false);
    freeInstallModules.clear();
    InnerBundleInfo info2;
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.installationFree = true;
    innerModuleInfo.moduleName = "entry";
    innerModuleInfos.try_emplace("module", innerModuleInfo);
    info2.innerModuleInfos_ = innerModuleInfos;
    dataMgr->bundleInfos_.try_emplace("com.ohos.tes2", info2);
    ret = dataMgr->GetFreeInstallModules(freeInstallModules);
    EXPECT_EQ(ret, true);
}
#endif

/**
 * @tc.number: InnerBundleInfo_0100
 * @tc.name: Test GetBundleStateStorage, a param is error
 * @tc.desc: 1.Test the GetBundleStateStorage of BundleStateStorage
*/
HWTEST_F(BmsDataMgrTest, InnerBundleInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    InnerBundleInfo newInfo;
    bool res = innerBundleInfo.AddModuleInfo(newInfo);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: UpdateInnerBundleInfo_0001
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: UpdateInnerBundleInfo, bundleName is empty
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        InnerBundleInfo info;
        bool ret = dataMgr->UpdateInnerBundleInfo(info);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: UpdateInnerBundleInfo_0002
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: UpdateInnerBundleInfo, bundleInfos_ is empty
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        ApplicationInfo applicationInfo;
        applicationInfo.bundleName = BUNDLE_NAME;
        InnerBundleInfo info;
        info.SetBaseApplicationInfo(applicationInfo);
        bool ret = dataMgr->UpdateInnerBundleInfo(info);
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: UpdateInnerBundleInfo_0003
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: 1. add info to the data manager
 *           2. UpdateInnerBundleInfo, bundleInfos_ is not empty
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0003, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        BundleInfo bundleInfo;
        bundleInfo.name = BUNDLE_NAME;
        bundleInfo.applicationInfo.name = APP_NAME;
        ApplicationInfo applicationInfo;
        applicationInfo.name = BUNDLE_NAME;
        applicationInfo.deviceId = DEVICE_ID;
        applicationInfo.bundleName = BUNDLE_NAME;
        InnerBundleInfo info;
        info.SetBaseBundleInfo(bundleInfo);
        info.SetBaseApplicationInfo(applicationInfo);
        bool ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateInnerBundleInfo(info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: UpdateInnerBundleInfo_0004
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: 1. add info to the data manager
 *           2. UpdateInnerBundleInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0004, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        BundleInfo bundleInfo;
        bundleInfo.name = BUNDLE_NAME;
        bundleInfo.applicationInfo.name = APP_NAME;
        ApplicationInfo applicationInfo;
        applicationInfo.name = BUNDLE_NAME;
        applicationInfo.deviceId = DEVICE_ID;
        applicationInfo.bundleName = BUNDLE_NAME;
        applicationInfo.needAppDetail = false;
        InnerBundleInfo info;
        info.SetBaseBundleInfo(bundleInfo);
        info.SetBaseApplicationInfo(applicationInfo);
        bool ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateInnerBundleInfo(BUNDLE_NAME, info, info);
        EXPECT_TRUE(ret);
        InnerBundleInfo newInfo = info;
        applicationInfo.needAppDetail = true;
        newInfo.SetBaseApplicationInfo(applicationInfo);
        ret = dataMgr->UpdateInnerBundleInfo(BUNDLE_NAME, newInfo, info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: UpdateInnerBundleInfo_0005
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: 1. add info to the data manager
 *           2. UpdateInnerBundleInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0005, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        BundleInfo bundleInfo;
        bundleInfo.name = BUNDLE_NAME;
        bundleInfo.applicationInfo.name = APP_NAME;
        ApplicationInfo applicationInfo;
        applicationInfo.name = BUNDLE_NAME;
        applicationInfo.deviceId = DEVICE_ID;
        applicationInfo.bundleName = BUNDLE_NAME;
        applicationInfo.needAppDetail = true;
        InnerBundleInfo info;
        info.SetBaseBundleInfo(bundleInfo);
        info.SetBaseApplicationInfo(applicationInfo);
        bool ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateInnerBundleInfo(BUNDLE_NAME, info, info);
        EXPECT_TRUE(ret);
        InnerBundleInfo newInfo = info;
        applicationInfo.needAppDetail = false;
        newInfo.SetBaseApplicationInfo(applicationInfo);
        ret = dataMgr->UpdateInnerBundleInfo(BUNDLE_NAME, newInfo, info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: UpdateInnerBundleInfo_0006
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: 1. add info to the data manager
 *           2. UpdateInnerBundleInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0006, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr != nullptr) {
        BundleInfo bundleInfo;
        bundleInfo.name = BUNDLE_NAME;
        bundleInfo.applicationInfo.name = APP_NAME;
        ApplicationInfo applicationInfo;
        applicationInfo.name = BUNDLE_NAME;
        applicationInfo.deviceId = DEVICE_ID;
        applicationInfo.bundleName = BUNDLE_NAME;
        InnerBundleInfo info;
        info.SetBaseBundleInfo(bundleInfo);
        info.SetBaseApplicationInfo(applicationInfo);
        bool ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START);
        EXPECT_TRUE(ret);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS);
        EXPECT_TRUE(ret);
        InnerBundleInfo newInfo = info;
        newInfo.baseApplicationInfo_->multiAppMode.multiAppModeType = MultiAppModeType::MULTI_INSTANCE;
        newInfo.baseApplicationInfo_->multiAppMode.maxCount = 100;
        newInfo.baseApplicationInfo_->multiProjects = true;
        ret = dataMgr->UpdateInnerBundleInfo(BUNDLE_NAME, newInfo, info);
        EXPECT_TRUE(ret);
        EXPECT_EQ(info.baseApplicationInfo_->multiAppMode.multiAppModeType,
            newInfo.baseApplicationInfo_->multiAppMode.multiAppModeType);
        EXPECT_EQ(info.baseApplicationInfo_->multiAppMode.maxCount,
            newInfo.baseApplicationInfo_->multiAppMode.maxCount);
        EXPECT_EQ(info.baseApplicationInfo_->multiProjects, newInfo.baseApplicationInfo_->multiProjects);
        ret = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: AddInnerBundleInfo_0001
 * @tc.name: AddInnerBundleInfo
 * @tc.desc: AddInnerBundleInfo, needAppDetail is true
 */
HWTEST_F(BmsDataMgrTest, AddInnerBundleInfo_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = true;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: AddInnerBundleInfo_0002
 * @tc.name: AddInnerBundleInfo
 * @tc.desc: AddInnerBundleInfo, needAppDetail is false
 */
HWTEST_F(BmsDataMgrTest, AddInnerBundleInfo_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: AddInnerBundleInfo_0003
 * @tc.name: AddInnerBundleInfo
 * @tc.desc: AddInnerBundleInfo, needAppDetail is false
 */
HWTEST_F(BmsDataMgrTest, AddInnerBundleInfo_0003, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GetMatchLauncherAbilityInfos_0001
 * @tc.name: GetMatchLauncherAbilityInfos
 * @tc.desc: GetMatchLauncherAbilityInfos, needAppDetail is false
 */
HWTEST_F(BmsDataMgrTest, GetMatchLauncherAbilityInfos_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    BundleUserInfo userInfo;
    userInfo.userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo = userInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    Skill skill;
    skill.actions = {ACTION};
    skill.entities = {ENTITY};
    std::vector<Skill> skills;
    skills.emplace_back(skill);
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.skills = skills;
    innerAbilityInfo.name = BUNDLE_NAME;
    innerAbilityInfo.type = AbilityType::PAGE;
    innerBundleInfo.InsertAbilitiesInfo(BUNDLE_NAME, innerAbilityInfo);
    InnerModuleInfo moduleInfo;
    moduleInfo.entryAbilityKey = BUNDLE_NAME;
    moduleInfo.isEntry = true;
    innerBundleInfo.innerModuleInfos_.try_emplace(BUNDLE_NAME, moduleInfo);

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    OHOS::AAFwk::Want want;
    want.SetAction(OHOS::AAFwk::Want::ACTION_HOME);
    want.AddEntity(OHOS::AAFwk::Want::ENTITY_HOME);
    std::vector<AbilityInfo> abilityInfos;
    int64_t installTime = 0;
    dataMgr->GetMatchLauncherAbilityInfos(want, innerBundleInfo, abilityInfos, installTime, Constants::ANY_USERID);
    EXPECT_FALSE(abilityInfos.empty());

    applicationInfo.needAppDetail = true;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    dataMgr->GetMatchLauncherAbilityInfos(want, innerBundleInfo, abilityInfos, installTime, Constants::ANY_USERID);
    EXPECT_FALSE(abilityInfos.empty());
}

/**
 * @tc.number: GetMatchLauncherAbilityInfos_0002
 * @tc.name: GetMatchLauncherAbilityInfos
 * @tc.desc: GetMatchLauncherAbilityInfos, needAppDetail is true
 */
HWTEST_F(BmsDataMgrTest, GetMatchLauncherAbilityInfos_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    BundleUserInfo userInfo;
    userInfo.userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo = userInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    OHOS::AAFwk::Want want;
    want.SetAction(OHOS::AAFwk::Want::ACTION_HOME);
    want.AddEntity(OHOS::AAFwk::Want::ENTITY_HOME);
    std::vector<AbilityInfo> abilityInfos;
    int64_t installTime = 0;
    dataMgr->GetMatchLauncherAbilityInfos(want, innerBundleInfo, abilityInfos, installTime, Constants::ANY_USERID);
    EXPECT_TRUE(abilityInfos.empty());

    applicationInfo.needAppDetail = true;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    dataMgr->GetMatchLauncherAbilityInfos(want, innerBundleInfo, abilityInfos, installTime, Constants::ANY_USERID);
    EXPECT_TRUE(abilityInfos.empty());

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ServiceConstants::APP_DETAIL_ABILITY;
    innerBundleInfo.InsertAbilitiesInfo(BUNDLE_NAME, innerAbilityInfo);
    dataMgr->GetMatchLauncherAbilityInfos(want, innerBundleInfo, abilityInfos, installTime, Constants::ANY_USERID);
    EXPECT_FALSE(abilityInfos.empty());

    abilityInfos.clear();
    innerBundleInfo.SetIsNewVersion(true);
    dataMgr->GetMatchLauncherAbilityInfos(want, innerBundleInfo, abilityInfos, installTime, Constants::ANY_USERID);
    EXPECT_FALSE(abilityInfos.empty());
}

/**
 * @tc.number: AddAppDetailAbilityInfo_0001
 * @tc.name: AddAppDetailAbilityInfo
 * @tc.desc: AddAppDetailAbilityInfo, needAppDetail is true
 */
HWTEST_F(BmsDataMgrTest, AddAppDetailAbilityInfo_0001, Function | SmallTest | Level0)
{
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.iconId = 1;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddAppDetailAbilityInfo(innerBundleInfo);
    auto ability = innerBundleInfo.FindAbilityInfo(Constants::EMPTY_STRING,
        ServiceConstants::APP_DETAIL_ABILITY, USERID);
    if (ability) {
        EXPECT_EQ(ability->name, ServiceConstants::APP_DETAIL_ABILITY);
    }

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = BUNDLE_NAME;
    innerModuleInfo.moduleName = BUNDLE_NAME;
    innerBundleInfo.InsertInnerModuleInfo(BUNDLE_NAME, innerModuleInfo);
    applicationInfo.iconId = 0;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.SetCurrentModulePackage(BUNDLE_NAME);
    innerBundleInfo.SetIsNewVersion(true);
    dataMgr->AddAppDetailAbilityInfo(innerBundleInfo);

    ability = innerBundleInfo.FindAbilityInfo(BUNDLE_NAME, ServiceConstants::APP_DETAIL_ABILITY, USERID);
    if (ability) {
        EXPECT_EQ(ability->name, ServiceConstants::APP_DETAIL_ABILITY);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0001
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, labelId is equal 0
 *           2. stage mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.applicationInfo.label = "$string:label";
        abilityInfo.applicationInfo.labelId = 1111;
        abilityInfo.label = "";
        abilityInfo.labelId = 0;
        dataMgr->ModifyLauncherAbilityInfo(true, abilityInfo);
        EXPECT_EQ(abilityInfo.label, abilityInfo.applicationInfo.label);
        EXPECT_EQ(abilityInfo.labelId, abilityInfo.applicationInfo.labelId);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0002
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, labelId is not equal 0
 *           2. stage mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.applicationInfo.label = "$string:label";
        abilityInfo.applicationInfo.labelId = 1111;
        abilityInfo.label = "#string:aaa";
        abilityInfo.labelId = 2222;
        dataMgr->ModifyLauncherAbilityInfo(true, abilityInfo);
        EXPECT_NE(abilityInfo.label, abilityInfo.applicationInfo.label);
        EXPECT_NE(abilityInfo.labelId, abilityInfo.applicationInfo.labelId);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0003
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, labelId is equal 0
 *           2. FA mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0003, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.bundleName = "test";
        abilityInfo.applicationInfo.label = "$string:label";
        abilityInfo.applicationInfo.labelId = 1111;
        abilityInfo.label = "";
        abilityInfo.labelId = 0;
        dataMgr->ModifyLauncherAbilityInfo(false, abilityInfo);
        EXPECT_EQ(abilityInfo.applicationInfo.label, abilityInfo.bundleName);
        EXPECT_EQ(abilityInfo.label, abilityInfo.bundleName);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0004
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, labelId is not equal 0
 *           2. FA mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0004, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.applicationInfo.label = "$string:label";
        abilityInfo.applicationInfo.labelId = 1111;
        abilityInfo.label = "#string:aaa";
        abilityInfo.labelId = 2222;
        dataMgr->ModifyLauncherAbilityInfo(false, abilityInfo);
        EXPECT_NE(abilityInfo.label, abilityInfo.applicationInfo.label);
        EXPECT_NE(abilityInfo.labelId, abilityInfo.applicationInfo.labelId);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0005
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, iconId is equal 0
 *           2. stage mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0005, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.iconId = 0;
        abilityInfo.applicationInfo.iconId = 1111;

        dataMgr->ModifyLauncherAbilityInfo(true, abilityInfo);
        EXPECT_EQ(abilityInfo.iconId, abilityInfo.applicationInfo.iconId);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0006
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, iconId is not equal 0
 *           2. stage mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0006, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.iconId = ICON_ID;
        dataMgr->ModifyLauncherAbilityInfo(true, abilityInfo);
        EXPECT_EQ(abilityInfo.label, abilityInfo.applicationInfo.label);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0007
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, iconId is equal 0
 *           2. FA mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0007, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.iconId = 0;

        ApplicationInfo applicationInfo;
        applicationInfo.iconId = 222;
        abilityInfo.applicationInfo = applicationInfo;

        dataMgr->ModifyLauncherAbilityInfo(false, abilityInfo);
        EXPECT_EQ(abilityInfo.iconId, applicationInfo.iconId);
    }
}

/**
 * @tc.number: ModifyLauncherAbilityInfo_0008
 * @tc.name: ModifyLauncherAbilityInfo
 * @tc.desc: 1. ModifyLauncherAbilityInfo, iconId is not equal 0
 *           2. FA mode
 */
HWTEST_F(BmsDataMgrTest, ModifyLauncherAbilityInfo_0008, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr) {
        AbilityInfo abilityInfo;
        abilityInfo.iconId = ICON_ID;
        dataMgr->ModifyLauncherAbilityInfo(false, abilityInfo);
        EXPECT_EQ(abilityInfo.label, abilityInfo.bundleName);
    }
}

/**
 * @tc.number: GetProxyDataInfos_0001
 * @tc.name: GetProxyDataInfos
 * @tc.desc: GetProxyDataInfos, return is true
 */
HWTEST_F(BmsDataMgrTest, GetProxyDataInfos_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerBundleInfo.InsertInnerModuleInfo(BUNDLE_NAME, innerModuleInfo);
    std::vector<ProxyData> proxyDatas;

    auto res = innerBundleInfo.GetProxyDataInfos(EMPTY_STRING, proxyDatas);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: GetProxyDataInfos_0002
 * @tc.name: GetProxyDataInfos
 * @tc.desc: GetProxyDataInfos, return is ERR_OK
 */
HWTEST_F(BmsDataMgrTest, GetProxyDataInfos_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    std::vector<ProxyData> proxyDatas;
    auto res = innerBundleInfo.GetProxyDataInfos(EMPTY_STRING, proxyDatas);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: GetProxyDataInfos_0003
 * @tc.name: GetProxyDataInfos
 * @tc.desc: GetProxyDataInfos, return is ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetProxyDataInfos_0003, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerBundleInfo.InsertInnerModuleInfo(BUNDLE_NAME, innerModuleInfo);
    std::vector<ProxyData> proxyDatas;

    auto res = innerBundleInfo.GetProxyDataInfos(BUNDLE_NAME, proxyDatas);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
}

/**
 * @tc.number: GetIsolationMode_0001
 * @tc.name: GetIsolationMode
 * @tc.desc: GetIsolationMode
 */
HWTEST_F(BmsDataMgrTest, GetIsolationMode_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    IsolationMode res = innerBundleInfo.GetIsolationMode("");
    EXPECT_EQ(res, IsolationMode::NONISOLATION_FIRST);
}

/**
 * @tc.number: GetIsolationMode_0002
 * @tc.name: GetIsolationMode
 * @tc.desc: GetIsolationMode
 */
HWTEST_F(BmsDataMgrTest, GetIsolationMode_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    IsolationMode res = innerBundleInfo.GetIsolationMode(ISOLATION_ONLY);
    EXPECT_EQ(res, IsolationMode::ISOLATION_ONLY);
}

/**
 * @tc.number: MatchPrivateType_0001
 * @tc.name: MatchPrivateType
 * @tc.desc: 1. MatchPrivateType
 */
HWTEST_F(BmsDataMgrTest, MatchPrivateType_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    Want want;
    want.SetUri("/test/test.book");
    std::vector<std::string> supportExtNames;
    supportExtNames.emplace_back("book");
    std::vector<std::string> supportMimeTypes;
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    bool ret = dataMgr->MatchPrivateType(want, supportExtNames, supportMimeTypes, mimeTypes);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: MatchPrivateType_0002
 * @tc.name: MatchPrivateType
 * @tc.desc: 1. MatchPrivateType
 */
HWTEST_F(BmsDataMgrTest, MatchPrivateType_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    Want want;
    want.SetUri("/test/test.book");
    std::vector<std::string> supportExtNames;
    std::vector<std::string> supportMimeTypes;
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    bool ret = dataMgr->MatchPrivateType(want, supportExtNames, supportMimeTypes, mimeTypes);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: MatchPrivateType_0003
 * @tc.name: MatchPrivateType
 * @tc.desc: 1. MatchPrivateType
 */
HWTEST_F(BmsDataMgrTest, MatchPrivateType_0003, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    Want want;
    want.SetUri("/test/test");
    std::vector<std::string> supportExtNames;
    std::vector<std::string> supportMimeTypes;
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    bool ret = dataMgr->MatchPrivateType(want, supportExtNames, supportMimeTypes, mimeTypes);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: MatchPrivateType_0004
 * @tc.name: MatchPrivateType
 * @tc.desc: 1. MatchPrivateType
 */
HWTEST_F(BmsDataMgrTest, MatchPrivateType_0004, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    Want want;
    want.SetUri("/test/test.jpg");
    std::vector<std::string> supportExtNames;
    std::vector<std::string> supportMimeTypes;
    supportMimeTypes.emplace_back("image/jpeg");
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    bool ret = dataMgr->MatchPrivateType(want, supportExtNames, supportMimeTypes, mimeTypes);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: MatchShare_0100
 * @tc.name: test MatchShare
 * @tc.desc: 1.test match share based on want and skill
 */
HWTEST_F(BmsDataMgrTest, MatchShare_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction(OHOS::AAFwk::Want::ACTION_HOME);
    want.AddEntity(OHOS::AAFwk::Want::ENTITY_HOME);
    want.SetElementName("", BUNDLE_NAME, "", MODULE_NAME);
    std::vector<Skill> skills;
    bool result = dataMgr->MatchShare(want, skills);
    EXPECT_EQ(result, false);
    want.SetAction(SHARE_ACTION_VALUE);
    result = dataMgr->MatchShare(want, skills);
    EXPECT_EQ(result, false);
    struct Skill skill;
    skills.emplace_back(skill);
    result = dataMgr->MatchShare(want, skills);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: MatchShare_0200
 * @tc.name: test MatchShare
 * @tc.desc: 1.test match share based on want and skill
 */
HWTEST_F(BmsDataMgrTest, MatchShare_0200, Function | SmallTest | Level1)
{
    std::vector<Skill> skills = CreateSkillsForMatchShareTest();

    std::map<std::string, int32_t> utds1 = {{"general.png", 2}};
    EXPECT_EQ(MatchShare(utds1, skills), true);

    std::map<std::string, int32_t> utds2 = {{"general.png", 3}};
    EXPECT_EQ(MatchShare(utds2, skills), true);

    std::map<std::string, int32_t> utds3 = {{"general.png", 4}};
    EXPECT_EQ(MatchShare(utds3, skills), false);

    std::map<std::string, int32_t> utds4 = {{"general.jpeg", 5}};
    EXPECT_EQ(MatchShare(utds4, skills), true);

    std::map<std::string, int32_t> utds5 = {{"general.jpeg", 6}};
    EXPECT_EQ(MatchShare(utds5, skills), true);

    std::map<std::string, int32_t> utds6 = {{"general.jpeg", 7}};
    EXPECT_EQ(MatchShare(utds6, skills), false);

    std::map<std::string, int32_t> utds7 = {{"general.png", 3}, {"general.image", 2}};
    EXPECT_EQ(MatchShare(utds7, skills), true);

    std::map<std::string, int32_t> utds8 = {{"general.png", 3}, {"general.image", 3}};
    EXPECT_EQ(MatchShare(utds8, skills), true);

    std::map<std::string, int32_t> utds9 = {{"general.png", 3}, {"general.image", 4}};
    EXPECT_EQ(MatchShare(utds9, skills), false);

    std::map<std::string, int32_t> utds10 = {{"general.png", 2}, {"general.image", 4}};
    EXPECT_EQ(MatchShare(utds10, skills), true);

    std::map<std::string, int32_t> utds11 = {{"general.png", 1}, {"general.image", 6}};
    EXPECT_EQ(MatchShare(utds11, skills), false);

    std::map<std::string, int32_t> utds12 = {{"general.image", 6}};
    EXPECT_EQ(MatchShare(utds12, skills), true);

    std::map<std::string, int32_t> utds13 = {{"general.media", 8}};
    EXPECT_EQ(MatchShare(utds13, skills), true);

    std::map<std::string, int32_t> utds14 = {{"general.media", 9}};
    EXPECT_EQ(MatchShare(utds14, skills), true);

    std::map<std::string, int32_t> utds15 = {{"general.media", 10}};
    EXPECT_EQ(MatchShare(utds15, skills), false);

    std::map<std::string, int32_t> utds16 = {{"general.png", 1}, {"general.media", 9}};
    EXPECT_EQ(MatchShare(utds16, skills), false);

    std::map<std::string, int32_t> utds17 = {{"general.png", 1}, {"general.media", 8}};
    EXPECT_EQ(MatchShare(utds17, skills), true);

    std::map<std::string, int32_t> utds18 = {{"general.image", 1}, {"general.media", 8}};
    EXPECT_EQ(MatchShare(utds18, skills), true);

    std::map<std::string, int32_t> utds19 = {{"general.png", 2}, {"general.image", 1}, {"general.media", 7}};
    EXPECT_EQ(MatchShare(utds19, skills), false);

    std::map<std::string, int32_t> utds20 = {{"general.png", 3}, {"general.image", 3}, {"general.media", 3}};
    EXPECT_EQ(MatchShare(utds20, skills), true);

    std::map<std::string, int32_t> utds21 = {{"general.png", 1}, {"general.image", 4}, {"general.media", 4}};
    EXPECT_EQ(MatchShare(utds21, skills), true);

    std::map<std::string, int32_t> utds22 = {{"general.jpeg", 9}};
    EXPECT_EQ(MatchShare(utds22, skills), false);

    std::map<std::string, int32_t> utds23 = {{"general.text", 3}};
    EXPECT_EQ(MatchShare(utds23, skills), false);
}

/**
 * @tc.number: MatchUtd_0100
 * @tc.name: test MatchUtd
 * @tc.desc: 1.test match utd
 */
HWTEST_F(BmsDataMgrTest, MatchUtd_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    struct Skill skill;
    std::string utd = "";
    int32_t count = 0;
    bool result = dataMgr->MatchUtd(skill, utd, count);
    EXPECT_EQ(result, false);

    SkillUri skillUri;
    skillUri.type = "image/*";
    skill.uris.emplace_back(skillUri);
    result = dataMgr->MatchUtd(skill, utd, count);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: MatchUtd_0200
 * @tc.name: test MatchUtd
 * @tc.desc: 1.test match utd without count
 */
HWTEST_F(BmsDataMgrTest, MatchUtd_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string skillUtd = "";
    std::string wantUtd = "";
    bool result = dataMgr->MatchUtd(skillUtd, wantUtd);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: MatchTypeWithUtd_0100
 * @tc.name: test MatchTypeWithUtd
 * @tc.desc: 1.test match type with utd
 */
HWTEST_F(BmsDataMgrTest, MatchTypeWithUtd_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    struct Skill skill;
    std::string mimeType = "";
    std::string wantUtd = "";
    bool ret = dataMgr->MatchTypeWithUtd(wantUtd, mimeType);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: FindSkillsContainShareAction_0200
 * @tc.name: test FindSkillsContainShareAction
 * @tc.desc: 1.test find skills that include sharing action
 */
HWTEST_F(BmsDataMgrTest, FindSkillsContainShareAction_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<Skill> skills;
    auto result = dataMgr->FindSkillsContainShareAction(skills);
    EXPECT_EQ(result.empty(), true);

    struct Skill skill;
    skill.actions.emplace_back(SHARE_ACTION_VALUE);
    skills.emplace_back(skill);
    result = dataMgr->FindSkillsContainShareAction(skills);
    EXPECT_EQ(result.empty(), false);
}

/**
 * @tc.number: LoadDataFromPersistentStorage_0100
 * @tc.name: test CompatibleOldBundleStateInKvDb
 * @tc.desc: 1.compatible old bundle status in Kvdb
 */
HWTEST_F(BmsDataMgrTest, LoadDataFromPersistentStorage_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto ret = dataMgr->LoadDataFromPersistentStorage();
    dataMgr->CompatibleOldBundleStateInKvDb();
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace("", innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    dataMgr->CompatibleOldBundleStateInKvDb();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: GetMatchLauncherAbilityInfosForCloneInfos_0100
 * @tc.name: test GetMatchLauncherAbilityInfosForCloneInfos
 * @tc.desc: 1.obtain matching launcher ability information for clone information
 */
HWTEST_F(BmsDataMgrTest, GetMatchLauncherAbilityInfosForCloneInfos_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    AbilityInfo abilityInfo;
    abilityInfo.iconId = 0;
    ApplicationInfo applicationInfo;
    applicationInfo.iconId = 200;
    abilityInfo.applicationInfo = applicationInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    std::vector<AbilityInfo> abilityInfos;
    dataMgr->GetMatchLauncherAbilityInfosForCloneInfos(innerBundleInfo, abilityInfo, innerBundleUserInfo, abilityInfos);
    EXPECT_EQ(abilityInfos.empty(), true);
    InnerBundleCloneInfo cloneInfo;
    innerBundleUserInfo.cloneInfos.emplace("", cloneInfo);
    dataMgr->GetMatchLauncherAbilityInfosForCloneInfos(innerBundleInfo, abilityInfo, innerBundleUserInfo, abilityInfos);
    EXPECT_EQ(abilityInfos.empty(), false);
}

/**
 * @tc.number: ModifyBundleInfoByCloneInfo_0100
 * @tc.name: test ModifyBundleInfoByCloneInfo
 * @tc.desc: 1.modify bundle information based on clone information
 */
HWTEST_F(BmsDataMgrTest, ModifyBundleInfoByCloneInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleCloneInfo cloneInfo;
    BundleInfo bundleInfo;
    dataMgr->ModifyBundleInfoByCloneInfo(cloneInfo, bundleInfo);
    bundleInfo.applicationInfo.bundleName = BUNDLE_NAME;
    dataMgr->ModifyBundleInfoByCloneInfo(cloneInfo, bundleInfo);
    EXPECT_EQ(bundleInfo.uid, cloneInfo.uid);
}

/**
 * @tc.number: ModifyApplicationInfoByCloneInfo_0100
 * @tc.name: test ModifyApplicationInfoByCloneInfo
 * @tc.desc: 1.modify application information based on clone information
 */
HWTEST_F(BmsDataMgrTest, ModifyApplicationInfoByCloneInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleCloneInfo cloneInfo;
    ApplicationInfo applicationInfo;
    dataMgr->ModifyApplicationInfoByCloneInfo(cloneInfo, applicationInfo);
    EXPECT_EQ(applicationInfo.enabled, cloneInfo.enabled);
}

/**
 * @tc.number: UpdateExtResources_0100
 * @tc.name: test UpdateExtResources
 * @tc.desc: 1.test update external resources
 */
HWTEST_F(BmsDataMgrTest, UpdateExtResources_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    std::vector<ExtendResourceInfo> extendResourceInfos;
    bool ret = dataMgr->UpdateExtResources(bundleName, extendResourceInfos);
    EXPECT_EQ(ret, false);

    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    ret = dataMgr->UpdateExtResources(BUNDLE_NAME, extendResourceInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: RemoveExtResources_0100
 * @tc.name: test RemoveExtResources
 * @tc.desc: 1.test remove external resources
 */
HWTEST_F(BmsDataMgrTest, RemoveExtResources_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    std::vector<std::string> moduleNames;
    bool ret = dataMgr->RemoveExtResources(bundleName, moduleNames);
    EXPECT_EQ(ret, false);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    ret = dataMgr->RemoveExtResources(BUNDLE_NAME, moduleNames);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: IsBundleExist_0100
 * @tc.name: test IsBundleExist
 * @tc.desc: 1.judge bundle exist
 */
HWTEST_F(BmsDataMgrTest, IsBundleExist_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    bool ret = dataMgr->IsBundleExist(bundleName);
    EXPECT_EQ(ret, false);

    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    ret = dataMgr->IsBundleExist(BUNDLE_NAME);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: GetAllBundleStats_0100
 * @tc.name: test GetAllBundleStats
 * @tc.desc: 1.test get all bundle stats
 */
HWTEST_F(BmsDataMgrTest, GetAllBundleStats_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    int32_t userId = -1;
    std::vector<int64_t> bundleStats;
    bool ret = dataMgr->GetAllBundleStats(userId, bundleStats);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: IsDebuggableApplication_0100
 * @tc.name: test IsDebuggableApplication
 * @tc.desc: 1.test is debug application
 */
HWTEST_F(BmsDataMgrTest, IsDebuggableApplication_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = BUNDLE_NAME;
    bool isDebuggable = false;
    bool ret = dataMgr->IsDebuggableApplication(bundleName, isDebuggable);
    EXPECT_EQ(isDebuggable, false);
}

/**
 * @tc.number: IsDebuggableApplication_0200
 * @tc.name: test IsDebuggableApplication
 * @tc.desc: 1.test is debug application
 */
HWTEST_F(BmsDataMgrTest, IsDebuggableApplication_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "";
    bool isDebuggable = false;
    auto ret = dataMgr->IsDebuggableApplication(bundleName, isDebuggable);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: IsDebuggableApplication_0300
 * @tc.name: test IsDebuggableApplication
 * @tc.desc: 1.test is debug application
 */
HWTEST_F(BmsDataMgrTest, IsDebuggableApplication_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "ohos.global.systemres";
    bool isDebuggable = false;
    auto ret = dataMgr->IsDebuggableApplication(bundleName, isDebuggable);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: IsApplicationEnabled_0100
 * @tc.name: test IsApplicationEnabled
 * @tc.desc: 1.test enable application
 */
HWTEST_F(BmsDataMgrTest, IsApplicationEnabled_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = BUNDLE_NAME;
    int32_t appIndex = 1;
    bool isEnabled = false;
    bool ret = dataMgr->IsApplicationEnabled(bundleName, appIndex, isEnabled);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ImplicitQueryAllExtensionInfos_0100
 * @tc.name: test ImplicitQueryAllExtensionInfos
 * @tc.desc: 1.test implicit query of all extended information
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllExtensionInfos_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    uint32_t flags = 0;
    int32_t userId = 0;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    ErrCode ret = dataMgr->ImplicitQueryAllExtensionInfos(flags, userId, infos, appIndex);
    EXPECT_EQ(ret, ERR_OK);
    appIndex = -1;
    ret = dataMgr->ImplicitQueryAllExtensionInfos(flags, userId, infos, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: UpateCurDynamicIconModule_0100
 * @tc.name: test UpateCurDynamicIconModule
 * @tc.desc: 1.test update dynamic icon module
 */
HWTEST_F(BmsDataMgrTest, UpateCurDynamicIconModule_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    std::string moduleName = MODULE_NAME;
    bool ret = dataMgr->UpateCurDynamicIconModule(bundleName, moduleName);
    EXPECT_EQ(ret, false);
    ret = dataMgr->UpateCurDynamicIconModule(BUNDLE_NAME, moduleName);
    EXPECT_EQ(ret, false);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    ret = dataMgr->UpateCurDynamicIconModule(BUNDLE_NAME, moduleName);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: GetInnerBundleInfoUsers_0100
 * @tc.name: test GetInnerBundleInfoUsers
 * @tc.desc: 1.test obtain internal bundle information for users
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleInfoUsers_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    std::set<int32_t> userIds;
    bool ret = dataMgr->GetInnerBundleInfoUsers(bundleName, userIds);
    EXPECT_EQ(ret, false);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    ret = dataMgr->GetInnerBundleInfoUsers(BUNDLE_NAME, userIds);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ResetAOTCompileStatus_0100
 * @tc.name: test ResetAOTCompileStatus
 * @tc.desc: 1.test reset AOT compilation status
 */
HWTEST_F(BmsDataMgrTest, ResetAOTCompileStatus_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    std::string moduleName = "";
    int32_t triggerMode = 0;
    ErrCode ret = dataMgr->ResetAOTCompileStatus(bundleName, moduleName, triggerMode);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    dataMgr->ResetAOTFlags(bundleName);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    dataMgr->ResetAOTFlags(BUNDLE_NAME);
    ret = dataMgr->ResetAOTCompileStatus(BUNDLE_NAME, moduleName, triggerMode);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAllExtensionInfos_0100
 * @tc.name: test GetAllExtensionInfos
 * @tc.desc: 1.test get all extended information
 */
HWTEST_F(BmsDataMgrTest, GetAllExtensionInfos_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    uint32_t flags = 0;
    int32_t userId = 0;
    InnerBundleInfo info;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    dataMgr->GetAllExtensionInfos(flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.empty(), true);
    InnerExtensionInfo innerExtensionInfo;
    info.InsertExtensionInfo("", innerExtensionInfo);
    dataMgr->GetAllExtensionInfos(flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.empty(), false);
    flags = 1;
    dataMgr->GetAllExtensionInfos(flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.empty(), false);
}

/**
 * @tc.number: GetOneExtensionInfosByExtensionTypeName_0100
 * @tc.name: test GetAllExtensionInfosForAms
 * @tc.desc: 1.test get all extended information
 */
HWTEST_F(BmsDataMgrTest, GetOneExtensionInfosByExtensionTypeName_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    uint32_t flags = 0;
    int32_t userId = 0;
    InnerBundleInfo info;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    std::string typeName = "";
    dataMgr->GetOneExtensionInfosByExtensionTypeName(typeName, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.empty(), true);
    InnerExtensionInfo innerExtensionInfo;
    info.InsertExtensionInfo("", innerExtensionInfo);
    dataMgr->GetOneExtensionInfosByExtensionTypeName(typeName, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.empty(), false);
    flags = 1;
    dataMgr->GetOneExtensionInfosByExtensionTypeName(typeName, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.empty(), false);
}

/**
 * @tc.number: GetAppServiceHspBundleInfo_0100
 * @tc.name: test GetAppServiceHspBundleInfo
 * @tc.desc: 1.obtain information on the Hsp bundle for application service
 */
HWTEST_F(BmsDataMgrTest, GetAppServiceHspBundleInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    BundleInfo bundleInfo;
    ErrCode ret = dataMgr->GetAppServiceHspBundleInfo(bundleName, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);
    ret = dataMgr->GetAppServiceHspBundleInfo(BUNDLE_NAME, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CanOpenLink_0100
 * @tc.name: test CanOpenLink
 * @tc.desc: 1.judge open link
 */
HWTEST_F(BmsDataMgrTest, CanOpenLink_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string link = "";
    bool canOpen = false;
    ErrCode ret = dataMgr->CanOpenLink(link, canOpen);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: CanOpenLink_Ext_0100
 * @tc.name: test CanOpenLink orchestration uid invalid
 * @tc.desc: 1.HostImpl::CanOpenLink with empty link → local query returns error → skip extension
 */
HWTEST_F(BmsDataMgrTest, CanOpenLink_Ext_0100, Function | SmallTest | Level1)
{
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string link = "";
    bool canOpen = false;
    ErrCode ret = hostImpl->CanOpenLink(link, canOpen);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_EQ(canOpen, false);
}

/**
 * @tc.number: CanOpenLink_Ext_0200
 * @tc.name: test QueryCanOpenLinkByExtension degradation
 * @tc.desc: 1.extension not available → degrade, canOpen stays false
 */
HWTEST_F(BmsDataMgrTest, CanOpenLink_Ext_0200, Function | SmallTest | Level1)
{
    void *savedHandler = AppExecFwk::BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = AppExecFwk::BmsExtensionDataMgr::bmsExtension_;
    AppExecFwk::BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    AppExecFwk::BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "nonexistent_ext";

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string link = "mytestscheme://test";
    bool canOpen = false;
    hostImpl->QueryCanOpenLinkByExtension(link, canOpen);
    EXPECT_EQ(canOpen, false);

    AppExecFwk::BmsExtensionDataMgr::handler_ = savedHandler;
    AppExecFwk::BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: CanOpenLink_Ext_0300
 * @tc.name: test QueryCanOpenLinkByExtension extension success
 * @tc.desc: 1.extension registered + returns success → canOpen=true
 */
HWTEST_F(BmsDataMgrTest, CanOpenLink_Ext_0300, Function | SmallTest | Level1)
{
    std::string extName = "test_canopenlink_ext";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(extName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockBundleMgrExtForCanOpenLink>();
        });

    void *savedHandler = AppExecFwk::BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = AppExecFwk::BmsExtensionDataMgr::bmsExtension_;
    AppExecFwk::BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    AppExecFwk::BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = extName;

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string link = "mytestscheme://test";
    bool canOpen = false;
    hostImpl->QueryCanOpenLinkByExtension(link, canOpen);
    EXPECT_EQ(canOpen, true);

    AppExecFwk::BmsExtensionDataMgr::handler_ = savedHandler;
    AppExecFwk::BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: CanOpenLink_Ext_0400
 * @tc.name: test CanOpenLink local query path
 * @tc.desc: 1.local query returns ERR_OK + canOpen=false → isOversea=false → skip extension
 */
HWTEST_F(BmsDataMgrTest, CanOpenLink_Ext_0400, Function | SmallTest | Level1)
{
    std::string testBundleName = "com.example.canopenlinktest";
    auto serviceDataMgr = std::make_shared<BundleDataMgr>();
    serviceDataMgr->AddUserId(USERID);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo appInfo;
    appInfo.bundleName = testBundleName;
    innerBundleInfo.SetBaseApplicationInfo(appInfo);

    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = MODULE_NAME;
    moduleInfo.moduleName = MODULE_NAME;
    moduleInfo.isEntry = true;
    moduleInfo.querySchemes.push_back("mytestscheme");
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, moduleInfo);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = testBundleName;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.uid = 20000001;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    serviceDataMgr->bundleInfos_.emplace(testBundleName, innerBundleInfo);
    serviceDataMgr->bundleIdMap_.emplace(1, testBundleName);
    bundleMgrService_->dataMgr_ = serviceDataMgr;

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string link = "mytestscheme://test";
    bool canOpen = false;
    ErrCode ret = hostImpl->CanOpenLink(link, canOpen);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(canOpen, false);

    bundleMgrService_->dataMgr_ = nullptr;
}

/**
 * @tc.number: CanOpenLink_Ext_0500
 * @tc.name: test QueryCanOpenLinkByExtension extension return error
 * @tc.desc: 1.extension registered + returns error → degrade, canOpen stays false
 */
HWTEST_F(BmsDataMgrTest, CanOpenLink_Ext_0500, Function | SmallTest | Level1)
{
    std::string extName = "test_canopenlink_ext_fail";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(extName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockBundleMgrExtForCanOpenLinkFail>();
        });

    void *savedHandler = AppExecFwk::BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = AppExecFwk::BmsExtensionDataMgr::bmsExtension_;
    AppExecFwk::BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    AppExecFwk::BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = extName;

    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string link = "mytestscheme://test";
    bool canOpen = false;
    hostImpl->QueryCanOpenLinkByExtension(link, canOpen);
    EXPECT_EQ(canOpen, false);

    AppExecFwk::BmsExtensionDataMgr::handler_ = savedHandler;
    AppExecFwk::BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number:GetOdid_0100
 * @tc.name: test GetOdid
 * @tc.desc: 1.test get odid
 */
HWTEST_F(BmsDataMgrTest, GetOdid_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string odid = "";
    std::string developerId = "";
    dataMgr->GenerateOdid(developerId, odid);
    ErrCode ret = dataMgr->GetOdid(odid);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: GenerateOdid_0100
 * @tc.name: test GenerateOdidNoLock with empty developerId
 * @tc.desc: 1.test GenerateOdidNoLock with empty developerId should return empty
 */
HWTEST_F(BmsDataMgrTest, GenerateOdid_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string developerId = "";
    std::string odid = dataMgr->GenerateOdidNoLock(developerId);
    EXPECT_EQ(odid, "");
}

/**
 * @tc.number: GenerateOdid_0200
 * @tc.name: test GenerateOdidNoLock finds existing odid
 * @tc.desc: 1.test GenerateOdidNoLock finds existing odid for same groupId
 *           developerId1="DevID.001" and developerId2="DevID.002" have '.' delimiter
 *           ExtractGroupIdByDevelopId("DevID.001") == ExtractGroupIdByDevelopId("DevID.002") == "DevID"
 */
HWTEST_F(BmsDataMgrTest, GenerateOdid_0200, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // Add a bundle with developerId and odid
    std::string bundleName = "test.odid.bundle";
    std::string developerId1 = "DevID.001";
    std::string existingOdid = "test-odid-123";

    InnerBundleInfo info;
    info.UpdateOdid(developerId1, existingOdid);
    dataMgr->bundleInfos_.emplace(bundleName, info);

    // developerId2 is different from developerId1 but has the same groupId
    std::string developerId2 = "DevID.002";
    std::string odid = dataMgr->GenerateOdidNoLock(developerId2);
    EXPECT_EQ(odid, existingOdid);

    // Cleanup
    dataMgr->bundleInfos_.erase(bundleName);
}

/**
 * @tc.number: GenerateOdid_0300
 * @tc.name: test GenerateOdidNoLock generates new odid
 * @tc.desc: 1.test GenerateOdidNoLock generates new odid when not found
 */
HWTEST_F(BmsDataMgrTest, GenerateOdid_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string developerId = "NewDevID_0400";
    std::string odid = dataMgr->GenerateOdidNoLock(developerId);
    EXPECT_NE(odid, "");
}

/**
 * @tc.number: GenerateOdid_0400
 * @tc.name: test GenerateOdidNoLock with different groupIds
 * @tc.desc: 1.test GenerateOdidNoLock generates different odids for different groupIds
 *           developerId1="DiffGroup.001" and developerId2="DiffGroup.002" have different groupIds
 */
HWTEST_F(BmsDataMgrTest, GenerateOdid_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string developerId1 = "DiffGroup.001";
    std::string odid1 = dataMgr->GenerateOdidNoLock(developerId1);
    std::string developerId2 = "AnotherGroup.002";  // Different groupId
    std::string odid2 = dataMgr->GenerateOdidNoLock(developerId2);
    EXPECT_NE(odid1, odid2);
}

/**
 * @tc.number:GetDeveloperIds_0100
 * @tc.name: test GetDeveloperIds
 * @tc.desc: 1.test get developer ids
 */
HWTEST_F(BmsDataMgrTest, GetDeveloperIds_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string appDistributionType = "";
    std::vector<std::string> developerIdList;
    int32_t userId = -1;
    ErrCode ret = dataMgr->GetDeveloperIds(appDistributionType, developerIdList, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ANY_USERID;
    InnerBundleInfo innerBundleInfo;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    ret = dataMgr->GetDeveloperIds(appDistributionType, developerIdList, userId);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->bundleInfos_.clear();
    ret = dataMgr->GetDeveloperIds(appDistributionType, developerIdList, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number:AddCloneBundle_0100
 * @tc.name: test AddCloneBundle
 * @tc.desc: 1.test add clone bundle
 */
HWTEST_F(BmsDataMgrTest, AddCloneBundle_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    InnerBundleCloneInfo attr;
    ErrCode ret = dataMgr->AddCloneBundle(bundleName, attr);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    InnerBundleInfo innerBundleInfo;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    ret = dataMgr->AddCloneBundle(BUNDLE_NAME, attr);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number:RemoveCloneBundle_0100
 * @tc.name: test RemoveCloneBundle
 * @tc.desc: 1.test remove clone bundle
 */
HWTEST_F(BmsDataMgrTest, RemoveCloneBundle_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    int32_t userId = -1;
    int32_t appIndex = 0;
    ErrCode ret = dataMgr->RemoveCloneBundle(bundleName, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    InnerBundleInfo innerBundleInfo;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    ret = dataMgr->RemoveCloneBundle(BUNDLE_NAME, userId, appIndex);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number:QueryAbilityInfoByContinueType_0100
 * @tc.name: test QueryAbilityInfoByContinueType
 * @tc.desc: 1.query capability information by continuous type
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfoByContinueType_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    std::string continueType = "";
    AbilityInfo abilityInfo;
    int32_t userId = -1;
    int32_t appIndex = 0;
    ErrCode ret = dataMgr->QueryAbilityInfoByContinueType(bundleName, continueType, abilityInfo, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ANY_USERID;
    ret = dataMgr->QueryAbilityInfoByContinueType(bundleName, continueType, abilityInfo, userId, appIndex);
    EXPECT_NE(ret, ERR_OK);
    appIndex = 1;
    ret = dataMgr->QueryAbilityInfoByContinueType(bundleName, continueType, abilityInfo, userId, appIndex);
    EXPECT_NE(ret, ERR_OK);
    dataMgr->bundleInfos_.clear();
    ret = dataMgr->QueryAbilityInfoByContinueType(bundleName, continueType, abilityInfo, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number:QueryAbilityInfoByContinueType_0200
 * @tc.name: test QueryAbilityInfoByContinueType
 * @tc.desc: 1.query capability information by continuous type
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfoByContinueType_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    int32_t userId = Constants::ALL_USERID;
    BundleUserInfo userInfo;
    userInfo.userId = userId;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo = userInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    dataMgr->multiUserIdsSet_.insert(userId);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    std::string bundleName = "";
    std::string continueType = "";
    AbilityInfo abilityInfo;
    int32_t appIndex = 0;
    ErrCode ret = dataMgr->QueryAbilityInfoByContinueType(BUNDLE_NAME, continueType, abilityInfo, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number:QueryCloneAbilityInfo_0100
 * @tc.name: test QueryCloneAbilityInfo
 * @tc.desc: 1.query cloning capability information
 */
HWTEST_F(BmsDataMgrTest, QueryCloneAbilityInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ElementName element;
    int32_t flags = 0;
    int32_t userId = -1;
    int32_t appIndex = 0;
    AbilityInfo abilityInfo;
    ErrCode ret = dataMgr->QueryCloneAbilityInfo(element, flags, userId, appIndex, abilityInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ANY_USERID;
    ret = dataMgr->QueryCloneAbilityInfo(element, flags, userId, appIndex, abilityInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number:ExplicitQueryCloneAbilityInfo_0100
 * @tc.name: test ExplicitQueryCloneAbilityInfo
 * @tc.desc: 1.explicitly query cloning capability information
 */
HWTEST_F(BmsDataMgrTest, ExplicitQueryCloneAbilityInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ElementName element;
    int32_t flags = 0;
    int32_t userId = -1;
    int32_t appIndex = 0;
    AbilityInfo abilityInfo;
    ErrCode ret = dataMgr->ExplicitQueryCloneAbilityInfoV9(element, flags, userId, appIndex, abilityInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number:ExplicitQueryCloneAbilityInfo_0200
 * @tc.name: test ExplicitQueryCloneAbilityInfo
 * @tc.desc: 1.explicitly query cloning capability information
 */
HWTEST_F(BmsDataMgrTest, ExplicitQueryCloneAbilityInfo_0200, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    ElementName element;
    AbilityInfo abilityInfo;
    auto ret = bundleDataMgr.ExplicitQueryCloneAbilityInfoV9(element,  0, USERID, 0, abilityInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number:GetCloneBundleInfo_0100
 * @tc.name: test GetCloneBundleInfo
 * @tc.desc: 1.get clone bundle information
 */
HWTEST_F(BmsDataMgrTest, GetCloneBundleInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    int32_t flags = 0;
    int32_t appIndex = 0;
    BundleInfo bundleInfo;
    int32_t userId = -1;
    ErrCode ret = dataMgr->GetCloneBundleInfo(bundleName, flags, appIndex, bundleInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ANY_USERID;
    ret = dataMgr->GetCloneBundleInfo(bundleName, flags, appIndex, bundleInfo, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number:GetInnerBundleInfoWithFlags_0100
 * @tc.name: test GetInnerBundleInfoWithFlags
 * @tc.desc: 1.test using flags to obtain internal bundling information
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleInfoWithFlags_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    int32_t userId = Constants::ALL_USERID;
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    BundleUserInfo userInfo;
    userInfo.userId = userId;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo = userInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    dataMgr->multiUserIdsSet_.insert(userId);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    const InnerBundleInfo* innerPtr = &innerBundleInfo;
    ErrCode res =
        dataMgr->GetInnerBundleInfoWithFlagsV9(BUNDLE_NAME, GET_ABILITY_INFO_DEFAULT, innerPtr, userId);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0001
 * @tc.name: AddDesktopShortcutInfo
 * @tc.desc: test AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId, bool &isIdIllegal)
 */
HWTEST_F(BmsDataMgrTest, AddDesktopShortcutInfo_0001, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bool isIdIllegal = false;

    bool ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_TRUE(ret);

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0002
 * @tc.name: AddDesktopShortcutInfo
 * @tc.desc: test AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId, bool &isIdIllegal)
 */
HWTEST_F(BmsDataMgrTest, AddDesktopShortcutInfo_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bool isIdIllegal = false;

    bool ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_TRUE(ret);

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0003
 * @tc.name: AddDesktopShortcutInfo
 * @tc.desc: test AddDesktopShortcutInfo
 */
HWTEST_F(BmsDataMgrTest, AddDesktopShortcutInfo_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 10;
    ShortcutInfo shortcutInfo;
    auto ret1 = bundleDataMgr.AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret1, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ANY_USERID;
    auto ret2 = bundleDataMgr.AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_NE(ret2, ERR_OK);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0004
 * @tc.name: AddDesktopShortcutInfo
 * @tc.desc: test AddDesktopShortcutInfo
 */
HWTEST_F(BmsDataMgrTest, AddDesktopShortcutInfo_0004, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bundleDataMgr.AddUserId(USERID);
    auto ret1 = bundleDataMgr.AddDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_NE(ret1, ERR_OK);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0005
 * @tc.name: AddDesktopShortcutInfo with implicit want fields
 * @tc.desc: test action/uri/flags persisted through RDB to_json/from_json round-trip
 */
HWTEST_F(BmsDataMgrTest, AddDesktopShortcutInfo_0005, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.id = "id_test_implicit_want";
    ShortcutIntent shortcutIntent;
    shortcutIntent.targetBundle = "com.ohos.target";
    shortcutIntent.targetModule = "test_entry";
    shortcutIntent.targetClass = "MainAbility";
    shortcutIntent.parameters = {{"demoKey", "demoValue"}};
    shortcutIntent.action = "ohos.want.action.viewData";
    shortcutIntent.uri = "https://www.example.com/path";
    shortcutIntent.flags = 4;
    shortcutInfo.intents.push_back(shortcutIntent);
    bool isIdIllegal = false;
    bool ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_TRUE(ret);
    EXPECT_FALSE(isIdIllegal);

    std::vector<ShortcutInfo> shortcutInfos;
    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, shortcutInfos);
    bool found = false;
    for (const auto &item : shortcutInfos) {
        if (item.id != shortcutInfo.id || item.bundleName != shortcutInfo.bundleName) {
            continue;
        }
        found = true;
        EXPECT_EQ(item.intents.size(), 1);
        if (item.intents.size() != 1) {
            continue;
        }
        EXPECT_EQ(item.intents[0].targetBundle, "com.ohos.target");
        EXPECT_EQ(item.intents[0].parameters.at("demoKey"), "demoValue");
        EXPECT_EQ(item.intents[0].action, "ohos.want.action.viewData");
        EXPECT_EQ(item.intents[0].uri, "https://www.example.com/path");
        EXPECT_EQ(item.intents[0].flags, 4);
    }
    EXPECT_TRUE(found);

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0001
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test StorageRdb UpdateDesktopShortcutInfo normal/not-exist/null-rdb paths via changedRows
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0001, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bool isIdIllegal = false;
    bool ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_TRUE(ret);
    int32_t changedRows = 0;
    ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(shortcutInfo, USERID, changedRows);
    EXPECT_TRUE(ret);
    EXPECT_EQ(changedRows, 1);
    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);
    changedRows = -1;
    ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(shortcutInfo, USERID, changedRows);
    EXPECT_TRUE(ret);
    EXPECT_EQ(changedRows, 0);
    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    changedRows = -1;
    ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(shortcutInfo, USERID, changedRows);
    EXPECT_FALSE(ret);
    EXPECT_EQ(changedRows, 0);
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0002
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo with invalid userId
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    int32_t userId = 10;
    auto ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0003
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo with non-existent bundleName returns ERR_SHORTCUT_MANAGER_SHORTCUT_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bundleDataMgr.AddUserId(USERID);
    auto ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_NE(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0004
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo with a disabled bundle returns ERR_BUNDLE_MANAGER_APPLICATION_DISABLED
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0004, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    BundleUserInfo userInfo;
    userInfo.userId = USERID;
    userInfo.enabled = false;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo = userInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPLICATION_DISABLED);
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0005
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo returns ERR_SHORTCUT_MANAGER_INTERNAL_ERROR when storage update fails
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0005, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto storage = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(storage, nullptr);
    storage->rdbDataManager_ = nullptr;
    bundleDataMgr.shortcutStorage_ = storage;
    auto ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_EQ(ret, ERR_SHORTCUT_MANAGER_INTERNAL_ERROR);
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0006
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo returns ERR_SHORTCUT_MANAGER_SHORTCUT_NOT_EXIST when shortcut absent
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0006, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    ASSERT_NE(bundleDataMgr.shortcutStorage_, nullptr);
    bundleDataMgr.shortcutStorage_->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    auto ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_EQ(ret, ERR_SHORTCUT_MANAGER_SHORTCUT_NOT_EXIST);
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: UpdateDesktopShortcutInfo_0007
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo succeeds (ERR_OK) when the shortcut already exists in storage
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfo_0007, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    ASSERT_NE(bundleDataMgr.shortcutStorage_, nullptr);
    bool isIdIllegal = false;
    ASSERT_TRUE(bundleDataMgr.shortcutStorage_->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal));
    auto ret = bundleDataMgr.UpdateDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(bundleDataMgr.shortcutStorage_->DeleteDesktopShortcutInfo(shortcutInfo, USERID));
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0001
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0001, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bool isIdIllegal = false;

    shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);

    bool ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0002
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bool isIdIllegal = false;
    shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);

    bool ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0003
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test DeleteDesktopShortcutInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0003, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    std::string bundleName = "bundleName";
    shortcutDataStorageRdb->rdbDataManager_->bmsRdbConfig_.dbName = "bundleName";

    bool ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0004
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test DeleteDesktopShortcutInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0004, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    std::string bundleName = "bundleName";
    shortcutDataStorageRdb->rdbDataManager_->bmsRdbConfig_.dbName = "bundleName";

    bool ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0005
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test DeleteDesktopShortcutInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0005, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    std::string bundleName = "bundleName";
    int32_t appIndex = 100;
    shortcutDataStorageRdb->rdbDataManager_->bmsRdbConfig_.dbName = "bundleName";

    bool ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName, USERID, appIndex);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName, USERID, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0006
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test DeleteDesktopShortcutInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0006, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    std::string bundleName = "bundleName";
    int32_t appIndex = 100;
    shortcutDataStorageRdb->rdbDataManager_->bmsRdbConfig_.dbName = "bundleName";

    bool ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName, USERID, appIndex);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName, USERID, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetAllDesktopShortcutInfo_0001
 * @tc.name: GetAllDesktopShortcutInfo
 * @tc.desc: test GetAllDesktopShortcutInfo(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
 */
HWTEST_F(BmsDataMgrTest, GetAllDesktopShortcutInfo_0001, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    std::vector<ShortcutInfo> vecShortcutInfo;
    vecShortcutInfo.push_back(shortcutInfo);
    shortcutDataStorageRdb->rdbDataManager_->rdbStore_ = nullptr;

    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_NE(shortcutDataStorageRdb->rdbDataManager_, nullptr);

    shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);

    vecShortcutInfo.clear();
    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_GE(vecShortcutInfo.size(), 0);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_EQ(shortcutDataStorageRdb->rdbDataManager_, nullptr);
}

/**
 * @tc.number: GetAllDesktopShortcutInfo_0002
 * @tc.name: GetAllDesktopShortcutInfo
 * @tc.desc: test GetAllDesktopShortcutInfo(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
 */
HWTEST_F(BmsDataMgrTest, GetAllDesktopShortcutInfo_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    std::vector<ShortcutInfo> vecShortcutInfo;
    vecShortcutInfo.push_back(shortcutInfo);
    shortcutDataStorageRdb->rdbDataManager_->rdbStore_ = nullptr;

    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_NE(shortcutDataStorageRdb->rdbDataManager_, nullptr);

    shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);

    vecShortcutInfo.clear();
    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_GE(vecShortcutInfo.size(), 0);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_EQ(shortcutDataStorageRdb->rdbDataManager_, nullptr);
}

/**
 * @tc.number: GetSignatureInfoByBundleName_0001
 * @tc.name: GetSignatureInfoByBundleName
 * @tc.desc: test GetSignatureInfoByBundleName(const std::string &bundleName, SignatureInfo &signatureInfo)
 */
HWTEST_F(BmsDataMgrTest, GetSignatureInfoByBundleName_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    SignatureInfo signatureInfo;
    auto ret = bundleDataMgr.GetSignatureInfoByBundleName(bundleName, signatureInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetSignatureInfoByBundleName_0002
 * @tc.name: GetSignatureInfoByBundleName
 * @tc.desc: test GetSignatureInfoByBundleName(const std::string &bundleName, SignatureInfo &signatureInfo)
 */
HWTEST_F(BmsDataMgrTest, GetSignatureInfoByBundleName_0002, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, info);
    SignatureInfo signatureInfo;
    auto ret = dataMgr->GetSignatureInfoByBundleName(BUNDLE_NAME, signatureInfo);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: GetSignatureInfoByUid_0001
 * @tc.name: GetSignatureInfoByUid
 * @tc.desc: test notBefore/notAfter populated from AppProvisionInfo.validity
 *           via GetSignatureInfoByUid with valid uid mapping
 */
HWTEST_F(BmsDataMgrTest, GetSignatureInfoByUid_0001, Function | MediumTest | Level1)
{
    const std::string bundleName = "com.example.signaturetest";
    const int32_t userId = 100;
    const int32_t testUid = 20000001;

    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleName = bundleName;
    userInfo.uid = testUid;
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.AddUserId(userId);

    AppProvisionInfo appProvisionInfo;
    appProvisionInfo.certificate = "test_certificate";
    appProvisionInfo.validity.notBefore = 90000000000;
    appProvisionInfo.validity.notAfter = 99000000000;
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        AddAppProvisionInfo(bundleName, appProvisionInfo);

    SignatureInfo signatureInfo;
    auto ret = bundleDataMgr.GetSignatureInfoByUid(testUid, signatureInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(signatureInfo.certificate, "test_certificate");
    EXPECT_EQ(signatureInfo.validity.notBefore, 90000000000);
    EXPECT_EQ(signatureInfo.validity.notAfter, 99000000000);

    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        DeleteAppProvisionInfo(bundleName);
}

/**
 * @tc.number: GetOdidByBundleName_0001
 * @tc.name: GetOdidByBundleName
 * @tc.desc: test GetOdidByBundleName(const std::string &bundleName, std::string &odid)
 */
HWTEST_F(BmsDataMgrTest, GetOdidByBundleName_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    std::string odid = "odid";
    auto ret = bundleDataMgr.GetOdidByBundleName(bundleName, odid);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetAppIdentifierAndAppIndex_0001
 * @tc.name: GetAppIdentifierAndAppIndex
 * @tc.desc: test GetAppIdentifierAndAppIndex(const uint32_t accessTokenId,
    std::string &appIdentifier, int32_t &appIndex)
 */
HWTEST_F(BmsDataMgrTest, GetAppIdentifierAndAppIndex_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string appIdentifier;
    int32_t appIndex;
    auto ret = bundleDataMgr.GetAppIdentifierAndAppIndex(ACCESS_TOKEN_ID, appIdentifier, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetAppIdentifierAndAppIndex_0002
 * @tc.name: GetAppIdentifierAndAppIndex
 * @tc.desc: test GetAppIdentifierAndAppIndex(const uint32_t accessTokenId,
    std::string &appIdentifier, int32_t &appIndex)
 */
HWTEST_F(BmsDataMgrTest, GetAppIdentifierAndAppIndex_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    std::string appIdentifier;
    int32_t appIndex;
    bundleDataMgr.bundleInfos_.emplace(TOKEN_BUNDLE, innerBundleInfo);
    auto ret = bundleDataMgr.GetAppIdentifierAndAppIndex(ACCESS_TOKEN_ID, appIdentifier, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAppIdentifierAndAppIndex_0003
 * @tc.name: GetAppIdentifierAndAppIndex
 * @tc.desc: test GetAppIdentifierAndAppIndex
 */
HWTEST_F(BmsDataMgrTest, GetAppIdentifierAndAppIndex_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    uint32_t accessTokenId = 0;
    std::string appIdentifier;
    int32_t appIndex = 0;
    Security::AccessToken::SetErrCodeForTest(-1);
    ErrCode ret = bundleDataMgr.GetAppIdentifierAndAppIndex(accessTokenId, appIdentifier, appIndex);
    Security::AccessToken::SetErrCodeForTest(0);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ACCESS_TOKENID_NOT_EXIST);
}

/**
 * @tc.number: CreateBundleDataDir_0001
 * @tc.name: CreateBundleDataDir
 * @tc.desc: test CreateBundleDataDir(int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, CreateBundleDataDir_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::INVALID_USERID;
    auto ret = bundleDataMgr.CreateBundleDataDir(userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0001
 * @tc.name: QueryExtensionAbilityInfos
 * @tc.desc: test QueryExtensionAbilityInfos(uint32_t flags, int32_t userId,
 *  std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    uint32_t flags = 20;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    int32_t appIndex = 30;
    auto ret = bundleDataMgr.QueryExtensionAbilityInfos(flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: TryGetRawDataByExtractor_0001
 * @tc.name: TryGetRawDataByExtractor
 * @tc.desc: test TryGetRawDataByExtractor(const std::string &hapPath, const std::string &profileName,
 *  const AbilityInfo &abilityInfo)
 */
HWTEST_F(BmsDataMgrTest, TryGetRawDataByExtractor_0001, Function | MediumTest | Level1)
{
    std::string hapPath;
    std::string profileName;
    AbilityInfo abilityInfo = GetDefaultAbilityInfo();
    std::string result = dataMgr_->TryGetRawDataByExtractor(hapPath, profileName, abilityInfo);
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.number: FromJson_001
 * @tc.name: FromJson
 * @tc.desc: test FromJson(const nlohmann::json& jsonObject,
 *  UninstallBundleInfo& uninstallBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, FromJson_001, Function | MediumTest | Level1)
{
    int32_t parseResult = 0;
    nlohmann::json jsonObject = {};
    UninstallDataUserInfo uninstallDataUserInfo;
    from_json(jsonObject, uninstallDataUserInfo);
    EXPECT_EQ(parseResult, ERR_OK);
}

/**
 * @tc.number: GetLabel_0001
 * @tc.name: GetLabel_0001
 * @tc.desc: test HasAppOrAtomicServiceInUser
 */
HWTEST_F(BmsDataMgrTest, GetLabel_0001, Function | MediumTest | Level1)
{
    std::string bundleName;
    int32_t userId = 999;
    auto res = dataMgr_->HasAppOrAtomicServiceInUser(bundleName, userId);
    EXPECT_EQ(res, false);

    std::vector<std::string> bundleList;
    bool result =  dataMgr_->GetAllAppAndAtomicServiceInUser(userId, bundleList);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: GetLabel_0002
 * @tc.name: GetLabel_0002
 * @tc.desc: test HasAppOrAtomicServiceInUser
 */
HWTEST_F(BmsDataMgrTest, GetLabel_0002, Function | MediumTest | Level1)
{
    std::string bundleName;
    int32_t userId = 100;
    dataMgr_->AddUserId(userId);
    auto res = dataMgr_->HasAppOrAtomicServiceInUser(bundleName, userId);
    EXPECT_EQ(res, false);

    std::vector<std::string> bundleList;
    bool result =  dataMgr_->GetAllAppAndAtomicServiceInUser(userId, bundleList);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: GetLabel_0003
 * @tc.name: GetLabel_0003
 * @tc.desc: test HasAppOrAtomicServiceInUser
 */
HWTEST_F(BmsDataMgrTest, GetLabel_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "wrong.bundleName";
    int32_t userId = 100;
    dataMgr_->AddUserId(userId);
    auto res = dataMgr_->HasAppOrAtomicServiceInUser(bundleName, userId);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: GetLabel_0004
 * @tc.name: GetLabel_0004
 * @tc.desc: test GetAllAppAndAtomicServiceInUser
 */
HWTEST_F(BmsDataMgrTest, GetLabel_0004, Function | MediumTest | Level1)
{
    int32_t userId = 100;
    dataMgr_->AddUserId(userId);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::SHARED;
    dataMgr_->bundleInfos_.emplace("test.bundle", innerBundleInfo);

    std::vector<std::string> bundleList;
    bool result =  dataMgr_->GetAllAppAndAtomicServiceInUser(userId, bundleList);
    EXPECT_FALSE(result);

    auto res = dataMgr_->HasAppOrAtomicServiceInUser("test.bundle", userId);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: GetLabel_0005
 * @tc.name: GetLabel_0005
 * @tc.desc: test GetAllAppAndAtomicServiceInUser
 */
HWTEST_F(BmsDataMgrTest, GetLabel_0005, Function | MediumTest | Level1)
{
    int32_t userId = 100;
    dataMgr_->AddUserId(userId);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP;
    dataMgr_->bundleInfos_.emplace("test.bundle", innerBundleInfo);

    std::vector<std::string> bundleList;
    bool result =  dataMgr_->GetAllAppAndAtomicServiceInUser(userId, bundleList);
    EXPECT_FALSE(result);

    auto res = dataMgr_->HasAppOrAtomicServiceInUser("test.bundle", userId);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: GetLabel_0006
 * @tc.name: GetLabel_0006
 * @tc.desc: test GetAllAppAndAtomicServiceInUser
 */
HWTEST_F(BmsDataMgrTest, GetLabel_0006, Function | MediumTest | Level1)
{
    int32_t userId = 100;
    dataMgr_->AddUserId(userId);
    std::string bundleName = "test.bundle";

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleInfo.innerBundleUserInfos_["test.bundle_100"] = innerBundleUserInfo;
    dataMgr_->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::vector<std::string> bundleList;
    bool result =  dataMgr_->GetAllAppAndAtomicServiceInUser(userId, bundleList);
    EXPECT_TRUE(result);
    EXPECT_FALSE(bundleList.empty());

    auto res = dataMgr_->HasAppOrAtomicServiceInUser(bundleName, userId);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: InnerProcessShortcutId_0001
 * @tc.name: InnerProcessShortcutId
 * @tc.desc: test InnerProcessShortcutId
 */
HWTEST_F(BmsDataMgrTest, InnerProcessShortcutId_0001, Function | MediumTest | Level1)
{
    std::string hapPath;
    std::vector<ShortcutInfo> shortcutInfos;
    bool result = dataMgr_->InnerProcessShortcutId(0, hapPath, shortcutInfos);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: InnerProcessShortcutId_0002
 * @tc.name: InnerProcessShortcutId
 * @tc.desc: test InnerProcessShortcutId
 */
HWTEST_F(BmsDataMgrTest, InnerProcessShortcutId_0002, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo;
    shortcutInfo.id = "id_1";
    shortcutInfos.emplace_back(shortcutInfo);
    std::string hapPath;
    bool result = dataMgr_->InnerProcessShortcutId(0, hapPath, shortcutInfos);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: InnerProcessShortcutId_0003
 * @tc.name: InnerProcessShortcutId
 * @tc.desc: test InnerProcessShortcutId
 */
HWTEST_F(BmsDataMgrTest, InnerProcessShortcutId_0003, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo;
    shortcutInfo.id = "$string:11111";
    shortcutInfos.emplace_back(shortcutInfo);
    auto bmsPara = std::make_shared<BmsParam>();
    EXPECT_NE(bmsPara, nullptr);
    if (bmsPara) {
        bundleMgrService_->bmsParam_ = bmsPara;
        bool ret = bmsPara->SaveBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, "100");
        EXPECT_TRUE(ret);
    }
    std::string hapPath;
    bool result = dataMgr_->InnerProcessShortcutId(101, hapPath, shortcutInfos);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: InnerProcessShortcutId_0004
 * @tc.name: InnerProcessShortcutId
 * @tc.desc: test InnerProcessShortcutId
 */
HWTEST_F(BmsDataMgrTest, InnerProcessShortcutId_0004, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo_1;
    shortcutInfo_1.id = "$string:11111";
    shortcutInfos.emplace_back(shortcutInfo_1);
    ShortcutInfo shortcutInfo_2;
    shortcutInfo_2.id = "id";
    shortcutInfos.emplace_back(shortcutInfo_2);
    ShortcutInfo shortcutInfo_3;
    shortcutInfo_3.id = "$string:xxxx";
    shortcutInfos.emplace_back(shortcutInfo_3);
    auto bmsPara = std::make_shared<BmsParam>();
    EXPECT_NE(bmsPara, nullptr);
    if (bmsPara) {
        bundleMgrService_->bmsParam_ = bmsPara;
        bool ret = bmsPara->SaveBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, "100");
        EXPECT_TRUE(ret);
    }
    std::string hapPath = HAP_FILE_PATH1;
    bool result = dataMgr_->InnerProcessShortcutId(101, hapPath, shortcutInfos);
    EXPECT_TRUE(result);
    if (!shortcutInfos.empty()) {
        EXPECT_EQ(shortcutInfos[0].id, shortcutInfo_1.id);
        EXPECT_EQ(shortcutInfos[1].id, shortcutInfo_2.id);
        EXPECT_EQ(shortcutInfos[2].id, shortcutInfo_3.id);
    }
}

/**
 * @tc.number: InnerProcessShortcutId_0005
 * @tc.name: InnerProcessShortcutId
 * @tc.desc: test InnerProcessShortcutId
 */
HWTEST_F(BmsDataMgrTest, InnerProcessShortcutId_0005, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo;
    shortcutInfo.id = "$string:16777216";
    shortcutInfos.emplace_back(shortcutInfo);
    auto bmsPara = std::make_shared<BmsParam>();
    EXPECT_NE(bmsPara, nullptr);
    if (bmsPara) {
        bundleMgrService_->bmsParam_ = bmsPara;
        bool ret = bmsPara->SaveBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, "100");
        EXPECT_TRUE(ret);
    }
    std::string hapPath = HAP_FILE_PATH1;
    bool result = dataMgr_->InnerProcessShortcutId(101, hapPath, shortcutInfos);
    EXPECT_TRUE(result);
    if (!shortcutInfos.empty()) {
        EXPECT_NE(shortcutInfos[0].id, shortcutInfo.id);
    }
}

/**
 * @tc.number: InnerProcessShortcutId_0006
 * @tc.name: InnerProcessShortcutId
 * @tc.desc: test InnerProcessShortcutId
 */
HWTEST_F(BmsDataMgrTest, InnerProcessShortcutId_0006, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo;
    shortcutInfo.id = "$string:11111";
    shortcutInfos.emplace_back(shortcutInfo);
    auto bmsPara = std::make_shared<BmsParam>();
    EXPECT_NE(bmsPara, nullptr);
    if (bmsPara) {
        bundleMgrService_->bmsParam_ = bmsPara;
        bool ret = bmsPara->SaveBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, "100");
        EXPECT_TRUE(ret);
    }
    std::string hapPath;
    bool result = dataMgr_->InnerProcessShortcutId(0, hapPath, shortcutInfos);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CreateAppInstallDir_0001
 * @tc.name: CreateAppInstallDir
 * @tc.desc: test CreateAppInstallDir(int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, CreateAppInstallDir_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = USERID;
    bundleDataMgr.CreateAppInstallDir(userId);
    std::string path = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId);
    EXPECT_EQ(BundleUtil::IsExistDir(path), true);
    std::string appClonePath = path + ServiceConstants::GALLERY_CLONE_PATH;
    EXPECT_EQ(BundleUtil::IsExistDir(appClonePath), true);
}

/**
 * @tc.number: GetFirstInstallBundleInfo_0001
 * @tc.name: GetFirstInstallBundleInfo
 * @tc.desc: test GetFirstInstallBundleInfo(const std::string &bundleName, const int32_t userId,
    FirstInstallBundleInfo &firstInstallBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, GetFirstInstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t userId = 100;
    FirstInstallBundleInfo firstInstallBundleInfo;
    auto ret = bundleDataMgr.GetFirstInstallBundleInfo(bundleName, userId, firstInstallBundleInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: GetFirstInstallBundleInfo_0002
 * @tc.name: GetFirstInstallBundleInfo
 * @tc.desc: test GetFirstInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, GetFirstInstallBundleInfo_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = 100;
    FirstInstallBundleInfo firstInstallBundleInfo;
    bundleDataMgr.firstInstallDataMgr_ = nullptr;
    bool ret = bundleDataMgr.GetFirstInstallBundleInfo(bundleName, userId, firstInstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteFirstInstallBundleInfo_0001
 * @tc.name: DeleteFirstInstallBundleInfo
 * @tc.desc: test DeleteFirstInstallBundleInfo(int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, DeleteFirstInstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 100;
    auto ret = bundleDataMgr.DeleteFirstInstallBundleInfo(userId);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: DeleteFirstInstallBundleInfo_0002
 * @tc.name: DeleteFirstInstallBundleInfo
 * @tc.desc: test DeleteFirstInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, DeleteFirstInstallBundleInfo_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 100;
    FirstInstallBundleInfo firstInstallBundleInfo;
    bundleDataMgr.firstInstallDataMgr_ = nullptr;
    bool ret = bundleDataMgr.DeleteFirstInstallBundleInfo(userId);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RemoveHspModuleByVersionCode_0001
 * @tc.name: RemoveHspModuleByVersionCode
 * @tc.desc: test RemoveHspModuleByVersionCode(int32_t versionCode, InnerBundleInfo &info)
 */
HWTEST_F(BmsDataMgrTest, RemoveHspModuleByVersionCode_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t versionCode = 100;
    InnerBundleInfo info;
    auto ret = bundleDataMgr.RemoveHspModuleByVersionCode(versionCode, info);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: GetCloneAppIndexes_0001
 * @tc.name: GetCloneAppIndexes
 * @tc.desc: test GetCloneAppIndexes(const std::string &bundleName, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, GetCloneAppIndexes_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<int32_t> cloneAppIndexes;
    std::string bundleName = "";
    int32_t userId = Constants::ANY_USERID;
    auto ret = bundleDataMgr.GetCloneAppIndexes(bundleName, userId);
    EXPECT_EQ(ret, cloneAppIndexes);
}

/**
 * @tc.number: QueryLauncherAbilityInfos_0001
 * @tc.name: QueryLauncherAbilityInfos
 * @tc.desc: test QueryLauncherAbilityInfos(
    const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
 */
HWTEST_F(BmsDataMgrTest, QueryLauncherAbilityInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto ret = bundleDataMgr.QueryLauncherAbilityInfos(want, userId, abilityInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.QueryLauncherAbilityInfos(want, userId, abilityInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetLauncherAbilityInfoSync_0001
 * @tc.name: GetLauncherAbilityInfoSync
 * @tc.desc: test GetLauncherAbilityInfoSync(const Want &want, const int32_t userId,
    std::vector<AbilityInfo> &abilityInfos)
 */
HWTEST_F(BmsDataMgrTest, GetLauncherAbilityInfoSync_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto ret = bundleDataMgr.GetLauncherAbilityInfoSync(want, userId, abilityInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetLauncherAbilityInfoSync(want, userId, abilityInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: UpdateRouterInfo_0001
 * @tc.name: UpdateRouterInfo
 * @tc.desc: test UpdateRouterInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, UpdateRouterInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    bundleDataMgr.UpdateRouterInfo(bundleName);
    EXPECT_EQ(bundleDataMgr.bundleInfos_.find(bundleName),  bundleDataMgr.bundleInfos_.end());
}

/**
 * @tc.number: GetInnerBundleInfoWithSandboxByUid_0001
 * @tc.name: GetInnerBundleInfoWithSandboxByUid
 * @tc.desc: test GetInnerBundleInfoWithSandboxByUid(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleInfoWithSandboxByUid_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int uid = 0;
    InnerBundleInfo innerBundleInfo;
    std::string bundleName = "bundleName";
    ErrCode ret = bundleDataMgr.GetInnerBundleInfoWithSandboxByUid(uid, innerBundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: GetInnerBundleInfoWithSandboxByUid_0002
 * @tc.name: GetInnerBundleInfoWithSandboxByUid
 * @tc.desc: test GetInnerBundleInfoWithSandboxByUid(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleInfoWithSandboxByUid_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int uid = 0;
    InnerBundleInfo innerBundleInfo;
    std::string bundleName;
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ErrCode ret = bundleDataMgr.GetInnerBundleInfoWithSandboxByUid(uid, innerBundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: IsDisableState_0001
 * @tc.name: IsDisableState
 * @tc.desc: test IsDisableState(const InstallState state)
 */
HWTEST_F(BmsDataMgrTest, IsDisableState_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bool ret = bundleDataMgr.IsDisableState(InstallState::UPDATING_START);
    EXPECT_EQ(ret, true);

    ret = bundleDataMgr.IsDisableState(InstallState::UNINSTALL_START);
    EXPECT_EQ(ret, true);

    ret = bundleDataMgr.IsDisableState(InstallState::INSTALL_SUCCESS);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: UnregisterBundleEventCallback_0001
 * @tc.name: UnregisterBundleEventCallback
 * @tc.desc: test UnregisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback)
 */
HWTEST_F(BmsDataMgrTest, UnregisterBundleEventCallback_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    sptr<IBundleEventCallback> bundleEventCallback = nullptr;
    bool ret = bundleDataMgr.UnregisterBundleEventCallback(bundleEventCallback);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: RemoveAppInstallDir_0001
 * @tc.name: RemoveAppInstallDir
 * @tc.desc: test RemoveAppInstallDir(int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, RemoveAppInstallDir_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 0;
    std::string path = std::string(ServiceConstants::HAP_COPY_PATH) +
    ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId);
    bundleDataMgr.RemoveAppInstallDir(userId);
    EXPECT_NE(InstalldClient::GetInstance()->RemoveDir(path, BundleDirScene::REMOVE_GALLERY_DOWNLOAD_DIR), ERR_OK);
}

/**
 * @tc.number: GetAppPrivilegeLevel_0001
 * @tc.name: GetAppPrivilegeLevel
 * @tc.desc: test GetAppPrivilegeLevel(const std::string &bundleName, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, GetAppPrivilegeLevel_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    int32_t userId = 0;
    std::string result = bundleDataMgr.GetAppPrivilegeLevel(bundleName, userId);
    EXPECT_EQ(result, "");
}

/**
 * @tc.number: ImplicitQueryExtensionInfos_0001
 * @tc.name: ImplicitQueryExtensionInfos
 * @tc.desc: test ImplicitQueryExtensionInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryExtensionInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    bool result = bundleDataMgr.ImplicitQueryExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0002
 * @tc.name: QueryExtensionAbilityInfos
 * @tc.desc: test QueryExtensionAbilityInfos(const ExtensionAbilityType &extensionType, const int32_t &userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos)
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfos_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool result = bundleDataMgr.QueryExtensionAbilityInfos(ExtensionAbilityType::FORM, userId, extensionInfos);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0003
 * @tc.name: QueryExtensionAbilityInfos
 * @tc.desc: test QueryExtensionAbilityInfos(const ExtensionAbilityType &extensionType, const int32_t &userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos)
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfos_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::ANY_USERID;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool result = bundleDataMgr.QueryExtensionAbilityInfos(ExtensionAbilityType::FORM, userId, extensionInfos);
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0004
 * @tc.name: QueryExtensionAbilityInfos
 * @tc.desc: test QueryExtensionAbilityInfos
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfos_0004, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    uint32_t flags = 0;
    int32_t userId = Constants::ALL_USERID;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    int32_t appIndex = 0;
    ErrCode ret = bundleDataMgr.QueryExtensionAbilityInfos(flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    ExtensionAbilityInfo extensionAbilityInfo;
    extensionInfos.emplace_back(extensionAbilityInfo);
    ret = bundleDataMgr.QueryExtensionAbilityInfos(flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_OK);
    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ret = bundleDataMgr.QueryExtensionAbilityInfos(flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUri_0001
 * @tc.name: QueryExtensionAbilityInfoByUri
 * @tc.desc: test QueryExtensionAbilityInfoByUri(const std::string &uri, int32_t userId,
    ExtensionAbilityInfo &extensionAbilityInfo)
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUri_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "uri";
    int32_t userId = Constants::INVALID_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUri(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUri_0002
 * @tc.name: QueryExtensionAbilityInfoByUri
 * @tc.desc: test QueryExtensionAbilityInfoByUri(const std::string &uri, int32_t userId,
    ExtensionAbilityInfo &extensionAbilityInfo)
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUri_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUri(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);

    uri = "uri";
    result = bundleDataMgr.QueryExtensionAbilityInfoByUri(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);

    uri = "uri:///";
    result = bundleDataMgr.QueryExtensionAbilityInfoByUri(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}
/**
 * @tc.number: AddNewModuleInfo_0001
 * @tc.name: AddNewModuleInfo
 * @tc.desc: test AddNewModuleInfo(
    const std::string &bundleName, const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
 */
HWTEST_F(BmsDataMgrTest, AddNewModuleInfo_0001, Function | SmallTest | Level0)
{
    std::string bundleName = "test";
    InnerBundleInfo newInfo;
    InnerBundleInfo oldInfo;
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto ret = dataMgr->AddNewModuleInfo(bundleName, newInfo, oldInfo);
    EXPECT_FALSE(ret);

    InnerBundleInfo info;
    int32_t versionCode = 10;
    BundleInfo bundleInfo;
    ApplicationInfo applicationInfo;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    dataMgr->installStates_.erase(bundleName);
    ret = dataMgr->AddNewModuleInfo(bundleName, newInfo, oldInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RemoveModuleInfo_0001
 * @tc.name: RemoveModuleInfo
 * @tc.desc: test RemoveModuleInfo(
    const std::string &bundleName, const std::string &modulePackage, InnerBundleInfo &oldInfo,
    bool needSaveStorage)
 */
HWTEST_F(BmsDataMgrTest, RemoveModuleInfo_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    std::string modulePackage = "";
    InnerBundleInfo oldInfo;
    auto ret = bundleDataMgr.RemoveModuleInfo(bundleName, modulePackage, oldInfo, false);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RemoveModuleInfo_0002
 * @tc.name: AddNewModuleInfo
 * @tc.desc: test AddNewModuleInfo(
    const std::string &bundleName, const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
 */
HWTEST_F(BmsDataMgrTest, RemoveModuleInfo_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo oldInfo;
    std::string modulePackage = "";
    std::string bundleName = "test";
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    ApplicationInfo applicationInfo;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    auto ret = dataMgr->RemoveModuleInfo(bundleName, modulePackage, oldInfo, false);
    EXPECT_TRUE(ret);

    dataMgr->installStates_.erase(bundleName);
    ret = dataMgr->RemoveModuleInfo(bundleName, modulePackage, oldInfo, false);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RemoveHspModuleByVersionCode_0002
 * @tc.name: RemoveHspModuleByVersionCode
 * @tc.desc: test RemoveHspModuleByVersionCode(int32_t versionCode, InnerBundleInfo &info)
 */
HWTEST_F(BmsDataMgrTest, RemoveHspModuleByVersionCode_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    int32_t versionCode = 10;
    std::string bundleName = "test";
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    BundleInfo bundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = bundleName;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    auto ret = dataMgr->RemoveHspModuleByVersionCode(versionCode, info);
    EXPECT_TRUE(ret);

    dataMgr->installStates_.erase(bundleName);
    ret = dataMgr->RemoveHspModuleByVersionCode(versionCode, info);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ImplicitQueryCurAbilityInfos_0001
 * @tc.name: ImplicitQueryCurAbilityInfos
 * @tc.desc: test ImplicitQueryCurAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurAbilityInfos_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 10;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    int32_t appIndex = 10;
    auto ret = bundleDataMgr.ImplicitQueryCurAbilityInfos(want, flags, userId, abilityInfos, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ImplicitQueryCurAbilityInfosV9_0001
 * @tc.name: ImplicitQueryCurAbilityInfosV9
 * @tc.desc: test ImplicitQueryCurAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurAbilityInfosV9_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 10;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    int32_t appIndex = 10;
    auto ret = bundleDataMgr.ImplicitQueryCurAbilityInfosV9(want, flags, userId, abilityInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

namespace {
// Builds an installed bundle with one ability whose skill matches the given action/entity,
// installed for USERID and enabled. Cases only vary the application bundle type.
// withEntryModule adds an entry-type module so HasEntry() returns true.
InnerBundleInfo MakeImplicitQueryTestInfo(const std::string &bundleName, BundleType bundleType,
    bool withEntryModule = false)
{
    const std::string abilityName = "MainAbility";
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = abilityName;
    innerAbilityInfo.bundleName = bundleName;
    innerAbilityInfo.moduleName = "entry";
    Skill skill;
    skill.actions = {"action.test.implicitquery.filter"};
    skill.entities = {"entity.test.implicitquery.filter"};
    innerAbilityInfo.skills = {skill};

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertAbilitiesInfo(bundleName + ".entry." + abilityName, innerAbilityInfo);

    if (withEntryModule) {
        InnerModuleInfo innerModuleInfo;
        innerModuleInfo.name = "entry";
        innerModuleInfo.modulePackage = "entry";
        innerModuleInfo.moduleName = "entry";
        innerModuleInfo.isEntry = true;
        innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    }

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    applicationInfo.label = bundleName;
    applicationInfo.enabled = true;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    innerBundleInfo.SetApplicationBundleType(bundleType);
    return innerBundleInfo;
}
}

/**
 * @tc.number: ImplicitQueryAllAbilityInfosV9_0002
 * @tc.name: ImplicitQueryAllAbilityInfosV9
 * @tc.desc: test ImplicitQueryAllAbilityInfosV9 filters cross-app hsp and system hsp
 *     bundles without entry module, keeps system hsp with entry module
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllAbilityInfosV9_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    const std::string sharedBundleName = "com.example.test.crosshsp";
    const std::string serviceHspBundleName = "com.example.test.systemhsp";
    const std::string serviceHspWithEntryBundleName = "com.example.test.systemhspentry";
    const std::string normalBundleName = "com.example.test.normal";
    dataMgr->bundleInfos_[sharedBundleName] =
        MakeImplicitQueryTestInfo(sharedBundleName, BundleType::SHARED);
    dataMgr->bundleInfos_[serviceHspBundleName] =
        MakeImplicitQueryTestInfo(serviceHspBundleName, BundleType::APP_SERVICE_FWK);
    dataMgr->bundleInfos_[serviceHspWithEntryBundleName] =
        MakeImplicitQueryTestInfo(serviceHspWithEntryBundleName, BundleType::APP_SERVICE_FWK, true);
    dataMgr->bundleInfos_[normalBundleName] =
        MakeImplicitQueryTestInfo(normalBundleName, BundleType::APP);

    Want want;
    want.SetAction("action.test.implicitquery.filter");
    want.AddEntity("entity.test.implicitquery.filter");
    std::vector<AbilityInfo> abilityInfos;
    dataMgr->ImplicitQueryAllAbilityInfosV9(want, 0, USERID, abilityInfos, 0);
    EXPECT_EQ(abilityInfos.size(), 2); // normal app + system hsp with entry module
    std::set<std::string> matchedBundles;
    for (const auto &abilityInfo : abilityInfos) {
        matchedBundles.insert(abilityInfo.bundleName);
    }
    EXPECT_EQ(matchedBundles.count(normalBundleName), 1);
    EXPECT_EQ(matchedBundles.count(serviceHspWithEntryBundleName), 1);

    dataMgr->bundleInfos_.erase(sharedBundleName);
    dataMgr->bundleInfos_.erase(serviceHspBundleName);
    dataMgr->bundleInfos_.erase(serviceHspWithEntryBundleName);
    dataMgr->bundleInfos_.erase(normalBundleName);
}

/**
 * @tc.number: ImplicitQueryCurCloneExtensionAbilityInfos_0001
 * @tc.name: ImplicitQueryCurCloneExtensionAbilityInfos
 * @tc.desc: test ImplicitQueryCurCloneExtensionAbilityInfos
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurCloneExtensionAbilityInfos_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    std::vector<ExtensionAbilityInfo> abilityInfos;
    auto ret = bundleDataMgr.ImplicitQueryCurCloneExtensionAbilityInfos(want, 0, USERID, abilityInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ImplicitQueryCurCloneExtensionAbilityInfosV9_0001
 * @tc.name: ImplicitQueryCurCloneExtensionAbilityInfosV9
 * @tc.desc: test ImplicitQueryCurCloneExtensionAbilityInfosV9
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurCloneExtensionAbilityInfosV9_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    std::vector<ExtensionAbilityInfo> abilityInfos;
    auto ret = bundleDataMgr.ImplicitQueryCurCloneExtensionAbilityInfosV9(want, 0, USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PreProcessAnyUserFlag_0001
 * @tc.name: PreProcessAnyUserFlag
 * @tc.desc: test PreProcessAnyUserFlag(const std::string &bundleName,
    int32_t& flags, int32_t &userId) const
 */
HWTEST_F(BmsDataMgrTest, PreProcessAnyUserFlag_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    std::vector<BundleInfo> bundleInfos;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER);
    int32_t userId = 101;
    bundleDataMgr.PreProcessAnyUserFlag(bundleName, flags, userId);
    bool ret = bundleDataMgr.GetBundleInfos(flags, bundleInfos, userId);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: PostProcessAnyUserFlags_0001
 * @tc.name: PostProcessAnyUserFlags
 * @tc.desc: test PostProcessAnyUserFlags(
    int32_t flags, int32_t userId, int32_t originalUserId, BundleInfo &bundleInfo,
    const InnerBundleInfo &innerBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, PostProcessAnyUserFlags_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    int32_t userId = 1000;
    int32_t originalUserId = 100;
    BundleInfo bundleInfo;
    bundleInfo.applicationInfo.applicationFlags = static_cast<int32_t>(ApplicationInfoFlag::FLAG_INSTALLED);
    InnerBundleInfo innerBundleInfo;
    bundleDataMgr.PostProcessAnyUserFlags(flags, userId, originalUserId, bundleInfo, innerBundleInfo);

    flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION) |
                    static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER);
    bundleDataMgr.PostProcessAnyUserFlags(flags, userId, originalUserId, bundleInfo, innerBundleInfo);
    EXPECT_FALSE(innerBundleInfo.HasInnerBundleUserInfo(originalUserId));
}

/**
 * @tc.number: DeleteSharedBundleInfo_0001
 * @tc.name: DeleteSharedBundleInfo
 * @tc.desc: test DeleteSharedBundleInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, DeleteSharedBundleInfo_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    std::string bundleName = "test";
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = bundleName;

    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    auto ret = dataMgr->DeleteSharedBundleInfo(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetModuleUpgradeFlag_0001
 * @tc.name: GetModuleUpgradeFlag
 * @tc.desc: test GetModuleUpgradeFlag(const std::string &bundleName,
    const std::string &moduleName)
 */
HWTEST_F(BmsDataMgrTest, GetModuleUpgradeFlag_0001, Function | SmallTest | Level0)
{
    std::string bundleName = "";
    std::string moduleName = "";
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto ret = dataMgr->GetModuleUpgradeFlag(bundleName, moduleName);
    EXPECT_FALSE(ret);

    InnerBundleInfo info;
    bundleName = "test";
    moduleName = "test";
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    bool ret1 = dataMgr->GetModuleUpgradeFlag(bundleName, moduleName);
    EXPECT_FALSE(ret1);

    dataMgr->bundleInfos_.erase(bundleName);
    bool ret2 = dataMgr->GetModuleUpgradeFlag(bundleName, moduleName);
    EXPECT_FALSE(ret2);
}

/**
 * @tc.number: GetBundleStats_0001
 * @tc.name: GetBundleStats
 * @tc.desc: test GetBundleStats(const std::string &bundleName,
    const int32_t userId, std::vector<int64_t> &bundleStats, const int32_t appIndex,
    const uint32_t statFlag) const
 */
HWTEST_F(BmsDataMgrTest, GetBundleStats_0001, Function | SmallTest | Level0)
{
    std::string bundleName = "test";
    int32_t userId = 100;
    std::vector<int64_t> bundleStats;
    int32_t appIndex = 10;
    uint32_t statFlag = 20;
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    auto ret = dataMgr->GetBundleStats(bundleName, userId, bundleStats, appIndex, statFlag);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: SetAbilityEnabled_0001
 * @tc.name: SetAbilityEnabled
 * @tc.desc: test SetAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex,
    bool isEnabled, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, SetAbilityEnabled_0001, Function | SmallTest | Level0)
{
    ApplicationInfo applicationInfo;
    BundleInfo bundleInfo;
    InnerBundleInfo info;
    std::string bundleName = "test";
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = APP_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    AbilityInfo abilityInfo;
    abilityInfo.bundleName = bundleName;
    int32_t appIndex = 100;
    int32_t userId = 10;
    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(abilityInfo, appIndex, false, userId, stateChanged);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    userId = Constants::ANY_USERID;
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    ret = dataMgr->SetAbilityEnabled(abilityInfo, appIndex, false, userId, stateChanged);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfoV9_0001
 * @tc.name: GetShortcutInfoV9
 * @tc.desc: test GetShortcutInfoV9(
    const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) const
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t userId = 10;
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetShortcutInfoV9(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetShortcutInfoV9(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfoV9_0004
 * @tc.name: GetShortcutInfoV9 with valid userId
 * @tc.desc: test GetShortcutInfoV9 with valid userId,
 *           should return error for non-existent bundle
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_0004, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::string bundleName = "com.test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetShortcutInfoV9(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfoV9_0005
 * @tc.name: GetShortcutInfoV9 with non-existent bundle
 * @tc.desc: test GetShortcutInfoV9 with non-existent bundle,
 *           should return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_0005, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::string bundleName = "com.nonexistent.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetShortcutInfoV9(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfoV9_0006
 * @tc.name: GetShortcutInfoV9 with valid registered userId
 * @tc.desc: test GetShortcutInfoV9 with valid registered userId and non-existent bundle,
 *           should return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_0006, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::string bundleName = "com.test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetShortcutInfoV9(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: UpdatePrivilegeCapability_0001
 * @tc.name: UpdatePrivilegeCapability
 * @tc.desc: test UpdatePrivilegeCapability(
    const std::string &bundleName, const ApplicationInfo &appInfo)
 */
HWTEST_F(BmsDataMgrTest, UpdatePrivilegeCapability_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    ApplicationInfo appInfo;
    bundleDataMgr.UpdatePrivilegeCapability(bundleName, appInfo);
    EXPECT_EQ(bundleName.empty(), true);

    bundleName = "bundleName";
    bundleDataMgr.UpdatePrivilegeCapability(bundleName, appInfo);
    EXPECT_EQ(bundleName.empty(), false);
    EXPECT_EQ(bundleDataMgr.bundleInfos_.find(bundleName), bundleDataMgr.bundleInfos_.end());
}

/**
 * @tc.number: UpdateQuickFixInnerBundleInfo_0001
 * @tc.name: UpdateQuickFixInnerBundleInfo
 * @tc.desc: test UpdateQuickFixInnerBundleInfo(const std::string &bundleName,
    const InnerBundleInfo &innerBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, UpdateQuickFixInnerBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    InnerBundleInfo innerBundleInfo;
    bool ret = bundleDataMgr.UpdateQuickFixInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: GetSharedBundleInfo_0001
 * @tc.name: GetSharedBundleInfo
 * @tc.desc: test GetSharedBundleInfo(const std::string &bundleName,
    const InnerBundleInfo &innerBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, GetSharedBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    std::string moduleName = "moduleName";
    std::vector<SharedBundleInfo> sharedBundles;
    ErrCode ret = bundleDataMgr.GetSharedBundleInfo(bundleName, moduleName, sharedBundles);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetSharedBundleInfo_0101
 * @tc.name: GetSharedBundleInfo
 * @tc.desc: test GetSharedBundleInfo(const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo)
 */
HWTEST_F(BmsDataMgrTest, GetSharedBundleInfo_0101, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t flags = 0;
    BundleInfo bundleInfo;
    ErrCode ret = bundleDataMgr.GetSharedBundleInfo(bundleName, flags, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);

    bundleName = "bundleName";
    ret = bundleDataMgr.GetSharedBundleInfo(bundleName, flags, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: IsPreInstallApp_0001
 * @tc.name: IsPreInstallApp
 * @tc.desc: test IsPreInstallApp(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, IsPreInstallApp_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    bool ret = bundleDataMgr.IsPreInstallApp(bundleName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: IsPreInstallApp_0002
 * @tc.name: IsPreInstallApp
 * @tc.desc: test IsPreInstallApp
 */
HWTEST_F(BmsDataMgrTest, IsPreInstallApp_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    InnerBundleInfo innerBundleInfo;
    EXPECT_NE(innerBundleInfo.baseBundleInfo_, nullptr);
    innerBundleInfo.baseBundleInfo_->isPreInstallApp = true;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bool ret = bundleDataMgr.IsPreInstallApp(bundleName);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: GetProxyDataInfos_0101
 * @tc.name: GetProxyDataInfos
 * @tc.desc: test GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName,
    int32_t userId, std::vector<ProxyData> &proxyDatas)
 */
HWTEST_F(BmsDataMgrTest, GetProxyDataInfos_0101, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName";
    std::string moduleName = "moduleName";
    int32_t userId = Constants::ANY_USERID;
    std::vector<ProxyData> proxyDatas;
    ErrCode ret = bundleDataMgr.GetProxyDataInfos(bundleName, moduleName, userId, proxyDatas);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetAllProxyDataInfos_0001
 * @tc.name: GetAllProxyDataInfos
 * @tc.desc: test GetAllProxyDataInfos(int32_t userId, std::vector<ProxyData> &proxyDatas)
 */
HWTEST_F(BmsDataMgrTest, GetAllProxyDataInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ProxyData> proxyDatas;
    ErrCode ret = bundleDataMgr.GetAllProxyDataInfos(userId, proxyDatas);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetAllBundleStats_0001
 * @tc.name: GetAllBundleStats
 * @tc.desc: test BundleDataMgr::GetAllBundleStats(const int32_t userId, std::vector<int64_t> &bundleStats)
 */
HWTEST_F(BmsDataMgrTest, GetAllBundleStats_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    int32_t userId = Constants::ANY_USERID;
    std::vector<int64_t> bundleStats;
    bool ret = dataMgr->GetAllBundleStats(userId, bundleStats);
    EXPECT_EQ(ret, false);

    std::string bundleName = "test";
    InnerBundleInfo info;
    dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    dataMgr->AddInnerBundleInfo(bundleName, info);
    ret = dataMgr->GetAllBundleStats(userId, bundleStats);
    EXPECT_EQ(ret, false);

    userId = Constants::START_USERID;
    dataMgr->bundleInfos_.clear();
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetApplicationBundleType(BundleType::ATOMIC_SERVICE);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->multiUserIdsSet_.insert(userId);
    ret = dataMgr->GetAllBundleStats(userId, bundleStats);
    dataMgr->multiUserIdsSet_.clear();
    dataMgr->bundleInfos_.clear();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ImplicitQueryCurExtensionInfos_0001
 * @tc.name: ImplicitQueryCurExtensionInfos
 * @tc.desc: test BundleDataMgr::ImplicitQueryCurExtensionInfos(const Want &want, int32_t flags,
    int32_t userId, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurExtensionInfos_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    auto ret = bundleDataMgr.ImplicitQueryCurExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_FALSE(ret);

    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ret = bundleDataMgr.ImplicitQueryCurExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_FALSE(ret);

    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX;
    ret = bundleDataMgr.ImplicitQueryCurExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ImplicitQueryCurExtensionInfos_0002
 * @tc.name: ImplicitQueryCurExtensionInfos
 * @tc.desc: test ImplicitQueryCurExtensionInfos
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurExtensionInfos_0002, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    auto ret = bundleDataMgr.ImplicitQueryCurExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ImplicitQueryAllExtensionInfos_0001
 * @tc.name: ImplicitQueryAllExtensionInfos
 * @tc.desc: test BundleDataMgr::ImplicitQueryAllExtensionInfos(const Want &want, int32_t flags,
    int32_t userId, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllExtensionInfos_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    bundleDataMgr.ImplicitQueryAllExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_TRUE(bundleDataMgr.GetUserId(userId) == Constants::INVALID_USERID);

    userId = Constants::ANY_USERID;
    appIndex = 1001;
    bundleDataMgr.ImplicitQueryAllExtensionInfos(want, flags, userId, infos, appIndex);

    appIndex = 100;
    std::string bundleName = "test";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    bundleDataMgr.ImplicitQueryAllExtensionInfos(want, flags, userId, infos, appIndex);
    EXPECT_TRUE(bundleDataMgr.GetUserId(userId) != Constants::INVALID_USERID);
}

/**
 * @tc.number: ImplicitQueryAllExtensionInfos_0002
 * @tc.name: ImplicitQueryAllExtensionInfos
 * @tc.desc: test ImplicitQueryAllExtensionInfos
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllExtensionInfos_0002, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ErrCode ret = bundleDataMgr.ImplicitQueryAllExtensionInfos(flags, userId, infos, appIndex);
    EXPECT_EQ(ret, ERR_OK);
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ret = bundleDataMgr.ImplicitQueryAllExtensionInfos(flags, userId, infos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: GetExtensionAbilityInfoByTypeName_0001
 * @tc.name: GetExtensionAbilityInfoByTypeName
 * @tc.desc: test BundleDataMgr::GetExtensionAbilityInfoByTypeName(uint32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, const std::string &typeName) const
 */
HWTEST_F(BmsDataMgrTest, GetExtensionAbilityInfoByTypeName_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    uint32_t flags = static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_BY_TYPE_NAME);
    int32_t userId = 100;
    std::vector<ExtensionAbilityInfo> infos;
    std::string typeName = "type_test";
    std::string bundleName = "test";
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.isSystemApp = true;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    bundleDataMgr.GetExtensionAbilityInfoByTypeName(flags, userId, infos, typeName);

    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.name = "test_innerExtensionInfo";
    info.InsertExtensionInfo("test_key", innerExtensionInfo);
    bundleDataMgr.GetExtensionAbilityInfoByTypeName(flags, userId, infos, typeName);
    EXPECT_FALSE(bundleDataMgr.bundleInfos_.empty());
}

/**
 * @tc.number: GetBundleNamesForNewUser_0001
 * @tc.name: GetBundleNamesForNewUser
 * @tc.desc: test GetBundleNamesForNewUser()
 */
HWTEST_F(BmsDataMgrTest, GetBundleNamesForNewUser_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<std::string> result = bundleDataMgr.GetBundleNamesForNewUser();
    EXPECT_EQ(result.empty(), true);
}

/**
 * @tc.number: CreateAppEl5GroupDir_0001
 * @tc.name: CreateAppEl5GroupDir
 * @tc.desc: test CreateAppEl5GroupDir(const std::string &bundleName, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, CreateAppEl5GroupDir_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::INVALID_USERID;
    bundleDataMgr.CreateAppEl5GroupDir(BUNDLE_NAME, userId);
    EXPECT_EQ(bundleDataMgr.bundleInfos_.find(BUNDLE_NAME), bundleDataMgr.bundleInfos_.end());

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(BUNDLE_NAME, innerBundleInfo);
    bundleDataMgr.CreateAppEl5GroupDir(BUNDLE_NAME, userId);
    EXPECT_NE(bundleDataMgr.bundleInfos_.find(BUNDLE_NAME),  bundleDataMgr.bundleInfos_.end());
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0001
 * @tc.name: SetExtNameOrMIMEToApp
 * @tc.desc: test SetExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &extName, const std::string &mimeType)
 */
HWTEST_F(BmsDataMgrTest, SetExtNameOrMIMEToApp_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string moduleName = "moduleName";
    std::string abilityName = "abilityName";
    std::string extName = "";
    std::string mimeType = "";
    ErrCode ret = bundleDataMgr.SetExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(BUNDLE_NAME, innerBundleInfo);
    ret = bundleDataMgr.SetExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_OK);

    extName = "extName";
    ret = bundleDataMgr.SetExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);

    extName = "";
    mimeType = "mimeType";
    ret = bundleDataMgr.SetExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0001
 * @tc.name: DelExtNameOrMIMEToApp
 * @tc.desc: test DelExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &extName, const std::string &mimeType)
 */
HWTEST_F(BmsDataMgrTest, DelExtNameOrMIMEToApp_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string moduleName = "moduleName";
    std::string abilityName = "abilityName";
    std::string extName = "";
    std::string mimeType = "";
    ErrCode ret = bundleDataMgr.DelExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(BUNDLE_NAME, innerBundleInfo);
    ret = bundleDataMgr.DelExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_OK);

    extName = "extName";
    ret = bundleDataMgr.DelExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);

    extName = "";
    mimeType = "mimeType";
    ret = bundleDataMgr.DelExtNameOrMIMEToApp(BUNDLE_NAME, moduleName, abilityName, extName, mimeType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}


/**
 * @tc.number: GetJsonProfile_0001
 * @tc.name: GetJsonProfile
 * @tc.desc: test GetJsonProfile(ProfileType profileType, const std::string &bundleName,
    const std::string &moduleName, std::string &profile, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, GetJsonProfile_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string moduleName = "moduleName";
    std::string profile = "profile";
    int32_t userId = Constants::INVALID_USERID;
    ErrCode ret = bundleDataMgr.GetJsonProfile(ProfileType::INTENT_PROFILE, BUNDLE_NAME,
        moduleName, profile, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(BUNDLE_NAME, innerBundleInfo);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetJsonProfile(ProfileType::INTENT_PROFILE, BUNDLE_NAME,
        moduleName, profile, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleDataMgr.UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GetJsonProfileByExtractor_0001
 * @tc.name: GetJsonProfileByExtractor
 * @tc.desc: empty hapPath, bundle extractor init failed,
 *           return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR
 */
HWTEST_F(BmsDataMgrTest, GetJsonProfileByExtractor_0001, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hapPath = "";
    std::string profilePath = "module.json";
    std::string profile;
    ErrCode ret = bundleDataMgr.GetJsonProfileByExtractor(hapPath, profilePath, profile);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
    EXPECT_TRUE(profile.empty());
}

/**
 * @tc.number: GetJsonProfileByExtractor_0002
 * @tc.name: GetJsonProfileByExtractor
 * @tc.desc: valid hapPath but profile not in HAP,
 *           return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetJsonProfileByExtractor_0002, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hapPath = HAP_FILE_PATH1;
    std::string profilePath = "nonexistent_profile_path.json";
    std::string profile;
    ErrCode ret = bundleDataMgr.GetJsonProfileByExtractor(hapPath, profilePath, profile);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST);
    EXPECT_TRUE(profile.empty());
}

/**
 * @tc.number: GetJsonProfileByExtractor_0003
 * @tc.name: GetJsonProfileByExtractor
 * @tc.desc: valid hapPath with existing profile entry and maxProfileSize = 0 (no limit),
 *           extract successfully, return ERR_OK and non-empty profile
 */
HWTEST_F(BmsDataMgrTest, GetJsonProfileByExtractor_0003, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hapPath = HAP_FILE_PATH1;
    std::string profilePath = "module.json";
    std::string profile;
    ErrCode ret = bundleDataMgr.GetJsonProfileByExtractor(hapPath, profilePath, profile, 0);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(profile.empty());
}

/**
 * @tc.number: GetJsonProfileByExtractor_0004
 * @tc.name: GetJsonProfileByExtractor
 * @tc.desc: maxProfileSize smaller than the real entry size, extract aborted by
 *           the cap, return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR with empty profile
 */
HWTEST_F(BmsDataMgrTest, GetJsonProfileByExtractor_0004, Function | SmallTest | Level2)
{
    BundleDataMgr bundleDataMgr;
    std::string hapPath = HAP_FILE_PATH1;
    std::string profilePath = "module.json";
    std::string profile;
    ErrCode ret = bundleDataMgr.GetJsonProfileByExtractor(hapPath, profilePath, profile, 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
    EXPECT_TRUE(profile.empty());
}

/**
 * @tc.number: GetJsonProfileByExtractor_0005
 * @tc.name: GetJsonProfileByExtractor
 * @tc.desc: maxProfileSize larger than the real entry size, extract successfully,
 *           return ERR_OK and non-empty profile
 */
HWTEST_F(BmsDataMgrTest, GetJsonProfileByExtractor_0005, Function | SmallTest | Level2)
{
    BundleDataMgr bundleDataMgr;
    std::string hapPath = HAP_FILE_PATH1;
    std::string profilePath = "module.json";
    std::string profile;
    size_t maxProfileSize = 100 * 1024 * 1024;
    ErrCode ret = bundleDataMgr.GetJsonProfileByExtractor(hapPath, profilePath, profile, maxProfileSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(profile.empty());
}

/**
 * @tc.number: GetMaxProfileUncompressedSize_001
 * @tc.name: GetMaxProfileUncompressedSize
 * @tc.desc: public static API: returned value is a positive KB-scale fraction of the
 *           available memory; the binding check uses a tolerance because the value and
 *           the reference available memory come from two independent memmgr reads that
 *           may observe fluctuating memory
 */
HWTEST_F(BmsDataMgrTest, GetMaxProfileUncompressedSize_001, Function | SmallTest | Level1)
{
    uint64_t maxProfileSize = BundleExtractor::GetMaxProfileUncompressedSize();
    int32_t availableMemoryKb = 0;
    int32_t memRet = Memory::MemMgrClient::GetInstance().GetAvailableMemory(availableMemoryKb);
    if (maxProfileSize > 0 && memRet == ERR_OK && availableMemoryKb > 0) {
        // maxProfileSize and availableMemoryKb come from two independent memmgr reads;
        // available memory may fluctuate between them, so a strict upper bound would
        // flake. A 2x tolerance absorbs realistic fluctuation while still catching
        // KB/byte dimension regressions (a byte-scale error would exceed it ~1000x).
        // The "0 when memmgr unavailable" branch is intentionally not cross-checked:
        // coupling 0-vs-positive across two reads is inherently flaky.
        EXPECT_LE(maxProfileSize, static_cast<uint64_t>(availableMemoryKb) * 2);
    }
}

/**
 * @tc.number: GetAllJsonProfile_0001
 * @tc.name: GetAllJsonProfile
 * @tc.desc: one bundle with a nonexistent hap fails extraction and is skipped,
 *           profileInfos still contains the other extractable bundle only
 */
HWTEST_F(BmsDataMgrTest, GetAllJsonProfile_0001, Function | SmallTest | Level2)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.multiUserIdsSet_.insert(USERID);
    const std::string badBundleName = "com.example.badhap";
    const std::vector<std::pair<std::string, std::string>> testBundles = {
        { BUNDLE_NAME, HAP_FILE_PATH1 },
        { badBundleName, "/data/test/resource/bms/nonexistent_dir/nonexistent.hap" },
    };
    for (const auto &testBundle : testBundles) {
        InnerBundleInfo innerBundleInfo;
        BundleInfo bundleInfo;
        bundleInfo.name = testBundle.first;
        innerBundleInfo.SetBaseBundleInfo(bundleInfo);
        // GetProfileDataList reads the bundle name from baseApplicationInfo instead of
        // baseBundleInfo.name; leave it empty and the emitted entries carry "".
        ApplicationInfo applicationInfo;
        applicationInfo.bundleName = testBundle.first;
        innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
        InnerBundleUserInfo innerBundleUserInfo;
        innerBundleUserInfo.bundleName = testBundle.first;
        innerBundleUserInfo.bundleUserInfo.userId = USERID;
        innerBundleUserInfo.bundleUserInfo.enabled = true;
        innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
        innerBundleInfo.SetApplicationBundleType(BundleType::APP);
        InnerModuleInfo innerModuleInfo;
        innerModuleInfo.moduleName = MODULE_NAME;
        innerModuleInfo.isEntry = true;
        innerModuleInfo.easyGo = "$profile:main_pages";
        innerModuleInfo.hapPath = testBundle.second;
        innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME, innerModuleInfo);
        bundleDataMgr.bundleInfos_.emplace(testBundle.first, innerBundleInfo);
    }

    std::vector<JsonProfileInfo> profileInfos;
    ErrCode ret = bundleDataMgr.GetAllJsonProfile(ProfileType::EASY_GO_PROFILE, USERID, profileInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(profileInfos.size(), 1);
    EXPECT_EQ(profileInfos[0].bundleName, BUNDLE_NAME);
    EXPECT_FALSE(profileInfos[0].profile.empty());
}

/**
 * @tc.number: GenerateNewUserDataGroupInfos_0001
 * @tc.name: GenerateNewUserDataGroupInfos
 * @tc.desc: test GenerateNewUserDataGroupInfos(const std::string &bundleName, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, GenerateNewUserDataGroupInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "bundleName_test";
    int32_t userId = Constants::INVALID_USERID;
    bundleDataMgr.GenerateNewUserDataGroupInfos(bundleName, userId);
    EXPECT_EQ(bundleDataMgr.bundleInfos_.find(bundleName), bundleDataMgr.bundleInfos_.end());
}

/**
 * @tc.number: GenerateNewUserDataGroupInfos_0002
 * @tc.name: GenerateNewUserDataGroupInfos
 * @tc.desc: test GenerateNewUserDataGroupInfos(const std::string &bundleName, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, GenerateNewUserDataGroupInfos_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    std::string bundleName = "bundleName_test";
    std::string appName = "appName_test";
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = appName;
    ApplicationInfo applicationInfo;
    std::string dataGroupId = "dataGroupId_test";
    DataGroupInfo dataGroupInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    applicationInfo.needAppDetail = false;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    int32_t userId = Constants::ANY_USERID;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, innerBundleInfo);
    bundleDataMgr.GenerateNewUserDataGroupInfos(bundleName, userId);

    auto dataGroupInfos = bundleDataMgr.bundleInfos_.find(bundleName)->second.GetDataGroupInfos();
    EXPECT_EQ(dataGroupInfos.empty(), false);
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: DeleteGroupDirsForException_0001
 * @tc.name: DeleteGroupDirsForException
 * @tc.desc: test DeleteGroupDirsForException(const InnerBundleInfo &oldInfo, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, DeleteGroupDirsForException_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo oldInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = "bundleInfoName";
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = "bundleInfoName";
    applicationInfo.bundleName = "bundleInfoName";
    applicationInfo.needAppDetail = false;
    int32_t userId = Constants::ANY_USERID;
    oldInfo.SetBaseBundleInfo(bundleInfo);
    oldInfo.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState("bundleInfoName", InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo("bundleInfoName", oldInfo);
    bundleDataMgr.DeleteGroupDirsForException(oldInfo, userId);
    EXPECT_NE(bundleDataMgr.bundleInfos_.find(oldInfo.GetBundleName()), bundleDataMgr.bundleInfos_.end());
    bundleDataMgr.UpdateBundleInstallState("bundleInfoName", InstallState::UNINSTALL_START);
}

/**
 * @tc.number: DeleteGroupDirsForException_0002
 * @tc.name: DeleteGroupDirsForException
 * @tc.desc: test DeleteGroupDirsForException(const InnerBundleInfo &oldInfo, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, DeleteGroupDirsForException_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo oldInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = "bundleInfoName";
    bundleInfo.applicationInfo.name = APP_NAME;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.name = "bundleInfoName";
    applicationInfo.bundleName = "bundleInfoName";
    applicationInfo.needAppDetail = false;
    int32_t userId = Constants::ANY_USERID;
    oldInfo.SetBaseBundleInfo(bundleInfo);
    oldInfo.SetBaseApplicationInfo(applicationInfo);
    oldInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bundleDataMgr.UpdateBundleInstallState("bundleInfoName", InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo("bundleInfoName", oldInfo);

    bundleDataMgr.DeleteGroupDirsForException(oldInfo, userId);
    auto ret = bundleDataMgr.bundleInfos_.find(oldInfo.GetBundleName())->second.GetDataGroupInfos();
    EXPECT_EQ(ret.empty(), false);
    bundleDataMgr.UpdateBundleInstallState("bundleInfoName", InstallState::UNINSTALL_START);
}

/**
 * @tc.number: HandleGroupIdAndIndex_0001
 * @tc.name: HandleGroupIdAndIndex
 * @tc.desc: test HandleGroupIdAndIndex(const std::string &bundleName, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, HandleGroupIdAndIndex_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    constexpr int8_t DATA_GROUP_INDEX_START = 1;
    constexpr int32_t DATA_GROUP_INDEX_MAX = 50000;
    std::set<std::string> errorGroupIds = {"group1", "group2"};
    std::map<int32_t, std::string> indexMap = {{100, "existing_group"}};
    std::map<std::string, int32_t> groupIdMap = {{"existing_group", 100}};
    bundleDataMgr.HandleGroupIdAndIndex(errorGroupIds, indexMap, groupIdMap);
    EXPECT_EQ(groupIdMap["existing_group"], 100);

    bundleDataMgr.HandleGroupIdAndIndex(errorGroupIds, indexMap, groupIdMap);
    EXPECT_NE(groupIdMap.find("group1"), groupIdMap.end());
    EXPECT_NE(groupIdMap.find("group2"), groupIdMap.end());

    for (int i = DATA_GROUP_INDEX_START; i < DATA_GROUP_INDEX_MAX; ++i) {
        indexMap[i] = "dummy_group";
    }
    bundleDataMgr.HandleGroupIdAndIndex(errorGroupIds, indexMap, groupIdMap);
    EXPECT_EQ(groupIdMap["group1"], DATA_GROUP_INDEX_START);
}

/**
 * @tc.number: HandleErrorDataGroupInfos_0001
 * @tc.name: HandleErrorDataGroupInfos
 * @tc.desc: test HandleErrorDataGroupInfos(
    const std::map<std::string, int32_t> &groupIdMap,
    const std::map<std::string, std::set<std::string>> &needProcessGroupInfoBundleNames)
 */
HWTEST_F(BmsDataMgrTest, HandleErrorDataGroupInfos_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, int32_t> groupIdMap = {{"group1", 100}};
    std::map<std::string, std::set<std::string>> needBundleNames = {{"invalid_bundle", {"group1"}}};
    bool ret = dataMgr->HandleErrorDataGroupInfos(groupIdMap, needBundleNames);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: HandleErrorDataGroupInfos_0002
 * @tc.name: HandleErrorDataGroupInfos
 * @tc.desc: test HandleErrorDataGroupInfos(
    const std::map<std::string, int32_t> &groupIdMap,
    const std::map<std::string, std::set<std::string>> &needProcessGroupInfoBundleNames)
 */
HWTEST_F(BmsDataMgrTest, HandleErrorDataGroupInfos_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "empty_bundle";
    InnerBundleInfo emptyInfo;
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, emptyInfo);
    EXPECT_EQ(ret2, true);

    std::map<std::string, int32_t> groupIdMap = {{"group1", 100}};
    std::map<std::string, std::set<std::string>> needBundleNames = {{bundleName, {"group1"}}};
    bool ret3 = dataMgr->HandleErrorDataGroupInfos(groupIdMap, needBundleNames);
    EXPECT_EQ(ret3, true);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: HandleErrorDataGroupInfos_0003
 * @tc.name: HandleErrorDataGroupInfos
 * @tc.desc: test HandleErrorDataGroupInfos(
    const std::map<std::string, int32_t> &groupIdMap,
    const std::map<std::string, std::set<std::string>> &needProcessGroupInfoBundleNames)
 */
HWTEST_F(BmsDataMgrTest, HandleErrorDataGroupInfos_0003, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "empty_bundle";
    InnerBundleInfo innerBundleInfo;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);

    std::map<std::string, int32_t> groupIdMap = {{"group1", 100}};
    std::map<std::string, std::set<std::string>> needBundleNames = {{bundleName, {"group1"}}};
    bool ret3 = dataMgr->HandleErrorDataGroupInfos(groupIdMap, needBundleNames);
    EXPECT_EQ(ret3, true);

    needBundleNames[bundleName].erase("group1");
    needBundleNames[bundleName].insert("group2");
    bool ret4 = dataMgr->HandleErrorDataGroupInfos(groupIdMap, needBundleNames);
    EXPECT_EQ(ret4, false);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: HandleErrorDataGroupInfos_0004
 * @tc.name: HandleErrorDataGroupInfos
 * @tc.desc: test HandleErrorDataGroupInfos(
    const std::map<std::string, int32_t> &groupIdMap,
    const std::map<std::string, std::set<std::string>> &needProcessGroupInfoBundleNames)
 */
HWTEST_F(BmsDataMgrTest, HandleErrorDataGroupInfos_0004, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "empty_bundle";
    InnerBundleInfo innerBundleInfo;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);

    std::map<std::string, int32_t> groupIdMap = {{"dataGroupId", 100}};
    std::map<std::string, std::set<std::string>> needBundleNames = {{bundleName, {"dataGroupId"}}};
    bool ret3 = dataMgr->HandleErrorDataGroupInfos(groupIdMap, needBundleNames);
    EXPECT_EQ(ret3, true);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: GetOldAppIds_0001
 * @tc.name: GetOldAppIds
 * @tc.desc: test GetOldAppIds(const std::string &bundleName, std::vector<std::string> &appIds)
 */
HWTEST_F(BmsDataMgrTest, GetOldAppIds_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "bundleName";
    std::vector<std::string> appIds;
    bool ret1 = dataMgr->GetOldAppIds(bundleName, appIds);
    EXPECT_EQ(ret1, false);
}

/**
 * @tc.number: GetOldAppIds_0002
 * @tc.name: GetOldAppIds
 * @tc.desc: test GetOldAppIds(const std::string &bundleName, std::vector<std::string> &appIds)
 */
HWTEST_F(BmsDataMgrTest, GetOldAppIds_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "bundleName";
    InnerBundleInfo innerBundleInfo;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);

    std::vector<std::string> appIds;
    bool ret3 = dataMgr->GetOldAppIds(bundleName, appIds);
    EXPECT_EQ(ret3, true);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: GetBundleNameByAppId_0001
 * @tc.name: GetBundleNameByAppId
 * @tc.desc: test BundleDataMgr::GetBundleNameByAppId(const std::string &appId) const
 */
HWTEST_F(BmsDataMgrTest, GetBundleNameByAppId_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string appId = "";
    std::string bundleName = "";
    auto ret = bundleDataMgr.GetBundleNameByAppId(appId, bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    appId = "test";
    bundleName = "test";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.GetBundleNameByAppId(appId, bundleName);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetDirForAtomicService_0001
 * @tc.name: GetDirForAtomicService
 * @tc.desc: test BundleDataMgr::GetDirForAtomicService(const std::string &bundleName, std::string &dataDir) const
 */
HWTEST_F(BmsDataMgrTest, GetDirForAtomicService_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    std::string dataDir = "";
    auto ret = bundleDataMgr.GetDirForAtomicService(bundleName, dataDir);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_ACCOUNT_INFO_FAILED);
    } else {
        EXPECT_EQ(ret, ERR_OK);
    }
}

/**
 * @tc.number: GetDirForAtomicServiceByUserId_0001
 * @tc.name: GetDirForAtomicServiceByUserId
 * @tc.desc: test BundleDataMgr::GetDirForAtomicServiceByUserId(const std::string &bundleName, int32_t userId,
    AccountSA::OhosAccountInfo &accountInfo, std::string &dataDir) const
 */
HWTEST_F(BmsDataMgrTest, GetDirForAtomicServiceByUserId_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t userId = 10;
    AccountSA::OhosAccountInfo accountInfo;
    std::string dataDir = "";
    auto ret = bundleDataMgr.GetDirForAtomicServiceByUserId(bundleName, userId, accountInfo, dataDir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_ACCOUNT_INFO_FAILED);
}

/**
 * @tc.number: GetDirForApp_0001
 * @tc.name: GetDirForApp
 * @tc.desc: test BundleDataMgr::GetDirForApp(const std::string &bundleName, const int32_t appIndex) const
 */
HWTEST_F(BmsDataMgrTest, GetDirForApp_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t appIndex = 0;
    auto ret = bundleDataMgr.GetDirForApp(bundleName, appIndex);
    EXPECT_EQ(ret, bundleName);

    appIndex = 1;
    ret = bundleDataMgr.GetDirForApp(bundleName, appIndex);
    EXPECT_EQ(ret, "+clone-1+");
}

/**
 * @tc.number: GetDirByBundleNameAndAppIndex_0001
 * @tc.name: GetDirByBundleNameAndAppIndex
 * @tc.desc: test BundleDataMgr::GetDirByBundleNameAndAppIndex(const std::string &bundleName,
    const int32_t appIndex, std::string &dataDir) const
 */
HWTEST_F(BmsDataMgrTest, GetDirByBundleNameAndAppIndex_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t appIndex = -1;
    std::string dataDir = "";
    auto ret = bundleDataMgr.GetDirByBundleNameAndAppIndex(bundleName, appIndex, dataDir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);

    appIndex = 1;
    ret = bundleDataMgr.GetDirByBundleNameAndAppIndex(bundleName, appIndex, dataDir);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleDir_0001
 * @tc.name: GetBundleDir
 * @tc.desc: test BundleDataMgr::GetBundleDir(int32_t userId, BundleType type,
    AccountSA::OhosAccountInfo &accountInfo, BundleDir &bundleDir) const
 */
HWTEST_F(BmsDataMgrTest, GetBundleDir_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 10;
    BundleType type = BundleType::ATOMIC_SERVICE;
    AccountSA::OhosAccountInfo accountInfo;
    BundleDir bundleDir;
    auto ret = bundleDataMgr.GetBundleDir(userId, type, accountInfo, bundleDir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_ACCOUNT_INFO_FAILED);

    type = BundleType::APP;
    ret = bundleDataMgr.GetBundleDir(userId, type, accountInfo, bundleDir);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAllBundleDirs_0001
 * @tc.name: GetAllBundleDirs
 * @tc.desc: test BundleDataMgr::GetAllBundleDirs(int32_t userId, std::vector<BundleDir> &bundleDirs)
 */
HWTEST_F(BmsDataMgrTest, GetAllBundleDirs_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 10;
    std::vector<BundleDir> bundleDirs;
    auto ret = bundleDataMgr.GetAllBundleDirs(userId, bundleDirs);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    std::string bundleName = "test";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.GetAllBundleDirs(userId, bundleDirs);
    EXPECT_EQ(ret, ERR_OK);
}

namespace {
InnerBundleInfo MakeExtensionSandboxBundleInfo(int32_t userId)
{
    InnerBundleInfo info;
    info.baseBundleInfo_->name = BUNDLE_NAME;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.uid = userId * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID;
    info.AddInnerBundleUserInfo(userInfo);
    InnerExtensionInfo extensionInfo;
    extensionInfo.bundleName = BUNDLE_NAME;
    extensionInfo.moduleName = MODULE_NAME;
    extensionInfo.name = "inputMethodExtAbility";
    extensionInfo.type = ExtensionAbilityType::INPUTMETHOD;
    extensionInfo.needCreateSandbox = true;
    info.baseExtensionInfos_.emplace("input-method", extensionInfo);
    return info;
}

std::shared_ptr<BundleDataMgr> MakeExtensionSandboxCallerData(int32_t userId)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->AddUserId(userId);
    dataMgr->AddUserId(userId + 1);
    InnerBundleInfo info = MakeExtensionSandboxBundleInfo(userId);
    InnerBundleUserInfo userInfo;
    info.GetInnerBundleUserInfo(userId, userInfo);
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.userId = userId;
    cloneInfo.uid = userInfo.uid + 1;
    userInfo.cloneInfos.emplace(InnerBundleUserInfo::AppIndexToKey(cloneInfo.appIndex), cloneInfo);
    info.AddInnerBundleUserInfo(userInfo);
    userInfo.bundleUserInfo.userId = userId + 1;
    userInfo.uid += Constants::BASE_USER_RANGE;
    userInfo.cloneInfos.clear();
    info.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, info);
    dataMgr->bundleIdMap_.emplace(Constants::BASE_APP_UID, BUNDLE_NAME);
    dataMgr->bundleIdMap_.emplace(Constants::BASE_APP_UID + 1,
        std::to_string(cloneInfo.appIndex) + ServiceConstants::CLONE_BUNDLE_PREFIX + BUNDLE_NAME);
    return dataMgr;
}
} // namespace

/**
 * @tc.number: GetExtensionSandboxDataDir_0001
 * @tc.name: GetExtensionSandboxDataDir
 * @tc.desc: Verify missing bundle and output clearing behavior.
 */
HWTEST_F(BmsDataMgrTest, GetExtensionSandboxDataDir_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string dir = "stale-dir";
    auto ret = bundleDataMgr.GetExtensionSandboxDataDir("not.installed.bundle",
        "inputMethodExtAbility", Constants::MAIN_APP_INDEX, dir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0002
 * @tc.name: GetExtensionSandboxDataDir
 * @tc.desc: Reject an unknown extension and clear the output.
 */
HWTEST_F(BmsDataMgrTest, GetExtensionSandboxDataDir_0002, TestSize.Level1)
{
    auto dataMgr = MakeExtensionSandboxCallerData(Constants::START_USERID);
    const int32_t savedUid = IPCSkeleton::GetCallingUid();
    ScopeGuard restoreUid([savedUid] { IPCSkeleton::SetCallingUid(savedUid); });
    IPCSkeleton::SetCallingUid(Constants::START_USERID * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID);
    std::string dir = "stale-dir";
    EXPECT_EQ(dataMgr->GetExtensionSandboxDataDir(BUNDLE_NAME, "otherExtension", Constants::MAIN_APP_INDEX, dir),
        ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0003
 * @tc.name: GetExtensionSandboxDataDir
 * @tc.desc: Distinguish invalid indexes from supported instances without an extension directory.
 */
HWTEST_F(BmsDataMgrTest, GetExtensionSandboxDataDir_0003, TestSize.Level1)
{
    auto dataMgr = MakeExtensionSandboxCallerData(Constants::START_USERID);
    int32_t savedUid = IPCSkeleton::GetCallingUid();
    ScopeGuard restoreUid([savedUid] { IPCSkeleton::SetCallingUid(savedUid); });
    IPCSkeleton::SetCallingUid(Constants::START_USERID * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID);
    std::string dir;
    EXPECT_EQ(dataMgr->GetExtensionSandboxDataDir(BUNDLE_NAME,
        "inputMethodExtAbility", Constants::MAIN_APP_INDEX, dir), ERR_OK);
    EXPECT_EQ(dir, "+extension-" + MODULE_NAME + "-inputMethodExtAbility+" + BUNDLE_NAME);
    const int32_t indexesWithoutExtension[] = {ServiceConstants::CLONE_APP_INDEX_MIN,
        Constants::CLI_SANDBOX_APP_INDEX_MIN, Constants::CLI_SANDBOX_APP_INDEX_MAX};
    for (int32_t appIndex : indexesWithoutExtension) {
        dir = "stale-dir";
        EXPECT_EQ(dataMgr->GetExtensionSandboxDataDir(BUNDLE_NAME, "inputMethodExtAbility", appIndex, dir),
            ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
        EXPECT_TRUE(dir.empty());
    }
    EXPECT_EQ(dataMgr->GetExtensionSandboxDataDir(BUNDLE_NAME,
        "inputMethodExtAbility", -1, dir), ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
    EXPECT_TRUE(dir.empty());
    EXPECT_EQ(dataMgr->GetExtensionSandboxDataDir(BUNDLE_NAME,
        "inputMethodExtAbility", Constants::CLI_SANDBOX_APP_INDEX_MAX + 1, dir),
        ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GetExtensionSandboxDataDir_ForCaller_0001
 * @tc.name: GetExtensionSandboxDataDir
 * @tc.desc: Resolve the main and clone callers and reject lookups for clones and empty extension names.
 */
HWTEST_F(BmsDataMgrTest, GetExtensionSandboxDataDir_ForCaller_0001, TestSize.Level1)
{
    int32_t userId = AccountHelper::GetCurrentActiveUserId();
    ASSERT_NE(userId, Constants::INVALID_USERID);
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedDataMgr = service->dataMgr_;
    int32_t savedUid = IPCSkeleton::GetCallingUid();
    ScopeGuard restoreCaller([service, savedDataMgr, savedUid] {
        service->dataMgr_ = savedDataMgr;
        IPCSkeleton::SetCallingUid(savedUid);
    });
    auto dataMgr = MakeExtensionSandboxCallerData(userId);
    service->dataMgr_ = dataMgr;
    BundleMgrHostImpl host;
    std::string dir;
    int32_t mainUid = userId * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID;
    IPCSkeleton::SetCallingUid(mainUid);
    EXPECT_EQ(host.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_OK);
    EXPECT_EQ(dir, "+extension-" + MODULE_NAME + "-inputMethodExtAbility+" + BUNDLE_NAME);
    IPCSkeleton::SetCallingUid(mainUid + 1);
    EXPECT_EQ(host.GetExtensionSandboxDataDir("inputMethodExtAbility", dir),
        ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
    EXPECT_TRUE(dir.empty());
    EXPECT_EQ(host.GetExtensionSandboxDataDir("", dir), ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GetExtensionSandboxDataDir_ForCaller_0002
 * @tc.name: GetExtensionSandboxDataDir
 * @tc.desc: Reject an unregistered user, a caller from another user, or an identity hidden in the current mode.
 */
HWTEST_F(BmsDataMgrTest, GetExtensionSandboxDataDir_ForCaller_0002, TestSize.Level1)
{
    int32_t userId = AccountHelper::GetCurrentActiveUserId();
    ASSERT_NE(userId, Constants::INVALID_USERID);
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedDataMgr = service->dataMgr_;
    int32_t savedUid = IPCSkeleton::GetCallingUid();
    ScopeGuard restoreCaller([service, savedDataMgr, savedUid] {
        service->dataMgr_ = savedDataMgr;
        IPCSkeleton::SetCallingUid(savedUid);
    });
    auto dataMgr = MakeExtensionSandboxCallerData(userId);
    service->dataMgr_ = dataMgr;
    BundleMgrHostImpl host;
    std::string dir;
    int32_t mainUid = userId * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID;
    dataMgr->RemoveUserId(userId);
    IPCSkeleton::SetCallingUid(mainUid);
    dir = "stale-dir";
    EXPECT_EQ(host.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(dir.empty());
    dataMgr->AddUserId(userId);

    IPCSkeleton::SetCallingUid(mainUid + Constants::BASE_USER_RANGE);
    dir = "stale-dir";
    EXPECT_EQ(host.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_BUNDLE_MANAGER_INVALID_UID);
    EXPECT_TRUE(dir.empty());
    dataMgr->tempBundleInfos_.emplace(BUNDLE_NAME, dataMgr->bundleInfos_.at(BUNDLE_NAME));
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    IPCSkeleton::SetCallingUid(mainUid);
    dir = "stale-dir";
    EXPECT_EQ(host.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_BUNDLE_MANAGER_INVALID_UID);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GetExtensionSandboxDataDir_ForCaller_0003
 * @tc.name: GetExtensionSandboxDataDir
 * @tc.desc: Reject the base-user caller even when lookup for the foreground user falls back to it.
 */
HWTEST_F(BmsDataMgrTest, GetExtensionSandboxDataDir_ForCaller_0003, TestSize.Level1)
{
    const int32_t userId = AccountHelper::GetCurrentActiveUserId();
    if (userId < Constants::START_USERID) {
        GTEST_SKIP() << "The base-user fallback requires a foreground application user";
    }
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedDataMgr = service->dataMgr_;
    const int32_t savedUid = IPCSkeleton::GetCallingUid();
    ScopeGuard restoreCaller([service, savedDataMgr, savedUid] {
        service->dataMgr_ = savedDataMgr;
        IPCSkeleton::SetCallingUid(savedUid);
    });
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->AddUserId(Constants::DEFAULT_USERID);
    dataMgr->AddUserId(userId);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, MakeExtensionSandboxBundleInfo(Constants::DEFAULT_USERID));
    dataMgr->bundleIdMap_.emplace(Constants::BASE_APP_UID, BUNDLE_NAME);
    service->dataMgr_ = dataMgr;
    ASSERT_EQ(dataMgr->GetUidByBundleName(BUNDLE_NAME, userId, Constants::MAIN_APP_INDEX), Constants::BASE_APP_UID);
    IPCSkeleton::SetCallingUid(Constants::BASE_APP_UID);
    BundleMgrHostImpl host;
    std::string dir = "stale-dir";
    EXPECT_EQ(host.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_BUNDLE_MANAGER_INVALID_UID);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GreatOrEqualTargetAPIVersion_0001
 * @tc.name: GreatOrEqualTargetAPIVersion
 * @tc.desc: test GreatOrEqualTargetAPIVersion
 */
HWTEST_F(BmsDataMgrTest, GreatOrEqualTargetAPIVersion_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    bool ret = bundleDataMgr.GreatOrEqualTargetAPIVersion(ServiceConstants::API_VERSION_MAX + 1, 0, 0);
    EXPECT_FALSE(ret);
    ret = bundleDataMgr.GreatOrEqualTargetAPIVersion(0, 0, 0);
    EXPECT_FALSE(ret);
    ret = bundleDataMgr.GreatOrEqualTargetAPIVersion(ServiceConstants::API_VERSION_MAX,
        ServiceConstants::API_VERSION_MAX + 1, 0);
    EXPECT_FALSE(ret);
    ret = bundleDataMgr.GreatOrEqualTargetAPIVersion(ServiceConstants::API_VERSION_MAX, -1, 0);
    EXPECT_FALSE(ret);
    ret = bundleDataMgr.GreatOrEqualTargetAPIVersion(ServiceConstants::API_VERSION_MAX,
            ServiceConstants::API_VERSION_MAX, ServiceConstants::API_VERSION_MAX + 1);
    EXPECT_FALSE(ret);
    ret = bundleDataMgr.GreatOrEqualTargetAPIVersion(ServiceConstants::API_VERSION_MAX,
        ServiceConstants::API_VERSION_MAX, -1);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsObtainAbilityInfo_0001
 * @tc.name: IsObtainAbilityInfo
 * @tc.desc: test BundleDataMgr::IsObtainAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo)
 */
HWTEST_F(BmsDataMgrTest, IsObtainAbilityInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t userId = 10;
    AbilityInfo abilityInfo;
    auto ret = bundleDataMgr.IsObtainAbilityInfo(want, userId, abilityInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsObtainAbilityInfo_0002
 * @tc.name: IsObtainAbilityInfo
 * @tc.desc: test BundleDataMgr::IsObtainAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo)
 */
HWTEST_F(BmsDataMgrTest, IsObtainAbilityInfo_0002, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    ElementName element;
    element.SetBundleName(BUNDLE_NAME);
    want.SetElement(element);
    AbilityInfo abilityInfo;
    auto ret = bundleDataMgr.IsObtainAbilityInfo(want, USERID, abilityInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsObtainAbilityInfo_0003
 * @tc.name: IsObtainAbilityInfo
 * @tc.desc: test BundleDataMgr::IsObtainAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo)
 */
HWTEST_F(BmsDataMgrTest, IsObtainAbilityInfo_0003, TestSize.Level1)
{
    InnerBundleInfo info;
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, info);
    Want want;
    ElementName element;
    element.SetBundleName(BUNDLE_NAME);
    want.SetElement(element);
    AbilityInfo abilityInfo;
    bool ret = dataMgr->IsObtainAbilityInfo(want, USERID, abilityInfo);
    EXPECT_TRUE(ret);
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
}

/**
 * @tc.number: IsObtainAbilityInfo_0004
 * @tc.name: IsObtainAbilityInfo
 * @tc.desc: test BundleDataMgr::IsObtainAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo)
 */
HWTEST_F(BmsDataMgrTest, IsObtainAbilityInfo_0004, TestSize.Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = true;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    Want want;
    ElementName element;
    element.SetBundleName(BUNDLE_NAME);
    element.SetAbilityName(ABILITY_NAME);
    want.SetElement(element);
    AbilityInfo abilityInfo;
    auto ret3 = dataMgr->IsObtainAbilityInfo(want, USERID, abilityInfo);
    EXPECT_FALSE(ret3);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GetAllPluginInfo_0001
 * @tc.name: GetAllPluginInfo
 * @tc.desc: test BundleDataMgr::GetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
    std::vector<PluginBundleInfo> &pluginBundleInfos)
 */
HWTEST_F(BmsDataMgrTest, GetAllPluginInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    int32_t userId = 10;
    std::vector<PluginBundleInfo> pluginBundleInfos;
    auto ret = bundleDataMgr.GetAllPluginInfo(hostBundleName, userId, pluginBundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetAllPluginInfo(hostBundleName, userId, pluginBundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(hostBundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(hostBundleName, info);
    ret = bundleDataMgr.GetAllPluginInfo(hostBundleName, userId, pluginBundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: AddPluginInfo_0001
 * @tc.name: AddPluginInfo
 * @tc.desc: test BundleDataMgr::AddPluginInfo(const std::string &bundleName,
    const PluginBundleInfo &pluginBundleInfo, const int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, AddPluginInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test1";
    PluginBundleInfo pluginBundleInfo;
    int32_t userId = 10;
    auto ret = bundleDataMgr.AddPluginInfo(bundleName, pluginBundleInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.AddPluginInfo(bundleName, pluginBundleInfo, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ADD_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: RemovePluginInfo_0001
 * @tc.name: RemovePluginInfo
 * @tc.desc: test RemovePluginInfo(const std::string &bundleName,
    const std::string &pluginBundleName, const int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, RemovePluginInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test1";
    std::string pluginBundleName = "test2";
    int32_t userId = 10;
    auto ret = bundleDataMgr.RemovePluginInfo(bundleName, pluginBundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.RemovePluginInfo(bundleName, pluginBundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: GetPluginBundleInfo_0001
 * @tc.name: GetPluginBundleInfo
 * @tc.desc: test BundleDataMgr::GetPluginBundleInfo(const std::string &hostBundleName,
    const std::string &pluginBundleName, const int32_t userId, PluginBundleInfo &pluginBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, GetPluginBundleInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "";
    std::string pluginBundleName = "test2";
    int32_t userId = 10;
    PluginBundleInfo pluginBundleInfo;
    auto ret = bundleDataMgr.GetPluginBundleInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, false);

    hostBundleName = "test1";
    ret = bundleDataMgr.GetPluginBundleInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, false);

    std::string bundleName = "test1";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.GetPluginBundleInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, false);

    userId = ServiceConstants::NOT_EXIST_USERID;
    ret = bundleDataMgr.GetPluginBundleInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: FetchPluginBundleInfo_0001
 * @tc.name: FetchPluginBundleInfo
 * @tc.desc: test BundleDataMgr::FetchPluginBundleInfo(const std::string &hostBundleName,
    const std::string &pluginBundleName, PluginBundleInfo &pluginBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, FetchPluginBundleInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "";
    std::string pluginBundleName = "test2";
    PluginBundleInfo pluginBundleInfo;
    auto ret = bundleDataMgr.FetchPluginBundleInfo(hostBundleName, pluginBundleName, pluginBundleInfo);
    EXPECT_EQ(ret, false);

    hostBundleName = "test1";
    ret = bundleDataMgr.FetchPluginBundleInfo(hostBundleName, pluginBundleName, pluginBundleInfo);
    EXPECT_EQ(ret, false);

    std::string bundleName = "test1";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.FetchPluginBundleInfo(hostBundleName, pluginBundleName, pluginBundleInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: UpdatePluginBundleInfo_0001
 * @tc.name: UpdatePluginBundleInfo
 * @tc.desc: test BundleDataMgr::UpdatePluginBundleInfo(const std::string &hostBundleName,
    const PluginBundleInfo &pluginBundleInfo)
 */
HWTEST_F(BmsDataMgrTest, UpdatePluginBundleInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    PluginBundleInfo pluginBundleInfo;
    auto ret = bundleDataMgr.UpdatePluginBundleInfo(hostBundleName, pluginBundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    std::string bundleName = "test1";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.UpdatePluginBundleInfo(hostBundleName, pluginBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ADD_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: RemovePluginFromUserInfo_0001
 * @tc.name: RemovePluginFromUserInfo
 * @tc.desc: test BundleDataMgr::RemovePluginFromUserInfo(const std::string &hostBundleName,
    const std::string &pluginBundleName, const int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, RemovePluginFromUserInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    int32_t userId = 10;
    auto ret = bundleDataMgr.RemovePluginFromUserInfo(hostBundleName, pluginBundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    std::string bundleName = "test1";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.RemovePluginFromUserInfo(hostBundleName, pluginBundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: GetPluginAbilityInfo_0001
 * @tc.name: GetPluginAbilityInfo
 * @tc.desc: test BundleDataMgr::GetPluginAbilityInfo(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &pluginModuleName,
    const std::string &pluginAbilityName, const int32_t userId, AbilityInfo &abilityInfo)
 */
HWTEST_F(BmsDataMgrTest, GetPluginAbilityInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    std::string pluginModuleName = "test3";
    std::string pluginAbilityName = "test4";
    int32_t userId = 10;
    AbilityInfo abilityInfo;
    auto ret = bundleDataMgr.GetPluginAbilityInfo(hostBundleName, pluginBundleName,
        pluginModuleName, pluginAbilityName, userId, abilityInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    std::string bundleName = "test1";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.GetPluginAbilityInfo(hostBundleName, pluginBundleName,
        pluginModuleName, pluginAbilityName, userId, abilityInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_GET_PLUGIN_INFO_ERROR);

    userId = ServiceConstants::NOT_EXIST_USERID;
    ret = bundleDataMgr.GetPluginAbilityInfo(hostBundleName, pluginBundleName,
        pluginModuleName, pluginAbilityName, userId, abilityInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_NOT_FOUND);
}

/**
 * @tc.number: GetPluginHapModuleInfo_0001
 * @tc.name: GetPluginHapModuleInfo
 * @tc.desc: test BundleDataMgr::GetPluginHapModuleInfo(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &pluginModuleName, const int32_t userId,
     HapModuleInfo &hapModuleInfo)
 */
HWTEST_F(BmsDataMgrTest, GetPluginHapModuleInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    std::string pluginModuleName = "test3";
    int32_t userId = 10;
    HapModuleInfo hapModuleInfo;
    auto ret = bundleDataMgr.GetPluginHapModuleInfo(hostBundleName, pluginBundleName,
        pluginModuleName, userId, hapModuleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetPluginHapModuleInfo(hostBundleName, pluginBundleName,
        pluginModuleName, userId, hapModuleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    std::string bundleName = "test1";
    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.GetPluginHapModuleInfo(hostBundleName, pluginBundleName,
        pluginModuleName, userId, hapModuleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_GET_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: NotifyPluginEventCallback_0001
 * @tc.name: NotifyPluginEventCallback
 * @tc.desc: test BundleDataMgr::NotifyPluginEventCallback
 */
HWTEST_F(BmsDataMgrTest, NotifyPluginEventCallback_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    OHOS::EventFwk::CommonEventData commonData;
    std::string bundleName = "test";
    sptr<IBundleEventCallback> callback = nullptr;
    bundleDataMgr.pluginCallbackMap_[std::string(Constants::FOUNDATION_PROCESS_NAME)].emplace_back(callback);
    bundleDataMgr.pluginCallbackMap_[bundleName].emplace_back(callback);
    EXPECT_NO_THROW(bundleDataMgr.NotifyPluginEventCallback(commonData, bundleName, false));
}

/**
 * @tc.number: UnregisterPluginEventCallback_0001
 * @tc.name: RegisterPluginEventCallback
 * @tc.desc: test BundleDataMgr::RegisterPluginEventCallback(const sptr<IBundleEventCallback> &pluginEventCallback)
 */
HWTEST_F(BmsDataMgrTest, RegisterPluginEventCallback_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    auto ret = bundleDataMgr.RegisterPluginEventCallback(nullptr, bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: UnregisterPluginEventCallback_0001
 * @tc.name: UnregisterPluginEventCallback
 * @tc.desc: test BundleDataMgr::UnregisterPluginEventCallback(const sptr<IBundleEventCallback> &pluginEventCallback)
 */
HWTEST_F(BmsDataMgrTest, UnregisterPluginEventCallback_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    auto ret = bundleDataMgr.UnregisterPluginEventCallback(nullptr, bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: GetModuleNameByBundleAndAbility_0001
 * @tc.name: GetModuleNameByBundleAndAbility
 * @tc.desc: test GetModuleNameByBundleAndAbility(
    const std::string& bundleName, const std::string& abilityName)
 */
HWTEST_F(BmsDataMgrTest, GetModuleNameByBundleAndAbility_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "";
    std::string abilityName = "";
    auto ret = dataMgr->GetModuleNameByBundleAndAbility(bundleName, abilityName);
    EXPECT_EQ(ret, "");

    bundleName = "bundleName";
    abilityName = "abilityName";
    auto ret1 = dataMgr->GetModuleNameByBundleAndAbility(bundleName, abilityName);
    EXPECT_EQ(ret1, "");

    InnerBundleInfo innerBundleInfo;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = abilityName;
    innerAbilityInfo.moduleName = "moduleName";
    std::map<std::string, InnerAbilityInfo> abilityInfos = {{abilityName, innerAbilityInfo}};
    innerBundleInfo.AddModuleAbilityInfo(abilityInfos);
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bool ret2 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret2, true);
    bool ret3 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret3, true);
    auto ret4 = dataMgr->GetModuleNameByBundleAndAbility(bundleName, "noAbilityName");
    EXPECT_EQ(ret4, "");

    auto ret5 = dataMgr->GetModuleNameByBundleAndAbility(bundleName, abilityName);
    EXPECT_EQ(ret5, "moduleName");
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: SetAdditionalInfo_0001
 * @tc.name: SetAdditionalInfo
 * @tc.desc: test SetAdditionalInfo(
    const std::string& bundleName, const std::string& additionalInfo)
 */
HWTEST_F(BmsDataMgrTest, SetAdditionalInfo_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "bundleName";
    std::string abilityName = "abilityName";
    std::string additionalInfo;
    auto ret = dataMgr->SetAdditionalInfo(bundleName, additionalInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    InnerBundleInfo innerBundleInfo;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = abilityName;
    innerAbilityInfo.moduleName = "moduleName";
    std::map<std::string, InnerAbilityInfo> abilityInfos = {{abilityName, innerAbilityInfo}};
    innerBundleInfo.AddModuleAbilityInfo(abilityInfos);
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bool ret2 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret2, true);
    bool ret3 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret3, true);
    auto ret4 = dataMgr->SetAdditionalInfo(bundleName, additionalInfo);
    EXPECT_EQ(ret4, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    innerBundleInfo.SetApplicationBundleType(BundleType::SHARED);
    auto ret6 = dataMgr->SetAdditionalInfo(bundleName, additionalInfo);
    EXPECT_EQ(ret6, ERR_OK);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: ConvertServiceHspToSharedBundleInfo_0001
 * @tc.name: ConvertServiceHspToSharedBundleInfo
 * @tc.desc: test ConvertServiceHspToSharedBundleInfo(const InnerBundleInfo &innerBundleInfo,
    std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos)
 */
HWTEST_F(BmsDataMgrTest, ConvertServiceHspToSharedBundleInfo_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    std::vector<BaseSharedBundleInfo> baseSharedBundleInfos;
    BundleInfo bundleInfo;
    dataMgr->ConvertServiceHspToSharedBundleInfo(innerBundleInfo, baseSharedBundleInfos);
    auto ret1 = innerBundleInfo.GetAppServiceHspInfo(bundleInfo);
    EXPECT_EQ(ret1, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CreateBundleDataDir_0002
 * @tc.name: CreateBundleDataDir
 * @tc.desc: test CreateBundleDataDir(const InnerBundleInfo &innerBundleInfo,
    std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos)
 */
HWTEST_F(BmsDataMgrTest, CreateBundleDataDir_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    int32_t userId = Constants::INVALID_USERID;
    std::string bundleName = "bundleName";
    InnerBundleInfo innerBundleInfo;
    std::string dataGroupId = "dataGroupId";
    DataGroupInfo dataGroupInfo;
    innerBundleInfo.AddDataGroupInfo(dataGroupId, dataGroupInfo);
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);
    ErrCode ret3 = dataMgr->CreateBundleDataDir(userId);

    EXPECT_EQ(ret3, ERR_OK);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0007
 * @tc.name: DeleteDesktopShortcutInfo
 * @tc.desc: test ErrCode BundleDataMgr::DeleteDesktopShortcutInfo
    (const ShortcutInfo &shortcutInfo, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfo_0007, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    ShortcutInfo shortcutInfo;
    int32_t userId = 10;
    auto ret = bundleDataMgr.DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAllDesktopShortcutInfo_0003
 * @tc.name: GetAllDesktopShortcutInfo
 * @tc.desc: test ErrCode BundleDataMgr::GetAllDesktopShortcutInfo
    (int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
 */
HWTEST_F(BmsDataMgrTest, GetAllDesktopShortcutInfo_0003, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = 10;
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetAllDesktopShortcutInfo(userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetAllDesktopShortcutInfo(userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAllDesktopShortcutInfo_0004
 * @tc.name: GetAllDesktopShortcutInfo
 * @tc.desc: test ErrCode GetAllDesktopShortcutInfo
 */
HWTEST_F(BmsDataMgrTest, GetAllDesktopShortcutInfo_0004, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    bool isIdIllegal = false;
    shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetAllDesktopShortcutInfo(USERID, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
}

/**
 * @tc.number: GetBundleInfosForContinuation_0001
 * @tc.name: GetBundleInfosForContinuation
 * @tc.desc: test oid BundleDataMgr::GetBundleInfosForContinuation
    (std::vector<BundleInfo> &bundleInfos) const
 */
HWTEST_F(BmsDataMgrTest, GetBundleInfosForContinuation_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<BundleInfo> bundleInfos;
    bundleDataMgr.GetBundleInfosForContinuation(bundleInfos);
    EXPECT_TRUE(bundleInfos.empty());

    BundleInfo bundleInfo;
    bundleInfos.push_back(bundleInfo);
    bundleDataMgr.GetBundleInfosForContinuation(bundleInfos);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: GetContinueBundleNames_0001
 * @tc.name: GetContinueBundleNames
 * @tc.desc: test ErrCode BundleDataMgr::GetContinueBundleNames(
    const std::string &continueBundleName, std::vector<std::string> &bundleNames, int32_t userId)
 */
HWTEST_F(BmsDataMgrTest, GetContinueBundleNames_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string continueBundleName = "";
    std::vector<std::string> bundleNames;
    int32_t userId = 10;
    auto ret = bundleDataMgr.GetContinueBundleNames(continueBundleName, bundleNames, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetContinueBundleNames(continueBundleName, bundleNames, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    continueBundleName = "test";
    ret = bundleDataMgr.GetContinueBundleNames(continueBundleName, bundleNames, userId);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(continueBundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(continueBundleName, info);
    ret = bundleDataMgr.GetContinueBundleNames(continueBundleName, bundleNames, userId);
    EXPECT_EQ(ret, ERR_OK);

    bundleDataMgr.bundleInfos_.erase(continueBundleName);
    bundleDataMgr.installStates_.erase(continueBundleName);
}

/**
 * @tc.number: IsBundleInstalled_0001
 * @tc.name: IsBundleInstalled
 * @tc.desc: test ErrCode BundleDataMgr::IsBundleInstalled
    (const std::string &bundleName, int32_t userId, int32_t appIndex, bool &isInstalled)
 */
HWTEST_F(BmsDataMgrTest, IsBundleInstalled_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    int32_t userId = 10;
    int32_t appIndex = 1000;
    bool isInstalled = false;
    auto ret = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX);

    appIndex = 1;
    ret = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo info;
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = bundleName;
    info.SetBaseApplicationInfo(applicationInfo);
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    ret = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret, ERR_OK);

    applicationInfo.bundleType = BundleType::SHARED;;
    info.SetBaseApplicationInfo(applicationInfo);
    appIndex = 0;
    info.CleanInnerBundleUserInfos();
    auto ret1 = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret1, ERR_OK);

    bundleDataMgr.bundleInfos_.erase(bundleName);
    bundleDataMgr.installStates_.erase(bundleName);
}

/**
 * @tc.number: IsBundleInstalled_0002
 * @tc.name: IsBundleInstalled
 * @tc.desc: test ErrCode BundleDataMgr::IsBundleInstalled
    (const std::string &bundleName, int32_t userId, int32_t appIndex, bool &isInstalled)
 */
HWTEST_F(BmsDataMgrTest, IsBundleInstalled_0002, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    int32_t userId = Constants::ANY_USERID;
    int32_t appIndex = 0;
    bool isInstalled = false;

    InnerBundleInfo info;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 10;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    auto ret = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret, ERR_OK);

    info.CleanInnerBundleUserInfos();
    appIndex = 1;
    ret = bundleDataMgr.IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
    EXPECT_EQ(ret, ERR_OK);

    bundleDataMgr.bundleInfos_.erase(bundleName);
    bundleDataMgr.installStates_.erase(bundleName);
}

/**
 * @tc.number: UpdateIsPreInstallApp_0001
 * @tc.name: UpdateIsPreInstallApp
 * @tc.desc: test void BundleDataMgr::UpdateIsPreInstallApp
    (const std::string &bundleName, bool isPreInstallApp)
 */
HWTEST_F(BmsDataMgrTest, UpdateIsPreInstallApp_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    bundleDataMgr.UpdateIsPreInstallApp(bundleName, false);
    EXPECT_TRUE(bundleDataMgr.bundleInfos_.empty());

    InnerBundleInfo info;
    bundleDataMgr.UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bundleDataMgr.AddInnerBundleInfo(bundleName, info);
    bundleDataMgr.UpdateIsPreInstallApp(bundleName, true);
    EXPECT_FALSE(bundleDataMgr.bundleInfos_.empty());

    bundleDataMgr.bundleInfos_.erase(bundleName);
    bundleDataMgr.installStates_.erase(bundleName);
}

/**
 * @tc.number: CreateBundleDataDir_0003
 * @tc.name: CreateBundleDataDir
 * @tc.desc: test CreateBundleDataDir(const InnerBundleInfo &innerBundleInfo,
    std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos)
 */
HWTEST_F(BmsDataMgrTest, CreateBundleDataDir_0003, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    int32_t userId = Constants::ANY_USERID;
    std::string bundleName = "bundleName";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::ANY_USERID;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);
    ErrCode ret3 = dataMgr->CreateBundleDataDir(userId);

    EXPECT_EQ(ret3, ERR_OK);
    dataMgr->bundleInfos_.erase(bundleName);
    dataMgr->installStates_.erase(bundleName);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0001
 * @tc.name: CreateBundleDataDirWithEl
 * @tc.desc: test CreateBundleDataDirWithEl(int32_t userId, DataDirEl dirEl)
 */
HWTEST_F(BmsDataMgrTest, CreateBundleDataDirWithEl_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    int32_t userId = Constants::ANY_USERID;;
    DataDirEl dirEl = DataDirEl::NONE;
    std::string bundleName = "bundleName";
    InnerBundleInfo innerBundleInfo;
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);
    ErrCode ret3 = dataMgr->CreateBundleDataDirWithEl(userId, dirEl);
    EXPECT_EQ(ret3, ERR_OK);

    dirEl = DataDirEl::EL5;
    ErrCode ret4 = dataMgr->CreateBundleDataDirWithEl(userId, dirEl);
    EXPECT_EQ(ret4, ERR_OK);
    dataMgr -> bundleInfos_.erase(bundleName);
    dataMgr -> installStates_.erase(bundleName);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0002
 * @tc.name: CreateBundleDataDirWithEl
 * @tc.desc: test CreateBundleDataDirWithEl(int32_t userId, DataDirEl dirEl)
 */
HWTEST_F(BmsDataMgrTest, CreateBundleDataDirWithEl_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    int32_t userId = Constants::ALL_USERID;;
    DataDirEl dirEl = DataDirEl::NONE;
    std::string bundleName = "bundleName";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    bool ret1 = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    EXPECT_EQ(ret1, true);
    bool ret2 = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    EXPECT_EQ(ret2, true);
    ErrCode ret3 = dataMgr->CreateBundleDataDirWithEl(userId, dirEl);
    EXPECT_EQ(ret3, ERR_OK);

    dirEl = DataDirEl::EL5;
    ErrCode ret4 = dataMgr->CreateBundleDataDirWithEl(userId, dirEl);
    EXPECT_EQ(ret4, ERR_OK);
    dataMgr -> bundleInfos_.erase(bundleName);
    dataMgr -> installStates_.erase(bundleName);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0001
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisible_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    std::string bundleName = "TestShortcut";
    std::string shortcutId = "shortcutId";
    int32_t appIndex = 0;
    int32_t userId = 100;
    bool visible = true;
    BundleDataMgr bundleDataMgr;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, visible);
    EXPECT_NE(result, ERR_OK);

    bool ret = shortcutVisibleDataStorageRdb->SaveStorageShortcutVisibleInfo(
        bundleName, shortcutId, appIndex, userId, shortcutInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0002
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisibleForSelf_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    std::string bundleName = "TestShortcut";
    std::string shortcutId = "shortcutId";
    int32_t appIndex = 0;
    int32_t userId = 100;
    bool visible = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutVisibleDataStorageRdb->rdbDataManager_ = nullptr;
    auto ret = shortcutVisibleDataStorageRdb->
        SaveStorageShortcutVisibleInfo(bundleName, shortcutId, appIndex, userId, shortcutInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0003
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisibleForSelf_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool visible = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, visible);
    EXPECT_EQ(result, ERR_OK);
    bundleDataMgr.shortcutVisibleStorage_->rdbDataManager_ = nullptr;
    result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, false);
    EXPECT_EQ(result, ERR_APPEXECFWK_DB_INSERT_ERROR);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0004
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisibleForSelf_0004, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string bundleName2 = "com.ohos.test";
    std::string shortcutId = "id_test1";
    bool visible = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName2, innerBundleInfo);
    auto result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, visible);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: same contract as GetAllShortcutInfoForSelf_0020 — the map
        // hit fails the user-info cross-check (the resolved bundle is absent
        // from bundleInfos_) and the AT fallback fails fast with INVALID_UID.
        EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_UID);
    } else {
        EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    }
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0005
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisibleForSelf_0005, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test2";
    bool visible = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, visible);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0006
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisibleForSelf_0006, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool visible = true;
    int32_t appIndex = 0;
    int32_t userId = 100;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bundleDataMgr.shortcutVisibleStorage_->
        SaveStorageShortcutVisibleInfo(bundleName, shortcutId, appIndex, userId, shortcutInfo);
    auto result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, visible);
    EXPECT_EQ(result, ERR_OK);
    auto ret = bundleDataMgr.DeleteShortcutVisibleInfo(bundleName, userId, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0007
 * @tc.name: SetShortcutVisibleForSelf
 * @tc.desc: test SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutVisibleForSelf_0007, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool visible = false;
    int32_t appIndex = 0;
    int32_t userId = 100;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bundleDataMgr.shortcutVisibleStorage_->
        SaveStorageShortcutVisibleInfo(bundleName, shortcutId, appIndex, userId, shortcutInfo);
    auto result = bundleDataMgr.SetShortcutVisibleForSelf(shortcutId, visible);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: DeleteShortcutVisibleInfo_0001
 * @tc.name: DeleteShortcutVisibleInfo
 * @tc.desc: test DeleteShortcutVisibleInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, DeleteShortcutVisibleInfo_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    std::string bundleName = "TestShortcut";
    std::string shortcutId = "shortcutId";
    int32_t appIndex = 0;
    int32_t userId = 100;
    bool visible = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;

    bool boolRet = shortcutVisibleDataStorageRdb->SaveStorageShortcutVisibleInfo(
        bundleName, shortcutId, appIndex, userId, shortcutInfo);
    EXPECT_EQ(boolRet, true);

    auto ret = bundleDataMgr.DeleteShortcutVisibleInfo(bundleName, userId, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeleteShortcutVisibleInfo_0002
 * @tc.name: DeleteShortcutVisibleInfo
 * @tc.desc: test DeleteShortcutVisibleInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
 */
HWTEST_F(BmsDataMgrTest, DeleteShortcutVisibleInfo_0002, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = 100;
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.shortcutVisibleStorage_->rdbDataManager_ = nullptr;
    auto ret = bundleDataMgr.DeleteShortcutVisibleInfo(bundleName, userId, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DB_DELETE_ERROR);
}

/**
 * @tc.number: SetShortcutsEnabled_0001
 * @tc.name: SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutsEnabled_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    bool isEnabled = true;
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(invalidShortcuts.empty());
}

/**
 * @tc.number: SetShortcutsEnabled_0002
 * @tc.name: SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutsEnabled_0002, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = true;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(invalidShortcuts.empty());
    bundleDataMgr.shortcutEnabledStorage_->rdbDataManager_ = nullptr;
    result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_APPEXECFWK_DB_INSERT_ERROR);
}

/**
 * @tc.number: SetShortcutsEnabled_0003
 * @tc.name: SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled)
 */
HWTEST_F(BmsDataMgrTest, SetShortcutsEnabled_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfo.id = "error_id";
    shortcutInfos.push_back(shortcutInfo);
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
    EXPECT_EQ(invalidShortcuts.size(), static_cast<size_t>(1));
    auto iter = invalidShortcuts.find(bundleName);
    EXPECT_NE(iter, invalidShortcuts.end());
    if (iter != invalidShortcuts.end()) {
        EXPECT_EQ(iter->second.size(), static_cast<size_t>(1));
        EXPECT_EQ(iter->second[0], "error_id");
    }
}

/**
 * @tc.number: SetShortcutsEnabled_0004
 * @tc.name: SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled with both valid and invalid shortcut infos
 */
HWTEST_F(BmsDataMgrTest, SetShortcutsEnabled_0004, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    ShortcutInfo invalidShortcutInfo = shortcutInfo;
    invalidShortcutInfo.id = "error_id";
    shortcutInfos.push_back(invalidShortcutInfo);
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
    EXPECT_EQ(invalidShortcuts.size(), static_cast<size_t>(1));
    auto iter = invalidShortcuts.find(bundleName);
    EXPECT_NE(iter, invalidShortcuts.end());
    if (iter != invalidShortcuts.end()) {
        EXPECT_EQ(iter->second.size(), static_cast<size_t>(1));
        EXPECT_EQ(iter->second[0], "error_id");
    }
}

/**
 * @tc.number: SetShortcutsEnabled_0005
 * @tc.name: SetShortcutsEnabled with db error and invalid shortcut infos
 * @tc.desc: db insert error takes priority over shortcut id illegal error, invalidShortcuts is still filled
 */
HWTEST_F(BmsDataMgrTest, SetShortcutsEnabled_0005, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = true;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    ShortcutInfo invalidShortcutInfo = shortcutInfo;
    invalidShortcutInfo.id = "error_id";
    shortcutInfos.push_back(invalidShortcutInfo);
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    bundleDataMgr.shortcutEnabledStorage_->rdbDataManager_ = nullptr;
    auto result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_APPEXECFWK_DB_INSERT_ERROR);
    EXPECT_EQ(invalidShortcuts.size(), static_cast<size_t>(1));
    auto iter = invalidShortcuts.find(bundleName);
    EXPECT_NE(iter, invalidShortcuts.end());
    if (iter != invalidShortcuts.end()) {
        EXPECT_EQ(iter->second.size(), static_cast<size_t>(1));
        EXPECT_EQ(iter->second[0], "error_id");
    }
}

/**
 * @tc.number: DeleteShortcutEnabledInfo_0001
 * @tc.name: DeleteShortcutEnabledInfo
 * @tc.desc: test DeleteShortcutEnabledInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, DeleteShortcutEnabledInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    bool isEnabled = false;
    bool boolRet = bundleDataMgr.shortcutEnabledStorage_->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(boolRet, true);

    auto ret = bundleDataMgr.DeleteShortcutEnabledInfo(shortcutInfo.bundleName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeleteShortcutEnabledInfo_0002
 * @tc.name: DeleteShortcutEnabledInfo
 * @tc.desc: test DeleteShortcutEnabledInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, DeleteShortcutEnabledInfo_0002, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.shortcutEnabledStorage_->rdbDataManager_ = nullptr;
    auto ret = bundleDataMgr.DeleteShortcutEnabledInfo(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DB_DELETE_ERROR);
}

/**
 * @tc.number: DeleteShortcutEnabledInfo_0003
 * @tc.name: DeleteShortcutEnabledInfo
 * @tc.desc: test DeleteShortcutEnabledInfo(const std::string &bundleName)
 */
HWTEST_F(BmsDataMgrTest, DeleteShortcutEnabledInfo_0003, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    bool isEnabled = false;
    bool boolRet = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(boolRet, true);

    std::vector<std::string> shortcutIds;
    shortcutIds.push_back(shortcutInfo.id);
    boolRet = shortcutEnabledStorageRdb->DeleteShortcutEnabledInfo(shortcutInfo.bundleName, shortcutIds);
    EXPECT_EQ(boolRet, true);
}

/**
 * @tc.number: DeleteShortcutEnabledInfo_0004
 * @tc.name: DeleteShortcutEnabledInfo
 * @tc.desc: test DeleteShortcutEnabledInfo(const std::string &bundleName,
        const std::vector<std::string> &shortcutIdList)
 */
HWTEST_F(BmsDataMgrTest, DeleteShortcutEnabledInfo_0004, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<std::string> shortcutIdList;
    shortcutIdList.clear();
    auto ret = shortcutEnabledStorageRdb->DeleteShortcutEnabledInfo(bundleName, shortcutIdList);
    EXPECT_EQ(ret, true);
    shortcutEnabledStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutEnabledStorageRdb->DeleteShortcutEnabledInfo(bundleName, shortcutIdList);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: UpdateShortcutEnabledInfo_0001
 * @tc.name: UpdateShortcutEnabledInfo
 * @tc.desc: test UpdateShortcutEnabledInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutEnabledInfo_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutEnabledStorageRdb->rdbDataManager_ = nullptr;
    auto ret = shortcutEnabledStorageRdb->UpdateShortcutEnabledInfo(bundleName, shortcutInfos);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: UpdateShortcutEnabledInfo_0002
 * @tc.name: UpdateShortcutEnabledInfo
 * @tc.desc: test UpdateShortcutEnabledInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutEnabledInfo_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    ASSERT_NE(shortcutEnabledStorageRdb->rdbDataManager_, nullptr);
    shortcutEnabledStorageRdb->rdbDataManager_->bmsRdbConfig_.tableName = "name";

    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    auto ret = shortcutEnabledStorageRdb->UpdateShortcutEnabledInfo(bundleName, shortcutInfos);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: UpdateShortcutEnabledInfo_0003
 * @tc.name: UpdateShortcutEnabledInfo
 * @tc.desc: test UpdateShortcutEnabledInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutEnabledInfo_0003, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    bool isEnabled = false;
    auto ret = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(ret, true);
    ret = shortcutEnabledStorageRdb->UpdateShortcutEnabledInfo(bundleName, shortcutInfos);
    EXPECT_EQ(ret, true);
    shortcutInfos.clear();
    ret = shortcutEnabledStorageRdb->UpdateShortcutEnabledInfo(bundleName, shortcutInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: UpdateShortcutEnabledInfo_0004
 * @tc.name: UpdateShortcutEnabledInfo
 * @tc.desc: test UpdateShortcutEnabledInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutEnabledInfo_0004, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    auto ret = shortcutEnabledStorageRdb->UpdateShortcutEnabledInfo(bundleName, shortcutInfos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: GetShortcutEnabledStatus_0001
 * @tc.name: GetShortcutEnabledStatus
 * @tc.desc: test GetShortcutEnabledStatus
 */
HWTEST_F(BmsDataMgrTest, GetShortcutEnabledStatus_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = true;
    shortcutEnabledStorageRdb->rdbDataManager_ = nullptr;
    auto ret = shortcutEnabledStorageRdb->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: GetShortcutEnabledStatus_0002
 * @tc.name: GetShortcutEnabledStatus
 * @tc.desc: test GetShortcutEnabledStatus
 */
HWTEST_F(BmsDataMgrTest, GetShortcutEnabledStatus_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    ASSERT_NE(shortcutEnabledStorageRdb->rdbDataManager_, nullptr);
    shortcutEnabledStorageRdb->rdbDataManager_->bmsRdbConfig_.tableName = "name";
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = true;
    auto ret = shortcutEnabledStorageRdb->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DB_RESULT_SET_EMPTY);
}

/**
 * @tc.number: GetShortcutEnabledStatus_0003
 * @tc.name: GetShortcutEnabledStatus
 * @tc.desc: test GetShortcutEnabledStatus
 */
HWTEST_F(BmsDataMgrTest, GetShortcutEnabledStatus_0003, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = false;
    auto ret = shortcutEnabledStorageRdb->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(isEnabled, true);
}

/**
 * @tc.number: GetShortcutEnabledStatus_0004
 * @tc.name: GetShortcutEnabledStatus
 * @tc.desc: test GetShortcutEnabledStatus
 */
HWTEST_F(BmsDataMgrTest, GetShortcutEnabledStatus_0004, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = false;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    auto ret = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(ret, true);
    isEnabled = true;
    ret = shortcutEnabledStorageRdb->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(isEnabled, false);
    auto boolRet = shortcutEnabledStorageRdb->DeleteShortcutEnabledInfo(bundleName);
    EXPECT_EQ(boolRet, true);
}

/**
 * @tc.number: FilterShortcutInfosEnabled_0001
 * @tc.name: FilterShortcutInfosEnabled
 * @tc.desc: test FilterShortcutInfosEnabled
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutInfosEnabled_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutEnabledStorageRdb->rdbDataManager_ = nullptr;
    shortcutEnabledStorageRdb->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    EXPECT_EQ(shortcutInfos.empty(), false);
}

/**
 * @tc.number: FilterShortcutInfosEnabled_0002
 * @tc.name: FilterShortcutInfosEnabled
 * @tc.desc: test FilterShortcutInfosEnabled
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutInfosEnabled_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    ASSERT_NE(shortcutEnabledStorageRdb->rdbDataManager_, nullptr);
    shortcutEnabledStorageRdb->rdbDataManager_->bmsRdbConfig_.tableName = "name";
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutEnabledStorageRdb->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    EXPECT_EQ(shortcutInfos.empty(), false);
}

/**
 * @tc.number: FilterShortcutInfosEnabled_0003
 * @tc.name: FilterShortcutInfosEnabled
 * @tc.desc: test FilterShortcutInfosEnabled
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutInfosEnabled_0003, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutEnabledStorageRdb->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    EXPECT_EQ(shortcutInfos.empty(), false);
}

/**
 * @tc.number: FilterShortcutInfosEnabled_0004
 * @tc.name: FilterShortcutInfosEnabled
 * @tc.desc: test FilterShortcutInfosEnabled
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutInfosEnabled_0004, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    bool isEnabled = false;
    auto boolRet = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(boolRet, true);
    shortcutEnabledStorageRdb->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    EXPECT_EQ(shortcutInfos.empty(), true);
    boolRet = shortcutEnabledStorageRdb->DeleteShortcutEnabledInfo(bundleName);
    EXPECT_EQ(boolRet, true);
}

/**
 * @tc.number: SaveStorageShortcutEnabledInfos_0001
 * @tc.name: SaveStorageShortcutEnabledInfos
 * @tc.desc: test SaveStorageShortcutEnabledInfos
 */
HWTEST_F(BmsDataMgrTest, SaveStorageShortcutEnabledInfos_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutEnabledStorageRdb->rdbDataManager_ = nullptr;
    bool isEnabled = false;
    auto ret = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: SaveStorageShortcutEnabledInfos_0002
 * @tc.name: SaveStorageShortcutEnabledInfos
 * @tc.desc: test SaveStorageShortcutEnabledInfos
 */
HWTEST_F(BmsDataMgrTest, SaveStorageShortcutEnabledInfos_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
    ASSERT_NE(shortcutEnabledStorageRdb->rdbDataManager_, nullptr);
    shortcutEnabledStorageRdb->rdbDataManager_->bmsRdbConfig_.tableName = "name";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutEnabledStorageRdb->rdbDataManager_ = nullptr;
    bool isEnabled = false;
    auto ret = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: GetTargetShortcutInfo_0001
 * @tc.name: GetTargetShortcutInfo
 * @tc.desc: test GetTargetShortcutInfo
 */
HWTEST_F(BmsDataMgrTest, GetTargetShortcutInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = Constants::ShortcutSourceType::STATIC_SHORTCUT;
    shortcutInfos.push_back(shortcutInfo);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    ShortcutInfo targetShortcutInfo;
    bool isEnabled = false;
    auto result = bundleDataMgr.shortcutEnabledStorage_->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(isEnabled, true);
    isEnabled = false;
    result = bundleDataMgr.GetTargetShortcutInfo(bundleName, shortcutId, shortcutInfos, targetShortcutInfo);
    EXPECT_EQ(result, ERR_OK);
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    result = bundleDataMgr.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(invalidShortcuts.empty());
    result = bundleDataMgr.GetTargetShortcutInfo(bundleName, shortcutId, shortcutInfos, targetShortcutInfo);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
    std::string errorId = "error_id";
    result = bundleDataMgr.GetTargetShortcutInfo(bundleName, errorId, shortcutInfos, targetShortcutInfo);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
    shortcutInfo.sourceType = Constants::ShortcutSourceType::DYNAMIC_SHORTCUT;
    shortcutInfos.clear();
    shortcutInfos.push_back(shortcutInfo);
    result = bundleDataMgr.GetTargetShortcutInfo(bundleName, shortcutId, shortcutInfos, targetShortcutInfo);
    EXPECT_EQ(result, ERR_OK);
    bundleDataMgr.shortcutEnabledStorage_->rdbDataManager_ = nullptr;
    result = bundleDataMgr.GetTargetShortcutInfo(bundleName, shortcutId, shortcutInfos, targetShortcutInfo);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: OnExtension_0010
 * @tc.name: OnExtension
 * @tc.desc: test OnExtension can backup and restore
 */
HWTEST_F(BmsDataMgrTest, OnExtension_0010, Function | SmallTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    int32_t USERID = 100;
    bool isIdIllegal = false;
    bool ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_TRUE(ret);

    nlohmann::json backupJson = nlohmann::json::array();
    ret = shortcutDataStorageRdb->GetAllTableDataToJson(backupJson);
    EXPECT_TRUE(ret);

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);

    ret = shortcutDataStorageRdb->UpdateAllShortcuts(backupJson);
    EXPECT_TRUE(ret);

    std::vector<ShortcutInfo> vecShortcutInfo;
    shortcutDataStorageRdb->GetAllDesktopShortcutInfo(USERID, vecShortcutInfo);
    EXPECT_GE(vecShortcutInfo.size(), 0);

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: OnExtension_0020
 * @tc.name: test OnExtension
 * @tc.desc: 1.test OnExtension get dbdata failed
 */
HWTEST_F(BmsDataMgrTest, OnExtension_0020, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    nlohmann::json backupJson;
    NativeRdb::AbsRdbPredicates absRdbPredicates("shortcut_info");
    shortcutDataStorageRdb->rdbDataManager_->DeleteData(absRdbPredicates);
    std::shared_ptr<BundleBackupService> bundleBackupService = DelayedSingleton<BundleBackupService>::GetInstance();
    ASSERT_NE(bundleBackupService, nullptr);
    auto ret = bundleBackupService->OnBackup(backupJson);
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(shortcutDataStorageRdb->GetAllTableDataToJson(backupJson), true);
    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    EXPECT_EQ(shortcutDataStorageRdb->GetAllTableDataToJson(backupJson), false);
}

/**
 * @tc.number: OnExtension_0030
 * @tc.name: test OnExtension
 * @tc.desc: 1.test OnExtension update dbdata failed
 */
HWTEST_F(BmsDataMgrTest, OnExtension_0030, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    std::shared_ptr<BundleBackupService> bundleBackupService = DelayedSingleton<BundleBackupService>::GetInstance();
    ASSERT_NE(bundleBackupService, nullptr);
    bundleBackupService->dataMgr_ = std::make_shared<BundleDataMgr>();
    nlohmann::json backupJson;
    auto ret = bundleBackupService->OnRestore(backupJson);
    EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE);
    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    backupJson = nlohmann::json::array();
    EXPECT_EQ(shortcutDataStorageRdb->UpdateAllShortcuts(backupJson), false);
}

/**
 * @tc.number: BundleBackupMgr_0100
 * @tc.name: test BundleBackupMgr
 * @tc.desc: 1.test OnExtension backup
 */
HWTEST_F(BmsDataMgrTest, BundleBackupMgr_0100, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    int32_t USERID = 100;
    bool isIdIllegal = false;
    shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);

    MessageParcel data;
    MessageParcel reply;
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    ASSERT_NE(bundleBackupMgr, nullptr);
    auto ret = bundleBackupMgr->OnBackup(data, reply);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GE(reply.ReadFileDescriptor(), 0);
    std::string resultInfo = reply.ReadString();
    EXPECT_FALSE(resultInfo.empty());
    EXPECT_TRUE(nlohmann::json::accept(resultInfo));

    bool result = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: BundleBackupMgr_0200
 * @tc.name: test BundleBackupMgr
 * @tc.desc: 1.test OnExtension restore with invalid fd
 */
HWTEST_F(BmsDataMgrTest, BundleBackupMgr_0200, Function | MediumTest | Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteFileDescriptor(-1);
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    ASSERT_NE(bundleBackupMgr, nullptr);
    auto ret = bundleBackupMgr->OnRestore(data, reply);
    EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER);
    std::string resultInfo = reply.ReadString();
    ASSERT_TRUE(nlohmann::json::accept(resultInfo));
    auto resultJson = nlohmann::json::parse(resultInfo, nullptr, false, true);
    EXPECT_EQ(resultJson["resultInfo"][0]["errorCode"],
        std::to_string(ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER));
}

/**
 * @tc.number: BundleBackupMgr_0300
 * @tc.name: test BundleBackupMgr
 * @tc.desc: 1.test OnExtension restore with valid fd
 */
HWTEST_F(BmsDataMgrTest, BundleBackupMgr_0300, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    int32_t USERID = 100;
    bool isIdIllegal = false;
    shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);

    std::shared_ptr<BundleBackupService> bundleBackupService = DelayedSingleton<BundleBackupService>::GetInstance();
    ASSERT_NE(bundleBackupService, nullptr);
    bundleBackupService->dataMgr_ = std::make_shared<BundleDataMgr>();
    const char* BACKUP_FILE_PATH = "/data/service/el1/public/bms/bundle_manager_service/backup_config.conf";
    MessageParcel data;
    MessageParcel reply;
    FILE* filePtr = fopen(BACKUP_FILE_PATH, "r");
    EXPECT_NE(filePtr, nullptr);
    int32_t fd = fileno(filePtr);
    data.WriteFileDescriptor(fd);
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    ASSERT_NE(bundleBackupMgr, nullptr);
    auto ret = bundleBackupMgr->OnRestore(data, reply);
    (void)fclose(filePtr);
    EXPECT_EQ(ret, ERR_OK);
    std::string resultInfo = reply.ReadString();
    ASSERT_TRUE(nlohmann::json::accept(resultInfo));
    auto resultJson = nlohmann::json::parse(resultInfo, nullptr, false, true);
    EXPECT_EQ(resultJson["resultInfo"][0]["errorCode"], "0");
    bool result = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: BundleBackupMgr_0400
 * @tc.name: test BundleBackupMgr
 * @tc.desc: 1.test OnRestore with non-regular fd
 */
HWTEST_F(BmsDataMgrTest, BundleBackupMgr_0400, Function | MediumTest | Level1)
{
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    ASSERT_NE(bundleBackupMgr, nullptr);
    int32_t pipeFds[2] = { -1, -1 };
    ASSERT_EQ(pipe(pipeFds), 0);

    MessageParcel data;
    MessageParcel reply;
    EXPECT_TRUE(data.WriteFileDescriptor(pipeFds[0]));
    auto ret = bundleBackupMgr->OnRestore(data, reply);
    (void)close(pipeFds[0]);
    (void)close(pipeFds[1]);
    EXPECT_EQ(ret, ERR_APPEXECFWK_BACKUP_FILE_IO_ERROR);
    std::string resultInfo = reply.ReadString();
    ASSERT_TRUE(nlohmann::json::accept(resultInfo));
    auto resultJson = nlohmann::json::parse(resultInfo, nullptr, false, true);
    EXPECT_EQ(resultJson["resultInfo"][0]["errorCode"],
        std::to_string(ERR_APPEXECFWK_BACKUP_FILE_IO_ERROR));
}

/**
 * @tc.number: BundleBackupMgr_SetReplyCode_0100
 * @tc.name: test SetReplyCode with ERR_OK
 * @tc.desc: 1.test resultInfo json structure generated by SetReplyCode
 */
HWTEST_F(BmsDataMgrTest, BundleBackupMgr_SetReplyCode_0100, Function | MediumTest | Level1)
{
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    ASSERT_NE(bundleBackupMgr, nullptr);
    std::string resultInfo = bundleBackupMgr->SetReplyCode(ERR_OK);
    EXPECT_TRUE(nlohmann::json::accept(resultInfo));
    nlohmann::json resultJson = nlohmann::json::parse(resultInfo, nullptr, false, true);
    ASSERT_FALSE(resultJson.is_null());
    ASSERT_TRUE(resultJson.contains("resultInfo"));
    ASSERT_TRUE(resultJson["resultInfo"].is_array());
    ASSERT_EQ(resultJson["resultInfo"].size(), 1);
    EXPECT_EQ(resultJson["resultInfo"][0]["type"], "ErrorInfo");
    EXPECT_TRUE(resultJson["resultInfo"][0]["errorCode"].is_string());
    EXPECT_EQ(resultJson["resultInfo"][0]["errorCode"], "0");
    EXPECT_EQ(resultJson["resultInfo"][0]["errorInfo"], "");
}

/**
 * @tc.number: BundleBackupMgr_SetReplyCode_0200
 * @tc.name: test SetReplyCode with error code
 * @tc.desc: 1.test resultInfo errorCode serialization with error code
 */
HWTEST_F(BmsDataMgrTest, BundleBackupMgr_SetReplyCode_0200, Function | MediumTest | Level1)
{
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    ASSERT_NE(bundleBackupMgr, nullptr);
    std::string resultInfo = bundleBackupMgr->SetReplyCode(ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER);
    EXPECT_TRUE(nlohmann::json::accept(resultInfo));
    nlohmann::json resultJson = nlohmann::json::parse(resultInfo, nullptr, false, true);
    ASSERT_FALSE(resultJson.is_null());
    ASSERT_TRUE(resultJson.contains("resultInfo"));
    ASSERT_TRUE(resultJson["resultInfo"].is_array());
    ASSERT_EQ(resultJson["resultInfo"].size(), 1);
    EXPECT_EQ(resultJson["resultInfo"][0]["type"], "ErrorInfo");
    EXPECT_TRUE(resultJson["resultInfo"][0]["errorCode"].is_string());
    EXPECT_EQ(resultJson["resultInfo"][0]["errorCode"],
        std::to_string(ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER));
}

/**
 * @tc.number: GetAllExtensionBundleNames_0001
 * @tc.name: GetAllExtensionBundleNames
 * @tc.desc: test GetAllExtensionBundleNames
 */
HWTEST_F(BmsDataMgrTest, GetAllExtensionBundleNames_0001, Function | MediumTest | Level1)
{
    std::vector<ExtensionAbilityType> types = {
        ExtensionAbilityType::INPUTMETHOD,
        ExtensionAbilityType::SHARE,
        ExtensionAbilityType::ACTION
    };
    BundleDataMgr bundleDataMgr;
    auto bundleNames = bundleDataMgr.GetAllExtensionBundleNames(types);
    EXPECT_EQ(bundleNames.size(), 0);
}

/**
 * @tc.number: GetAllExtensionBundleNames_0002
 * @tc.name: GetAllExtensionBundleNames
 * @tc.desc: test GetAllExtensionBundleNames
 */
HWTEST_F(BmsDataMgrTest, GetAllExtensionBundleNames_0002, Function | MediumTest | Level1)
{
    // Create test data
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.type = ExtensionAbilityType::INPUTMETHOD;
    info.InsertExtensionInfo("test.extension", innerExtensionInfo);
    std::shared_lock<std::shared_mutex> lock(dataMgr_->bundleInfoMutex_);
    dataMgr_->bundleInfos_.emplace("test.bundle", info);
    std::vector<ExtensionAbilityType> types = {
        ExtensionAbilityType::INPUTMETHOD,
        ExtensionAbilityType::SHARE,
        ExtensionAbilityType::ACTION
    };
    auto bundleNames = dataMgr_->GetAllExtensionBundleNames(types);
    EXPECT_EQ(bundleNames.size(), 1);
    EXPECT_EQ(bundleNames[0], "test.bundle");
}

/**
 * @tc.number: GetAllShortcutInfoForSelf_0010
 * @tc.name: test GetAllShortcutInfoForSelf
 * @tc.desc: 1.test GetAllShortcutInfoForSelf get bundleName and appIndex failed
 */
HWTEST_F(BmsDataMgrTest, GetAllShortcutInfoForSelf_0010, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    BundleDataMgr bundleDataMgr;
    auto ret = bundleDataMgr.GetAllShortcutInfoForSelf(shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: GetAllShortcutInfoForSelf_0020
 * @tc.name: test GetAllShortcutInfoForSelf
 * @tc.desc: 1.test GetAllShortcutInfoForSelf get bundleInfo failed
 */
HWTEST_F(BmsDataMgrTest, GetAllShortcutInfoForSelf_0020, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    auto ret = bundleDataMgr.GetAllShortcutInfoForSelf(shortcutInfos);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: a map hit that fails the user-info cross-check (the bundle
        // has no persisted user info owning the caller's uid) is treated as
        // unresolvable — the AT fallback fails fast with INVALID_UID instead
        // of degrading to a bundle lookup.
        EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
    } else {
        EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    }
}

/**
 * @tc.number: GetAllShortcutInfoForSelf_0030
 * @tc.name: test GetAllShortcutInfoForSelf
 * @tc.desc: 1.test GetAllShortcutInfoForSelf get shortcut info failed
 */
HWTEST_F(BmsDataMgrTest, GetAllShortcutInfoForSelf_0030, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    bundleDataMgr.bundleInfos_.emplace("fake_bundle", innerBundleInfo);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    auto ret = bundleDataMgr.GetAllShortcutInfoForSelf(shortcutInfos);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: same contract as GetAllShortcutInfoForSelf_0020 — the map
        // hit fails the user-info cross-check and the AT fallback fails fast
        // with INVALID_UID.
        EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
    } else {
        EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    }
}

/**
 * @tc.number: GetAllShortcutInfoForSelf_0040
 * @tc.name: test GetAllShortcutInfoForSelf
 * @tc.desc: 1.test GetAllShortcutInfoForSelf success
 */
HWTEST_F(BmsDataMgrTest, GetAllShortcutInfoForSelf_0040, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    innerBundleInfo.SetIsNewVersion(false);
    // SPM ON: the uid reverse lookup cross-checks the map hit against this
    // user info — without it the call fails fast with INVALID_UID and leaves
    // shortcutInfos empty (the shortcutInfos[0] access below would crash).
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    auto ret = bundleDataMgr.GetAllShortcutInfoForSelf(shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);

    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    shortcutInfo.visible = false;
    shortcutVisibleDataStorageRdb->SaveStorageShortcutVisibleInfo(
        bundleName, shortcutId, 0, 100, shortcutInfo);
    ret = bundleDataMgr.GetAllShortcutInfoForSelf(shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(shortcutInfos[0].visible);
}

/**
 * @tc.number: FilterShortcutJson_0010
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson json which is not array
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0010, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_FALSE(backupJson.is_object());
}

/**
 * @tc.number: FilterShortcutJson_0020
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with invalid bundle name
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0020, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.invalid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
    nlohmann::json backupJson2;
    backupJson2.push_back({{"BUNDLE_NAME", "com.invalid.bundle"}, {"SHORTCUT_ID", "shortcut_002"},
        {"APP_INDEX", 0}, {"USER_ID", 101}});
    bundleDataMgr.FilterShortcutJson(backupJson2);
    EXPECT_EQ(backupJson2.size(), 0);
}

/**
 * @tc.number: FilterShortcutJson_0030
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with invalid userId
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0030, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
}

/**
 * @tc.number: FilterShortcutJson_0040
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with invalid userId
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0040, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
}

/**
 * @tc.number: FilterShortcutJson_0050
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0050, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    std::string bundleName = "com.valid.bundle";
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", -5}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    bool result = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(bundleName);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: FilterShortcutJson_0060
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with clone appIndex
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0060, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 1}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
}

/**
 * @tc.number: FilterShortcutJson_0070
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with invalid json
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0070, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"SHORTCUT_ID", "shortcut_001"}, {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", 1}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", "appIndex"}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", "userId"}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);
}

/**
 * @tc.number: FilterShortcutJson_0080
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with missing SHORTCUT_ID field
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0080, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);
}

/**
 * @tc.number: FilterShortcutJson_0090
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with SHORTCUT_ID of wrong type (not string)
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0090, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", 1},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", true},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);

    backupJson.clear();
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", nullptr},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 0);
}

/**
 * @tc.number: FilterShortcutJson_0100
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with valid SHORTCUT_ID field should be kept
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0100, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
    EXPECT_TRUE(backupJson[0].contains("SHORTCUT_ID"));
    EXPECT_EQ(backupJson[0]["SHORTCUT_ID"].get<std::string>(), "shortcut_001");
}

/**
 * @tc.number: FilterShortcutJson_0110
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with mixed valid and invalid SHORTCUT_ID entries
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0110, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_001"},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"APP_INDEX", 0}, {"USER_ID", 100}});
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", 2},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", "shortcut_002"},
        {"APP_INDEX", 0}, {"USER_ID", 101}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
    EXPECT_EQ(backupJson[0]["SHORTCUT_ID"].get<std::string>(), "shortcut_001");
}

/**
 * @tc.number: FilterShortcutJson_0120
 * @tc.name: test FilterShortcutJson
 * @tc.desc: 1.test FilterShortcutJson with empty SHORTCUT_ID string value should be kept
 */
HWTEST_F(BmsDataMgrTest, FilterShortcutJson_0120, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    nlohmann::json backupJson;
    backupJson.push_back({{"BUNDLE_NAME", "com.valid.bundle"}, {"SHORTCUT_ID", ""},
        {"APP_INDEX", 0}, {"USER_ID", 100}});
    bundleDataMgr.FilterShortcutJson(backupJson);
    EXPECT_EQ(backupJson.size(), 1);
}

/**
 * @tc.number: ProcessCertificate_0001
 * @tc.name: ProcessCertificate
 * @tc.desc: test ProcessCertificate(BundleInfo& bundleInfo, const std::string &bundleName, int32_t flags)
 */
HWTEST_F(BmsDataMgrTest, ProcessCertificate_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO);
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        DeleteAppProvisionInfo(BUNDLE_NAME);
    dataMgr->ProcessCertificate(bundleInfo, BUNDLE_NAME, flags);
    EXPECT_TRUE(bundleInfo.signatureInfo.certificate.empty());
}

/**
 * @tc.number: ProcessCertificate_0002
 * @tc.name: ProcessCertificate
 * @tc.desc: test ProcessCertificate(BundleInfo& bundleInfo, const std::string &bundleName, int32_t flags)
 */
HWTEST_F(BmsDataMgrTest, ProcessCertificate_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleInfo bundleInfo;
    int32_t flags = 0;
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        DeleteAppProvisionInfo(BUNDLE_NAME);
    dataMgr->ProcessCertificate(bundleInfo, BUNDLE_NAME, flags);
    EXPECT_TRUE(bundleInfo.signatureInfo.certificate.empty());
}

/**
 * @tc.number: ProcessCertificate_0003
 * @tc.name: ProcessCertificate
 * @tc.desc: test notBefore/notAfter populated from AppProvisionInfo.validity
 *           when GET_BUNDLE_INFO_WITH_SIGNATURE_INFO flag is set
 */
HWTEST_F(BmsDataMgrTest, ProcessCertificate_0003, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    AppProvisionInfo appProvisionInfo;
    appProvisionInfo.certificate = "test_certificate";
    appProvisionInfo.validity.notBefore = 90000000000;
    appProvisionInfo.validity.notAfter = 99000000000;
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        AddAppProvisionInfo(BUNDLE_NAME, appProvisionInfo);

    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO);
    dataMgr->ProcessCertificate(bundleInfo, BUNDLE_NAME, flags);
    EXPECT_EQ(bundleInfo.signatureInfo.certificate, "test_certificate");
    EXPECT_EQ(bundleInfo.signatureInfo.validity.notBefore, 90000000000);
    EXPECT_EQ(bundleInfo.signatureInfo.validity.notAfter, 99000000000);

    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        DeleteAppProvisionInfo(BUNDLE_NAME);
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0001
 * @tc.name: get app provision info in device with invalid userId
 * @tc.desc: 1. system running normally
 *           2. get app provision info in device of invalid userId
 */
HWTEST_F(BmsDataMgrTest, GetAppProvisionInfoInDevice_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = dataMgr->GetAppProvisionInfoInDevice(BUNDLE_NAME, Constants::INVALID_USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0002
 * @tc.name: get app provision info in device with empty bundleName
 * @tc.desc: 1. system running normally
 *           2. get app provision info in device of empty bundleName
 */
HWTEST_F(BmsDataMgrTest, GetAppProvisionInfoInDevice_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = dataMgr->GetAppProvisionInfoInDevice(EMPTY_STRING, USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(appProvisionInfos.empty());
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0003
 * @tc.name: get app provision info in device of not installed bundle
 * @tc.desc: 1. system running normally
 *           2. get app provision info in device of not installed bundle, returns BUNDLE_NOT_EXIST with empty vector
 */
HWTEST_F(BmsDataMgrTest, GetAppProvisionInfoInDevice_0003, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = dataMgr->GetAppProvisionInfoInDevice("com.not.installed", USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(appProvisionInfos.empty());
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0004
 * @tc.name: get app provision info in device of bundle installed in another user
 * @tc.desc: 1. bundle is installed for user 100 only
 *           2. query provision info with userId 101, returns BUNDLE_NOT_EXIST with empty vector
 */
HWTEST_F(BmsDataMgrTest, GetAppProvisionInfoInDevice_0004, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseBundleInfo_->name = BUNDLE_NAME;
    innerBundleInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    std::string userInfoKey = BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(USERID);
    innerBundleInfo.innerBundleUserInfos_.emplace(userInfoKey, innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    dataMgr->AddUserId(USERID);
    int32_t queryUserId = USERID + 1;
    dataMgr->AddUserId(queryUserId);

    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = dataMgr->GetAppProvisionInfoInDevice(BUNDLE_NAME, queryUserId, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(appProvisionInfos.empty());
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0005
 * @tc.name: get app provision info in device of installed bundle without provision record
 * @tc.desc: 1. bundle is installed for user 100
 *           2. no provision record in AppProvisionInfoManager, returns INTERNAL_ERROR with empty vector
 */
HWTEST_F(BmsDataMgrTest, GetAppProvisionInfoInDevice_0005, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(BUNDLE_NAME);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseBundleInfo_->name = BUNDLE_NAME;
    innerBundleInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    std::string userInfoKey = BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(USERID);
    innerBundleInfo.innerBundleUserInfos_.emplace(userInfoKey, innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    dataMgr->AddUserId(USERID);

    std::vector<AppProvisionInfo> appProvisionInfos;
    dataMgr->GetAppProvisionInfoInDevice(BUNDLE_NAME, USERID, appProvisionInfos);
    EXPECT_TRUE(appProvisionInfos.empty());
}

/**
 * @tc.number: GetAllAppProvisionInfoInDevice_0001
 * @tc.name: get all app provision info in device with invalid userId
 * @tc.desc: 1. system running normally
 *           2. get all app provision info in device of invalid userId
 */
HWTEST_F(BmsDataMgrTest, GetAllAppProvisionInfoInDevice_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = dataMgr->GetAllAppProvisionInfoInDevice(Constants::INVALID_USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetAllAppProvisionInfoInDevice_0002
 * @tc.name: get all app provision info in device of valid userId
 * @tc.desc: 1. system running normally
 *           2. get all app provision info in device of valid userId without installed apps
 */
HWTEST_F(BmsDataMgrTest, GetAllAppProvisionInfoInDevice_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = dataMgr->GetAllAppProvisionInfoInDevice(USERID, appProvisionInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(appProvisionInfos.empty());
}

/**
 * @tc.number: GetAdditionalInfoForAllUser_0001
 * @tc.name: test GetAdditionalInfoForAllUser with bundle not exist
 * @tc.desc: 1. bundle not in bundleInfos_
 *           2. returns ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsDataMgrTest, GetAdditionalInfoForAllUser_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string result;
    ErrCode ret = dataMgr->GetAdditionalInfoForAllUser("com.test.notexist", result);
    EXPECT_THAT(ret, testing::AnyOf(
        ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST,
        ERR_APPEXECFWK_DUAL_MODE_DEVICE_NOT_SUPPORTED));
}

/**
 * @tc.number: SetAdditionalInfo_0002
 * @tc.name: test SetAdditionalInfo with SHARED app success
 * @tc.desc: 1. SHARED app exists in bundleInfos_
 *           2. provision record added, SetAdditionalInfo success
 *           3. returns ERR_OK and GetAdditionalInfo returns the set value
 */
HWTEST_F(BmsDataMgrTest, SetAdditionalInfo_0002, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "com.test.setadd.shared";
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetApplicationBundleType(BundleType::SHARED);
    dataMgr->bundleInfos_[bundleName] = info;
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(bundleName, AppProvisionInfo {});

    std::string additionalInfo = "sharedAdditional";
    ErrCode ret = dataMgr->SetAdditionalInfo(bundleName, additionalInfo);
    EXPECT_EQ(ret, ERR_OK);

    std::string result;
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(bundleName, result);
    EXPECT_EQ(result, additionalInfo);

    dataMgr->bundleInfos_.erase(bundleName);
    DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(bundleName);
}

/**
 * @tc.number: GenerateUuid_0001
 * @tc.name: GenerateUuid
 * @tc.desc: test GenerateUuid
 */
HWTEST_F(BmsDataMgrTest, GenerateUuid_0001, TestSize.Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string uuid1 = dataMgr->GenerateUuid();
    EXPECT_EQ(uuid1.size(), 36);

    std::string uuid2 = dataMgr->GenerateUuid();
    EXPECT_EQ(uuid2.size(), 36);

    EXPECT_NE(uuid1, uuid2);

    std::string key1 = "test";
    std::string uuid3 = dataMgr->GenerateUuidByKey(key1);
    EXPECT_EQ(uuid3.size(), 36);

    std::string key2 = "test";
    std::string uuid4 = dataMgr->GenerateUuidByKey(key2);
    EXPECT_EQ(uuid4.size(), 36);

    EXPECT_EQ(uuid3, uuid4);

    std::string key3 = "test3";
    std::string uuid5 = dataMgr->GenerateUuidByKey(key3);
    EXPECT_EQ(uuid5.size(), 36);
    EXPECT_NE(uuid3, uuid5);
}

/**
 * @tc.number: UpdateDesktopShortcutInfoByBundle_0001
 * @tc.name: UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateDesktopShortcutInfoByBundle_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutDataStorageRdb> shortcutDataStorageRdb = std::make_shared<ShortcutDataStorageRdb>();
    ASSERT_NE(shortcutDataStorageRdb, nullptr);
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    std::vector<ShortcutInfo> vecShortcutInfo;
    vecShortcutInfo.push_back(shortcutInfo);

    auto ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(BUNDLE_NAME, vecShortcutInfo);
    EXPECT_TRUE(ret);

    bool isIdIllegal = false;
    ret = shortcutDataStorageRdb->AddDesktopShortcutInfo(shortcutInfo, USERID, isIdIllegal);
    EXPECT_TRUE(ret);

    ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(shortcutInfo.bundleName, vecShortcutInfo);
    EXPECT_TRUE(ret);

    vecShortcutInfo.clear();
    shortcutInfo.id = "test2";
    vecShortcutInfo.push_back(shortcutInfo);
    ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(shortcutInfo.bundleName, vecShortcutInfo);
    EXPECT_TRUE(ret);

    ret = shortcutDataStorageRdb->DeleteDesktopShortcutInfo(shortcutInfo.bundleName);
    EXPECT_TRUE(ret);

    shortcutDataStorageRdb->rdbDataManager_ = nullptr;
    ret = shortcutDataStorageRdb->UpdateDesktopShortcutInfo(shortcutInfo.bundleName, vecShortcutInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UpdateShortcutInfos_0002
 * @tc.name: UpdateShortcutInfos
 * @tc.desc: test UpdateShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutInfos_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.UpdateShortcutInfos(BUNDLE_NAME);

    std::vector<ShortcutInfo> shortcutInfos;
    bundleDataMgr.GetAllDesktopShortcutInfo(USERID, shortcutInfos);
    EXPECT_EQ(shortcutInfos.size(), 0);

    InnerBundleInfo info;
    bundleDataMgr.bundleInfos_.emplace(BUNDLE_NAME, info);
    bundleDataMgr.UpdateShortcutInfos(BUNDLE_NAME);
    bundleDataMgr.GetAllDesktopShortcutInfo(USERID, shortcutInfos);
    EXPECT_EQ(shortcutInfos.size(), 0);
}

/**
 * @tc.number: UpdateShortcutInfos_0003
 * @tc.name: UpdateShortcutInfos
 * @tc.desc: test UpdateShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutInfos_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool isEnabled = false;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.UpdateShortcutInfos(bundleName);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetIsNewVersion(false);
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorageRdb =
        std::make_shared<ShortcutEnabledDataStorageRdb>();
    ASSERT_NE(shortcutEnabledStorageRdb, nullptr);
   
    auto boolRet = shortcutEnabledStorageRdb->SaveStorageShortcutEnabledInfos(shortcutInfos, isEnabled);
    EXPECT_EQ(boolRet, true);
    auto ret = shortcutEnabledStorageRdb->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(isEnabled, false);
    bundleDataMgr.UpdateShortcutInfos(bundleName);
    ret = shortcutEnabledStorageRdb->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(isEnabled, true);
    innerBundleInfo.InsertShortcutInfos(shortcutId, shortcutInfo);
    bundleDataMgr.bundleInfos_[bundleName] = innerBundleInfo;
    bundleDataMgr.UpdateShortcutInfos(BUNDLE_NAME);
}

/**
 * @tc.number: GetPluginInfo_0001
 * @tc.name: GetPluginInfo
 * @tc.desc: test BundleDataMgr::GetPluginInfo
 */
HWTEST_F(BmsDataMgrTest, GetPluginInfo_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    int32_t userId = 10;
    PluginBundleInfo pluginBundleInfo;
    pluginBundleInfo.pluginBundleName = pluginBundleName;
    auto ret = bundleDataMgr.GetPluginInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    userId = Constants::ANY_USERID;
    ret = bundleDataMgr.GetPluginInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    userId = 100;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = hostBundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleName = hostBundleName;
    info.AddInnerBundleUserInfo(userInfo);
    bundleDataMgr.bundleInfos_.emplace(hostBundleName, info);
    bundleDataMgr.AddUserId(userId);
    ret = bundleDataMgr.GetPluginInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_NOT_FOUND);

    ret = bundleDataMgr.AddPluginInfo(hostBundleName, pluginBundleInfo, userId);
    EXPECT_EQ(ret, ERR_OK);

    PluginBundleInfo newPluginInfo;
    ret = bundleDataMgr.GetPluginInfo(hostBundleName, pluginBundleName, userId, newPluginInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(newPluginInfo.pluginBundleName, pluginBundleName);
}

/**
 * @tc.number: SetBundleUserInfoRemovable_0001
 * @tc.name: SetBundleUserInfoRemovable
 * @tc.desc: test BundleDataMgr::SetBundleUserInfoRemovable
 */
HWTEST_F(BmsDataMgrTest, SetBundleUserInfoRemovable_0001, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.test.bundleName";
    int32_t userId = 100;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    InnerBundleUserInfo innerUserInfo;
    BundleUserInfo userInfo;
    userInfo.userId = userId;
    innerUserInfo.bundleUserInfo = userInfo;
    innerUserInfo.bundleName = bundleName;
    innerUserInfo.isRemovable = true;
    info.AddInnerBundleUserInfo(innerUserInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, info);
    bundleDataMgr.AddUserId(userId);

    bool ret = bundleDataMgr.SetBundleUserInfoRemovable(bundleName, userId, false);
    EXPECT_TRUE(ret);

    InnerBundleUserInfo getUserInfo;
    bundleDataMgr.GetInnerBundleUserInfoByUserId(bundleName, userId, getUserInfo);
    EXPECT_FALSE(getUserInfo.isRemovable);
}

/**
 * @tc.number: SetBundleUserInfoRemovable_0002
 * @tc.name: SetBundleUserInfoRemovable
 * @tc.desc: test BundleDataMgr::SetBundleUserInfoRemovable
 */
HWTEST_F(BmsDataMgrTest, SetBundleUserInfoRemovable_0002, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.test.bundleName";
    int32_t userId = 100;
    bundleDataMgr.AddUserId(userId);
    bool ret = bundleDataMgr.SetBundleUserInfoRemovable(bundleName, userId, false);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetPluginBundlePathForSelf_0010
 * @tc.name: GetPluginBundlePathForSelf
 * @tc.desc: test BundleDataMgr::GetPluginBundlePathForSelf
 */
HWTEST_F(BmsDataMgrTest, GetPluginBundlePathForSelf_0010, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string pluginBundleName = "test2";
    std::string codePath;
    auto ret = bundleDataMgr.GetPluginBundlePathForSelf(pluginBundleName, codePath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: GetPluginBundlePathForSelf_0020
 * @tc.name: GetPluginBundlePathForSelf
 * @tc.desc: test BundleDataMgr::GetPluginBundlePathForSelf
 */
HWTEST_F(BmsDataMgrTest, GetPluginBundlePathForSelf_0020, TestSize.Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    std::string codePath = "/data/app/el1/bundle/com.example.test1/public/+plugins/com.example.test2.123456";
    std::string sandboxPath = "/data/storage/el1/bundle/+plugins/com.example.test2.123456";
    int32_t userId = 100;

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = hostBundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleName = hostBundleName;
    userInfo.uid = 20000001;
    info.AddInnerBundleUserInfo(userInfo);
    bundleDataMgr.bundleInfos_.emplace(hostBundleName, info);
    bundleDataMgr.bundleIdMap_.emplace(1, hostBundleName);
    bundleDataMgr.AddUserId(userId);

    std::string pluginCodePath;
    auto ret = bundleDataMgr.GetPluginBundlePathForSelf(pluginBundleName, pluginCodePath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetPluginBundlePathForSelf_0030
 * @tc.name: GetPluginBundlePathForSelf
 * @tc.desc: test BundleDataMgr::GetPluginBundlePathForSelf
 */
HWTEST_F(BmsDataMgrTest, GetPluginBundlePathForSelf_0030, TestSize.Level1)
{
    std::shared_ptr<BundleMgrHostImpl> bundleMgrHostImpl = std::make_unique<BundleMgrHostImpl>();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    auto bundleDataMgr = bundleMgrHostImpl->GetDataMgrFromService();
    ASSERT_NE(bundleDataMgr, nullptr);
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    std::string codePath = "/data/app/el1/bundle/public/com.example.test1/+plugins/com.example.test2.123456";
    std::string sandboxPath = "/data/storage/el1/bundle/+plugins/com.example.test2.123456";
    PluginBundleInfo pluginBundleInfo;
    pluginBundleInfo.pluginBundleName = pluginBundleName;
    pluginBundleInfo.codePath = codePath;

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = hostBundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    userInfo.uid = 20000001;
    userInfo.bundleName = hostBundleName;
    info.AddInnerBundleUserInfo(userInfo);
    bundleDataMgr->bundleInfos_.emplace(hostBundleName, info);
    bundleDataMgr->bundleIdMap_.emplace(1, hostBundleName);
    bundleDataMgr->AddUserId(USERID);

    auto ret = bundleDataMgr->AddPluginInfo(hostBundleName, pluginBundleInfo, USERID);
    EXPECT_EQ(ret, ERR_OK);

    std::string pluginCodePath;
    ret = bundleMgrHostImpl->GetPluginBundlePathForSelf(pluginBundleName, pluginCodePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(pluginCodePath, sandboxPath);
}

/**
 * @tc.number: GetPluginBundlePathForSelf_0040
 * @tc.name: GetPluginBundlePathForSelf
 * @tc.desc: test BundleDataMgr::GetPluginBundlePathForSelf
 */
HWTEST_F(BmsDataMgrTest, GetPluginBundlePathForSelf_0040, TestSize.Level1)
{
    std::shared_ptr<BundleMgrHostImpl> bundleMgrHostImpl = std::make_unique<BundleMgrHostImpl>();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    auto bundleDataMgr = bundleMgrHostImpl->GetDataMgrFromService();
    ASSERT_NE(bundleDataMgr, nullptr);
    std::string hostBundleName = "test1";
    std::string pluginBundleName = "test2";
    std::string codePath = "/com.example.test1/public/+plugins/com.example.test2.123456";
    PluginBundleInfo pluginBundleInfo;
    pluginBundleInfo.pluginBundleName = pluginBundleName;
    pluginBundleInfo.codePath = codePath;

    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = hostBundleName;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    userInfo.uid = 20000001;
    userInfo.bundleName = hostBundleName;
    info.AddInnerBundleUserInfo(userInfo);
    bundleDataMgr->bundleInfos_.emplace(hostBundleName, info);
    bundleDataMgr->bundleIdMap_.emplace(1, hostBundleName);
    bundleDataMgr->AddUserId(USERID);

    auto ret = bundleDataMgr->AddPluginInfo(hostBundleName, pluginBundleInfo, USERID);
    EXPECT_EQ(ret, ERR_OK);
    std::string pluginCodePath;
    ret = bundleMgrHostImpl->GetPluginBundlePathForSelf(pluginBundleName, pluginCodePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(pluginCodePath, codePath);

    pluginBundleInfo.codePath = "/data/app/el1/bundle/public/";
    ret = bundleDataMgr->AddPluginInfo(hostBundleName, pluginBundleInfo, USERID);
    EXPECT_EQ(ret, ERR_OK);
    ret = bundleMgrHostImpl->GetPluginBundlePathForSelf(pluginBundleName, pluginCodePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(pluginCodePath, pluginBundleInfo.codePath);
}

/**
 * @tc.number: AddDynamicShortcutInfos_0001
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0001, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    int32_t userId = -1;
    BundleDataMgr bundleDataMgr;
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: AddDynamicShortcutInfos_0002
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0002, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    int32_t userId = 100;
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
}

/**
 * @tc.number: AddDynamicShortcutInfos_0003
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0003, Function | MediumTest | Level1)
{
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    int32_t userId = 100;
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: AddDynamicShortcutInfos_0004
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0004, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    int32_t userId = 100;
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetIsNewVersion(false);

    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
}

/**
 * @tc.number: AddDynamicShortcutInfos_0005
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0005, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    int32_t userId = 100;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
}

/**
 * @tc.number: AddDynamicShortcutInfos_0006
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0006, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    int32_t userId = 100;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    ShortcutInfo shortcutInfo2 = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo2.id = "id_test2";
    shortcutInfo2.sourceType = 2;
    shortcutInfos.push_back(shortcutInfo2);
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bool boolRet = bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_TRUE(boolRet);
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);

    result = bundleDataMgr.DeleteShortcutVisibleInfo(bundleName, userId, 0);
    EXPECT_EQ(result, ERR_OK);
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: AddDynamicShortcutInfos_0007
 * @tc.name: AddDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::AddDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, AddDynamicShortcutInfos_0007, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    int32_t userId = 100;
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    ShortcutInfo shortcutInfo2 = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo2.id = "id_test2";
    shortcutInfo2.iconId = 1;
    shortcutInfo2.labelId = 1;
    shortcutInfos.push_back(shortcutInfo2);
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(result, ERR_OK);

    result = bundleDataMgr.DeleteShortcutVisibleInfo(bundleName, userId, 0);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0001
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0001, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = -1;
    BundleDataMgr bundleDataMgr;
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0002
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0002, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = 100;
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0003
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool visible = true;
    int32_t appIndex = 0;
    int32_t userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.enabled = false;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetIsNewVersion(false);
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APPLICATION_DISABLED);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0004
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0004, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    bool visible = true;
    int32_t appIndex = 0;
    int32_t userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetIsNewVersion(false);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {});
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0005
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0005, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool visible = true;
    int32_t appIndex = 0;
    int32_t userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetIsNewVersion(false);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0006
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0006, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test2";
    bool visible = true;
    int32_t appIndex = 0;
    int32_t userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetIsNewVersion(false);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = 2;
    shortcutInfos.push_back(shortcutInfo);
    bool boolRet = bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_TRUE(boolRet);

    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_EQ(result, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);

    result = bundleDataMgr.DeleteShortcutVisibleInfo(bundleName, userId, 0);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: DeleteDynamicShortcutInfos_0007
 * @tc.name: DeleteDynamicShortcutInfos
 * @tc.desc: test BundleDataMgr::DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteDynamicShortcutInfos_0007, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    bool visible = true;
    int32_t appIndex = 0;
    int32_t userId = 100;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.SetIsNewVersion(false);

    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(userId);
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = 2;
    ShortcutInfo shortcutInfo2 = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo2.id = "id_test2";
    shortcutInfo2.sourceType = 2;
    shortcutInfos.push_back(shortcutInfo);
    shortcutInfos.push_back(shortcutInfo2);
    bool boolRet = bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_TRUE(boolRet);

    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    auto result = bundleDataMgr.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId, "id_test2"});
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: GetStorageShortcutInfos_0001
 * @tc.name: test GetStorageShortcutInfos
 * @tc.desc: test GetStorageShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, GetStorageShortcutInfos_0001, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = 100;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    shortcutVisibleDataStorageRdb->rdbDataManager_ = nullptr;
    auto ret = shortcutVisibleDataStorageRdb->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_FALSE(ret);

    ret = shortcutVisibleDataStorageRdb->DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_FALSE(ret);

    shortcutVisibleDataStorageRdb->GetStorageShortcutInfos(bundleName, appIndex, userId, shortcutInfos);
    EXPECT_FALSE(shortcutInfos.empty());
}

/**
 * @tc.number: GetStorageShortcutInfos_0002
 * @tc.name: test GetStorageShortcutInfos
 * @tc.desc: test GetStorageShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, GetStorageShortcutInfos_0002, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = 100;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = 2;
    shortcutInfo.icon = "iconString";
    shortcutInfo.label = "labelString";
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);

    auto ret = shortcutVisibleDataStorageRdb->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_TRUE(ret);
    std::vector<ShortcutInfo> storgeShortcutInfos;
    shortcutVisibleDataStorageRdb->GetStorageShortcutInfos(bundleName, appIndex, userId, storgeShortcutInfos, true);
    EXPECT_EQ(storgeShortcutInfos.size(), 1);

    std::vector<ShortcutInfo> storgeShortcutInfos2;
    ret = shortcutVisibleDataStorageRdb->DeleteDynamicShortcutInfos(bundleName, appIndex, userId, {shortcutId});
    EXPECT_TRUE(ret);
    shortcutVisibleDataStorageRdb->GetStorageShortcutInfos(bundleName, appIndex, userId, storgeShortcutInfos2);
    EXPECT_TRUE(storgeShortcutInfos2.empty());
}

/**
 * @tc.number: GetStorageShortcutInfos_0003
 * @tc.name: test GetStorageShortcutInfos
 * @tc.desc: test GetStorageShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, GetStorageShortcutInfos_0003, Function | MediumTest | Level1)
{
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleDataStorageRdb =
        std::make_shared<ShortcutVisibleDataStorageRdb>();
    ASSERT_NE(shortcutVisibleDataStorageRdb, nullptr);
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = 100;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.icon = "$iconString:123456";
    shortcutInfo.label = "$labelString:123456";
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);

    auto ret = shortcutVisibleDataStorageRdb->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_TRUE(ret);
    std::vector<ShortcutInfo> storgeShortcutInfos;
    shortcutInfo.visible = false;
    storgeShortcutInfos.push_back(shortcutInfo);
    shortcutVisibleDataStorageRdb->GetStorageShortcutInfos(bundleName, appIndex, userId, storgeShortcutInfos);
    ASSERT_EQ(storgeShortcutInfos.size(), 1);
    EXPECT_EQ(storgeShortcutInfos[0].visible, true);

    std::vector<ShortcutInfo> storgeShortcutInfos2;
    shortcutVisibleDataStorageRdb->GetStorageShortcutInfos(bundleName, appIndex, userId, storgeShortcutInfos2);
    EXPECT_TRUE(storgeShortcutInfos2.empty());
}

/**
 * @tc.number: GetStorageShortcutInfos_0004
 * @tc.name: test GetStorageShortcutInfos
 * @tc.desc: test GetStorageShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, GetStorageShortcutInfos_0004, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.hello";
    std::string shortcutId = "id_test1";
    int32_t appIndex = 0;
    int32_t userId = 100;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = 2;
    shortcutInfo.icon = "$iconString:123456";
    shortcutInfo.label = "$labelString:123456";
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    bool result = bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_TRUE(result);
    shortcutInfo.sourceType = 1;
    std::vector<ShortcutInfo> storgeShortcutInfos;
    storgeShortcutInfos.push_back(shortcutInfo);
    bundleDataMgr.shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex, userId, storgeShortcutInfos);
    bundleDataMgr.RemoveInvalidShortcutInfo(storgeShortcutInfos);
    ASSERT_EQ(storgeShortcutInfos.size(), 1);
    EXPECT_EQ(storgeShortcutInfos[0].sourceType, 2);
    result = bundleDataMgr.shortcutVisibleStorage_->DeleteShortcutVisibleInfo(bundleName, userId, 0);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: CheckModuleNameAndAbilityName_0001
 * @tc.name: CheckModuleNameAndAbilityName
 * @tc.desc: test BundleDataMgr::CheckModuleNameAndAbilityName
 */
HWTEST_F(BmsDataMgrTest, CheckModuleNameAndAbilityName_0001, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string hostAbility = "hostAbility";
    std::string moduleName = "test_entry";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    ShortcutInfo shortcutInfo2 = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    shortcutInfos.push_back(shortcutInfo2);
    BundleDataMgr bundleDataMgr;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = hostAbility;
    innerAbilityInfo.moduleName = moduleName;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = moduleName;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertInnerModuleInfo(bundleName, innerModuleInfo);
    innerBundleInfo.InsertAbilitiesInfo(hostAbility, innerAbilityInfo);
    auto result = bundleDataMgr.CheckModuleNameAndAbilityName(shortcutInfos, innerBundleInfo);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckModuleNameAndAbilityName_0002
 * @tc.name: CheckModuleNameAndAbilityName
 * @tc.desc: test BundleDataMgr::CheckModuleNameAndAbilityName
 */
HWTEST_F(BmsDataMgrTest, CheckModuleNameAndAbilityName_0002, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string hostAbility = "hostAbility";
    std::string moduleName = "test_entry";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.hostAbility = "";
    shortcutInfos.push_back(shortcutInfo);
    BundleDataMgr bundleDataMgr;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = moduleName;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertInnerModuleInfo(bundleName, innerModuleInfo);
    auto result = bundleDataMgr.CheckModuleNameAndAbilityName(shortcutInfos, innerBundleInfo);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckModuleNameAndAbilityName_0003
 * @tc.name: CheckModuleNameAndAbilityName
 * @tc.desc: test BundleDataMgr::CheckModuleNameAndAbilityName
 */
HWTEST_F(BmsDataMgrTest, CheckModuleNameAndAbilityName_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    std::string hostAbility = "hostAbility";
    std::string invalidKey = "invalidKey";
    std::string moduleName = "test_entry";
    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfos.push_back(shortcutInfo);
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = moduleName;
    innerBundleInfo.InsertInnerModuleInfo(bundleName, innerModuleInfo);

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = invalidKey;
    innerAbilityInfo.moduleName = moduleName;
    innerBundleInfo.InsertAbilitiesInfo(hostAbility, innerAbilityInfo);
    innerAbilityInfo.name = hostAbility;
    innerAbilityInfo.moduleName = invalidKey;
    innerBundleInfo.InsertAbilitiesInfo(hostAbility, innerAbilityInfo);

    auto result = bundleDataMgr.CheckModuleNameAndAbilityName(shortcutInfos, innerBundleInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: UpdateShortcutInfoResId_0001
 * @tc.name: UpdateShortcutInfoResId
 * @tc.desc: test BundleDataMgr::UpdateShortcutInfoResId
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutInfoResId_0001, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    int32_t userId = 100;
    std::vector<ShortcutInfo> shortcutInfos;
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.UpdateShortcutInfoResId(bundleName, userId);
    bundleDataMgr.shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, -1, userId, shortcutInfos, true);
    EXPECT_TRUE(shortcutInfos.empty());
}

/**
 * @tc.number: UpdateShortcutInfoResId_0002
 * @tc.name: UpdateShortcutInfoResId
 * @tc.desc: test BundleDataMgr::UpdateShortcutInfoResId
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutInfoResId_0002, Function | MediumTest | Level1)
{
    int32_t userId = 100;
    std::string bundleName = "com.ohos.hello";
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = 2;
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);

    bundleDataMgr.UpdateShortcutInfoResId("", userId);
    bundleDataMgr.shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, -1, userId, shortcutInfos, true);
    ASSERT_FALSE(shortcutInfos.empty());
    EXPECT_EQ(shortcutInfos[0].iconId, 0);
    EXPECT_EQ(shortcutInfos[0].labelId, 0);
    bool result = bundleDataMgr.shortcutVisibleStorage_->DeleteShortcutVisibleInfo(bundleName, userId, 0);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: UpdateShortcutInfoResId_0003
 * @tc.name: UpdateShortcutInfoResId
 * @tc.desc: test BundleDataMgr::UpdateShortcutInfoResId
 */
HWTEST_F(BmsDataMgrTest, UpdateShortcutInfoResId_0003, Function | MediumTest | Level1)
{
    int32_t userId = 100;
    std::string bundleName = "com.ohos.hello";
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    shortcutInfo.sourceType = 2;
    shortcutInfo.labelId = 1;
    shortcutInfo.iconId = 1;
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    EXPECT_NE(bundleDataMgr.shortcutVisibleStorage_, nullptr);
    bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);

    bundleDataMgr.UpdateShortcutInfoResId(bundleName, userId);
    bundleDataMgr.shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, -1, userId, shortcutInfos, true);
    ASSERT_FALSE(shortcutInfos.empty());
    EXPECT_EQ(shortcutInfos[0].iconId, 1);
    EXPECT_EQ(shortcutInfos[0].labelId, 1);

    shortcutInfos.clear();
    shortcutInfo.icon = "";
    shortcutInfo.labelId = 0;
    shortcutInfos.push_back(shortcutInfo);
    bundleDataMgr.shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId);
    bundleDataMgr.UpdateShortcutInfoResId(bundleName, userId);
    bundleDataMgr.shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, -1, userId, shortcutInfos, true);
    EXPECT_EQ(shortcutInfos[0].iconId, 1);
    EXPECT_EQ(shortcutInfos[0].labelId, 0);
    bool result = bundleDataMgr.shortcutVisibleStorage_->DeleteShortcutVisibleInfo(bundleName, userId, 0);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: GetUninstallBundleInfoWithUserAndAppIndex_0001
 * @tc.name: GetUninstallBundleInfoWithUserAndAppIndex
 * @tc.desc: test GetUninstallBundleInfoWithUserAndAppIndex
 */
HWTEST_F(BmsDataMgrTest, GetUninstallBundleInfoWithUserAndAppIndex_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = 100;
    int32_t appIndex = 0;
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    uninstallBundleInfo.userInfos.emplace("100", uninstallDataUserInfo);
    EXPECT_NE(bundleDataMgr.uninstallDataMgr_, nullptr);
    bundleDataMgr.uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
    bool ret = bundleDataMgr.GetUninstallBundleInfoWithUserAndAppIndex(bundleName, userId, appIndex);
    EXPECT_TRUE(ret);
    userId = 101;
    ret = bundleDataMgr.GetUninstallBundleInfoWithUserAndAppIndex(bundleName, userId, appIndex);
    EXPECT_FALSE(ret);
    bundleDataMgr.uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    bundleDataMgr.uninstallDataMgr_ = nullptr;
    ret = bundleDataMgr.GetUninstallBundleInfoWithUserAndAppIndex(bundleName, userId, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UpdateUninstallBundleInfo_0001
 * @tc.name: UpdateUninstallBundleInfo
 * @tc.desc: test UpdateUninstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateUninstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    uninstallBundleInfo.userInfos.emplace("100", uninstallDataUserInfo);
    ASSERT_NE(bundleDataMgr.uninstallDataMgr_, nullptr);
    EXPECT_TRUE(bundleDataMgr.uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo));
    uninstallBundleInfo.developerId = "updatedDeveloper";
    uninstallBundleInfo.assetAccessGroups = {"updatedGroup"};
    uninstallBundleInfo.userInfos.at("100").uid = Constants::START_USERID;
    bool ret = bundleDataMgr.UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
    EXPECT_FALSE(ret);
    UninstallBundleInfo savedInfo;
    EXPECT_TRUE(bundleDataMgr.GetUninstallBundleInfo(bundleName, savedInfo));
    EXPECT_TRUE(savedInfo.developerId.empty());
    EXPECT_TRUE(savedInfo.assetAccessGroups.empty());
    EXPECT_EQ(savedInfo.userInfos.count("100"), 1U);
    if (savedInfo.userInfos.count("100") != 0) {
        EXPECT_EQ(savedInfo.userInfos.at("100").uid, uninstallDataUserInfo.uid);
    }
    uninstallBundleInfo.userInfos.clear();
    uninstallBundleInfo.userInfos.emplace("101", uninstallDataUserInfo);
    ret = bundleDataMgr.UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(bundleDataMgr.GetUninstallBundleInfo(bundleName, savedInfo));
    EXPECT_EQ(savedInfo.developerId, uninstallBundleInfo.developerId);
    EXPECT_EQ(savedInfo.assetAccessGroups, uninstallBundleInfo.assetAccessGroups);
    EXPECT_EQ(savedInfo.userInfos.size(), 2U);
    EXPECT_EQ(savedInfo.userInfos.count("100"), 1U);
    EXPECT_EQ(savedInfo.userInfos.count("101"), 1U);
    if (savedInfo.userInfos.count("100") != 0) {
        EXPECT_EQ(savedInfo.userInfos.at("100").uid, uninstallDataUserInfo.uid);
    }
    EXPECT_TRUE(bundleDataMgr.uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName));
    bundleDataMgr.uninstallDataMgr_ = nullptr;
    ret = bundleDataMgr.UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetUninstallBundleInfo_0001
 * @tc.name: GetUninstallBundleInfo
 * @tc.desc: test GetUninstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, GetUninstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    UninstallBundleInfo uninstallBundleInfo;
    bundleDataMgr.uninstallDataMgr_ = nullptr;
    bool ret = bundleDataMgr.GetUninstallBundleInfo(bundleName, uninstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteUninstallBundleInfo_0001
 * @tc.name: DeleteUninstallBundleInfo
 * @tc.desc: test DeleteUninstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, DeleteUninstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    int32_t userId = 100;
    bundleDataMgr.uninstallDataMgr_ = nullptr;
    bool ret = bundleDataMgr.DeleteUninstallBundleInfo(bundleName, userId);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RemoveUninstalledBundleinfos_0001
 * @tc.name: RemoveUninstalledBundleinfos
 * @tc.desc: test RemoveUninstalledBundleinfos
 */
HWTEST_F(BmsDataMgrTest, RemoveUninstalledBundleinfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    std::string bundleName2 = "com.ohos.test2";
    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    bundleDataMgr.GetAllUninstallBundleInfo(uninstallBundleInfos);
    std::cout << "uninstallBundleInfos.size() = " << uninstallBundleInfos.size() << std::endl;
    for (const auto& uninstallBundleInfo : uninstallBundleInfos) {
        std::cout << "clear uninstallBundleInfo db = " << uninstallBundleInfo.first << std::endl;
        bundleDataMgr.uninstallDataMgr_->DeleteUninstallBundleInfo(uninstallBundleInfo.first);
    }
    int32_t userId = 100;
    UninstallBundleInfo uninstallBundleInfo;
    UninstallDataUserInfo uninstallDataUserInfo;
    uninstallBundleInfo.userInfos.emplace("101", uninstallDataUserInfo);
    EXPECT_NE(bundleDataMgr.uninstallDataMgr_, nullptr);
    bundleDataMgr.uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
    bundleDataMgr.uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName2, uninstallBundleInfo);
    bool ret = bundleDataMgr.RemoveUninstalledBundleinfos(userId);
    EXPECT_TRUE(ret);
    bundleDataMgr.uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    bundleDataMgr.uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName2);
    ret = bundleDataMgr.RemoveUninstalledBundleinfos(userId);
    EXPECT_FALSE(ret);
    bundleDataMgr.uninstallDataMgr_ = nullptr;
    ret = bundleDataMgr.RemoveUninstalledBundleinfos(userId);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddFirstInstallBundleInfo_0001
 * @tc.name: AddFirstInstallBundleInfo
 * @tc.desc: test AddFirstInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, AddFirstInstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = 100;
    FirstInstallBundleInfo firstInstallBundleInfo;
    bundleDataMgr.firstInstallDataMgr_ = nullptr;
    bool ret = bundleDataMgr.AddFirstInstallBundleInfo(bundleName, userId, firstInstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: QueryAbilityInfos_0001
 * @tc.name: QueryAbilityInfos
 * @tc.desc: test QueryAbilityInfos
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<AbilityInfo> abilityInfos;
    bool ret = bundleDataMgr.QueryAbilityInfos(want, flags, userId, abilityInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ExplicitQueryAbilityInfoV9_0001
 * @tc.name: ExplicitQueryAbilityInfoV9
 * @tc.desc: test ExplicitQueryAbilityInfoV9
 */
HWTEST_F(BmsDataMgrTest, ExplicitQueryAbilityInfoV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    AbilityInfo abilityInfo;
    int32_t appIndex = 0;
    ErrCode ret = bundleDataMgr.ExplicitQueryAbilityInfoV9(want, flags, userId, abilityInfo, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: ImplicitQueryAbilityInfosV9_0001
 * @tc.name: ImplicitQueryAbilityInfosV9
 * @tc.desc: test ImplicitQueryAbilityInfosV9
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAbilityInfosV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<AbilityInfo> abilityInfos;
    int32_t appIndex = 0;
    bundleDataMgr.ImplicitQueryCloneAbilityInfosV9(want, flags, userId, abilityInfos);
    bundleDataMgr.ImplicitQueryAllCloneAbilityInfos(want, flags, userId, abilityInfos);
    ErrCode ret = bundleDataMgr.ImplicitQueryAbilityInfosV9(want, flags, userId, abilityInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: FindMatchedAbilityForLink_0001
 * @tc.name: FindMatchedAbilityForLink
 * @tc.desc: test FindMatchedAbilityForLink
 */
HWTEST_F(BmsDataMgrTest, FindMatchedAbilityForLink_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string link;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    bool found = false;
    ErrCode ret = bundleDataMgr.FindMatchedAbilityForLink(link, flags, userId, found);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ALL_USERID;
    link = "test";
    InnerBundleInfo innerBundleInfo;
    bundleDataMgr.bundleInfos_.emplace("com.ohos.test", innerBundleInfo);
    ret = bundleDataMgr.FindMatchedAbilityForLink(link, flags, userId, found);
    EXPECT_EQ(ret, ERR_OK);
    bundleDataMgr.bundleInfos_.clear();
    ret = bundleDataMgr.FindMatchedAbilityForLink(link, flags, userId, found);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetCloneAppIndexesNoLock_0001
 * @tc.name: GetCloneAppIndexesNoLock
 * @tc.desc: test GetCloneAppIndexesNoLock
 */
HWTEST_F(BmsDataMgrTest, GetCloneAppIndexesNoLock_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<int32_t> cloneAppIndexes;
    std::string bundleName = "";
    int32_t userId = Constants::ANY_USERID;
    auto ret = bundleDataMgr.GetCloneAppIndexesNoLock(bundleName, userId);
    EXPECT_EQ(ret, cloneAppIndexes);
}

/**
 * @tc.number: GetLauncherAbilityByBundleName_0001
 * @tc.name: GetLauncherAbilityByBundleName
 * @tc.desc: test GetLauncherAbilityByBundleName
 */
HWTEST_F(BmsDataMgrTest, GetLauncherAbilityByBundleName_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    ElementName elementName;
    elementName.bundleName_ = "com.ohos.test";
    want.SetElement(elementName);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.bundleStatus_ = InnerBundleInfo::BundleStatus::ENABLED;
    EXPECT_NE(innerBundleInfo.baseApplicationInfo_, nullptr);
    innerBundleInfo.baseApplicationInfo_->hideDesktopIcon = true;
    bundleDataMgr.bundleInfos_.emplace(elementName.bundleName_, innerBundleInfo);
    std::vector<AbilityInfo> abilityInfos;
    int32_t userId = 100;
    int32_t requestUserId = 100;
    ErrCode ret = bundleDataMgr.GetLauncherAbilityByBundleName(want, abilityInfos, userId, requestUserId);
    EXPECT_EQ(ret, ERR_OK);
    bundleDataMgr.bundleInfos_.clear();
    innerBundleInfo.baseApplicationInfo_->hideDesktopIcon = false;
    EXPECT_NE(innerBundleInfo.baseBundleInfo_, nullptr);
    innerBundleInfo.baseBundleInfo_->entryInstallationFree = true;
    bundleDataMgr.bundleInfos_.emplace(elementName.bundleName_, innerBundleInfo);
    ret = bundleDataMgr.GetLauncherAbilityByBundleName(want, abilityInfos, userId, requestUserId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfosByUri_0001
 * @tc.name: QueryAbilityInfosByUri
 * @tc.desc: test QueryAbilityInfosByUri
 */
HWTEST_F(BmsDataMgrTest, QueryAbilityInfosByUri_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string abilityUri;
    std::vector<AbilityInfo> abilityInfos;
    bool ret = bundleDataMgr.QueryAbilityInfosByUri(abilityUri, abilityInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetApplicationInfosV9_0001
 * @tc.name: GetApplicationInfosV9
 * @tc.desc: test GetApplicationInfosV9
 */
HWTEST_F(BmsDataMgrTest, GetApplicationInfosV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ApplicationInfo> appInfos;
    ErrCode ret = bundleDataMgr.GetApplicationInfosV9(flags, userId, appInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetAssetGroupsInfo_0001
 * @tc.name: GetAssetGroupsInfo
 * @tc.desc: test GetAssetGroupsInfo
 */
HWTEST_F(BmsDataMgrTest, GetAssetGroupsInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t uid = 0;
    AssetGroupInfo assetGroupInfo;
    BundleInfo bundleInfo;
    InnerBundleInfo info;
    int32_t flag = 0;
    int32_t userId = 100;
    bundleDataMgr.routerStorage_ = nullptr;
    bundleDataMgr.ProcessBundleRouterMap(info, bundleInfo, flag, userId);
    ErrCode ret = bundleDataMgr.GetAssetGroupsInfo(uid, assetGroupInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
    std::vector<RouterItem> routerInfos;
    bundleDataMgr.GetRouterInfoForPlugin(info, userId, routerInfos);
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ret = bundleDataMgr.GetAssetGroupsInfo(uid, assetGroupInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_UID);
}

/**
 * @tc.number: UpdateRouterDB_0001
 * @tc.name: UpdateRouterDB
 * @tc.desc: test UpdateRouterDB
 */
HWTEST_F(BmsDataMgrTest, UpdateRouterDB_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.routerStorage_ = nullptr;
    bool ret = bundleDataMgr.UpdateRouterDB();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteRouterInfo_0001
 * @tc.name: DeleteRouterInfo
 * @tc.desc: test DeleteRouterInfo
 */
HWTEST_F(BmsDataMgrTest, DeleteRouterInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    std::string moduleName;
    PluginBundleInfo pluginInfo;
    bundleDataMgr.routerStorage_ = nullptr;
    bundleDataMgr.DeleteRouterInfoForPlugin(bundleName, pluginInfo);
    bool ret = bundleDataMgr.DeleteRouterInfo(bundleName, moduleName);
    EXPECT_FALSE(ret);
    bundleDataMgr.UpdateRouterInfo(bundleName);
    std::set<std::string> bundleNames;
    bundleDataMgr.GetAllBundleNames(bundleNames);
    ret = bundleDataMgr.DeleteRouterInfo(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetDebugBundleList_0001
 * @tc.name: GetDebugBundleList
 * @tc.desc: test GetDebugBundleList
 */
HWTEST_F(BmsDataMgrTest, GetDebugBundleList_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<std::string> bundleNames;
    int32_t userId = Constants::INVALID_USERID;
    bool ret = bundleDataMgr.GetDebugBundleList(bundleNames, userId);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: CheckInnerBundleInfoWithFlags_0001
 * @tc.name: CheckInnerBundleInfoWithFlags
 * @tc.desc: test CheckInnerBundleInfoWithFlags
 */
HWTEST_F(BmsDataMgrTest, CheckInnerBundleInfoWithFlags_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.bundleStatus_ = InnerBundleInfo::BundleStatus::DISABLED;
    int32_t flags = 0;
    int32_t userId = -500;
    int32_t appIndex = 1;
    ErrCode ret = bundleDataMgr.CheckInnerBundleInfoWithFlags(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_DISABLED);
    innerBundleInfo.bundleStatus_ = InnerBundleInfo::BundleStatus::ENABLED;
    ret = bundleDataMgr.CheckInnerBundleInfoWithFlags(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: CheckInnerBundleInfoWithFlagsV9_0001
 * @tc.name: CheckInnerBundleInfoWithFlagsV9
 * @tc.desc: test CheckInnerBundleInfoWithFlagsV9
 */
HWTEST_F(BmsDataMgrTest, CheckInnerBundleInfoWithFlagsV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.bundleStatus_ = InnerBundleInfo::BundleStatus::ENABLED;
    int32_t flags = 4;
    int32_t userId = Constants::ALL_USERID;
    int32_t appIndex = 0;
    ErrCode ret = bundleDataMgr.CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_OK);
    flags = 0;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.enabled = false;
    innerBundleInfo.innerBundleUserInfos_.emplace("100", innerBundleUserInfo);
    ret = bundleDataMgr.CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPLICATION_DISABLED);
    innerBundleInfo.innerBundleUserInfos_.clear();
    ret = bundleDataMgr.CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPLICATION_DISABLED);
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleInfo.innerBundleUserInfos_.emplace("100", innerBundleUserInfo);
    ret = bundleDataMgr.CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_OK);
    userId = -500;
    appIndex = 1;
    ret = bundleDataMgr.CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: CheckBundleAndAbilityDisabled_0001
 * @tc.name: CheckBundleAndAbilityDisabled
 * @tc.desc: test CheckBundleAndAbilityDisabled
 */
HWTEST_F(BmsDataMgrTest, CheckBundleAndAbilityDisabled_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo info;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    ErrCode ret = bundleDataMgr.CheckBundleAndAbilityDisabled(info, flags, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ALL_USERID;
    info.bundleStatus_ = InnerBundleInfo::BundleStatus::DISABLED;
    ret = bundleDataMgr.CheckBundleAndAbilityDisabled(info, flags, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_DISABLED);
}

/**
 * @tc.number: GetAllBundleInfosV9_0001
 * @tc.name: GetAllBundleInfosV9
 * @tc.desc: test GetAllBundleInfosV9
 */
HWTEST_F(BmsDataMgrTest, GetAllBundleInfosV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY);
    std::vector<BundleInfo> bundleInfos;
    bundleDataMgr.bundleInfos_.clear();
    ErrCode ret = bundleDataMgr.GetAllBundleInfosV9(flags, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.bundleStatus_ = InnerBundleInfo::BundleStatus::DISABLED;
    bundleDataMgr.bundleInfos_.emplace("com.ohos.test", innerBundleInfo);
    ret = bundleDataMgr.GetAllBundleInfosV9(flags, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    innerBundleInfo.bundleStatus_ = InnerBundleInfo::BundleStatus::ENABLED;
    EXPECT_NE(innerBundleInfo.baseApplicationInfo_, nullptr);
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP;
    innerBundleInfo.baseApplicationInfo_->hideDesktopIcon = true;
    ret = bundleDataMgr.GetAllBundleInfosV9(flags, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    std::vector<BundleStorageStats> bundleStats;
    bundleDataMgr.GetPreBundleSize("test", bundleStats);
    flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
    innerBundleInfo.baseApplicationInfo_->cloudFileSyncEnabled = true;
    ret = bundleDataMgr.GetAllBundleInfosV9(flags, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    innerBundleInfo.baseApplicationInfo_->cloudFileSyncEnabled = false;
    innerBundleInfo.baseApplicationInfo_->cloudStructuredDataSyncEnabled = true;
    ret = bundleDataMgr.GetAllBundleInfosV9(flags, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    innerBundleInfo.baseApplicationInfo_->cloudStructuredDataSyncEnabled = false;
    ret = bundleDataMgr.GetAllBundleInfosV9(flags, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetRecoverablePreInstallBundleInfos_0001
 * @tc.name: GetRecoverablePreInstallBundleInfos
 * @tc.desc: test GetRecoverablePreInstallBundleInfos
 */
HWTEST_F(BmsDataMgrTest, GetRecoverablePreInstallBundleInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::INVALID_USERID;
    auto ret = bundleDataMgr.GetRecoverablePreInstallBundleInfos(userId);
    EXPECT_TRUE(ret.empty());
}

/**
 * @tc.number: CheckIsSystemAppByUid_0001
 * @tc.name: CheckIsSystemAppByUid
 * @tc.desc: test CheckIsSystemAppByUid
 */
HWTEST_F(BmsDataMgrTest, CheckIsSystemAppByUid_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int uid = Constants::ROOT_UID;
    bool ret = bundleDataMgr.CheckIsSystemAppByUid(uid);
    EXPECT_TRUE(ret);
    uid = ServiceConstants::BMS_UID;
    ret = bundleDataMgr.CheckIsSystemAppByUid(uid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: DisableBundle_0001
 * @tc.name: DisableBundle
 * @tc.desc: test DisableBundle
 */
HWTEST_F(BmsDataMgrTest, DisableBundle_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    bool ret = bundleDataMgr.DisableBundle(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SetApplicationEnabled_0001
 * @tc.name: SetApplicationEnabled
 * @tc.desc: test SetApplicationEnabled
 */
HWTEST_F(BmsDataMgrTest, SetApplicationEnabled_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t appIndex = 1;
    bool isEnable = true;
    std::string caller;
    int32_t userId = Constants::ALL_USERID;
    bool stateChanged = false;
    InnerBundleInfo innerBundleInfo;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    ErrCode ret = bundleDataMgr.SetApplicationEnabled(bundleName, appIndex, isEnable, caller, userId, stateChanged);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetModuleRemovable_0001
 * @tc.name: SetModuleRemovable
 * @tc.desc: test SetModuleRemovable
 */
HWTEST_F(BmsDataMgrTest, SetModuleRemovable_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    std::string moduleName;
    bool isEnable = false;
    int32_t userId = Constants::INVALID_USERID;
    int32_t callingUid = 0;
    bool ret = bundleDataMgr.SetModuleRemovable(bundleName, moduleName, isEnable, userId, callingUid);
    EXPECT_FALSE(ret);
    bundleName = "com.ohos.test";
    ret = bundleDataMgr.SetModuleRemovable(bundleName, moduleName, isEnable, userId, callingUid);
    EXPECT_FALSE(ret);
    moduleName = "test";
    ret = bundleDataMgr.SetModuleRemovable(bundleName, moduleName, isEnable, userId, callingUid);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsModuleRemovable_0001
 * @tc.name: IsModuleRemovable
 * @tc.desc: test IsModuleRemovable
 */
HWTEST_F(BmsDataMgrTest, IsModuleRemovable_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    std::string moduleName;
    bool isRemovable = false;
    int32_t userId = Constants::INVALID_USERID;
    ErrCode ret = bundleDataMgr.IsModuleRemovable(bundleName, moduleName, isRemovable, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    moduleName = "test";
    ret = bundleDataMgr.IsModuleRemovable(bundleName, moduleName, isRemovable, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    bundleName = "com.ohos.test";
    ret = bundleDataMgr.IsModuleRemovable(bundleName, moduleName, isRemovable, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: RegisterBundleEventCallback_0001
 * @tc.name: RegisterBundleEventCallback
 * @tc.desc: test RegisterBundleEventCallback
 */
HWTEST_F(BmsDataMgrTest, RegisterBundleEventCallback_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    sptr<IBundleEventCallback> bundleEventCallback = nullptr;
    bool ret = bundleDataMgr.RegisterBundleEventCallback(bundleEventCallback);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetProvisionId_0001
 * @tc.name: GetProvisionId
 * @tc.desc: test GetProvisionId
 */
HWTEST_F(BmsDataMgrTest, GetProvisionId_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    std::string provisionId;
    bool ret = bundleDataMgr.GetProvisionId(bundleName, provisionId);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetAppFeature_0001
 * @tc.name: GetAppFeature
 * @tc.desc: test GetAppFeature
 */
HWTEST_F(BmsDataMgrTest, GetAppFeature_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    std::string appFeature;
    bool ret = bundleDataMgr.GetAppFeature(bundleName, appFeature);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetShortcutInfos_0001
 * @tc.name: GetShortcutInfos
 * @tc.desc: test GetShortcutInfos
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    bool ret = bundleDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetShortcutInfosByInnerBundleInfo_0001
 * @tc.name: GetShortcutInfosByInnerBundleInfo
 * @tc.desc: test GetShortcutInfosByInnerBundleInfo
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfosByInnerBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo info;
    info.isNewVersion_ = true;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.entryAbilityKey = "testAbility";
    info.innerModuleInfos_.emplace("testModule", innerModuleInfo);
    InnerAbilityInfo innerAbilityInfo;
    info.baseAbilityInfos_.emplace("testAbility", innerAbilityInfo);
    std::vector<ShortcutInfo> shortcutInfos;
    bool ret = bundleDataMgr.GetShortcutInfosByInnerBundleInfo(info, shortcutInfos);
    EXPECT_FALSE(ret);
    info.baseAbilityInfos_.clear();
    Metadata metadata;
    innerAbilityInfo.metadata.emplace_back(metadata);
    info.baseAbilityInfos_.emplace("testAbility", innerAbilityInfo);
    ret = bundleDataMgr.GetShortcutInfosByInnerBundleInfo(info, shortcutInfos);
    EXPECT_FALSE(ret);
    info.baseAbilityInfos_.clear();
    innerAbilityInfo.hapPath = "testPath";
    info.baseAbilityInfos_.emplace("testAbility", innerAbilityInfo);
    ret = bundleDataMgr.GetShortcutInfosByInnerBundleInfo(info, shortcutInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SavePreInstallBundleInfo_0001
 * @tc.name: SavePreInstallBundleInfo
 * @tc.desc: test SavePreInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, SavePreInstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    PreInstallBundleInfo preInstallBundleInfo;
    bundleDataMgr.preInstallDataStorage_ = nullptr;
    bool ret = bundleDataMgr.SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeletePreInstallBundleInfo_0001
 * @tc.name: DeletePreInstallBundleInfo
 * @tc.desc: test DeletePreInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, DeletePreInstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName;
    PreInstallBundleInfo preInstallBundleInfo;
    bundleDataMgr.preInstallDataStorage_ = nullptr;
    bool ret = bundleDataMgr.DeletePreInstallBundleInfo(bundleName, preInstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetPreInstallBundleInfo_0001
 * @tc.name: GetPreInstallBundleInfo
 * @tc.desc: test GetPreInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, GetPreInstallBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    PreInstallBundleInfo preInstallBundleInfo;
    bundleDataMgr.preInstallDataStorage_ = nullptr;
    bool ret = bundleDataMgr.GetPreInstallBundleInfo(bundleName, preInstallBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: LoadAllPreInstallBundleInfos_0001
 * @tc.name: LoadAllPreInstallBundleInfos
 * @tc.desc: test LoadAllPreInstallBundleInfos
 */
HWTEST_F(BmsDataMgrTest, LoadAllPreInstallBundleInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<PreInstallBundleInfo> preInstallBundleInfos;
    bundleDataMgr.preInstallDataStorage_ = nullptr;
    bool ret = bundleDataMgr.LoadAllPreInstallBundleInfos(preInstallBundleInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetInnerBundleUserInfoByUserId_0001
 * @tc.name: GetInnerBundleUserInfoByUserId
 * @tc.desc: test GetInnerBundleUserInfoByUserId
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleUserInfoByUserId_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = Constants::ALL_USERID;
    InnerBundleUserInfo innerBundleUserInfo;
    bundleDataMgr.bundleInfos_.clear();
    bool ret = bundleDataMgr.GetInnerBundleUserInfoByUserId(bundleName, userId, innerBundleUserInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: QueryExtensionAbilityInfosByExtensionTypeName_0001
 * @tc.name: QueryExtensionAbilityInfosByExtensionTypeName
 * @tc.desc: test QueryExtensionAbilityInfosByExtensionTypeName
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfosByExtensionTypeName_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string typeName;
    uint32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    int32_t appIndex = 0;
    ErrCode ret = bundleDataMgr.QueryExtensionAbilityInfosByExtensionTypeName(
        typeName, flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ALL_USERID;
    ret = bundleDataMgr.QueryExtensionAbilityInfosByExtensionTypeName(
        typeName, flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ret = bundleDataMgr.QueryExtensionAbilityInfosByExtensionTypeName(
        typeName, flags, userId, extensionInfos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: ExplicitQueryExtensionInfo_0001
 * @tc.name: ExplicitQueryExtensionInfo
 * @tc.desc: test ExplicitQueryExtensionInfo
 */
HWTEST_F(BmsDataMgrTest, ExplicitQueryExtensionInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    ElementName elementName;
    elementName.bundleName_ = "com.ohos.test";
    want.SetElement(elementName);
    int32_t flags = 0;
    int32_t userId = Constants::ALL_USERID;
    ExtensionAbilityInfo extensionInfo;
    int32_t appIndex = 0;
    bundleDataMgr.bundleInfos_.clear();
    bool ret = bundleDataMgr.ExplicitQueryExtensionInfo(want, flags, userId, extensionInfo, appIndex);
    EXPECT_FALSE(ret);
    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX;
    ret = bundleDataMgr.ExplicitQueryExtensionInfo(want, flags, userId, extensionInfo, appIndex);
    EXPECT_FALSE(ret);
    InnerBundleInfo innerBundleInfo;
    bundleDataMgr.bundleInfos_.emplace(elementName.bundleName_, innerBundleInfo);
    ret = bundleDataMgr.ExplicitQueryExtensionInfo(want, flags, userId, extensionInfo, appIndex);
    EXPECT_FALSE(ret);
    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ret = bundleDataMgr.ExplicitQueryExtensionInfo(want, flags, userId, extensionInfo, appIndex);
    EXPECT_FALSE(ret);
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ret = bundleDataMgr.ExplicitQueryExtensionInfo(want, flags, userId, extensionInfo, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ExplicitQueryExtensionInfoV9_0001
 * @tc.name: ExplicitQueryExtensionInfoV9
 * @tc.desc: test ExplicitQueryExtensionInfoV9
 */
HWTEST_F(BmsDataMgrTest, ExplicitQueryExtensionInfoV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = Constants::INVALID_USERID;
    ExtensionAbilityInfo extensionInfo;
    int32_t appIndex = 0;
    ErrCode ret = bundleDataMgr.ExplicitQueryExtensionInfoV9(want, flags, userId, extensionInfo, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    userId = Constants::ALL_USERID;
    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ret = bundleDataMgr.ExplicitQueryExtensionInfoV9(want, flags, userId, extensionInfo, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    ret = bundleDataMgr.ExplicitQueryExtensionInfoV9(want, flags, userId, extensionInfo, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: ImplicitQueryCurExtensionInfosV9_0001
 * @tc.name: ImplicitQueryCurExtensionInfosV9
 * @tc.desc: test ImplicitQueryCurExtensionInfosV9
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryCurExtensionInfosV9_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = Constants::ALL_USERID;
    std::vector<ExtensionAbilityInfo> infos;
    int32_t appIndex = 0;
    appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    bundleDataMgr.ImplicitQueryAllExtensionInfosV9(want, flags, userId, infos, appIndex);
    ErrCode ret = bundleDataMgr.ImplicitQueryCurExtensionInfosV9(want, flags, userId, infos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    bundleDataMgr.sandboxAppHelper_ = nullptr;
    bundleDataMgr.ImplicitQueryAllExtensionInfos(want, flags, userId, infos, appIndex);
    bundleDataMgr.ImplicitQueryAllExtensionInfosV9(want, flags, userId, infos, appIndex);
    ret = bundleDataMgr.ImplicitQueryCurExtensionInfosV9(want, flags, userId, infos, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: CheckBundleExist_0001
 * @tc.name: CheckBundleExist
 * @tc.desc: test CheckBundleExist
 */
HWTEST_F(BmsDataMgrTest, CheckBundleExist_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    int32_t userId = 10;
    int32_t appIndex = 0;
    auto ret = bundleDataMgr.CheckBundleExist(bundleName, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    bundleDataMgr.multiUserIdsSet_.insert(100);
    userId = 100;
    appIndex = -1;
    ret = bundleDataMgr.CheckBundleExist(bundleName, userId, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: CheckBundleExist_0002
 * @tc.name: CheckBundleExist
 * @tc.desc: test CheckBundleExist
 */
HWTEST_F(BmsDataMgrTest, CheckBundleExist_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    InnerBundleInfo bundleInfo;
    bundleDataMgr.bundleInfos_.clear();
    bundleDataMgr.bundleInfos_[bundleName] = bundleInfo;

    int32_t appIndex = 1;
    auto ret = bundleDataMgr.CheckBundleExist(bundleName, -4, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CheckBundleExist_0003
 * @tc.name: CheckBundleExist
 * @tc.desc: test CheckBundleExist
 */
HWTEST_F(BmsDataMgrTest, CheckBundleExist_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "test";
    InnerBundleInfo bundleInfo;
    InnerBundleUserInfo userInfo;
    BundleUserInfo bundleUserInfo;
    bundleUserInfo.userId = 100;
    userInfo.bundleUserInfo = bundleUserInfo;
    std::string key = bundleName + "_" + std::to_string(USERID);
    bundleInfo.innerBundleUserInfos_.emplace(key, userInfo);
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    bundleInfo.SetBaseApplicationInfo(appInfo);
    bundleDataMgr.bundleInfos_.clear();
    bundleDataMgr.bundleInfos_[bundleName] = bundleInfo;

    int32_t appIndex = 1;
    auto ret = bundleDataMgr.CheckBundleExist(bundleName, -4, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST);
}

/**
 * @tc.number: IsSystemHsp_0001
 * @tc.name: IsSystemHsp
 * @tc.desc: test IsSystemHsp
 */
HWTEST_F(BmsDataMgrTest, IsSystemHsp_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bool removable = false;
    std::string bundleName;
    bundleDataMgr.UpdateRemovable(bundleName, removable);
    bundleName = "com.ohos.test";
    InnerBundleInfo innerBundleInfo;
    EXPECT_NE(innerBundleInfo.baseApplicationInfo_, nullptr);
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    EXPECT_NE(bundleDataMgr.shortcutVisibleStorage_, nullptr);
    bool ret = bundleDataMgr.IsSystemHsp(bundleName);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: GetAllSystemHspCodePaths_0001
 * @tc.name: GetAllSystemHspCodePaths
 * @tc.desc: test GetAllSystemHspCodePaths
 */
HWTEST_F(BmsDataMgrTest, GetAllSystemHspCodePaths_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    InnerBundleInfo innerBundleInfo;
    EXPECT_NE(innerBundleInfo.baseApplicationInfo_, nullptr);
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    EXPECT_NE(bundleDataMgr.shortcutVisibleStorage_, nullptr);
    auto ret = bundleDataMgr.GetAllSystemHspCodePaths();
    EXPECT_FALSE(ret.empty());
}

/**
 * @tc.number: GetAllLiteBundleInfo_0001
 * @tc.name: GetAllLiteBundleInfo
 * @tc.desc: test GetAllLiteBundleInfo
 */
HWTEST_F(BmsDataMgrTest, GetAllLiteBundleInfo_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    int32_t userId = Constants::INVALID_USERID;
    bundleDataMgr.multiUserIdsSet_.clear();
    auto ret = bundleDataMgr.GetAllLiteBundleInfo(userId);
    EXPECT_TRUE(ret.empty());
}

/**
 * @tc.number: CreateGroupDirs_0001
 * @tc.name: CreateGroupDirs
 * @tc.desc: test CreateGroupDirs
 */
HWTEST_F(BmsDataMgrTest, CreateGroupDirs_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<DataGroupInfo> dataGroupInfos;
    CreateDirParam baseParam;
    bool needCreateEl5Dir = false;
    DataDirEl dirEl = DataDirEl::NONE;
    ErrCode ret = bundleDataMgr.CreateGroupDirs(dataGroupInfos, baseParam.userId, needCreateEl5Dir, dirEl);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateEl5GroupDirs_0001
 * @tc.name: CreateEl5GroupDirs
 * @tc.desc: test CreateEl5GroupDirs
 */
HWTEST_F(BmsDataMgrTest, CreateEl5GroupDirs_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<DataGroupInfo> dataGroupInfos;
    CreateDirParam baseParam;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.dataGroupInfos_.clear();
    bundleDataMgr.ProcessAllUserDataGroupInfosWhenBundleUpdate(innerBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleInfo.innerBundleUserInfos_.emplace("100", innerBundleUserInfo);
    innerBundleInfo.dataGroupInfos_.emplace("testGroup", dataGroupInfos);
    bundleDataMgr.ProcessAllUserDataGroupInfosWhenBundleUpdate(innerBundleInfo);
    std::string bundleName = "com.ohos.test";
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    int32_t userId = Constants::INVALID_USERID;
    bundleDataMgr.GenerateNewUserDataGroupInfos(bundleName, userId);
    bool keepData = false;
    bundleDataMgr.DeleteUserDataGroupInfos(bundleName, userId, keepData);
    bundleDataMgr.DeleteGroupDirsForException(innerBundleInfo, userId);
    bundleDataMgr.ScanAllBundleGroupInfo();
    ErrCode ret = bundleDataMgr.CreateEl5GroupDirs(dataGroupInfos, baseParam.userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetOdidResetCount_0100
 * @tc.name: test GetOdidResetCount with empty bundleName
 * @tc.desc: 1.test GetOdidResetCount with empty bundleName should return error
 */
HWTEST_F(BmsDataMgrTest, GetOdidResetCount_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "";
    int32_t count = 0;
    std::string odid;
    ErrCode ret = dataMgr->GetOdidResetCount(bundleName, odid, count);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetOdidResetCount_0200
 * @tc.name: test GetOdidResetCount with non-existent bundle
 * @tc.desc: 1.test GetOdidResetCount with non-existent bundle should return error
 */
HWTEST_F(BmsDataMgrTest, GetOdidResetCount_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName = "com.test.nonexistent";
    int32_t count = 0;
    std::string odid;
    ErrCode ret = dataMgr->GetOdidResetCount(bundleName, odid, count);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: FirstInstallBundleInfo_OdidResetCount_0100
 * @tc.name: test FirstInstallBundleInfo odidResetCount and lastOdid serialization
 * @tc.desc: 1.test odidResetCount and lastOdid fields in FirstInstallBundleInfo
 */
HWTEST_F(BmsDataMgrTest, FirstInstallBundleInfo_OdidResetCount_0100, Function | SmallTest | Level1)
{
    FirstInstallBundleInfo info;
    info.firstInstallTime = 1234567890;
    info.odidResetCount = 5;
    info.lastOdid = "testOdid123";

    std::string jsonStr = info.ToString();
    EXPECT_TRUE(jsonStr.find("1234567890") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("5") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("testOdid123") != std::string::npos);

    // Test deserialization
    nlohmann::json jsonObject = nlohmann::json::parse(jsonStr);
    FirstInstallBundleInfo deserializedInfo = jsonObject.get<FirstInstallBundleInfo>();
    EXPECT_EQ(deserializedInfo.firstInstallTime, 1234567890);
    EXPECT_EQ(deserializedInfo.odidResetCount, 5);
    EXPECT_EQ(deserializedInfo.lastOdid, "testOdid123");
}

/**
 * @tc.number: FirstInstallBundleInfo_OdidResetCount_0200
 * @tc.name: test FirstInstallBundleInfo odidResetCount deserialization
 * @tc.desc: 1.test odidResetCount deserialization from json
 */
HWTEST_F(BmsDataMgrTest, FirstInstallBundleInfo_OdidResetCount_0200, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject;
    jsonObject["firstInstallTime"] = 1234567890;
    jsonObject["odidResetCount"] = 7;

    FirstInstallBundleInfo info;
    from_json(jsonObject, info);
    EXPECT_EQ(info.firstInstallTime, 1234567890);
    EXPECT_EQ(info.odidResetCount, 7);
}

/**
 * @tc.number: FirstInstallBundleInfo_OdidResetCount_0300
 * @tc.name: test FirstInstallBundleInfo odidResetCount deserialization
 * @tc.desc: 1.test odidResetCount deserialization from json
 */
 HWTEST_F(BmsDataMgrTest, FirstInstallBundleInfo_OdidResetCount_0300, Function | SmallTest | Level1)
 {
     nlohmann::json jsonObject;
     jsonObject["firstInstallTime"] = 1234567890;
     jsonObject["odidResetCount"] = 9999999;
 
     FirstInstallBundleInfo info;
     from_json(jsonObject, info);
     info.IncrementOdidResetCount();
     EXPECT_EQ(info.firstInstallTime, 1234567890);
     EXPECT_EQ(info.odidResetCount, 99999);
 }

 /**
 * @tc.number: FirstInstallBundleInfo_OdidResetCount_0400
 * @tc.name: test FirstInstallBundleInfo odidResetCount deserialization
 * @tc.desc: 1.test odidResetCount deserialization from json
 */
 HWTEST_F(BmsDataMgrTest, FirstInstallBundleInfo_OdidResetCount_0400, Function | SmallTest | Level1)
 {
     nlohmann::json jsonObject;
     jsonObject["firstInstallTime"] = 1234567890;
     jsonObject["odidResetCount"] = -1;
 
     FirstInstallBundleInfo info;
     from_json(jsonObject, info);
     info.IncrementOdidResetCount();
     EXPECT_EQ(info.firstInstallTime, 1234567890);
     EXPECT_EQ(info.odidResetCount, 99999);
 }

/**
 * @tc.number: FirstInstallBundleInfo_OdidResetCount_0500
 * @tc.name: test FirstInstallBundleInfo default odidResetCount
 * @tc.desc: 1.test odidResetCount default value when not in json
 */
HWTEST_F(BmsDataMgrTest, FirstInstallBundleInfo_OdidResetCount_0500, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject;
    jsonObject["firstInstallTime"] = 1234567890;
    // No odidResetCount field

    FirstInstallBundleInfo info;
    from_json(jsonObject, info);
    EXPECT_EQ(info.firstInstallTime, 1234567890);
    EXPECT_EQ(info.odidResetCount, 0);  // Default value
}

/**
 * @tc.number: SetBundleFirstLaunch_0001
 * @tc.name: test SetBundleFirstLaunch with bundle not exist
 * @tc.desc: 1.bundle not exist
 *           2.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, SetBundleFirstLaunch_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test.notexist";
    int32_t userId = Constants::DEFAULT_USERID;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;

    bundleDataMgr.AddUserId(userId);
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
    ErrCode ret = bundleDataMgr.SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetBundleFirstLaunch_0002
 * @tc.name: test SetBundleFirstLaunch with invalid userId
 * @tc.desc: 1.invalid userId
 *           2.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, SetBundleFirstLaunch_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = Constants::INVALID_USERID;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseBundleInfo_->name = bundleName;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
    ErrCode ret = bundleDataMgr.SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetBundleFirstLaunch_0003
 * @tc.desc: test SetBundleFirstLaunch for dual mode
 */
HWTEST_F(BmsDataMgrTest, SetBundleFirstLaunch_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = Constants::START_USERID;
    int32_t mainModeAppIndex = 0;
    bundleDataMgr.AddUserId(userId);
    ApplicationInfo appInfo;

    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    ScopeGuard dualModeGuard([&] {
        OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
    });
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM, "1");
    for (int i = 0; i < 2; i++) {
        bundleDataMgr.bundleInfos_.clear();
        OHOS::system::SetParameter(TEST_MAINMODE_PARAM, i == 0 ? "0" : "1");
        ASSERT_EQ(DualModeHelper::IsSecondaryMode(), i == 0 ? true : false);
        int32_t appIndex = i == 0 ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : mainModeAppIndex;
        int32_t errorAppIndex = i == 0 ? mainModeAppIndex : ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
        std::string cloneKey = std::to_string(appIndex + 1);
        std::string userInfoKey = bundleName + Constants::FILE_UNDERLINE + std::to_string(userId);

        BuildForSetBundleFirstLaunch(bundleName, userInfoKey, cloneKey, bundleDataMgr);
        if (i == 0) {
            // secondary mode: record under original name is the dual-mode clone
            bundleDataMgr.bundleInfos_[bundleName].SetDualModeCloneApp(true);
        }
        auto& ibundleInfo = bundleDataMgr.bundleInfos_[bundleName];
        auto& userInfo = ibundleInfo.innerBundleUserInfos_[userInfoKey];

        appInfo.isBundleFirstLaunched = true;
        ibundleInfo.GetApplicationInfoAdaptBundleClone(userInfo, appIndex, appInfo);
        EXPECT_EQ(appInfo.isBundleFirstLaunched, false);
        ErrCode ret = bundleDataMgr.SetBundleFirstLaunch(bundleName, userId, appIndex, true);
        EXPECT_EQ(ret, ERR_OK);
        EXPECT_EQ(userInfo.isBundleFirstLaunched, true);
        int32_t sandboxAppIndex = appIndex + Constants::INITIAL_SANDBOX_APP_INDEX + 1;
        ibundleInfo.GetApplicationInfoAdaptBundleClone(userInfo, sandboxAppIndex, appInfo);
        EXPECT_EQ(appInfo.isBundleFirstLaunched, true);

        ibundleInfo.GetApplicationInfoAdaptBundleClone(userInfo, appIndex + 1, appInfo);
        EXPECT_EQ(appInfo.isBundleFirstLaunched, false);
        ret = bundleDataMgr.SetBundleFirstLaunch(bundleName, userId, appIndex + 1, true);
        EXPECT_EQ(ret, ERR_OK);
        EXPECT_EQ(userInfo.cloneInfos[cloneKey].isBundleFirstLaunched, true);
        ibundleInfo.GetApplicationInfoAdaptBundleClone(userInfo, appIndex + 1, appInfo);
        EXPECT_EQ(appInfo.isBundleFirstLaunched, true);
        ret = bundleDataMgr.SetBundleFirstLaunch(bundleName, userId, errorAppIndex, false);
        EXPECT_NE(ret, ERR_OK);
    }
}

/**
 * @tc.number: GetResponseUserId_0001
 * @tc.name: test GetResponseUserId with invalid userId
 * @tc.desc: 1.invalid userId
 *           2.return INVALID_USERID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = Constants::INVALID_USERID;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseBundleInfo_->name = bundleName;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, userId);
    EXPECT_EQ(resultUserId, Constants::INVALID_USERID);
}

/**
 * @tc.number: GetResponseUserId_0002
 * @tc.name: test GetResponseUserId with bundle not exist
 * @tc.desc: 1.bundle not exist
 *           2.return INVALID_USERID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test.notexist";
    int32_t userId = Constants::DEFAULT_USERID;
    bundleDataMgr.AddUserId(userId);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, userId);
    EXPECT_EQ(resultUserId, Constants::INVALID_USERID);
}

/**
 * @tc.number: GetResponseUserId_0003
 * @tc.name: test GetResponseUserId with ANY_USERID
 * @tc.desc: 1.userId is ANY_USERID
 *           2.return first user's ID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = Constants::ANY_USERID;
    int32_t expectedUserId = 100;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseBundleInfo_->name = bundleName;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = expectedUserId;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, userId);
    EXPECT_EQ(resultUserId, expectedUserId);
}

/**
 * @tc.number: GetResponseUserId_0004
 * @tc.name: test GetResponseUserId with valid userId
 * @tc.desc: 1.userId exists in bundle
 *           2.return the same userId
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0004, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = 100;
    bundleDataMgr.AddUserId(userId);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->name = bundleName;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, userId);
    EXPECT_EQ(resultUserId, userId);
}

/**
 * @tc.number: GetResponseUserId_0005
 * @tc.name: test GetResponseUserId with userId not exist but has preInstall user
 * @tc.desc: 1.userId not exist and userId >= START_USERID
 *           2.bundle has user with userId < START_USERID
 *           3.return first userId < START_USERID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0005, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t requestUserId = 100;
    int32_t preInstallUserId = 99;
    bundleDataMgr.AddUserId(requestUserId);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->name = bundleName;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = preInstallUserId;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, requestUserId);
    EXPECT_EQ(resultUserId, preInstallUserId);
}

/**
 * @tc.number: GetResponseUserId_0006
 * @tc.name: test GetResponseUserId with userId less than START_USERID
 * @tc.desc: 1.userId < START_USERID and userId not exist
 *           2.return INVALID_USERID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0006, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = 50;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->name = bundleName;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = 100;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, userId);
    EXPECT_EQ(resultUserId, Constants::INVALID_USERID);
}

/**
 * @tc.number: GetResponseUserId_0007
 * @tc.name: test GetResponseUserId with empty user info
 * @tc.desc: 1.bundle has no user info
 *           2.return INVALID_USERID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0007, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t userId = Constants::DEFAULT_USERID;
    bundleDataMgr.AddUserId(userId);

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->name = bundleName;
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, userId);
    EXPECT_EQ(resultUserId, Constants::INVALID_USERID);
}

/**
 * @tc.number: GetResponseUserId_0008
 * @tc.name: test GetResponseUserId with userId not exist and no preInstall user
 * @tc.desc: 1.userId not exist and userId >= START_USERID
 *           2.bundle has no user with userId < START_USERID
 *           3.return INVALID_USERID
 */
HWTEST_F(BmsDataMgrTest, GetResponseUserId_0008, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.test";
    int32_t requestUserId = 200;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->name = bundleName;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = 100;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);

    int32_t resultUserId = bundleDataMgr.GetResponseUserId(bundleName, requestUserId);
    EXPECT_EQ(resultUserId, Constants::INVALID_USERID);
}

/**
 * @tc.number: GetTopNLargestItemsInAppDataDir_0001
 * @tc.name: test BundleMgrClient::GetTopNLargestItemsInAppDataDir with null callback
 * @tc.desc: 1. Test GetTopNLargestItemsInAppDataDir with null callback
 *           2. verify the function returns error when callback is null
 */
HWTEST_F(BmsDataMgrTest, GetTopNLargestItemsInAppDataDir_0001, Function | SmallTest | Level1)
{
    BundleMgrClient client;
    client.impl_ = nullptr;
    std::string bundleName = BUNDLE_NAME;
    int32_t appIndex = 0;
    int32_t userId = USERID;

    ErrCode ret = client.GetTopNLargestItemsInAppDataDir(bundleName, appIndex, userId, nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
}

/**
 * @tc.number: GetTopNLargestItemsInAppDataDir_0002
 * @tc.name: test BundleMgrClient::GetTopNLargestItemsInAppDataDir with empty bundle name
 * @tc.desc: 1. Test GetTopNLargestItemsInAppDataDir with empty bundle name
 *           2. verify the function returns error for empty bundle name
 */
HWTEST_F(BmsDataMgrTest, GetTopNLargestItemsInAppDataDir_0002, Function | SmallTest | Level1)
{
    BundleMgrClient client;
    client.impl_ = std::make_shared<BundleMgrClientImpl>();
    std::string bundleName = BUNDLE_NAME;
    int32_t appIndex = 0;
    int32_t userId = USERID;

    ErrCode ret = client.GetTopNLargestItemsInAppDataDir(bundleName, appIndex, userId, nullptr);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: GetAlternateIconInfoByName_0100
 * @tc.name: test GetAlternateIconInfoByName
 * @tc.desc: 1.GetAlternateIconInfoByName
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIconInfoByName_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    dataMgr->bundleInfos_.swap(infos);

    std::string alternateIconName = "icon";
    ExtendResourceInfo extendResourceInfo;
    ErrCode ret = dataMgr->GetAlternateIconInfoByName(BUNDLE_NAME, alternateIconName, extendResourceInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetAlternateIconInfoByName_0200
 * @tc.name: test GetAlternateIconInfoByName
 * @tc.desc: 1.GetAlternateIconInfoByName
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIconInfoByName_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    std::string alternateIconName = "icon";
    ExtendResourceInfo extendResourceInfo;
    ErrCode ret = dataMgr->GetAlternateIconInfoByName(BUNDLE_NAME, alternateIconName, extendResourceInfo);
    EXPECT_EQ(ret, ERR_EXT_RESOURCE_MANAGER_INVALID_ALTERNATE_ICON_NAME);
}

/**
 * @tc.number: UpdateCurAlternateIcon_0100
 * @tc.name: test UpdateCurAlternateIcon
 * @tc.desc: 1.UpdateCurAlternateIcon
 */
HWTEST_F(BmsDataMgrTest, UpdateCurAlternateIcon_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.curAlternateIconName = "icon";
    innerBundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, innerBundleUserInfo);
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    std::string bundleName = "";
    std::string alternateIconName = "icon_new";
    int32_t userId = -2;
    dataMgr->UpdateCurAlternateIcon(bundleName, alternateIconName, userId);
    std::string result = "";
    auto item = dataMgr->bundleInfos_.find(BUNDLE_NAME);
    if (item != dataMgr->bundleInfos_.end()) {
        auto useritem = item->second.innerBundleUserInfos_.find(BUNDLE_NAME);
        if (useritem != item->second.innerBundleUserInfos_.end()) {
            result = useritem->second.curAlternateIconName;
        }
    }
    EXPECT_EQ(innerBundleUserInfo.curAlternateIconName, result);
}

/**
 * @tc.number: UpdateCurAlternateIcon_0200
 * @tc.name: test UpdateCurAlternateIcon
 * @tc.desc: 1.UpdateCurAlternateIcon
 */
HWTEST_F(BmsDataMgrTest, UpdateCurAlternateIcon_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.curAlternateIconName = "icon";
    innerBundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, innerBundleUserInfo);
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    std::string bundleName = "no_have";
    std::string alternateIconName = "icon_new";
    int32_t userId = -2;
    dataMgr->UpdateCurAlternateIcon(bundleName, alternateIconName, userId);
    std::string result = "";
    auto item = dataMgr->bundleInfos_.find(BUNDLE_NAME);
    if (item != dataMgr->bundleInfos_.end()) {
        auto useritem = item->second.innerBundleUserInfos_.find(BUNDLE_NAME);
        if (useritem != item->second.innerBundleUserInfos_.end()) {
            result = useritem->second.curAlternateIconName;
        }
    }
    EXPECT_EQ(innerBundleUserInfo.curAlternateIconName, result);
}

/**
 * @tc.number: UpdateCurAlternateIcon_0300
 * @tc.name: test UpdateCurAlternateIcon
 * @tc.desc: 1.UpdateCurAlternateIcon
 */
HWTEST_F(BmsDataMgrTest, UpdateCurAlternateIcon_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.curAlternateIconName = "icon";
    innerBundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, innerBundleUserInfo);
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    std::string alternateIconName = "icon_new";
    int32_t userId = -2;
    dataMgr->UpdateCurAlternateIcon(BUNDLE_NAME, alternateIconName, userId);
    std::string result = "";
    auto item = dataMgr->bundleInfos_.find(BUNDLE_NAME);
    if (item != dataMgr->bundleInfos_.end()) {
        auto useritem = item->second.innerBundleUserInfos_.find(BUNDLE_NAME);
        if (useritem != item->second.innerBundleUserInfos_.end()) {
            result = useritem->second.curAlternateIconName;
        }
    }
    EXPECT_EQ(alternateIconName, result);
}

/**
 * @tc.number: GetAlternateIconInfoWhenUpdate_0100
 * @tc.name: test GetAlternateIconInfoWhenUpdate
 * @tc.desc: 1.GetAlternateIconInfoWhenUpdate
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIconInfoWhenUpdate_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    std::string bundleName = "";
    std::vector<AlternateIconInfo> alternateIconInfos;
    ErrCode ret = dataMgr->GetAlternateIconInfoWhenUpdate(bundleName, alternateIconInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetAlternateIconInfoWhenUpdate_0200
 * @tc.name: test GetAlternateIconInfoWhenUpdate
 * @tc.desc: 1.GetAlternateIconInfoWhenUpdate
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIconInfoWhenUpdate_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    std::vector<AlternateIconInfo> alternateIconInfos;
    ErrCode ret = dataMgr->GetAlternateIconInfoWhenUpdate(BUNDLE_NAME, alternateIconInfos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: IsDynamicIconModuleExist_0100
 * @tc.name: test IsDynamicIconModuleExist
 * @tc.desc: 1.IsDynamicIconModuleExist
 */
HWTEST_F(BmsDataMgrTest, IsDynamicIconModuleExist_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "";
    ErrCode ret = dataMgr->IsDynamicIconModuleExist(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: IsDynamicIconModuleExist_0200
 * @tc.name: test IsDynamicIconModuleExist
 * @tc.desc: 1.IsDynamicIconModuleExist
 */
HWTEST_F(BmsDataMgrTest, IsDynamicIconModuleExist_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.curDynamicIconModule = "green_icon";
    innerBundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, innerBundleUserInfo);
    infos.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->bundleInfos_.swap(infos);

    ErrCode ret = dataMgr->IsDynamicIconModuleExist(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: GetAlternateIcons_0010
 * @tc.name: test GetAlternateIcons
 * @tc.desc: 1.test GetAlternateIcons get bundleName and appIndex failed
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIcons_0010, Function | MediumTest | Level1)
{
    std::vector<AlternateIconInfo> alternateIcons;
    BundleDataMgr bundleDataMgr;
    auto ret = bundleDataMgr.GetAlternateIcons(alternateIcons);
    EXPECT_EQ(ret, ERR_EXT_RESOURCE_MANAGER_GET_ALTERNATE_ICONS_FAILED);
}

/**
 * @tc.number: GetAlternateIcons_0020
 * @tc.name: test GetAlternateIcons
 * @tc.desc: 1.test GetAlternateIcons get bundleInfo failed
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIcons_0020, Function | MediumTest | Level1)
{
    std::vector<AlternateIconInfo> alternateIcons;
    std::string bundleName = "com.ohos.test";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    auto ret = bundleDataMgr.GetAlternateIcons(alternateIcons);
    EXPECT_EQ(ret, ERR_EXT_RESOURCE_MANAGER_GET_ALTERNATE_ICONS_FAILED);
}

/**
 * @tc.number: GetAlternateIcons_0030
 * @tc.name: test GetAlternateIcons
 * @tc.desc: 1.test GetAlternateIcons success
 */
HWTEST_F(BmsDataMgrTest, GetAlternateIcons_0030, Function | MediumTest | Level1)
{
    std::vector<AlternateIconInfo> alternateIcons;
    std::string bundleName = "com.ohos.test";
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo appInfo;
    AlternateIcon icon;
    icon.name = "test_icon";
    icon.icon = "$media:icon_test";
    icon.iconId = 100;
    appInfo.alternateIcons.push_back(icon);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    // SPM ON: the uid reverse lookup cross-checks the map hit against this
    // user info — without it GetAlternateIcons fails fast with
    // ERR_EXT_RESOURCE_MANAGER_GET_ALTERNATE_ICONS_FAILED and leaves
    // alternateIcons empty (the alternateIcons[0] accesses below would crash).
    AddSelfUidUserInfo(innerBundleInfo, bundleName);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    bundleDataMgr.bundleIdMap_.emplace(1, bundleName);
    auto ret = bundleDataMgr.GetAlternateIcons(alternateIcons);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(alternateIcons.size(), static_cast<size_t>(1));
    EXPECT_EQ(alternateIcons[0].alternateIconName, "test_icon");
    EXPECT_EQ(alternateIcons[0].iconId, static_cast<uint32_t>(100));
}

/**
 * @tc.number: GetBundleCacheInfo_0100
 * @tc.name: GetBundleCacheInfo
 * @tc.desc: Test normal bundle cache info retrieval without cleaning
 */
HWTEST_F(BmsDataMgrTest, GetBundleCacheInfo_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.test";
    bundleInfo.applicationInfo.name = "TestApp";
    ApplicationInfo appInfo;
    appInfo.name = "TestApp";
    appInfo.bundleName = "com.example.test";
    appInfo.userDataClearable = true;

    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerModuleInfo moduleInfo;
    moduleInfo.name = "entry";
    moduleInfo.modulePackage = "com.example.test.entry";
    info.innerModuleInfos_.emplace("entry", moduleInfo);

    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    int32_t userId = 100;
    bool isClean = false;
    auto idxFilter = [](std::string& name, std::vector<int32_t>& indexes) -> std::vector<int32_t> {
        return indexes;
    };

    dataMgr->GetBundleCacheInfo(idxFilter, info, validBundles, userId, isClean);
    EXPECT_EQ(validBundles.size(), 1u);
    if (!validBundles.empty()) {
        EXPECT_EQ(std::get<0>(validBundles[0]), "com.example.test");
        EXPECT_EQ(std::get<1>(validBundles[0]).size(), 1u);
        EXPECT_EQ(std::get<2>(validBundles[0]).size(), 1u);
        EXPECT_EQ(std::get<2>(validBundles[0])[0], 0);
    }
}

/**
 * @tc.number: GetBundleCacheInfo_0200
 * @tc.name: GetBundleCacheInfo
 * @tc.desc: Test bundle with userDataClearable false when isClean is true
 */
HWTEST_F(BmsDataMgrTest, GetBundleCacheInfo_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.noclear";
    bundleInfo.applicationInfo.name = "NoClearApp";
    ApplicationInfo appInfo;
    appInfo.name = "NoClearApp";
    appInfo.bundleName = "com.example.noclear";
    appInfo.userDataClearable = false;

    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    int32_t userId = 100;
    bool isClean = true;
    auto idxFilter = [](std::string& name, std::vector<int32_t>& indexes) -> std::vector<int32_t> {
        return indexes;
    };

    dataMgr->GetBundleCacheInfo(idxFilter, info, validBundles, userId, isClean);
    EXPECT_TRUE(validBundles.empty());
}

/**
 * @tc.number: GetBundleCacheInfo_0300
 * @tc.name: GetBundleCacheInfo
 * @tc.desc: Test bundle cache info with index filtering when isClean is true
 */
HWTEST_F(BmsDataMgrTest, GetBundleCacheInfo_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.filter";
    bundleInfo.applicationInfo.name = "FilterApp";
    ApplicationInfo appInfo;
    appInfo.name = "FilterApp";
    appInfo.bundleName = "com.example.filter";
    appInfo.userDataClearable = true;

    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    int32_t userId = 100;
    bool isClean = true;
    auto idxFilter = [](std::string& name, std::vector<int32_t>& indexes) -> std::vector<int32_t> {
        return {0};
    };
    dataMgr->GetBundleCacheInfo(idxFilter, info, validBundles, userId, isClean);

    EXPECT_EQ(validBundles.size(), 1u);
    if (!validBundles.empty()) {
        EXPECT_EQ(std::get<0>(validBundles[0]), "com.example.filter");
        EXPECT_EQ(std::get<2>(validBundles[0]).size(), 1u);
        EXPECT_EQ(std::get<2>(validBundles[0])[0], 0);
    }
}

/**
 * @tc.number: GetBundleCacheInfo_0400
 * @tc.name: GetBundleCacheInfo
 * @tc.desc: Test atomic service bundle cache info retrieval
 */
HWTEST_F(BmsDataMgrTest, GetBundleCacheInfo_0400, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.atomic";
    bundleInfo.applicationInfo.name = "AtomicApp";
    ApplicationInfo appInfo;
    appInfo.name = "AtomicApp";
    appInfo.bundleName = "com.example.atomic";
    appInfo.userDataClearable = true;

    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);
    info.SetApplicationBundleType(BundleType::ATOMIC_SERVICE);

    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    int32_t userId = 100;
    bool isClean = false;
    auto idxFilter = [](std::string& name, std::vector<int32_t>& indexes) -> std::vector<int32_t> {
        return indexes;
    };

    dataMgr->GetBundleCacheInfo(idxFilter, info, validBundles, userId, isClean);
    EXPECT_GE(validBundles.size(), 1u);
    if (!validBundles.empty()) {
        EXPECT_EQ(std::get<0>(validBundles[0]), "com.example.atomic");
    }
}

/**
 * @tc.number: GetInnerBundleInfoWithBundleFlagsV9_0100
 * @tc.name: GetInnerBundleInfoWithBundleFlagsV9
 * @tc.desc: Test returning ERR_BUNDLE_MANAGER_APPLICATION_DISABLED when app is disabled and flag is not set.
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleInfoWithBundleFlagsV9_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.example.disabled.app";
    int32_t userId = -3;
    int32_t appIndex = 0;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_DEFAULT);
    const InnerBundleInfo* info = nullptr;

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
    userInfo.bundleUserInfo.enabled = false;
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[bundleName] = innerBundleInfo;


    ErrCode ret = dataMgr->GetInnerBundleInfoWithBundleFlagsV9(bundleName, flags, info, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPLICATION_DISABLED);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.number: GetInnerBundleInfoWithFlags_0200
 * @tc.name: test GetInnerBundleInfoWithFlags
 * @tc.desc: Test returning false when app is disabled and flag is not set.
 */
HWTEST_F(BmsDataMgrTest, GetInnerBundleInfoWithFlags_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.example.disabled.app";
    int32_t userId = -3;
    int32_t flags = 0; // GET_BASIC_APPLICATION_INFO, without GET_APPLICATION_INFO_WITH_DISABLE
    const InnerBundleInfo* info = nullptr;

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    ApplicationInfo appInfo;
    appInfo.name = bundleName;
    appInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleUserInfo.enabled = false;
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[bundleName] = innerBundleInfo;

    bool ret = dataMgr->GetInnerBundleInfoWithFlags(bundleName, flags, info, userId);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: NotifyBundleEventCallback_0100
 * @tc.name: NotifyBundleEventCallback
 * @tc.desc: Test notifying with null callback in the list (should skip)
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallback_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    EventFwk::CommonEventData eventData;
    EventFwk::Want want;
    want.SetAction("test.action.null");
    eventData.SetWant(want);
    dataMgr->eventCallbackList_.emplace_back(nullptr);
    EXPECT_NO_THROW({
        dataMgr->NotifyBundleEventCallback(eventData);
    });
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0100
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. callback with notifyAllUsers flag receives PACKAGE_ADDED event
 *           2. receives extra CHANGED events for other installed users with per-user params
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    // original event + one CHANGED event for each other installed user
    EXPECT_EQ(callback->GetReceiveCount(), 3);
    EXPECT_EQ(callback->GetReceivedActions().size(), static_cast<size_t>(3));
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    EXPECT_EQ(callback->GetReceivedActions()[1],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    EXPECT_EQ(callback->GetReceivedActions()[2],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    EXPECT_EQ(callback->GetReceivedUserIds()[0], EVENT_USER_ID);
    EXPECT_EQ(callback->GetReceivedUserIds()[1], OTHER_USER_ID_B);
    EXPECT_EQ(callback->GetReceivedUserIds()[2], OTHER_USER_ID_C);
    EXPECT_EQ(callback->GetReceivedUids()[0], 0);
    EXPECT_EQ(callback->GetReceivedUids()[1], USER_B_UID);
    EXPECT_EQ(callback->GetReceivedUids()[2], USER_C_UID);
    EXPECT_EQ(callback->GetReceivedTokenIds()[0], 0);
    EXPECT_EQ(callback->GetReceivedTokenIds()[1], static_cast<int32_t>(USER_B_TOKEN_ID));
    EXPECT_EQ(callback->GetReceivedTokenIds()[2], static_cast<int32_t>(USER_C_TOKEN_ID));
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0200
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. callback with notifyAllUsers flag receives PACKAGE_CHANGED event
 *           2. receives extra CHANGED events for other installed users
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 3);
    EXPECT_EQ(callback->GetReceivedActions().size(), static_cast<size_t>(3));
    for (const auto &action : callback->GetReceivedActions()) {
        EXPECT_EQ(action, EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    }
    EXPECT_EQ(callback->GetReceivedUserIds()[0], EVENT_USER_ID);
    EXPECT_EQ(callback->GetReceivedUserIds()[1], OTHER_USER_ID_B);
    EXPECT_EQ(callback->GetReceivedUserIds()[2], OTHER_USER_ID_C);
    EXPECT_EQ(callback->GetReceivedUids()[1], USER_B_UID);
    EXPECT_EQ(callback->GetReceivedUids()[2], USER_C_UID);
    EXPECT_EQ(callback->GetReceivedTokenIds()[1], static_cast<int32_t>(USER_B_TOKEN_ID));
    EXPECT_EQ(callback->GetReceivedTokenIds()[2], static_cast<int32_t>(USER_C_TOKEN_ID));
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0300
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. callback without notifyAllUsers flag only receives the original event
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0400
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. bundle only installed for the event user, no extra events even if flag set
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0400, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] =
        BuildMultiUserInnerBundleInfo(MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0500
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. non ADD/CHANGED actions do not trigger multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0500, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto removedData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_REMOVED, true);
    dataMgr->NotifyBundleEventCallback(removedData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    auto additionalData = BuildMultiUserEventData("bms.event.ADDITIONAL_INFO_CHANGED", true);
    dataMgr->NotifyBundleEventCallback(additionalData);
    EXPECT_EQ(callback->GetReceiveCount(), 2);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_REMOVED);
    EXPECT_EQ(callback->GetReceivedActions()[1], "bms.event.ADDITIONAL_INFO_CHANGED");
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0600
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. event without USER_ID param does not trigger multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0600, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, false);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0700
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. user whose GetApplicationInfoV9 fails is skipped, others still notified
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0700, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    // OTHER_USER_ID_B is not added to dataMgr, its query will fail
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    // original event + CHANGED event for OTHER_USER_ID_C only
    EXPECT_EQ(callback->GetReceiveCount(), 2);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    EXPECT_EQ(callback->GetReceivedActions()[1],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    EXPECT_EQ(callback->GetReceivedUserIds()[1], OTHER_USER_ID_C);
    EXPECT_EQ(callback->GetReceivedUids()[1], USER_C_UID);
    EXPECT_EQ(callback->GetReceivedTokenIds()[1], static_cast<int32_t>(USER_C_TOKEN_ID));
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0800
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. event with non-zero APP_INDEX (clone scenario) does not trigger multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0800, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true, 1);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_0900
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. event with isInstallByBundleName=true (new user creation scenario)
 *           2. does not trigger multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_0900, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true, 0, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_1000
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. event with isRecover=true (recover install scenario)
 *           2. does not trigger multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_1000, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED, true, 0, false, true);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_1100
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. event with failed resultCode (failed update) does not trigger
 *              multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_1100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED, true, 0, false, false,
        static_cast<int32_t>(NotifyType::UPDATE), ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR);
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_1200
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. APPLICATION_ENABLE event (CHANGED-mapped, single-user state change)
 *              does not trigger multi-user traversal
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_1200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED, true, 0, false, false,
        static_cast<int32_t>(NotifyType::APPLICATION_ENABLE));
    dataMgr->NotifyBundleEventCallback(eventData);
    EXPECT_EQ(callback->GetReceiveCount(), 1);
    EXPECT_EQ(callback->GetReceivedActions()[0],
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: NotifyBundleEventCallbackForAllUsers_1300
 * @tc.name: NotifyBundleEventCallbackForAllUsers
 * @tc.desc: 1. UPDATE event with non-zero appIndex (clone update) still triggers
 *              multi-user traversal, aligned with ProcessBundleChangedEventForOtherUsers
 */
HWTEST_F(BmsDataMgrTest, NotifyBundleEventCallbackForAllUsers_1300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(EVENT_USER_ID);
    dataMgr->AddUserId(OTHER_USER_ID_B);
    dataMgr->AddUserId(OTHER_USER_ID_C);
    dataMgr->bundleInfos_[MULTI_USER_EVENT_BUNDLE_NAME] = BuildMultiUserInnerBundleInfo(
        MULTI_USER_EVENT_BUNDLE_NAME, { EVENT_USER_ID, OTHER_USER_ID_B, OTHER_USER_ID_C });
    sptr<BundleEventCallbackCountMock> callback = new (std::nothrow) BundleEventCallbackCountMock();
    ASSERT_NE(callback, nullptr);
    callback->SetNotifyAllUsers(true);
    dataMgr->eventCallbackList_.emplace_back(callback);
    auto eventData = BuildMultiUserEventData(
        EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED, true, 10000, false, false,
        static_cast<int32_t>(NotifyType::UPDATE));
    dataMgr->NotifyBundleEventCallback(eventData);
    // original event + one CHANGED event for each other installed user
    EXPECT_EQ(callback->GetReceiveCount(), 3);
    EXPECT_EQ(callback->GetReceivedActions().size(), static_cast<size_t>(3));
    for (const auto &action : callback->GetReceivedActions()) {
        EXPECT_EQ(action, EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    }
    EXPECT_EQ(callback->GetReceivedUserIds()[1], OTHER_USER_ID_B);
    EXPECT_EQ(callback->GetReceivedUserIds()[2], OTHER_USER_ID_C);
    EXPECT_EQ(callback->GetReceivedUids()[1], USER_B_UID);
    EXPECT_EQ(callback->GetReceivedUids()[2], USER_C_UID);
    EXPECT_EQ(callback->GetReceivedTokenIds()[1], static_cast<int32_t>(USER_B_TOKEN_ID));
    EXPECT_EQ(callback->GetReceivedTokenIds()[2], static_cast<int32_t>(USER_C_TOKEN_ID));
    dataMgr->eventCallbackList_.clear();
    dataMgr->bundleInfos_.erase(MULTI_USER_EVENT_BUNDLE_NAME);
}

/**
 * @tc.number: GetResourceManager_0100
 * @tc.name: GetResourceManager
 * @tc.desc: Test GetResourceManager with empty hapPath, should return nullptr
 */
HWTEST_F(BmsDataMgrTest, GetResourceManager_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string hapPath = "";
    auto resourceManager = dataMgr->GetResourceManager(hapPath);
    EXPECT_EQ(resourceManager, nullptr);
}

/**
 * @tc.number: GetResourceManager_0200
 * @tc.name: GetResourceManager
 * @tc.desc: Test GetResourceManager with valid hapPath
 */
HWTEST_F(BmsDataMgrTest, GetResourceManager_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::string hapPath = HAP_FILE_PATH1;
    auto resourceManager = dataMgr->GetResourceManager(hapPath);
    EXPECT_NE(resourceManager, nullptr);
}

/**
 * @tc.number: CheckUpdateTimeWithBmsParam_0100
 * @tc.name: CheckUpdateTimeWithBmsParam
 * @tc.desc: Test when bmsPara is nullptr, should return false
 */
HWTEST_F(BmsDataMgrTest, CheckUpdateTimeWithBmsParam_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto originalParam = bundleMgrService_->bmsParam_;
    bundleMgrService_->bmsParam_ = nullptr;
    int64_t updateTime = 100;
    bool result = dataMgr->CheckUpdateTimeWithBmsParam(updateTime);
    EXPECT_FALSE(result);
    bundleMgrService_->bmsParam_ = originalParam;
}

/**
 * @tc.number: CheckUpdateTimeWithBmsParam_0200
 * @tc.name: CheckUpdateTimeWithBmsParam
 * @tc.desc: Test when updateTime string is less than config value, should return false
 */
HWTEST_F(BmsDataMgrTest, CheckUpdateTimeWithBmsParam_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto bmsPara = std::make_shared<BmsParam>();
    ASSERT_NE(bmsPara, nullptr);
    bmsPara->SaveBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, "200");
    auto originalParam = bundleMgrService_->bmsParam_;
    bundleMgrService_->bmsParam_ = bmsPara;
    int64_t updateTime = 100;

    bool result = dataMgr->CheckUpdateTimeWithBmsParam(updateTime);
    EXPECT_FALSE(result);
    bundleMgrService_->bmsParam_ = originalParam;
}

/**
 * @tc.number: CheckUpdateTimeWithBmsParam_0400
 * @tc.name: CheckUpdateTimeWithBmsParam
 * @tc.desc: Test when updateTime string is greater than config value, should return true
 */
HWTEST_F(BmsDataMgrTest, CheckUpdateTimeWithBmsParam_0400, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto bmsPara = std::make_shared<BmsParam>();
    ASSERT_NE(bmsPara, nullptr);
    bmsPara->SaveBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, "100");
    auto originalParam = bundleMgrService_->bmsParam_;
    bundleMgrService_->bmsParam_ = bmsPara;
    int64_t updateTime = 200;

    bool result = dataMgr->CheckUpdateTimeWithBmsParam(updateTime);
    EXPECT_TRUE(result);
    bundleMgrService_->bmsParam_ = originalParam;
}

/**
 * @tc.number: FilterExtensionAbilityInfosByModuleName_0100
 * @tc.name: FilterExtensionAbilityInfosByModuleName
 * @tc.desc: Test when moduleName is empty, extensionInfos should not change
 */
HWTEST_F(BmsDataMgrTest, FilterExtensionAbilityInfosByModuleName_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ExtensionAbilityInfo> extensionInfos;
    ExtensionAbilityInfo info1;
    info1.moduleName = "module1";
    extensionInfos.push_back(info1);

    ExtensionAbilityInfo info2;
    info2.moduleName = "module2";
    extensionInfos.push_back(info2);

    dataMgr->FilterExtensionAbilityInfosByModuleName("", extensionInfos);
    EXPECT_EQ(extensionInfos.size(), 2);
    EXPECT_EQ(extensionInfos[0].moduleName, "module1");
    EXPECT_EQ(extensionInfos[1].moduleName, "module2");
}

/**
 * @tc.number: FilterExtensionAbilityInfosByModuleName_0200
 * @tc.name: FilterExtensionAbilityInfosByModuleName
 * @tc.desc: Test when moduleName is not empty, keep matched and remove unmatched
 */
HWTEST_F(BmsDataMgrTest, FilterExtensionAbilityInfosByModuleName_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ExtensionAbilityInfo> extensionInfos;
    ExtensionAbilityInfo info1;
    info1.moduleName = "targetModule";
    extensionInfos.push_back(info1);

    ExtensionAbilityInfo info2;
    info2.moduleName = "otherModule";
    extensionInfos.push_back(info2);

    ExtensionAbilityInfo info3;
    info3.moduleName = "targetModule";
    extensionInfos.push_back(info3);

    dataMgr->FilterExtensionAbilityInfosByModuleName("targetModule", extensionInfos);
    EXPECT_EQ(extensionInfos.size(), 2);
    EXPECT_EQ(extensionInfos[0].moduleName, "targetModule");
    EXPECT_EQ(extensionInfos[1].moduleName, "targetModule");
}

/**
 * @tc.number: FilterExtensionAbilityInfosByModuleName_0300
 * @tc.name: FilterExtensionAbilityInfosByModuleName
 * @tc.desc: Test when no items match the moduleName, list becomes empty
 */
HWTEST_F(BmsDataMgrTest, FilterExtensionAbilityInfosByModuleName_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ExtensionAbilityInfo> extensionInfos;
    ExtensionAbilityInfo info1;
    info1.moduleName = "moduleA";
    extensionInfos.push_back(info1);

    ExtensionAbilityInfo info2;
    info2.moduleName = "moduleB";
    extensionInfos.push_back(info2);

    dataMgr->FilterExtensionAbilityInfosByModuleName("nonExisting", extensionInfos);
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: FilterExtensionAbilityInfosByModuleName_0400
 * @tc.name: FilterExtensionAbilityInfosByModuleName
 * @tc.desc: Test when all items match the moduleName, list remains unchanged
 */
HWTEST_F(BmsDataMgrTest, FilterExtensionAbilityInfosByModuleName_0400, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ExtensionAbilityInfo> extensionInfos;
    ExtensionAbilityInfo info1;
    info1.moduleName = "sameModule";
    extensionInfos.push_back(info1);

    ExtensionAbilityInfo info2;
    info2.moduleName = "sameModule";
    extensionInfos.push_back(info2);

    dataMgr->FilterExtensionAbilityInfosByModuleName("sameModule", extensionInfos);
    EXPECT_EQ(extensionInfos.size(), 2);
    EXPECT_EQ(extensionInfos[0].moduleName, "sameModule");
    EXPECT_EQ(extensionInfos[1].moduleName, "sameModule");
}

/**
 * @tc.number: GetMatchExtensionInfos_0100
 * @tc.name: GetMatchExtensionInfos
 * @tc.desc: Test GetMatchExtensionInfos with valid want and extension info, verify result
 */
HWTEST_F(BmsDataMgrTest, GetMatchExtensionInfos_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    Want want;
    want.SetAction("ohos.action.test");
    want.SetUri("http://www.test.com");

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.test";
    info.SetBaseBundleInfo(bundleInfo);

    ApplicationInfo appInfo;
    appInfo.name = "com.example.test";
    appInfo.bundleName = "com.example.test";
    info.SetBaseApplicationInfo(appInfo);

    std::vector<ExtensionAbilityInfo> infos;
    int32_t flags = GET_EXTENSION_INFO_WITH_APPLICATION | GET_EXTENSION_INFO_WITH_PERMISSION |
                    GET_EXTENSION_INFO_WITH_METADATA | GET_EXTENSION_INFO_WITH_SKILL;
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetMatchExtensionInfos(want, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.size(), 0);
}

/**
 * @tc.number: GetMatchExtensionInfos_0200
 * @tc.name: GetMatchExtensionInfos
 * @tc.desc: Test GetMatchExtensionInfos with flags clearing permissions/metadata/skills
 */
HWTEST_F(BmsDataMgrTest, GetMatchExtensionInfos_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    Want want;
    want.SetAction("ohos.action.test");

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.test2";
    info.SetBaseBundleInfo(bundleInfo);

    ApplicationInfo appInfo;
    appInfo.name = "com.example.test2";
    appInfo.bundleName = "com.example.test2";
    info.SetBaseApplicationInfo(appInfo);

    std::vector<ExtensionAbilityInfo> infos;
    int32_t flags = 0;
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetMatchExtensionInfos(want, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.size(), 0);
}

/**
 * @tc.number: GetMatchExtensionInfos_0300
 * @tc.name: GetMatchExtensionInfos
 * @tc.desc: Test GetMatchExtensionInfos with empty want (no match expected)
 */
HWTEST_F(BmsDataMgrTest, GetMatchExtensionInfos_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    Want want;
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.test3";
    info.SetBaseBundleInfo(bundleInfo);

    std::vector<ExtensionAbilityInfo> infos;
    int32_t flags = 0;
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetMatchExtensionInfos(want, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.size(), 0);
}

/**
 * @tc.number: EmplaceExtensionInfo_0100
 * @tc.name: EmplaceExtensionInfo
 * @tc.desc: Test EmplaceExtensionInfo with GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI flag
 */
HWTEST_F(BmsDataMgrTest, EmplaceExtensionInfo_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.test";
    info.SetBaseBundleInfo(bundleInfo);

    ApplicationInfo appInfo;
    appInfo.name = "com.example.test";
    appInfo.bundleName = "com.example.test";
    info.SetBaseApplicationInfo(appInfo);

    std::vector<Skill> skills;
    Skill skill;
    SkillUri uri;
    uri.scheme = "http";
    uri.host = "www.example.com";
    uri.path = "/test";
    skill.uris.push_back(uri);
    skills.push_back(skill);

    ExtensionAbilityInfo extensionInfo;
    extensionInfo.name = "TestExtension";
    extensionInfo.bundleName = "com.example.test";

    std::vector<ExtensionAbilityInfo> infos;
    int32_t flags = static_cast<int32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI);
    int32_t userId = 100;
    int32_t appIndex = 0;
    std::optional<size_t> matchSkillIndex = 0;
    std::optional<size_t> matchUriIndex = 0;

    dataMgr->EmplaceExtensionInfo(info, skills, extensionInfo, flags,
        userId, infos, matchSkillIndex, matchUriIndex, appIndex);
    EXPECT_EQ(infos.size(), 1);
    EXPECT_EQ(infos[0].name, "TestExtension");
    EXPECT_EQ(infos[0].appIndex, appIndex);
    EXPECT_FALSE(infos[0].skillUri.empty());
    EXPECT_EQ(infos[0].skillUri[0].scheme, "http");
    EXPECT_EQ(infos[0].skillUri[0].host, "www.example.com");
    EXPECT_TRUE(infos[0].skillUri[0].isMatch);
}

/**
 * @tc.number: GetMatchExtensionInfosV9_0100
 * @tc.name: GetMatchExtensionInfosV9
 * @tc.desc: Test GetMatchExtensionInfosV9 with Share Action
 */
HWTEST_F(BmsDataMgrTest, GetMatchExtensionInfosV9_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    Want want;
    want.SetAction("ohos.want.action.sendData");

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.share";
    info.SetBaseBundleInfo(bundleInfo);

    ApplicationInfo appInfo;
    appInfo.name = "com.example.share";
    appInfo.bundleName = "com.example.share";
    info.SetBaseApplicationInfo(appInfo);

    Skill skill;
    skill.actions.push_back("ohos.want.action.sendData");

    InnerExtensionInfo innerExtInfo;
    innerExtInfo.name = "ShareExtension";
    innerExtInfo.bundleName = "com.example.share";

    std::string extKey = "com.example.share.ShareExtension";
    innerExtInfo.skills.emplace_back(skill);
    info.baseExtensionInfos_[extKey] = innerExtInfo;

    std::vector<ExtensionAbilityInfo> infos;
    int32_t flags = 0;
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetMatchExtensionInfosV9(want, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.size(), 1);
}

/**
 * @tc.number: GetMatchExtensionInfosV9_0200
 * @tc.name: GetMatchExtensionInfosV9
 * @tc.desc: Test GetMatchExtensionInfosV9 with no match
 */
HWTEST_F(BmsDataMgrTest, GetMatchExtensionInfosV9_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    Want want;
    want.SetAction("ohos.action.nonexistent");

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.none";
    info.SetBaseBundleInfo(bundleInfo);

    std::vector<ExtensionAbilityInfo> infos;
    int32_t flags = 0;
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetMatchExtensionInfosV9(want, flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.size(), 0);
}

/**
 * @tc.number: GetAllExtensionInfos_0200
 * @tc.name: GetAllExtensionInfos
 * @tc.desc: Test GetAllExtensionInfos with GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION flag
 */
HWTEST_F(BmsDataMgrTest, GetAllExtensionInfos_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.test";
    info.SetBaseBundleInfo(bundleInfo);

    ApplicationInfo appInfo;
    appInfo.name = "com.example.test";
    appInfo.bundleName = "com.example.test";
    appInfo.labelId = 12345;
    info.SetBaseApplicationInfo(appInfo);

    InnerExtensionInfo innerExtInfo;
    innerExtInfo.name = "TestExtension";
    innerExtInfo.bundleName = "com.example.test";
    innerExtInfo.moduleName = "default";
    innerExtInfo.type = ExtensionAbilityType::FORM; // Example type

    std::string extKey = "com.example.test.TestExtension";
    info.baseExtensionInfos_[extKey] = innerExtInfo;


    std::vector<ExtensionAbilityInfo> infos;
    uint32_t flags = static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION);
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetAllExtensionInfos(flags, userId, info, infos, appIndex);
    EXPECT_EQ(infos.size(), 1);
    EXPECT_EQ(infos[0].name, "TestExtension");
    EXPECT_EQ(infos[0].appIndex, appIndex);
}

/**
 * @tc.number: GetAllExtensionInfos_0300
 * @tc.name: GetAllExtensionInfos
 * @tc.desc: Test GetAllExtensionInfos without GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION flag
 */
HWTEST_F(BmsDataMgrTest, GetAllExtensionInfos_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.perm";
    info.SetBaseBundleInfo(bundleInfo);

    ApplicationInfo appInfo;
    appInfo.name = "com.example.perm";
    appInfo.bundleName = "com.example.perm";
    info.SetBaseApplicationInfo(appInfo);

    InnerExtensionInfo innerExtInfo;
    innerExtInfo.name = "PermExtension";
    innerExtInfo.bundleName = "com.example.perm";
    innerExtInfo.moduleName = "default";
    innerExtInfo.type = ExtensionAbilityType::SERVICE;

    std::string extKey = "com.example.perm.PermExtension";
    info.baseExtensionInfos_[extKey] = innerExtInfo;

    std::vector<ExtensionAbilityInfo> infos;
    uint32_t flags = 0;
    int32_t userId = 100;
    int32_t appIndex = 0;

    dataMgr->GetAllExtensionInfos(flags, userId, info, infos, appIndex);

    EXPECT_EQ(infos.size(), 1);
    EXPECT_EQ(infos[0].name, "PermExtension");
    EXPECT_TRUE(infos[0].permissions.empty());
    EXPECT_TRUE(infos[0].metadata.empty());
    EXPECT_TRUE(infos[0].skills.empty());
}

/**
 * @tc.number: IsHideDesktopIconForEvent_0001
 * @tc.name: IsHideDesktopIconForEvent
 * @tc.desc: test IsHideDesktopIconForEvent with empty bundleName
 */
HWTEST_F(BmsDataMgrTest, IsHideDesktopIconForEvent_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "";
    bool result = dataMgr->IsHideDesktopIconForEvent(bundleName);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: IsHideDesktopIconForEvent_0002
 * @tc.name: IsHideDesktopIconForEvent
 * @tc.desc: test IsHideDesktopIconForEvent with valid bundleName
 */
HWTEST_F(BmsDataMgrTest, IsHideDesktopIconForEvent_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.hideicon";
    bool result = dataMgr->IsHideDesktopIconForEvent(bundleName);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: IsHideDesktopIconForEvent_0003
 * @tc.name: IsHideDesktopIconForEvent
 * @tc.desc: test IsHideDesktopIconForEvent with valid bundleName and innerBundleInfo
 */
HWTEST_F(BmsDataMgrTest, IsHideDesktopIconForEvent_0003, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.hideicon";
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    applicationInfo.name = bundleName;
    applicationInfo.hideDesktopIcon = true;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);
    bool result = dataMgr->IsHideDesktopIconForEvent(bundleName);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: UpdateInnerBundleInfo_0007
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: test UpdateInnerBundleInfo when bundle does not exist in bundleInfos_
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0007, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string nonExistentBundleName = "com.ohos.nonexistent.bundle";
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = nonExistentBundleName;
    bundleInfo.applicationInfo.name = "NonExistentApp";
    ApplicationInfo applicationInfo;
    applicationInfo.name = nonExistentBundleName;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = nonExistentBundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    dataMgr->bundleInfos_.clear();
    bool result = dataMgr->UpdateInnerBundleInfo(innerBundleInfo, false);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: UpdateInnerBundleInfo_0008
 * @tc.name: UpdateInnerBundleInfo
 * @tc.desc: test UpdateInnerBundleInfo update bundle in tempBundleInfos_ successfully
 */
HWTEST_F(BmsDataMgrTest, UpdateInnerBundleInfo_0008, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.temp.bundle";
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = "TempBundleApp";
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    dataMgr->tempBundleInfos_.clear();
    dataMgr->tempBundleInfos_.emplace(bundleName, innerBundleInfo);
    bool result = dataMgr->UpdateInnerBundleInfo(innerBundleInfo, false, true);
    EXPECT_TRUE(result);
    EXPECT_TRUE(dataMgr->tempBundleInfos_.find(bundleName) != dataMgr->tempBundleInfos_.end());
}

/**
 * @tc.number: CheckHspVersionIsRelied_0001
 * @tc.name: CheckHspVersionIsRelied
 * @tc.desc: test CheckHspVersionIsRelied when other bundle depends on the hsp module
 */
HWTEST_F(BmsDataMgrTest, CheckHspVersionIsRelied_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string hspBundleName = "com.ohos.test.hsp";
    InnerBundleInfo hspInfo;
    BundleInfo hspBundleInfo;
    hspBundleInfo.name = hspBundleName;
    hspBundleInfo.applicationInfo.name = hspBundleName;
    hspBundleInfo.applicationInfo.bundleName = hspBundleName;
    ApplicationInfo hspAppInfo;
    hspAppInfo.name = hspBundleName;
    hspAppInfo.bundleName = hspBundleName;
    hspInfo.SetBaseBundleInfo(hspBundleInfo);
    hspInfo.SetBaseApplicationInfo(hspAppInfo);

    std::string moduleName = "libhsp_module.so";
    uint32_t versionCode = 1;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = moduleName;
    hspInfo.InsertInnerModuleInfo(moduleName, innerModuleInfo);

    std::string appBundleName = "com.ohos.test.app";
    InnerBundleInfo appInfo;
    BundleInfo appBundleInfo;
    appBundleInfo.name = appBundleName;
    appBundleInfo.applicationInfo.name = appBundleName;
    appBundleInfo.applicationInfo.bundleName = appBundleName;
    ApplicationInfo appAppInfo;
    appAppInfo.name = appBundleName;
    appAppInfo.bundleName = appBundleName;
    appInfo.SetBaseBundleInfo(appBundleInfo);
    appInfo.SetBaseApplicationInfo(appAppInfo);

    Dependency dependency;
    dependency.bundleName = hspBundleName;
    dependency.moduleName = moduleName;
    dependency.versionCode = versionCode;
    innerModuleInfo.dependencies.emplace_back(dependency);
    appInfo.InsertInnerModuleInfo(moduleName, innerModuleInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(hspBundleName, hspInfo);
    dataMgr->bundleInfos_.emplace(appBundleName, appInfo);

    bool result = dataMgr->CheckHspVersionIsRelied(versionCode, hspInfo);
    EXPECT_FALSE(result);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CheckHspBundleIsRelied_0001
 * @tc.name: CheckHspBundleIsRelied
 * @tc.desc: test CheckHspBundleIsRelied when other bundle depends on the hsp bundle
 */
HWTEST_F(BmsDataMgrTest, CheckHspBundleIsRelied_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string hspBundleName = "com.ohos.test.hsp";
    InnerBundleInfo hspInfo;
    BundleInfo hspBundleInfo;
    hspBundleInfo.name = hspBundleName;
    hspBundleInfo.applicationInfo.name = hspBundleName;
    hspBundleInfo.applicationInfo.bundleName = hspBundleName;
    ApplicationInfo hspAppInfo;
    hspAppInfo.name = hspBundleName;
    hspAppInfo.bundleName = hspBundleName;
    hspInfo.SetBaseBundleInfo(hspBundleInfo);
    hspInfo.SetBaseApplicationInfo(hspAppInfo);

    std::string appBundleName = "com.ohos.test.app";
    InnerBundleInfo appInfo;
    BundleInfo appBundleInfo;
    appBundleInfo.name = appBundleName;
    appBundleInfo.applicationInfo.name = appBundleName;
    appBundleInfo.applicationInfo.bundleName = appBundleName;
    ApplicationInfo appAppInfo;
    appAppInfo.name = appBundleName;
    appAppInfo.bundleName = appBundleName;
    appInfo.SetBaseBundleInfo(appBundleInfo);
    appInfo.SetBaseApplicationInfo(appAppInfo);

    std::string moduleName = "libhsp_module.so";
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = moduleName;
    Dependency dependency;
    dependency.bundleName = hspBundleName;
    dependency.moduleName = "libhsp_module.so";
    dependency.versionCode = 1;
    innerModuleInfo.dependencies.emplace_back(dependency);
    appInfo.InsertInnerModuleInfo(moduleName, innerModuleInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(hspBundleName, hspInfo);
    dataMgr->bundleInfos_.emplace(appBundleName, appInfo);

    bool result = dataMgr->CheckHspBundleIsRelied(hspBundleName);
    EXPECT_TRUE(result);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ResetAOTFlags_0001
 * @tc.name: ResetAOTFlags
 * @tc.desc: test ResetAOTFlags when bundle exists and AOT flags are not initial
 */
HWTEST_F(BmsDataMgrTest, ResetAOTFlags_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.aot.reset";
    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    if (innerBundleInfo.baseApplicationInfo_) {
        innerBundleInfo.baseApplicationInfo_->arkNativeFilePath = "/data/test/ark_native.so";
        innerBundleInfo.baseApplicationInfo_->arkNativeFileAbi = "arm64-v8a";
    }

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);


    dataMgr->ResetAOTFlags(bundleName);
    auto it = dataMgr->bundleInfos_.find(bundleName);
    EXPECT_TRUE(it != dataMgr->bundleInfos_.end());
    if (it != dataMgr->bundleInfos_.end() && it->second.baseApplicationInfo_) {
        EXPECT_TRUE(it->second.baseApplicationInfo_->arkNativeFilePath.empty());
        EXPECT_TRUE(it->second.baseApplicationInfo_->arkNativeFileAbi.empty());
    }
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetAllSystemHspCodePaths_0002
 * @tc.name: GetAllSystemHspCodePaths
 * @tc.desc: test GetAllSystemHspCodePaths when bundleInfos_ contains APP_SERVICE_FWK bundle
 */
HWTEST_F(BmsDataMgrTest, GetAllSystemHspCodePaths_0002, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    dataMgr->bundleInfos_.clear();

    std::string bundleName = "com.ohos.test.system.hsp";
    std::string expectedCodePath = "/data/app/el1/bundle/public/com.ohos.test.system.hsp";

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    applicationInfo.bundleType = BundleType::APP_SERVICE_FWK;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    applicationInfo.codePath = expectedCodePath;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::vector<std::string> resultPaths = dataMgr->GetAllSystemHspCodePaths();
    EXPECT_EQ(resultPaths.size(), 1);
    if (!resultPaths.empty()) {
        EXPECT_EQ(resultPaths[0], expectedCodePath);
    }
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetAllLiteBundleInfo_0002
 * @tc.name: GetAllLiteBundleInfo
 * @tc.desc: test GetAllLiteBundleInfo with valid userId and installed bundle
 */
HWTEST_F(BmsDataMgrTest, GetAllLiteBundleInfo_0002, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    int32_t userId = 100;
    std::string bundleName = "com.ohos.test.lite.bundle";
    dataMgr->AddUserId(userId);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = userId;

    std::string key = bundleName + "_" + std::to_string(userId);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::vector<std::tuple<std::string, int32_t, int32_t>> result = dataMgr->GetAllLiteBundleInfo(userId);
    EXPECT_EQ(result.size(), 1);
    if (!result.empty()) {
        auto [resBundleName, resUid, resGid] = result[0];
        EXPECT_EQ(resBundleName, bundleName);
    }
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CreateAppEl5GroupDir_0002
 * @tc.name: CreateAppEl5GroupDir
 * @tc.desc: test CreateAppEl5GroupDir when NeedCreateEl5Dir is true but no matching userId in data groups
 */
HWTEST_F(BmsDataMgrTest, CreateAppEl5GroupDir_0002, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.el5.nomatch";
    int32_t userId = 100;
    int32_t otherUserId = 101;

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    DataGroupInfo dataGroupInfo;
    dataGroupInfo.dataGroupId = "group_other";
    dataGroupInfo.userId = otherUserId;
    innerBundleInfo.AddDataGroupInfo("group_other", dataGroupInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);
    EXPECT_NO_THROW(dataMgr->CreateAppEl5GroupDir(bundleName, userId));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CreateAppEl5GroupDir_0003
 * @tc.name: CreateAppEl5GroupDir
 * @tc.desc: test CreateAppEl5GroupDir when NeedCreateEl5Dir is true and matching userId exists
 */
HWTEST_F(BmsDataMgrTest, CreateAppEl5GroupDir_0003, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.el5.match";
    int32_t userId = 100;

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    DataGroupInfo dataGroupInfo;
    dataGroupInfo.dataGroupId = "group_match";
    dataGroupInfo.userId = userId;
    innerBundleInfo.AddDataGroupInfo("group_match", dataGroupInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);
    EXPECT_NO_THROW(dataMgr->CreateAppEl5GroupDir(bundleName, userId));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CreateEl5GroupDirs_0002
 * @tc.name: CreateEl5GroupDirs
 * @tc.desc: test CreateEl5GroupDirs with empty dataGroupInfos
 */
HWTEST_F(BmsDataMgrTest, CreateEl5GroupDirs_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<DataGroupInfo> dataGroupInfos;
    int32_t userId = 100;
    bool hasInputMethodExtension = false;

    ErrCode result = dataMgr->CreateEl5GroupDirs(dataGroupInfos, userId, hasInputMethodExtension);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CreateEl5GroupDirs_0003
 * @tc.name: CreateEl5GroupDirs
 * @tc.desc: test CreateEl5GroupDirs with valid dataGroupInfos
 */
HWTEST_F(BmsDataMgrTest, CreateEl5GroupDirs_0003, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<DataGroupInfo> dataGroupInfos;
    DataGroupInfo info;
    info.uuid = "test-uuid-123";
    info.userId = 100;
    info.uid = 10010;
    info.gid = 10010;
    dataGroupInfos.push_back(info);

    int32_t userId = 100;
    bool hasInputMethodExtension = true;
    ErrCode result = dataMgr->CreateEl5GroupDirs(dataGroupInfos, userId, hasInputMethodExtension);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: GetAllAppInstallExtendedInfo_0001
 * @tc.name: GetAllAppInstallExtendedInfo
 * @tc.desc: test GetAllAppInstallExtendedInfo with APP_SERVICE_FWK bundle type
 */
HWTEST_F(BmsDataMgrTest, GetAllAppInstallExtendedInfo_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.appservicefwk";
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    applicationInfo.bundleType = BundleType::APP_SERVICE_FWK;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::vector<AppInstallExtendedInfo> appInstallExtendedInfos;
    ErrCode result = dataMgr->GetAllAppInstallExtendedInfo(appInstallExtendedInfos);
    EXPECT_EQ(result, ERR_OK);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: DeleteUserDataGroupInfos_0001
 * @tc.name: DeleteUserDataGroupInfos
 * @tc.desc: test DeleteUserDataGroupInfos with valid dataGroupInfos
 */
HWTEST_F(BmsDataMgrTest, DeleteUserDataGroupInfos_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.deletegroup";
    int32_t userId = 100;
    bool keepData = false;

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    DataGroupInfo dataGroupInfo;
    dataGroupInfo.dataGroupId = "test_group_id";
    dataGroupInfo.userId = userId;
    dataGroupInfo.uuid = "test-uuid-for-group";
    dataGroupInfo.uid = 10010;
    dataGroupInfo.gid = 10010;

    innerBundleInfo.AddDataGroupInfo("test_group_id", dataGroupInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);
    EXPECT_NO_THROW(dataMgr->DeleteUserDataGroupInfos(bundleName, userId, keepData));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: IsShareDataGroupIdNoLock_0001
 * @tc.name: IsShareDataGroupIdNoLock
 * @tc.desc: test IsShareDataGroupIdNoLock returns true when dataGroupId is shared by multiple bundles
 */
HWTEST_F(BmsDataMgrTest, IsShareDataGroupIdNoLock_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName1 = "com.ohos.test.bundle1";
    std::string bundleName2 = "com.ohos.test.bundle2";
    std::string sharedDataGroupId = "shared_group_id";
    int32_t userId = 100;

    InnerBundleInfo innerBundleInfo1;
    BundleInfo bundleInfo1;
    bundleInfo1.name = bundleName1;
    bundleInfo1.applicationInfo.name = bundleName1;
    bundleInfo1.applicationInfo.bundleName = bundleName1;

    ApplicationInfo applicationInfo1;
    applicationInfo1.name = bundleName1;
    applicationInfo1.bundleName = bundleName1;

    innerBundleInfo1.SetBaseBundleInfo(bundleInfo1);
    innerBundleInfo1.SetBaseApplicationInfo(applicationInfo1);

    DataGroupInfo dataGroupInfo1;
    dataGroupInfo1.dataGroupId = sharedDataGroupId;
    dataGroupInfo1.userId = userId;
    dataGroupInfo1.uuid = "uuid-for-bundle1";
    dataGroupInfo1.uid = 10010;
    dataGroupInfo1.gid = 10010;
    innerBundleInfo1.AddDataGroupInfo(sharedDataGroupId, dataGroupInfo1);

    InnerBundleInfo innerBundleInfo2;
    BundleInfo bundleInfo2;
    bundleInfo2.name = bundleName2;
    bundleInfo2.applicationInfo.name = bundleName2;
    bundleInfo2.applicationInfo.bundleName = bundleName2;

    ApplicationInfo applicationInfo2;
    applicationInfo2.name = bundleName2;
    applicationInfo2.bundleName = bundleName2;

    innerBundleInfo2.SetBaseBundleInfo(bundleInfo2);
    innerBundleInfo2.SetBaseApplicationInfo(applicationInfo2);

    DataGroupInfo dataGroupInfo2;
    dataGroupInfo2.dataGroupId = sharedDataGroupId;
    dataGroupInfo2.userId = userId;
    dataGroupInfo2.uuid = "uuid-for-bundle2";
    dataGroupInfo2.uid = 10020;
    dataGroupInfo2.gid = 10020;
    innerBundleInfo2.AddDataGroupInfo(sharedDataGroupId, dataGroupInfo2);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName1, innerBundleInfo1);
    dataMgr->bundleInfos_.emplace(bundleName2, innerBundleInfo2);
    bool result = dataMgr->IsShareDataGroupIdNoLock(sharedDataGroupId, userId);
    EXPECT_TRUE(result);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ScanAllBundleGroupInfo_0100
 * @tc.name: test ScanAllBundleGroupInfo with empty dataGroupInfo list
 * @tc.desc: 1. Construct bundle info with a dataGroupId mapping to an empty DataGroupInfo list
 *           2. Call ScanAllBundleGroupInfo to cover the branch where dataGroupItem.second.empty() is true
 */
HWTEST_F(BmsDataMgrTest, ScanAllBundleGroupInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.scan.group.empty";
    InnerBundleInfo innerBundleInfo;

    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    std::string emptyGroupId = "empty_group_id";
    innerBundleInfo.dataGroupInfos_[emptyGroupId] = std::vector<DataGroupInfo>();

    std::string validGroupId = "valid_group_id";
    DataGroupInfo validDataGroupInfo;
    validDataGroupInfo.dataGroupId = validGroupId;
    validDataGroupInfo.userId = 0;
    validDataGroupInfo.uid = 10000;
    validDataGroupInfo.uuid = "valid-uuid";
    innerBundleInfo.dataGroupInfos_[validGroupId] = { validDataGroupInfo };

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    EXPECT_NO_THROW(dataMgr->ScanAllBundleGroupInfo());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: UpdateOverlayInfo_0001
 * @tc.name: test UpdateOverlayInfo with valid overlay and target bundle
 * @tc.desc: 1. Construct target bundle info and add to bundleInfos_
 *           2. Construct overlay bundle info
 *           3. Call UpdateOverlayInfo
 */
HWTEST_F(BmsDataMgrTest, UpdateOverlayInfo_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target";
    InnerBundleInfo targetInnerBundleInfo;

    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(targetBundleName, targetInnerBundleInfo);

    std::string overlayBundleName = "com.ohos.test.overlay";
    InnerBundleInfo overlayInnerBundleInfo;

    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_INTERNAL_BUNDLE);

    InnerBundleInfo oldInfo = targetInnerBundleInfo;
    bool result = dataMgr->UpdateOverlayInfo(overlayInnerBundleInfo, oldInfo);
    EXPECT_FALSE(result);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ResetExternalOverlayModuleState_0001
 * @tc.name: test ResetExternalOverlayModuleState normal path
 * @tc.desc: 1. Construct an overlay bundle with matching target name and module package
 *           2. Call ResetExternalOverlayModuleState
 */
HWTEST_F(BmsDataMgrTest, ResetExternalOverlayModuleState_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.normal";
    std::string modulePackage = "com.ohos.test.module.normal";
    std::string overlayBundleName = "com.ohos.test.overlay.normal";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);

    InnerModuleInfo dummyModuleInfo;
    dummyModuleInfo.moduleName = "entry_normal";
    dummyModuleInfo.modulePackage = "com.ohos.test.entry.normal";
    dummyModuleInfo.targetModuleName = modulePackage;
    overlayInnerBundleInfo.innerModuleInfos_["entry_normal"] = dummyModuleInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    EXPECT_NO_THROW(dataMgr->ResetExternalOverlayModuleState(targetBundleName, modulePackage));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ResetExternalOverlayModuleState_0002
 * @tc.name: test ResetExternalOverlayModuleState with non-matching target bundle name
 * @tc.desc: 1. Construct an overlay bundle with non-matching target name
 *           2. Call ResetExternalOverlayModuleState
 */
HWTEST_F(BmsDataMgrTest, ResetExternalOverlayModuleState_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.nomatch";
    std::string otherTargetName = "com.ohos.test.other.target";
    std::string modulePackage = "com.ohos.test.module.nomatch";
    std::string overlayBundleName = "com.ohos.test.overlay.nomatch";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(otherTargetName);

    InnerModuleInfo dummyModuleInfo;
    dummyModuleInfo.moduleName = "entry_nomatch";
    dummyModuleInfo.modulePackage = "com.ohos.test.entry.nomatch";
    dummyModuleInfo.targetModuleName = modulePackage;
    overlayInnerBundleInfo.innerModuleInfos_["entry_nomatch"] = dummyModuleInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    EXPECT_NO_THROW(dataMgr->ResetExternalOverlayModuleState(targetBundleName, modulePackage));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ResetExternalOverlayModuleState_0003
 * @tc.name: test ResetExternalOverlayModuleState with non-matching module package
 * @tc.desc: 1. Construct an overlay bundle with matching target name but non-matching module package
 *           2. Call ResetExternalOverlayModuleState
 */
HWTEST_F(BmsDataMgrTest, ResetExternalOverlayModuleState_0003, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.modnomatch";
    std::string modulePackage = "com.ohos.test.module.modnomatch";
    std::string otherModulePackage = "com.ohos.test.other.module";
    std::string overlayBundleName = "com.ohos.test.overlay.modnomatch";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);

    InnerModuleInfo dummyModuleInfo;
    dummyModuleInfo.moduleName = "entry_modnomatch";
    dummyModuleInfo.modulePackage = "com.ohos.test.entry.modnomatch";
    dummyModuleInfo.targetModuleName = otherModulePackage;
    overlayInnerBundleInfo.innerModuleInfos_["entry_modnomatch"] = dummyModuleInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    EXPECT_NO_THROW(dataMgr->ResetExternalOverlayModuleState(targetBundleName, modulePackage));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ResetExternalOverlayModuleState_0004
 * @tc.name: test ResetExternalOverlayModuleState with empty bundleInfos_
 * @tc.desc: 1. Clear bundleInfos_
 *           2. Call ResetExternalOverlayModuleState
 */
HWTEST_F(BmsDataMgrTest, ResetExternalOverlayModuleState_0004, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    dataMgr->bundleInfos_.clear();

    std::string targetBundleName = "com.ohos.test.target.empty";
    std::string modulePackage = "com.ohos.test.module.empty";

    EXPECT_NO_THROW(dataMgr->ResetExternalOverlayModuleState(targetBundleName, modulePackage));
}

/**
 * @tc.number: BuildExternalOverlayConnection_0001
 * @tc.name: test BuildExternalOverlayConnection normal path
 * @tc.desc: 1. Construct target bundle (preinstall, stage, non-service) and overlay bundle
 *           2. Ensure fingerprint matches and module target matches
 *           3. Call BuildExternalOverlayConnection
 */
HWTEST_F(BmsDataMgrTest, BuildExternalOverlayConnection_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.normal";
    std::string overlayBundleName = "com.ohos.test.overlay.normal";
    std::string moduleName = "com.ohos.test.module.normal";
    std::string fingerprint = "test_fingerprint_123";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    overlayInnerBundleInfo.SetCertificateFingerprint(fingerprint);
    overlayInnerBundleInfo.SetOverlayState(OverlayState::OVERLAY_ENABLE);
    overlayInnerBundleInfo.SetTargetPriority(100);

    InnerModuleInfo overlayModuleInfo;
    overlayModuleInfo.moduleName = "entry_overlay_normal";
    overlayModuleInfo.modulePackage = "com.ohos.test.overlay.pkg.normal";
    overlayModuleInfo.targetModuleName = moduleName;
    overlayModuleInfo.targetPriority = 10;
    overlayModuleInfo.hapPath = "/data/app/el1/bundle/public/" + overlayBundleName + "/entry_overlay_normal.hap";
    overlayInnerBundleInfo.innerModuleInfos_["entry_overlay_normal"] = overlayModuleInfo;

    InnerBundleUserInfo overlayUserInfo;
    overlayUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    std::string userKey = overlayBundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    overlayInnerBundleInfo.innerBundleUserInfos_[userKey] = overlayUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);
    targetInnerBundleInfo.SetIsPreInstallApp(true);
    targetInnerBundleInfo.SetCertificateFingerprint(fingerprint);
    targetInnerBundleInfo.SetIsNewVersion(true);
    targetInnerBundleInfo.SetEntryInstallationFree(false);

    EXPECT_NO_THROW(dataMgr->BuildExternalOverlayConnection(
        moduleName, targetInnerBundleInfo, Constants::DEFAULT_USERID));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: BuildExternalOverlayConnection_0002
 * @tc.name: test BuildExternalOverlayConnection with non-matching target bundle name
 * @tc.desc: 1. Construct an overlay bundle with non-matching target name
 *           2. Call BuildExternalOverlayConnection
 */
HWTEST_F(BmsDataMgrTest, BuildExternalOverlayConnection_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.nomatch";
    std::string otherTargetName = "com.ohos.test.other.target";
    std::string overlayBundleName = "com.ohos.test.overlay.nomatch";
    std::string moduleName = "com.ohos.test.module";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(otherTargetName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);

    EXPECT_NO_THROW(dataMgr->BuildExternalOverlayConnection(
        moduleName, targetInnerBundleInfo, Constants::DEFAULT_USERID));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: BuildExternalOverlayConnection_0003
 * @tc.name: test BuildExternalOverlayConnection with non-preinstall target bundle
 * @tc.desc: 1. Construct an overlay bundle targeting the given bundle
 *           2. Set target bundle as non-preinstall
 *           3. Call BuildExternalOverlayConnection
 */
HWTEST_F(BmsDataMgrTest, BuildExternalOverlayConnection_0003, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.notpre";
    std::string overlayBundleName = "com.ohos.test.overlay.notpre";
    std::string moduleName = "com.ohos.test.module";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);
    targetInnerBundleInfo.SetIsPreInstallApp(false);

    EXPECT_NO_THROW(dataMgr->BuildExternalOverlayConnection(
        moduleName, targetInnerBundleInfo, Constants::DEFAULT_USERID));

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: BuildExternalOverlayConnection_0004
 * @tc.name: test BuildExternalOverlayConnection with different fingerprint
 * @tc.desc: 1. Construct overlay and target bundles with different fingerprints
 *           2. Call BuildExternalOverlayConnection
 */
HWTEST_F(BmsDataMgrTest, BuildExternalOverlayConnection_0004, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.fp";
    std::string overlayBundleName = "com.ohos.test.overlay.fp";
    std::string moduleName = "com.ohos.test.module";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    overlayInnerBundleInfo.SetCertificateFingerprint("fp_overlay");

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);
    targetInnerBundleInfo.SetIsPreInstallApp(true);
    targetInnerBundleInfo.SetCertificateFingerprint("fp_target");

    EXPECT_NO_THROW(dataMgr->BuildExternalOverlayConnection(
        moduleName, targetInnerBundleInfo, Constants::DEFAULT_USERID));

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: BuildExternalOverlayConnection_0005
 * @tc.name: test BuildExternalOverlayConnection with FA model (not new version)
 * @tc.desc: 1. Set target bundle as FA model (isNewVersion = false)
 *           2. Call BuildExternalOverlayConnection
 */
HWTEST_F(BmsDataMgrTest, BuildExternalOverlayConnection_0005, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.fa";
    std::string overlayBundleName = "com.ohos.test.overlay.fa";
    std::string moduleName = "com.ohos.test.module";
    std::string fingerprint = "fp_fa";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    overlayInnerBundleInfo.SetCertificateFingerprint(fingerprint);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);
    targetInnerBundleInfo.SetIsPreInstallApp(true);
    targetInnerBundleInfo.SetCertificateFingerprint(fingerprint);
    targetInnerBundleInfo.SetIsNewVersion(false);

    EXPECT_NO_THROW(dataMgr->BuildExternalOverlayConnection(
        moduleName, targetInnerBundleInfo, Constants::DEFAULT_USERID));

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: BuildExternalOverlayConnection_0006
 * @tc.name: test BuildExternalOverlayConnection with service bundle (installation free)
 * @tc.desc: 1. Set target bundle as service (entryInstallationFree = true)
 *           2. Call BuildExternalOverlayConnection
 */
HWTEST_F(BmsDataMgrTest, BuildExternalOverlayConnection_0006, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.svc";
    std::string overlayBundleName = "com.ohos.test.overlay.svc";
    std::string moduleName = "com.ohos.test.module";
    std::string fingerprint = "fp_svc";

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    overlayInnerBundleInfo.SetCertificateFingerprint(fingerprint);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(overlayBundleName, overlayInnerBundleInfo);

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);
    targetInnerBundleInfo.SetIsPreInstallApp(true);
    targetInnerBundleInfo.SetCertificateFingerprint(fingerprint);
    targetInnerBundleInfo.SetIsNewVersion(true);
    targetInnerBundleInfo.SetEntryInstallationFree(true);

    EXPECT_NO_THROW(dataMgr->BuildExternalOverlayConnection(
        moduleName, targetInnerBundleInfo, Constants::DEFAULT_USERID));
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: RemoveOverlayInfoAndConnection_0001
 * @tc.name: test RemoveOverlayInfoAndConnection with external overlay and existing target bundle
 * @tc.desc: 1. Construct an external overlay bundle info
 *           2. Add target bundle to bundleInfos_
 *           3. Call RemoveOverlayInfoAndConnection
 */
HWTEST_F(BmsDataMgrTest, RemoveOverlayInfoAndConnection_0001, Function | MediumTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string targetBundleName = "com.ohos.test.target.remove";
    std::string overlayBundleName = "com.ohos.test.overlay.remove";

    InnerBundleInfo targetInnerBundleInfo;
    BundleInfo targetBundleInfo;
    targetBundleInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.name = targetBundleName;
    targetBundleInfo.applicationInfo.bundleName = targetBundleName;

    ApplicationInfo targetAppInfo;
    targetAppInfo.name = targetBundleName;
    targetAppInfo.bundleName = targetBundleName;

    targetInnerBundleInfo.SetBaseBundleInfo(targetBundleInfo);
    targetInnerBundleInfo.SetBaseApplicationInfo(targetAppInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(targetBundleName, targetInnerBundleInfo);

    InnerBundleInfo overlayInnerBundleInfo;
    BundleInfo overlayBundleInfo;
    overlayBundleInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.name = overlayBundleName;
    overlayBundleInfo.applicationInfo.bundleName = overlayBundleName;

    ApplicationInfo overlayAppInfo;
    overlayAppInfo.name = overlayBundleName;
    overlayAppInfo.bundleName = overlayBundleName;

    overlayInnerBundleInfo.SetBaseBundleInfo(overlayBundleInfo);
    overlayInnerBundleInfo.SetBaseApplicationInfo(overlayAppInfo);
    overlayInnerBundleInfo.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    overlayInnerBundleInfo.SetTargetBundleName(targetBundleName);

    EXPECT_NO_THROW(dataMgr->RemoveOverlayInfoAndConnection(overlayInnerBundleInfo, overlayBundleName));
    auto it = dataMgr->bundleInfos_.find(targetBundleName);
    EXPECT_TRUE(it != dataMgr->bundleInfos_.end());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ConvertServiceHspToSharedBundleInfo_0002
 * @tc.name: test ConvertServiceHspToSharedBundleInfo with non-service HSP bundle
 * @tc.desc: 1. Construct a normal app bundle info (not APP_SERVICE_FWK)
 *           2. Call ConvertServiceHspToSharedBundleInfo
 */
HWTEST_F(BmsDataMgrTest, ConvertServiceHspToSharedBundleInfo_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.normal.app";
    InnerBundleInfo innerBundleInfo;

    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;

    ApplicationInfo applicationInfo;
    applicationInfo.name = bundleName;
    applicationInfo.bundleName = bundleName;
    applicationInfo.bundleType = BundleType::APP;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    std::vector<BaseSharedBundleInfo> baseSharedBundleInfos;
    EXPECT_NO_THROW(dataMgr->ConvertServiceHspToSharedBundleInfo(innerBundleInfo, baseSharedBundleInfos));
    EXPECT_TRUE(baseSharedBundleInfos.empty());
}

/**
 * @tc.number: GetUidByBundleName_0001
 * @tc.name: test GetUidByBundleName with UNSPECIFIED_USERID
 * @tc.desc: Call GetUidByBundleName with UNSPECIFIED_USERID
 */
HWTEST_F(BmsDataMgrTest, GetUidByBundleName_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    auto ret = dataMgr->GetUidByBundleName(BUNDLE_NAME, Constants::UNSPECIFIED_USERID, 0);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.number: GetUidByBundleName_0200
 * @tc.name: test GetUidByBundleName in car mode
 * @tc.desc: 1. appIndex==MAIN_APP_INDEX(0): skip car mode, return main uid
 *           2. appIndex==ALL_CLONE_APP_INDEX, main disabled, no clone: fall back to main uid
 */
HWTEST_F(BmsDataMgrTest, GetUidByBundleName_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.example.clone.app";
    int32_t userId = -3;
    int32_t mainUid = 10000;

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    ApplicationInfo appInfo;
    appInfo.name = bundleName;
    appInfo.bundleName = bundleName;

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleUserInfo.enabled = false;
    userInfo.uid = mainUid;
    innerBundleInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_[bundleName] = innerBundleInfo;

    // appIndex==MAIN_APP_INDEX(0): skip car mode logic, return main uid directly
    int32_t ret = dataMgr->GetUidByBundleName(bundleName, userId, Constants::MAIN_APP_INDEX);
    EXPECT_EQ(ret, mainUid);

#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    // appIndex==ALL_CLONE_APP_INDEX, main disabled, no clone: fall back to main uid
    ret = dataMgr->GetUidByBundleName(bundleName, userId, Constants::ALL_CLONE_APP_INDEX);
    EXPECT_EQ(ret, mainUid);
#endif

    dataMgr->bundleInfos_.erase(bundleName);
}

/**
 * @tc.number: HasOnlySharedModules_0001
 * @tc.name: test HasOnlySharedModules with empty modules
 * @tc.desc: 1. Construct InnerBundleInfo with no modules
 *           2. Call HasOnlySharedModules, expect true
 */
HWTEST_F(BmsDataMgrTest, HasOnlySharedModules_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.ohos.test.empty.modules";
    bundleInfo.applicationInfo.name = "com.ohos.test.empty.modules";
    bundleInfo.applicationInfo.bundleName = "com.ohos.test.empty.modules";

    ApplicationInfo applicationInfo;
    applicationInfo.name = "com.ohos.test.empty.modules";
    applicationInfo.bundleName = "com.ohos.test.empty.modules";

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    bool result = dataMgr->HasOnlySharedModules(innerBundleInfo);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: HasOnlySharedModules_0002
 * @tc.name: test HasOnlySharedModules with only shared modules
 * @tc.desc: 1. Construct InnerBundleInfo with only shared modules
 *           2. Call HasOnlySharedModules, expect true
 */
HWTEST_F(BmsDataMgrTest, HasOnlySharedModules_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.ohos.test.only.shared";
    bundleInfo.applicationInfo.name = "com.ohos.test.only.shared";
    bundleInfo.applicationInfo.bundleName = "com.ohos.test.only.shared";

    ApplicationInfo applicationInfo;
    applicationInfo.name = "com.ohos.test.only.shared";
    applicationInfo.bundleName = "com.ohos.test.only.shared";

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    InnerModuleInfo sharedModule;
    sharedModule.moduleName = "sharedModule";
    sharedModule.modulePackage = "com.ohos.test.only.shared.sharedModule";
    sharedModule.distro.moduleType = Profile::MODULE_TYPE_SHARED;

    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos["sharedModule"] = sharedModule;
    innerBundleInfo.AddInnerModuleInfo(moduleInfos);

    bool result = dataMgr->HasOnlySharedModules(innerBundleInfo);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: HasOnlySharedModules_0003
 * @tc.name: test HasOnlySharedModules with mixed modules (entry and shared)
 * @tc.desc: 1. Construct InnerBundleInfo with entry and shared modules
 *           2. Call HasOnlySharedModules, expect false
 */
HWTEST_F(BmsDataMgrTest, HasOnlySharedModules_0003, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.ohos.test.mixed.modules";
    bundleInfo.applicationInfo.name = "com.ohos.test.mixed.modules";
    bundleInfo.applicationInfo.bundleName = "com.ohos.test.mixed.modules";

    ApplicationInfo applicationInfo;
    applicationInfo.name = "com.ohos.test.mixed.modules";
    applicationInfo.bundleName = "com.ohos.test.mixed.modules";

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    InnerModuleInfo entryModule;
    entryModule.moduleName = "entry";
    entryModule.modulePackage = "com.ohos.test.mixed.modules.entry";
    entryModule.distro.moduleType = Profile::MODULE_TYPE_ENTRY;

    InnerModuleInfo sharedModule;
    sharedModule.moduleName = "sharedModule";
    sharedModule.modulePackage = "com.ohos.test.mixed.modules.sharedModule";
    sharedModule.distro.moduleType = Profile::MODULE_TYPE_SHARED;

    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos["entry"] = entryModule;
    moduleInfos["sharedModule"] = sharedModule;
    innerBundleInfo.AddInnerModuleInfo(moduleInfos);

    bool result = dataMgr->HasOnlySharedModules(innerBundleInfo);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: HasOnlySharedModules_0004
 * @tc.name: test HasOnlySharedModules with only feature modules
 * @tc.desc: 1. Construct InnerBundleInfo with only feature modules
 *           2. Call HasOnlySharedModules, expect false
 */
HWTEST_F(BmsDataMgrTest, HasOnlySharedModules_0004, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.ohos.test.only.feature";
    bundleInfo.applicationInfo.name = "com.ohos.test.only.feature";
    bundleInfo.applicationInfo.bundleName = "com.ohos.test.only.feature";

    ApplicationInfo applicationInfo;
    applicationInfo.name = "com.ohos.test.only.feature";
    applicationInfo.bundleName = "com.ohos.test.only.feature";

    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);

    InnerModuleInfo featureModule;
    featureModule.moduleName = "feature";
    featureModule.modulePackage = "com.ohos.test.only.feature.feature";
    featureModule.distro.moduleType = Profile::MODULE_TYPE_FEATURE;

    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos["feature"] = featureModule;
    innerBundleInfo.AddInnerModuleInfo(moduleInfos);

    bool result = dataMgr->HasOnlySharedModules(innerBundleInfo);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: QueryAllCloneExtensionInfos_0001
 * @tc.name: test QueryAllCloneExtensionInfos explicit query with no clone apps
 * @tc.desc: 1. Set bundleName and extensionName in Want
 *           2. Ensure no clone apps exist for the bundle
 */
HWTEST_F(BmsDataMgrTest, QueryAllCloneExtensionInfos_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.no.clone.v9";
    std::string extensionName = "com.ohos.test.Extension";

    Want want;
    ElementName element;
    element.SetBundleName(bundleName);
    element.SetAbilityName(extensionName);
    want.SetElement(element);

    std::vector<ExtensionAbilityInfo> infos;
    dataMgr->QueryAllCloneExtensionInfos(want, 0, Constants::DEFAULT_USERID, infos);
    EXPECT_TRUE(infos.empty());
}

/**
 * @tc.number: QueryAllCloneExtensionInfos_0002
 * @tc.name: test QueryAllCloneExtensionInfos explicit query with clone apps
 * @tc.desc: 1. Set bundleName and extensionName in Want
 *           2. Add bundle info with clone info to bundleInfos_
 */
HWTEST_F(BmsDataMgrTest, QueryAllCloneExtensionInfos_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.with.clone.v9";
    std::string extensionName = "com.ohos.test.Extension";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = 10011;
    std::string cloneKey = std::to_string(1);
    innerBundleUserInfo.cloneInfos[cloneKey] = cloneInfo;
    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    ElementName element;
    element.SetBundleName(bundleName);
    element.SetAbilityName(extensionName);
    want.SetElement(element);

    std::vector<ExtensionAbilityInfo> infos;
    dataMgr->QueryAllCloneExtensionInfos(want, 0, Constants::DEFAULT_USERID, infos);
    EXPECT_TRUE(infos.empty());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: QueryAllCloneExtensionInfos_0003
 * @tc.name: test QueryAllCloneExtensionInfos implicit query current bundle
 * @tc.desc: 1. Set bundleName but empty extensionName in Want
 *           2. Add bundle info to bundleInfos_
 */
HWTEST_F(BmsDataMgrTest, QueryAllCloneExtensionInfos_0003, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.implicit.cur.v9";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;
    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    ElementName element;
    element.SetBundleName(bundleName);
    want.SetElement(element);
    std::vector<ExtensionAbilityInfo> infos;
    dataMgr->QueryAllCloneExtensionInfos(want, 0, Constants::DEFAULT_USERID, infos);
    EXPECT_TRUE(infos.empty());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: QueryAllCloneExtensionInfosV9_0001
 * @tc.name: test QueryAllCloneExtensionInfosV9 with invalid user id
 * @tc.desc: 1. Call QueryAllCloneExtensionInfosV9 with INVALID_USERID
 */
HWTEST_F(BmsDataMgrTest, QueryAllCloneExtensionInfosV9_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    Want want;
    ElementName element;
    element.SetBundleName("com.ohos.test.bundle");
    element.SetAbilityName("com.ohos.test.Extension");
    want.SetElement(element);

    std::vector<ExtensionAbilityInfo> infos;
    dataMgr->QueryAllCloneExtensionInfosV9(want, 0, Constants::INVALID_USERID, infos);
    EXPECT_TRUE(infos.empty());
}

/**
 * @tc.number: QueryAllCloneExtensionInfosV9_0002
 * @tc.name: test QueryAllCloneExtensionInfosV9 explicit query with clone apps
 * @tc.desc: 1. Set bundleName and extensionName in Want
 *           2. Add bundle info with clone info to bundleInfos_
 */
HWTEST_F(BmsDataMgrTest, QueryAllCloneExtensionInfosV9_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.with.clone.v9";
    std::string extensionName = "com.ohos.test.Extension";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = 10011;
    std::string cloneKey = std::to_string(1);
    innerBundleUserInfo.cloneInfos[cloneKey] = cloneInfo;
    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    ElementName element;
    element.SetBundleName(bundleName);
    element.SetAbilityName(extensionName);
    want.SetElement(element);
    std::vector<ExtensionAbilityInfo> infos;
    dataMgr->QueryAllCloneExtensionInfosV9(want, 0, Constants::DEFAULT_USERID, infos);
    EXPECT_TRUE(infos.empty());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: QueryAllCloneExtensionInfosV9_0003
 * @tc.name: test QueryAllCloneExtensionInfosV9 implicit query current bundle
 * @tc.desc: 1. Set bundleName but empty extensionName in Want
 *           2. Add bundle info to bundleInfos_
 */
HWTEST_F(BmsDataMgrTest, QueryAllCloneExtensionInfosV9_0003, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.implicit.cur.v9";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;
    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    ElementName element;
    element.SetBundleName(bundleName);
    want.SetElement(element);
    std::vector<ExtensionAbilityInfo> infos;
    dataMgr->QueryAllCloneExtensionInfosV9(want, 0, Constants::DEFAULT_USERID, infos);
    EXPECT_TRUE(infos.empty());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ImplicitQueryAllCloneExtensionAbilityInfos_0001
 * @tc.name: test ImplicitQueryAllCloneExtensionAbilityInfos with check flags failed
 * @tc.desc: 1. Add bundle info with clone info to bundleInfos_
 *           2. Set flags to GET_EXTENSION_INFO_SYSTEMAPP_ONLY but bundle is not system app
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllCloneExtensionAbilityInfos_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.clone.check.fail";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 0;
    cloneInfo.uid = 10011;
    std::string cloneKey = std::to_string(1);
    innerBundleUserInfo.cloneInfos[cloneKey] = cloneInfo;

    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    std::vector<ExtensionAbilityInfo> infos;
    auto ret = dataMgr->ImplicitQueryAllCloneExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(ret);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ImplicitQueryAllCloneExtensionAbilityInfos_0002
 * @tc.name: test ImplicitQueryAllCloneExtensionAbilityInfos successful match
 * @tc.desc: 1. Add bundle info with clone info to bundleInfos_
 *           2. Call with valid flags
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllCloneExtensionAbilityInfos_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.clone.success";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;
    innerBundleUserInfo.bundleUserInfo.enabled = true;

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = 10011;
    std::string cloneKey = std::to_string(1);
    innerBundleUserInfo.cloneInfos[cloneKey] = cloneInfo;

    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    std::vector<ExtensionAbilityInfo> infos;
    auto ret = dataMgr->ImplicitQueryAllCloneExtensionAbilityInfos(want, 0, -1, infos);
    EXPECT_TRUE(ret);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ImplicitQueryAllCloneExtensionAbilityInfosV9_0001
 * @tc.name: test ImplicitQueryAllCloneExtensionAbilityInfosV9 with check flags failed
 * @tc.desc: 1. Add bundle info with clone info to bundleInfos_
 *           2. Set flags to GET_EXTENSION_INFO_SYSTEMAPP_ONLY but bundle is not system app
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllCloneExtensionAbilityInfosV9_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.clone.check.fail";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 0;
    cloneInfo.uid = 10011;
    std::string cloneKey = std::to_string(1);
    innerBundleUserInfo.cloneInfos[cloneKey] = cloneInfo;

    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    std::vector<ExtensionAbilityInfo> infos;
    auto ret = dataMgr->ImplicitQueryAllCloneExtensionAbilityInfosV9(want, 0, USERID, infos);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ImplicitQueryAllCloneExtensionAbilityInfosV9_0002
 * @tc.name: test ImplicitQueryAllCloneExtensionAbilityInfosV9 successful match
 * @tc.desc: 1. Add bundle info with clone info to bundleInfos_
 *           2. Call with valid flags
 */
HWTEST_F(BmsDataMgrTest, ImplicitQueryAllCloneExtensionAbilityInfosV9_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.clone.success";
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    innerBundleUserInfo.uid = 10010;
    innerBundleUserInfo.bundleUserInfo.enabled = true;

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = 10011;
    std::string cloneKey = std::to_string(1);
    innerBundleUserInfo.cloneInfos[cloneKey] = cloneInfo;

    std::string key = bundleName + "_" + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_[key] = innerBundleUserInfo;

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    Want want;
    std::vector<ExtensionAbilityInfo> infos;
    auto ret = dataMgr->ImplicitQueryAllCloneExtensionAbilityInfosV9(want, 0, -1, infos);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetAppIdByBundleName_0001
 * @tc.name: test GetAppIdByBundleName with non-existent bundle
 * @tc.desc: 1. Call GetAppIdByBundleName with a bundle name that does not exist in bundleInfos_
 */
HWTEST_F(BmsDataMgrTest, GetAppIdByBundleName_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.non.existent";
    std::string appId;

    ErrCode ret = dataMgr->GetAppIdByBundleName(bundleName, appId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(appId.empty());
}

/**
 * @tc.number: GetAppIdByBundleName_0002
 * @tc.name: test GetAppIdByBundleName with existing bundle
 * @tc.desc: 1. Add bundle info to bundleInfos_ with a specific appId
 *           2. Call GetAppIdByBundleName
 */
HWTEST_F(BmsDataMgrTest, GetAppIdByBundleName_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.existent";
    std::string expectedAppId = "test_app_id_12345";

    InnerBundleInfo innerBundleInfo;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.appId = expectedAppId;
    bundleInfo.applicationInfo.name = bundleName;
    bundleInfo.applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::string appId;
    ErrCode ret = dataMgr->GetAppIdByBundleName(bundleName, appId);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(appId, expectedAppId);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: UpdateAppEncryptedStatus_0001
 * @tc.name: test UpdateAppEncryptedStatus with null dataStorage
 * @tc.desc: 1. Add bundle info to bundleInfos_
 *           2. Set dataStorage_ to nullptr
 *           3. Call UpdateAppEncryptedStatus
 */
HWTEST_F(BmsDataMgrTest, UpdateAppEncryptedStatus_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.encrypt.status";
    InnerBundleInfo innerBundleInfo;
    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    auto originalDataStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = nullptr;
    ErrCode ret = dataMgr->UpdateAppEncryptedStatus(bundleName, true, 0, true);
    dataMgr->dataStorage_ = originalDataStorage;
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CheckShortcutIdsUnique_0001
 * @tc.name: test CheckShortcutIdsUnique success path
 * @tc.desc: 1. Add bundle info to bundleInfos_
 *           2. Prepare shortcut infos with unique IDs
 *           3. Call CheckShortcutIdsUnique and expect ERR_OK
 */
HWTEST_F(BmsDataMgrTest, CheckShortcutIdsUnique_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.shortcut.unique";
    int32_t userId = Constants::DEFAULT_USERID;
    int32_t appIndex = 0;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.isNewVersion_ = false;
    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = bundleName;
    shortcutInfo.appIndex = appIndex;
    shortcutInfo.id = "unique_shortcut_id_1";
    shortcutInfos.push_back(shortcutInfo);

    std::vector<std::string> ids;
    ErrCode ret = dataMgr->CheckShortcutIdsUnique(innerBundleInfo, userId, shortcutInfos, ids);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(ids.size(), 1);
    EXPECT_EQ(ids[0], "unique_shortcut_id_1");
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: CheckShortcutIdsUnique_0002
 * @tc.name: test CheckShortcutIdsUnique conflict with static shortcut
 * @tc.desc: 1. Add bundle info with static shortcuts to bundleInfos_
 *           2. Prepare shortcut infos with same ID as static one
 *           3. Call CheckShortcutIdsUnique and expect ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL
 */
HWTEST_F(BmsDataMgrTest, CheckShortcutIdsUnique_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundleName = "com.ohos.test.shortcut.static.conflict";
    int32_t userId = Constants::DEFAULT_USERID;
    int32_t appIndex = 0;

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.isNewVersion_ = false;
    ShortcutInfo staticShortcut;
    staticShortcut.id = "static_shortcut_id";
    staticShortcut.sourceType = 0;
    innerBundleInfo.InsertShortcutInfos("static_shortcut_id", staticShortcut);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = bundleName;
    shortcutInfo.appIndex = appIndex;
    shortcutInfo.id = "static_shortcut_id";
    shortcutInfos.push_back(shortcutInfo);

    std::vector<std::string> ids;
    ErrCode ret = dataMgr->CheckShortcutIdsUnique(innerBundleInfo, userId, shortcutInfos, ids);
    EXPECT_EQ(ret, ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL);
    EXPECT_TRUE(ids.empty());
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: ProcessIdleInfo_0001
 * @tc.name: test ProcessIdleInfo with empty userInfo
 * @tc.desc: test ProcessIdleInfo with empty userInfo
 */
HWTEST_F(BmsDataMgrTest, ProcessIdleInfo_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo bundleInfo;
    ApplicationInfo appInfo;
    appInfo.bundleType = BundleType::APP;
    appInfo.appPrivilegeLevel = ServiceConstants::APL_NORMAL;
    bundleInfo.SetBaseApplicationInfo(appInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, bundleInfo);
    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    dataMgr->GetAllUninstallBundleInfo(uninstallBundleInfos);
    std::cout << "uninstallBundleInfos.size() = " << uninstallBundleInfos.size() << std::endl;
    for (const auto& uninstallBundleInfo : uninstallBundleInfos) {
        std::cout << "clear uninstallBundleInfo db = " << uninstallBundleInfo.first << std::endl;
        dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(uninstallBundleInfo.first);
    }

    auto ret = dataMgr->ProcessIdleInfo();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ProcessIdleInfo_0002
 * @tc.name: test ProcessIdleInfo with valid userInfo
 * @tc.desc: test ProcessIdleInfo with valid userInfo
 */
HWTEST_F(BmsDataMgrTest, ProcessIdleInfo_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo bundleInfo;
    ApplicationInfo appInfo;
    appInfo.bundleType = BundleType::APP;
    appInfo.appPrivilegeLevel = ServiceConstants::APL_NORMAL;
    bundleInfo.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    InnerBundleCloneInfo cloneInfo;
    userInfo.cloneInfos.emplace(BUNDLE_NAME, cloneInfo);
    bundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, userInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, bundleInfo);

    auto ret = dataMgr->ProcessIdleInfo();
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: GetSkillInfoWithFlags_0001
 * @tc.name: test GetSkillInfoWithFlags with SkillInfoFlag::GET_SKILL_INFO_WITH_REQUEST_PERMISSIONS
 * @tc.desc: test GetSkillInfoWithFlags with SkillInfoFlag::GET_SKILL_INFO_WITH_REQUEST_PERMISSIONS
 */
HWTEST_F(BmsDataMgrTest, GetSkillInfoWithFlags_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo bundleInfo;
    InnerModuleInfo moduleInfo;
    RequestPermission requestPermission;
    requestPermission.name = "ohos.permission.CAMERA";
    moduleInfo.bundlePermissions.AddPermission(requestPermission);
    SkillProfile profile;
    uint32_t flag = static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_REQUEST_PERMISSIONS);
    SkillInfo skillInfo;
    dataMgr->GetSkillInfoWithFlags(bundleInfo, moduleInfo, profile, flag, skillInfo);
    EXPECT_EQ(skillInfo.requestPermissions.size(), 1);
    EXPECT_EQ(skillInfo.requestPermissions[0], "ohos.permission.CAMERA");
}

/**
 * @tc.number: GetSkillInfoWithFlags_0002
 * @tc.name: test GetSkillInfoWithFlags with SkillInfoFlag::GET_SKILL_INFO_WITH_DESCRIPTION
 * @tc.desc: test GetSkillInfoWithFlags with SkillInfoFlag::GET_SKILL_INFO_WITH_DESCRIPTION
 */
HWTEST_F(BmsDataMgrTest, GetSkillInfoWithFlags_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo bundleInfo;
    InnerModuleInfo moduleInfo;
    SkillProfile profile;
    uint32_t flag = static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_DESCRIPTION);
    SkillInfo skillInfo;
    EXPECT_NO_THROW(dataMgr->GetSkillInfoWithFlags(bundleInfo, moduleInfo, profile, flag, skillInfo));
}

/**
 * @tc.number: GetSkillInfo_0001
 * @tc.name: test GetSkillInfo with empty innerBundleUserInfo
 * @tc.desc: test GetSkillInfo with empty innerBundleUserInfo
 */
HWTEST_F(BmsDataMgrTest, GetSkillInfo_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    uint32_t flag = 0;
    SkillInfo skillInfo;
    auto ret = dataMgr->GetSkillInfo(BUNDLE_NAME, MODULE_NAME, "", flag, -4, skillInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetSkillInfo_0002
 * @tc.name: test GetSkillInfo with valid innerBundleUserInfo
 * @tc.desc: test GetSkillInfo with valid innerBundleUserInfo
 */
HWTEST_F(BmsDataMgrTest, GetSkillInfo_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo bundleInfo;
    InnerBundleUserInfo userInfo;
    BundleUserInfo bundleUserInfo;
    bundleUserInfo.userId = 100;
    userInfo.bundleUserInfo = bundleUserInfo;
    bundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, userInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, bundleInfo);
    dataMgr->multiUserIdsSet_.insert(100);

    uint32_t flag = 0;
    SkillInfo skillInfo;
    auto ret = dataMgr->GetSkillInfo(BUNDLE_NAME, MODULE_NAME, "", flag, -4, skillInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetSkillInfos_0001
 * @tc.name: test GetSkillInfos with empty innerBundleUserInfo
 * @tc.desc: test GetSkillInfos with empty innerBundleUserInfo
 */
HWTEST_F(BmsDataMgrTest, GetSkillInfos_0001, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    uint32_t flag = 0;
    std::vector<SkillInfo> skillInfos;
    auto ret = dataMgr->GetSkillInfos(BUNDLE_NAME, flag, -4, skillInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetSkillInfos_0002
 * @tc.name: test GetSkillInfos with valid innerBundleUserInfo
 * @tc.desc: test GetSkillInfos with valid innerBundleUserInfo
 */
HWTEST_F(BmsDataMgrTest, GetSkillInfos_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo bundleInfo;
    InnerBundleUserInfo userInfo;
    BundleUserInfo bundleUserInfo;
    bundleUserInfo.userId = 100;
    userInfo.bundleUserInfo = bundleUserInfo;
    bundleInfo.innerBundleUserInfos_.emplace(BUNDLE_NAME, userInfo);

    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, bundleInfo);
    dataMgr->multiUserIdsSet_.insert(100);

    uint32_t flag = 0;
    std::vector<SkillInfo> skillInfos;
    auto ret = dataMgr->GetSkillInfos(BUNDLE_NAME, flag, -4, skillInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0001
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with invalid userId
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "dataability:///com.example.test/path";
    int32_t userId = Constants::INVALID_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0002
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with empty uri
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0003
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with uri containing :/// and no match
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "dataability:///com.example.test/path";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0004
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with datashareproxy:// uri and no match
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0004, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "datashareproxy://com.example.test";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0005
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with invalid uri (no :/// and not datashareproxy)
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0005, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "invaliduri";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0006
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with disabled app should be skipped
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0006, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "dataability:///com.example.test/path";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    bundleDataMgr.bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    bundleDataMgr.multiUserIdsSet_.insert(USERID);

    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
    bundleDataMgr.multiUserIdsSet_.clear();
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0007
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with uri containing :/// and path separator
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0007, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "dataability:///com.example.test/path/sub";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: QueryExtensionAbilityInfoByUriOptimal_0008
 * @tc.name: QueryExtensionAbilityInfoByUriOptimal
 * @tc.desc: test QueryExtensionAbilityInfoByUriOptimal with bundleInfos empty
 */
HWTEST_F(BmsDataMgrTest, QueryExtensionAbilityInfoByUriOptimal_0008, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::string uri = "dataability:///com.example.test/path";
    int32_t userId = Constants::ANY_USERID;
    ExtensionAbilityInfo extensionAbilityInfo;
    bundleDataMgr.bundleInfos_.clear();
    bool result = bundleDataMgr.QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: SortExtensionAbilityInfos_0001
 * @tc.name: SortExtensionAbilityInfos
 * @tc.desc: test SortExtensionAbilityInfos with empty and single-element vector
 */
HWTEST_F(BmsDataMgrTest, SortExtensionAbilityInfos_0001, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    std::vector<ExtensionAbilityInfo> emptyInfos;
    bundleDataMgr.SortExtensionAbilityInfos(emptyInfos);
    EXPECT_EQ(emptyInfos.size(), static_cast<size_t>(0));

    ExtensionAbilityInfo singleInfo;
    singleInfo.bundleName = BUNDLE_NAME;
    singleInfo.name = "extSingle";
    std::vector<ExtensionAbilityInfo> singleInfos;
    singleInfos.emplace_back(singleInfo);
    bundleDataMgr.SortExtensionAbilityInfos(singleInfos);
    EXPECT_EQ(singleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(singleInfos.front().bundleName, BUNDLE_NAME);
    EXPECT_EQ(singleInfos.front().name, "extSingle");
}

/**
 * @tc.number: SortExtensionAbilityInfos_0002
 * @tc.name: SortExtensionAbilityInfos
 * @tc.desc: test SortExtensionAbilityInfos puts system app before non-system app
 */
HWTEST_F(BmsDataMgrTest, SortExtensionAbilityInfos_0002, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo normalInfo;
    ApplicationInfo normalApplicationInfo;
    normalApplicationInfo.bundleName = "com.aaa.normal";
    normalInfo.SetBaseApplicationInfo(normalApplicationInfo);
    bundleDataMgr.bundleInfos_.emplace("com.aaa.normal", normalInfo);
    InnerBundleInfo systemInfo;
    ApplicationInfo systemApplicationInfo;
    systemApplicationInfo.bundleName = "com.zzz.system";
    systemApplicationInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(systemApplicationInfo);
    bundleDataMgr.bundleInfos_.emplace("com.zzz.system", systemInfo);

    ExtensionAbilityInfo first;
    first.bundleName = "com.aaa.normal";
    ExtensionAbilityInfo second;
    second.bundleName = "com.zzz.system";
    std::vector<ExtensionAbilityInfo> extensionInfos;
    extensionInfos.emplace_back(first);
    extensionInfos.emplace_back(second);
    bundleDataMgr.SortExtensionAbilityInfos(extensionInfos);
    EXPECT_EQ(extensionInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(extensionInfos.front().bundleName, "com.zzz.system");
    EXPECT_EQ(extensionInfos.back().bundleName, "com.aaa.normal");
}

/**
 * @tc.number: SortExtensionAbilityInfos_0003
 * @tc.name: SortExtensionAbilityInfos
 * @tc.desc: test SortExtensionAbilityInfos sorts by bundleName ascending in both groups
 */
HWTEST_F(BmsDataMgrTest, SortExtensionAbilityInfos_0003, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    const std::vector<std::pair<std::string, bool>> bundles = {
        {"com.zzz.system", true}, {"com.aaa.system", true},
        {"com.mmm.normal", false}, {"com.bbb.normal", false}};
    for (const auto &bundle : bundles) {
        InnerBundleInfo innerBundleInfo;
        ApplicationInfo applicationInfo;
        applicationInfo.bundleName = bundle.first;
        applicationInfo.isSystemApp = bundle.second;
        innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
        bundleDataMgr.bundleInfos_.emplace(bundle.first, innerBundleInfo);
    }

    std::vector<ExtensionAbilityInfo> extensionInfos;
    for (const auto &bundle : bundles) {
        ExtensionAbilityInfo extensionInfo;
        extensionInfo.bundleName = bundle.first;
        extensionInfos.emplace_back(extensionInfo);
    }
    bundleDataMgr.SortExtensionAbilityInfos(extensionInfos);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(4));
    EXPECT_EQ(extensionInfos[0].bundleName, "com.aaa.system");
    EXPECT_EQ(extensionInfos[1].bundleName, "com.zzz.system");
    EXPECT_EQ(extensionInfos[2].bundleName, "com.bbb.normal");
    EXPECT_EQ(extensionInfos[3].bundleName, "com.mmm.normal");
}

/**
 * @tc.number: SortExtensionAbilityInfos_0004
 * @tc.name: SortExtensionAbilityInfos
 * @tc.desc: test SortExtensionAbilityInfos treats unknown bundleName as non-system app
 */
HWTEST_F(BmsDataMgrTest, SortExtensionAbilityInfos_0004, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo systemInfo;
    ApplicationInfo systemApplicationInfo;
    systemApplicationInfo.bundleName = "com.qqq.system";
    systemApplicationInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(systemApplicationInfo);
    bundleDataMgr.bundleInfos_.emplace("com.qqq.system", systemInfo);

    ExtensionAbilityInfo first;
    first.bundleName = "com.xxx.unknown";
    ExtensionAbilityInfo second;
    second.bundleName = "com.qqq.system";
    ExtensionAbilityInfo third;
    third.bundleName = "com.aaa.unknown";
    std::vector<ExtensionAbilityInfo> extensionInfos;
    extensionInfos.emplace_back(first);
    extensionInfos.emplace_back(second);
    extensionInfos.emplace_back(third);
    bundleDataMgr.SortExtensionAbilityInfos(extensionInfos);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(3));
    EXPECT_EQ(extensionInfos[0].bundleName, "com.qqq.system");
    EXPECT_EQ(extensionInfos[1].bundleName, "com.aaa.unknown");
    EXPECT_EQ(extensionInfos[2].bundleName, "com.xxx.unknown");
}

/**
 * @tc.number: SortExtensionAbilityInfos_0005
 * @tc.name: SortExtensionAbilityInfos
 * @tc.desc: test SortExtensionAbilityInfos keeps relative order of same bundleName items
 */
HWTEST_F(BmsDataMgrTest, SortExtensionAbilityInfos_0005, Function | MediumTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    InnerBundleInfo systemInfo;
    ApplicationInfo systemApplicationInfo;
    systemApplicationInfo.bundleName = "com.same.system";
    systemApplicationInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(systemApplicationInfo);
    bundleDataMgr.bundleInfos_.emplace("com.same.system", systemInfo);

    ExtensionAbilityInfo first;
    first.bundleName = "com.same.system";
    first.name = "ext1";
    ExtensionAbilityInfo second;
    second.bundleName = "com.same.system";
    second.name = "ext2";
    std::vector<ExtensionAbilityInfo> extensionInfos;
    extensionInfos.emplace_back(first);
    extensionInfos.emplace_back(second);
    bundleDataMgr.SortExtensionAbilityInfos(extensionInfos);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(extensionInfos[0].name, "ext1");
    EXPECT_EQ(extensionInfos[1].name, "ext2");
}

/**
 * @tc.number: GetNeedAppDetail_0001
 * @tc.name: GetNeedAppDetail
 * @tc.desc: 1. add a no-icon app (needAppDetail=true) and query true
 *           2. query a non-existent bundle returns false
 */
HWTEST_F(BmsDataMgrTest, GetNeedAppDetail_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    if (dataMgr == nullptr) {
        return;
    }
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.needAppDetail = true;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    InnerBundleInfo info;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START));
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info));
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START));
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_SUCCESS));

    bool needAppDetail = false;
    EXPECT_TRUE(dataMgr->GetNeedAppDetail(BUNDLE_NAME, needAppDetail));
    EXPECT_TRUE(needAppDetail);

    bool dummy = false;
    EXPECT_FALSE(dataMgr->GetNeedAppDetail("com.example.not.exist", dummy));

    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START));
}

/**
 * @tc.number: DeleteBundleStateByUserId_0001
 * @tc.name: DeleteBundleStateByUserId
 * @tc.desc: 1. test DeleteBundleStateByUserId when bundleStateStorage is null
 *           2. return ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsDataMgrTest, DeleteBundleStateByUserId_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "com.ohos.hello";
    int32_t userId = 100;

    bundleDataMgr.bundleStateStorage_ = nullptr;

    auto ret = bundleDataMgr.DeleteBundleStateByUserId(bundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: DeleteBundleStateByUserId_0002
 * @tc.name: DeleteBundleStateByUserId
 * @tc.desc: 1. test DeleteBundleStateByUserId with empty bundleName
 *           2. BundleStateStorage::DeleteBundleState returns false
 */
HWTEST_F(BmsDataMgrTest, DeleteBundleStateByUserId_0002, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    std::string bundleName = "";
    int32_t userId = 100;

    auto bundleStateStorage = std::make_shared<BundleStateStorage>();
    bundleDataMgr.bundleStateStorage_ = bundleStateStorage;

    auto ret = bundleDataMgr.DeleteBundleStateByUserId(bundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DB_DELETE_ERROR);
}

/**
 * @tc.number: GetDriverBundlePrintDirInfos_0001
 * @tc.name: GetDriverBundlePrintDirInfos
 * @tc.desc: 1. bundles without driver extension are skipped
 *           2. driver bundle produces main and clone entries with minimal fields only
 */
HWTEST_F(BmsDataMgrTest, GetDriverBundlePrintDirInfos_0001, Function | SmallTest | Level0)
{
    BundleDataMgr bundleDataMgr;
    const std::string normalBundleName = "com.example.normal";
    const std::string driverBundleName = "com.example.printdriver";

    InnerBundleInfo normalInfo;
    InnerBundleUserInfo normalUserInfo;
    normalUserInfo.bundleUserInfo.userId = 100;
    normalUserInfo.uid = 12000;
    normalInfo.AddInnerBundleUserInfo(normalUserInfo);
    bundleDataMgr.bundleInfos_.emplace(normalBundleName, normalInfo);

    InnerBundleInfo driverInfo;
    InnerExtensionInfo extensionInfo;
    extensionInfo.type = ExtensionAbilityType::DRIVER;
    driverInfo.InsertExtensionInfo(driverBundleName + ".entry.DriverExt", extensionInfo);
    InnerBundleUserInfo driverUserInfo;
    driverUserInfo.bundleUserInfo.userId = 100;
    driverUserInfo.uid = 12400;
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = 12401;
    driverUserInfo.cloneInfos.emplace(std::to_string(cloneInfo.appIndex), cloneInfo);
    driverInfo.AddInnerBundleUserInfo(driverUserInfo);
    bundleDataMgr.bundleInfos_.emplace(driverBundleName, driverInfo);

    std::vector<PrintServiceDirInfo> printDirInfos;
    bundleDataMgr.GetDriverBundlePrintDirInfos(printDirInfos);
    ASSERT_EQ(printDirInfos.size(), 2);

    EXPECT_EQ(printDirInfos[0].bundleName, driverBundleName);
    EXPECT_EQ(printDirInfos[0].userId, 100);
    EXPECT_EQ(printDirInfos[0].appIndex, Constants::MAIN_APP_INDEX);
    EXPECT_EQ(printDirInfos[0].uid, 12400);

    EXPECT_EQ(printDirInfos[1].bundleName, driverBundleName);
    EXPECT_EQ(printDirInfos[1].userId, 100);
    EXPECT_EQ(printDirInfos[1].appIndex, 1);
    EXPECT_EQ(printDirInfos[1].uid, 12401);

    bundleDataMgr.bundleInfos_.erase(normalBundleName);
    bundleDataMgr.bundleInfos_.erase(driverBundleName);
}

/**
 * @tc.number: GetShortcutInfoV9_0002
 * @tc.name: GetShortcutInfoV9 with local bundle exists and VM disabled
 * @tc.desc: test GetShortcutInfoV9 when bundle exists locally (lake-outside app),
 *           should use local query path and not trigger BMSExt call (AC-03, AC-04)
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_0002, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::lock_guard<std::mutex> paramLock(g_paramMutex);
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    ScopeGuard paramGuard([&] {
        if (isEnableHmos) {
            OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
        }
        if (isEnableFusion) {
            OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
        }
    });
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetShortcutInfoV9(bundleName, USERID, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GE(shortcutInfos.size(), 0u);
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: GetShortcutInfoV9_0003
 * @tc.name: GetShortcutInfoV9 with local bundle exists and VM enabled
 * @tc.desc: test GetShortcutInfoV9 when bundle exists locally (lake-outside app) and VM is enabled,
 *           should still use local query path and not trigger BMSExt call (AC-03, AC-04)
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_0003, Function | MediumTest | Level1)
{
    std::string bundleName = "com.ohos.hello";
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::lock_guard<std::mutex> paramLock(g_paramMutex);
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    ScopeGuard paramGuard([&] {
        if (!isEnableHmos) {
            OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
        }
        if (!isEnableFusion) {
            OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
        }
    });
    ShortcutInfo shortcutInfo = BmsDataMgrTest::InitShortcutInfo();
    auto innerBundleInfo = CreateAddDynamicShortcutInfosInnerBundleInfo(shortcutInfo);
    bundleDataMgr.bundleInfos_.emplace(bundleName, innerBundleInfo);
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleDataMgr.GetShortcutInfoV9(bundleName, USERID, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GE(shortcutInfos.size(), 0u);
    bundleDataMgr.bundleInfos_.clear();
}

/**
 * @tc.number: QueryShortcutInfosFromExtension_Success_0001
 * @tc.name: QueryShortcutInfosFromExtension replaces shortcutInfos on extension success
 * @tc.desc: test BundleMgrHostImpl::QueryShortcutInfosFromExtension when BMSExt returns ERR_OK,
 *           should replace shortcutInfos with extension data and set ret to ERR_OK
 */
HWTEST_F(BmsDataMgrTest, QueryShortcutInfosFromExtension_Success_0001, Function | SmallTest | Level1)
{
    class MockBundleMgrExtForShortcut : public AppExecFwk::BundleMgrExt {
    public:
        bool CheckApiInfo(const BundleInfo& bundleInfo) override
        {
            return true;
        }

        ErrCode GetShortcutInfos(const std::string &bundleName, int32_t userId,
            std::vector<ShortcutInfo> &shortcutInfos) override
        {
            ShortcutInfo info;
            info.bundleName = bundleName;
            shortcutInfos.emplace_back(info);
            return ERR_OK;
        }
    };

    int16_t handleTest = 1;
    BmsExtensionDataMgr::handler_ = &handleTest;
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "MockShortcutExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("MockShortcutExt",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<MockBundleMgrExtForShortcut>(); });

    BundleMgrHostImpl hostImpl;
    std::string bundleName = "test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = hostImpl.QueryShortcutInfosFromExtension(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(shortcutInfos.size(), 1u);
    EXPECT_EQ(shortcutInfos[0].bundleName, bundleName);

    BmsExtensionDataMgr::handler_ = nullptr;
}

/**
 * @tc.number: QueryShortcutInfosFromExtension_Fail_0001
 * @tc.name: QueryShortcutInfosFromExtension keeps original ret on extension failure
 * @tc.desc: test BundleMgrHostImpl::QueryShortcutInfosFromExtension when BMSExt returns error,
 *           should keep original ret value and not modify shortcutInfos
 */
HWTEST_F(BmsDataMgrTest, QueryShortcutInfosFromExtension_Fail_0001, Function | SmallTest | Level1)
{
    class MockBundleMgrExtForShortcutFail : public AppExecFwk::BundleMgrExt {
    public:
        bool CheckApiInfo(const BundleInfo& bundleInfo) override
        {
            return true;
        }

        ErrCode GetShortcutInfos(const std::string &bundleName, int32_t userId,
            std::vector<ShortcutInfo> &shortcutInfos) override
        {
            return ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR;
        }
    };

    int16_t handleTest = 1;
    BmsExtensionDataMgr::handler_ = &handleTest;
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "MockShortcutExtFail";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("MockShortcutExtFail",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<MockBundleMgrExtForShortcutFail>(); });

    BundleMgrHostImpl hostImpl;
    std::string bundleName = "test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = hostImpl.QueryShortcutInfosFromExtension(bundleName, userId, shortcutInfos);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_EQ(shortcutInfos.size(), 0u);

    BmsExtensionDataMgr::handler_ = nullptr;
}

/**
 * @tc.number: GetShortcutInfoV9_HostImpl_0001
 * @tc.name: GetShortcutInfoV9 with empty bundleName
 * @tc.desc: test BundleMgrHostImpl::GetShortcutInfoV9 with empty bundleName,
 *           should not trigger extension query and return error
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_HostImpl_0001, Function | SmallTest | Level1)
{
    BundleMgrHostImpl hostImpl;
    std::string bundleName = "";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = hostImpl.GetShortcutInfoV9(bundleName, shortcutInfos, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetShortcutInfoV9_HostImpl_0002
 * @tc.name: GetShortcutInfoV9 with invalid userId
 * @tc.desc: test BundleMgrHostImpl::GetShortcutInfoV9 with invalid userId,
 *           should return error (permission denied or invalid user id)
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_HostImpl_0002, Function | SmallTest | Level1)
{
    BundleMgrHostImpl hostImpl;
    std::string bundleName = "test.bundle";
    int32_t userId = 10;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = hostImpl.GetShortcutInfoV9(bundleName, shortcutInfos, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetShortcutInfoV9_HostImpl_0003
 * @tc.name: GetShortcutInfoV9 with non-existent bundle and VM disabled
 * @tc.desc: test BundleMgrHostImpl::GetShortcutInfoV9 with non-existent bundle when VM is disabled,
 *           should return error (permission denied or bundle not exist)
 */
HWTEST_F(BmsDataMgrTest, GetShortcutInfoV9_HostImpl_0003, Function | SmallTest | Level1)
{
    BundleDataMgr bundleDataMgr;
    bundleDataMgr.AddUserId(USERID);
    std::lock_guard<std::mutex> paramLock(g_paramMutex);
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    ScopeGuard paramGuard([&] {
        if (isEnableHmos) {
            OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
        }
        if (isEnableFusion) {
            OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
        }
    });

    BundleMgrHostImpl hostImpl;
    std::string bundleName = "com.nonexistent.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = hostImpl.GetShortcutInfoV9(bundleName, shortcutInfos, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: AddDesktopShortcutInfoFromExtension_0002
 * @tc.name: AddDesktopShortcutInfoFromExtension with extension success
 * @tc.desc: test BundleMgrHostImpl::AddDesktopShortcutInfoFromExtension when BMSExt returns success,
 *           should return ERR_OK
 */
HWTEST_F(BmsDataMgrTest, AddDesktopShortcutInfoFromExtension_0002, Function | SmallTest | Level1)
{
    class MockBundleMgrExtForAddShortcut : public AppExecFwk::BundleMgrExt {
    public:
        bool CheckApiInfo(const BundleInfo& bundleInfo) override
        {
            return true;
        }

        ErrCode AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override
        {
            return ERR_OK;
        }
    };

    int16_t handleTest = 1;
    BmsExtensionDataMgr::handler_ = &handleTest;
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "MockAddShortcutExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("MockAddShortcutExt",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<MockBundleMgrExtForAddShortcut>(); });

    BundleMgrHostImpl hostImpl;
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "test.bundle";
    int32_t userId = USERID;
    ErrCode ret = hostImpl.AddDesktopShortcutInfoFromExtension(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);

    BmsExtensionDataMgr::handler_ = nullptr;
}

/**
 * @tc.number: DeleteDesktopShortcutInfoFromExtension_0002
 * @tc.name: DeleteDesktopShortcutInfoFromExtension with extension success
 * @tc.desc: test BundleMgrHostImpl::DeleteDesktopShortcutInfoFromExtension when BMSExt returns success,
 *           should return ERR_OK
 */
HWTEST_F(BmsDataMgrTest, DeleteDesktopShortcutInfoFromExtension_0002, Function | SmallTest | Level1)
{
    class MockBundleMgrExtForDeleteShortcut : public AppExecFwk::BundleMgrExt {
    public:
        bool CheckApiInfo(const BundleInfo& bundleInfo) override
        {
            return true;
        }

        ErrCode DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override
        {
            return ERR_OK;
        }
    };

    int16_t handleTest = 1;
    BmsExtensionDataMgr::handler_ = &handleTest;
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "MockDeleteShortcutExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("MockDeleteShortcutExt",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<MockBundleMgrExtForDeleteShortcut>(); });

    BundleMgrHostImpl hostImpl;
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "test.bundle";
    int32_t userId = USERID;
    ErrCode ret = hostImpl.DeleteDesktopShortcutInfoFromExtension(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);

    BmsExtensionDataMgr::handler_ = nullptr;
}

/**
 * @tc.number: GetLaunchServices_0100
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query the launch services of a module with a configured entry
 *           2. returns ERR_OK and the launch service fields match the inner module info
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    LaunchService launchService;
    launchService.name = "svc";
    launchService.binaryPath = "/bin/launch_svc";
    launchService.runAtLoad = true;
    launchService.keepAlive = true;
    launchService.provideIpcService = false;
    launchService.type = LaunchServiceType::DAEMON;
    innerModuleInfo.launchServices.emplace_back(launchService);
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.innerBundleUserInfos_.emplace(std::to_string(Constants::START_USERID),
        innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "svc");
    EXPECT_EQ(result.launchServices[0].binaryPath, "/bin/launch_svc");
    EXPECT_TRUE(result.launchServices[0].runAtLoad);
    EXPECT_TRUE(result.launchServices[0].keepAlive);
    EXPECT_FALSE(result.launchServices[0].provideIpcService);
    EXPECT_EQ(result.launchServices[0].type, LaunchServiceType::DAEMON);

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0200
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a launch service with a bundleName that is not installed
 *           2. returns ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetLaunchServices_0300
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a launch service with invalid userId (GetUserId resolves to INVALID_USERID)
 *           2. returns ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::INVALID_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetLaunchServices_0400
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a launch service with a moduleName that does not exist in the bundle
 *           2. returns ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST (aligned with GetJsonProfile module-level error)
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0400, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.innerBundleUserInfos_.emplace(std::to_string(Constants::START_USERID),
        innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, "noSuchModule", Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0500
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a module without configured launch services
 *           2. returns ERR_OK with an empty launch services list
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0500, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.innerBundleUserInfos_.emplace(std::to_string(Constants::START_USERID),
        innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(result.launchServices.empty());

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0600
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. persistence round-trip: build InnerBundleInfo with multi-module launchServices, ToJson then FromJson
 *           2. per-module query on the restored info returns the full configured list per module (INV-1, INV-3)
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0600, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string featureModuleName = "feature";
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo entryModuleInfo;
    entryModuleInfo.moduleName = MODULE_NAME;
    LaunchService entryService;
    entryService.name = "svc";
    entryService.binaryPath = "/bin/launch_svc";
    entryService.runAtLoad = true;
    entryService.type = LaunchServiceType::DAEMON;
    entryModuleInfo.launchServices.emplace_back(entryService);
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, entryModuleInfo);
    InnerModuleInfo featureModuleInfo;
    featureModuleInfo.moduleName = featureModuleName;
    LaunchService featureService;
    featureService.name = "featureSvc";
    featureService.binaryPath = "/bin/feature_svc";
    featureService.provideIpcService = true;
    featureModuleInfo.launchServices.emplace_back(featureService);
    innerBundleInfo.InsertInnerModuleInfo(featureModuleName, featureModuleInfo);

    nlohmann::json jsonObject;
    innerBundleInfo.ToJson(jsonObject);
    InnerBundleInfo restoredInfo;
    EXPECT_EQ(restoredInfo.FromJson(jsonObject), 0);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    restoredInfo.innerBundleUserInfos_.emplace(std::to_string(Constants::START_USERID),
        innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, restoredInfo);

    LaunchServicesResult entryResult;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, entryResult);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(entryResult.launchServices.size(), 1);
    EXPECT_EQ(entryResult.launchServices[0].name, "svc");
    EXPECT_EQ(entryResult.launchServices[0].binaryPath, "/bin/launch_svc");
    EXPECT_TRUE(entryResult.launchServices[0].runAtLoad);
    EXPECT_FALSE(entryResult.launchServices[0].keepAlive);
    EXPECT_EQ(entryResult.launchServices[0].type, LaunchServiceType::DAEMON);

    LaunchServicesResult featureResult;
    ret = dataMgr->GetLaunchServices(BUNDLE_NAME, featureModuleName, Constants::ANY_USERID, featureResult);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(featureResult.launchServices.size(), 1);
    EXPECT_EQ(featureResult.launchServices[0].name, "featureSvc");
    EXPECT_EQ(featureResult.launchServices[0].binaryPath, "/bin/feature_svc");

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0700
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query with a userId where the bundle is not installed (installed for user 100 only)
 *           2. responseUserId resolves to INVALID_USERID, returns ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0700, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    LaunchService launchService;
    launchService.name = "svc";
    launchService.binaryPath = "/bin/launch_svc";
    innerModuleInfo.launchServices.emplace_back(launchService);
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.innerBundleUserInfos_.emplace(std::to_string(Constants::START_USERID),
        innerBundleUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->AddUserId(Constants::START_USERID + 1);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::START_USERID + 1, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(result.launchServices.empty());

    dataMgr->RemoveUserId(Constants::START_USERID + 1);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0800
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query with ALL_USERID, which is a bundle manager internal definition and not supported
 *           2. returns ERR_BUNDLE_MANAGER_INVALID_USER_ID and the result stays empty
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0800, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ALL_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(result.launchServices.empty());
}

/**
 * @tc.number: GetLaunchServices_0900
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a module of a bundle whose InnerBundleInfo has developerId/appIdentifier set
 *           2. returns ERR_OK and the result carries developerId/appIdentifier from the inner info
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0900, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    innerBundleInfo.UpdateDeveloperId("developer-001");
    innerBundleInfo.SetAppIdentifier("appIdentifier-001");
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(result.developerId, "developer-001");
    EXPECT_EQ(result.appIdentifier, "appIdentifier-001");
    ASSERT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "svc");

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0910
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a module of a bundle without developerId/appIdentifier set
 *           2. returns ERR_OK with empty developerId/appIdentifier (unset stays empty, no fallback)
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0910, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(result.developerId.empty());
    EXPECT_TRUE(result.appIdentifier.empty());
    ASSERT_EQ(result.launchServices.size(), 1);

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0920
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a module configured with three launch services
 *           2. returns ERR_OK and the whole configured list in configuration order
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0920, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    auto &launchServices = innerBundleInfo.innerModuleInfos_.at(MODULE_NAME).launchServices;
    LaunchService second;
    second.name = "svc-c";
    second.binaryPath = "/bin/c";
    LaunchService third;
    third.name = "svc-a";
    third.binaryPath = "/bin/a";
    launchServices.emplace_back(second);
    launchServices.emplace_back(third);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.launchServices.size(), 3);
    // The whole table is returned as stored: configuration order is preserved as-is.
    EXPECT_EQ(result.launchServices[0].name, "svc");
    EXPECT_EQ(result.launchServices[1].name, "svc-c");
    EXPECT_EQ(result.launchServices[2].name, "svc-a");
    EXPECT_EQ(result.launchServices[1].binaryPath, "/bin/c");
    EXPECT_EQ(result.launchServices[2].binaryPath, "/bin/a");

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0930
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query with an empty moduleName
 *           2. module lookup misses and returns ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0930, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, "", Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
    EXPECT_TRUE(result.launchServices.empty());

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0940
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query with UNSPECIFIED_USERID, which resolves through the mock calling uid
 *           2. the mock calling uid (20000001) maps to user 100, which this case never
 *              registers, so GetUserId yields INVALID_USERID and the query returns
 *              ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0940, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::UNSPECIFIED_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(result.launchServices.empty());
}

/**
 * @tc.number: GetLaunchServices_0950
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. register START_USERID and query with this concrete userId (not ANY_USERID)
 *           2. GetUserId resolves the registered user and the query returns ERR_OK
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0950, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->AddUserId(Constants::START_USERID);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::START_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "svc");

    dataMgr->RemoveUserId(Constants::START_USERID);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0960
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. install the bundle for two users (100/101) and query with ANY_USERID
 *           2. responseUserId resolves to an installed user and the query returns ERR_OK
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0960, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    InnerBundleUserInfo secondUserInfo;
    secondUserInfo.bundleUserInfo.userId = Constants::START_USERID + 1;
    secondUserInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.innerBundleUserInfos_.emplace(std::to_string(Constants::START_USERID + 1),
        secondUserInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "svc");

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0970
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. pre-fill the result and trigger every error branch
 *           2. error returns happen before the result is filled, the out param stays untouched
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0970, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);
    dataMgr->AddUserId(Constants::START_USERID + 1);

    LaunchService sentinel;
    sentinel.name = "sentinel";
    sentinel.binaryPath = "/bin/sentinel";
    LaunchServicesResult result;
    result.launchServices.emplace_back(sentinel);
    result.developerId = "keep-developer";
    result.appIdentifier = "keep-appIdentifier";

    // ALL_USERID is rejected before any resolution and must not touch the result.
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ALL_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "sentinel");

    // Unregistered userId fails at GetUserId and must not touch the result.
    ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::INVALID_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "sentinel");

    // Not-installed bundle fails before the result is filled.
    ret = dataMgr->GetLaunchServices("no.such.bundle", MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "sentinel");

    // Bundle exists but is not installed for the requested user.
    ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::START_USERID + 1, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "sentinel");

    // Module does not exist in the installed bundle.
    ret = dataMgr->GetLaunchServices(BUNDLE_NAME, "noSuchModule", Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
    EXPECT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "sentinel");
    EXPECT_EQ(result.developerId, "keep-developer");
    EXPECT_EQ(result.appIdentifier, "keep-appIdentifier");

    dataMgr->RemoveUserId(Constants::START_USERID + 1);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0980
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query a module configured with ten launch services
 *           2. returns ERR_OK and the full table (no truncation) in configuration order
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0980, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    auto &launchServices = innerBundleInfo.innerModuleInfos_.at(MODULE_NAME).launchServices;
    for (int32_t i = 0; i < 10; ++i) {
        LaunchService launchService;
        launchService.name = "svc-" + std::to_string(i);
        launchService.binaryPath = "/bin/svc-" + std::to_string(i);
        launchServices.emplace_back(launchService);
    }
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.launchServices.size(), 11);
    EXPECT_EQ(result.launchServices[0].name, "svc");
    EXPECT_EQ(result.launchServices[1].name, "svc-0");
    EXPECT_EQ(result.launchServices[10].name, "svc-9");

    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_0985
 * @tc.name: GetLaunchServices
 * @tc.desc: 1. query with an empty bundleName
 *           2. the bundle lookup misses and returns ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_0985, Function | SmallTest | Level0)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    LaunchServicesResult result;
    ErrCode ret = dataMgr->GetLaunchServices("", MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(result.launchServices.empty());
}

/**
 * @tc.number: GetLaunchServices_HostImpl_0001
 * @tc.name: GetLaunchServices (HostImpl)
 * @tc.desc: 1. call BundleMgrHostImpl::GetLaunchServices from a non-foundation caller
 *           2. the foundation-only gate rejects with ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_HostImpl_0001, Function | SmallTest | Level1)
{
    BundleMgrHostImpl hostImpl;
    LaunchServicesResult result;
    ErrCode ret = hostImpl.GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_TRUE(result.launchServices.empty());
}

/**
 * @tc.number: GetLaunchServices_HostImpl_0002
 * @tc.name: GetLaunchServices (HostImpl)
 * @tc.desc: 1. run as foundation uid and inject the fixture data manager into BundleMgrService
 *           2. HostImpl delegates to BundleDataMgr and returns the fixture query result
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_HostImpl_0002, Function | SmallTest | Level1)
{
    auto dataMgr = GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo = CreateLaunchServiceTestInnerBundleInfo();
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, innerBundleInfo);

    auto bundleMgrService = DelayedSingleton<BundleMgrService>::GetInstance();
    ASSERT_NE(bundleMgrService, nullptr);
    bundleMgrService->dataMgr_ = dataMgr;
    // The mock IPC skeleton resolves the calling uid from a process-wide global; switch it to
    // the foundation uid so the HostImpl foundation-only gate passes.
    int32_t savedUid = IPCSkeleton::GetCallingUid();
    IPCSkeleton::SetCallingUid(Constants::FOUNDATION_UID);
    ScopeGuard uidGuard([&] { IPCSkeleton::SetCallingUid(savedUid); });

    BundleMgrHostImpl hostImpl;
    LaunchServicesResult result;
    ErrCode ret = hostImpl.GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.launchServices.size(), 1);
    EXPECT_EQ(result.launchServices[0].name, "svc");

    bundleMgrService->dataMgr_ = nullptr;
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: GetLaunchServices_HostImpl_0003
 * @tc.name: GetLaunchServices (HostImpl)
 * @tc.desc: 1. run as foundation uid while BundleMgrService has no data manager
 *           2. the null dataMgr guard rejects with ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsDataMgrTest, GetLaunchServices_HostImpl_0003, Function | SmallTest | Level1)
{
    auto bundleMgrService = DelayedSingleton<BundleMgrService>::GetInstance();
    ASSERT_NE(bundleMgrService, nullptr);
    bundleMgrService->dataMgr_ = nullptr;
    // The mock IPC skeleton resolves the calling uid from a process-wide global; switch it to
    // the foundation uid so the HostImpl foundation-only gate passes and the null dataMgr
    // guard is reached.
    int32_t savedUid = IPCSkeleton::GetCallingUid();
    IPCSkeleton::SetCallingUid(Constants::FOUNDATION_UID);
    ScopeGuard uidGuard([&] { IPCSkeleton::SetCallingUid(savedUid); });

    BundleMgrHostImpl hostImpl;
    LaunchServicesResult result;
    ErrCode ret = hostImpl.GetLaunchServices(BUNDLE_NAME, MODULE_NAME, Constants::ANY_USERID, result);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_TRUE(result.launchServices.empty());

    bundleMgrService->dataMgr_ = nullptr;
}

/**
 * @tc.number: GenerateUidAndGid_AppUid_0100
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is system app
 *           2. generate uid and gid then verify appUid is filled with uid
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_AppUid_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppType(Constants::AppType::SYSTEM_APP);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 0;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    // Seed an already allocated uid so the SPM ON early-exit branch is covered as well:
    // the identity keeps this uid instead of allocating from the local counter.
    innerBundleUserInfo.uid = 20020100;
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    ErrCode ret3 = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the identity carries a valid uid, so the early-exit branch
        // completes it and mirrors uid into appUid.
        EXPECT_EQ(ret3, ERR_OK);
    } else {
        // SPM OFF: uid is allocated from the local counter and appUid is
        // filled with the same value.
        EXPECT_EQ(ret3, ERR_OK);
    }
    EXPECT_EQ(innerBundleUserInfo.appUid, innerBundleUserInfo.uid);
    EXPECT_GT(innerBundleUserInfo.appUid, 0);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GenerateUidAndGid_AppUid_0200
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is third party app
 *           2. generate uid and gid then verify appUid is filled with uid
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_AppUid_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.applicationInfo.name = APP_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 0;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    // Seed an already allocated uid so the SPM ON early-exit branch is covered as well:
    // the identity keeps this uid instead of allocating from the local counter.
    innerBundleUserInfo.uid = 20020101;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppType(Constants::AppType::THIRD_SYSTEM_APP);
    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME, info);
    ErrCode ret3 = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the identity carries a valid uid, so the early-exit branch
        // completes it and mirrors uid into appUid.
        EXPECT_EQ(ret3, ERR_OK);
    } else {
        // SPM OFF: uid is allocated from the local counter and appUid is
        // filled with the same value.
        EXPECT_EQ(ret3, ERR_OK);
    }
    EXPECT_EQ(innerBundleUserInfo.appUid, innerBundleUserInfo.uid);
    EXPECT_GT(innerBundleUserInfo.appUid, 0);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

/**
 * @tc.number: GenerateUidAndGid_AppUid_0400
 * @tc.name: GenerateUidAndGid
 * @tc.desc: 1. app type is third party app
 *           2. test GenerateUidAndGid failed by empty params and appUid untouched
 */
HWTEST_F(BmsDataMgrTest, GenerateUidAndGid_AppUid_0400, Function | SmallTest | Level1)
{
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = "";

    auto dataMgr = GetDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    ErrCode ret = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY);
    // The failure path returns before any allocation, so appUid keeps the sentinel.
    EXPECT_EQ(innerBundleUserInfo.appUid, Constants::INVALID_UID);

    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
}

} // OHOS
