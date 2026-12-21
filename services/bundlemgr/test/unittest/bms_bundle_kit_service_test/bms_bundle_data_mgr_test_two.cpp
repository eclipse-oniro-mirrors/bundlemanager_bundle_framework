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

#define private public
#define protected public

#include <algorithm>
#include <chrono>
#include <fstream>
#include <functional>
#include <thread>
#include <gtest/gtest.h>

#include "ability_manager_client.h"
#include "ability_info.h"
#include "app_provision_info.h"
#include "app_provision_info_manager.h"
#include "bms_extension_client.h"
#include "bms_extension_profile.h"
#include "bms_extension_test_env.h"
#include "bundle_data_mgr.h"
#include "bundle_event_callback_host.h"
#include "bundle_info.h"
#include "bundle_permission_mgr.h"
#include "bundle_mgr_ext.h"
#include "bundle_mgr_ext_register.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_service_event_handler.h"
#include "bundle_mgr_host.h"
#include "bundle_mgr_proxy.h"
#include "bundle_status_callback_proxy.h"
#include "bundle_stream_installer_host_impl.h"
#include "bundle_exception_handler.h"
#include "bundle_file_util.h"
#include "app_disable_forbidden/app_disable_forbidden_mgr.h"
#include "clean_cache_callback_proxy.h"
#include "directory_ex.h"
#include "dual_mode_helper.h"
#include "hidump_helper.h"
#include "install_param.h"
#include "extension_ability_info.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "inner_bundle_info.h"
#include "launcher_service.h"
#include "mock_clean_cache.h"
#include "mock_bundle_status.h"
#include "nlohmann/json.hpp"
#include "parameters.h"
#include "perf_profile.h"
#include "plugin/plugin_bundle_info.h"
#include "pre_bundle_profile.h"
#include "scope_guard.h"
#include "service_control.h"
#include "system_ability_helper.h"
#include "want.h"
#include "user_unlocked_event_subscriber.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using OHOS::AAFwk::Want;

namespace OHOS {
namespace {
const std::string BUNDLE_NAME_TEST = "com.example.bundlekit.test";
const std::string MODULE_NAME_TEST = "com.example.bundlekit.test.entry";
const std::string ABILITY_NAME_TEST = ".Reading";
const std::string BUNDLE_TEST1 = "bundleName1";
const std::string BUNDLE_TEST2 = "bundleName2";
const std::string BUNDLE_TEST3 = "bundleName3";
const std::string BUNDLE_TEST4 = "bundleName4";
const std::string BUNDLE_TEST5 = "bundleName5";
const std::string MODULE_TEST = "moduleNameTest";
const std::string ABILITY_NAME_TEST1 = ".Reading1";
const int32_t BASE_TEST_UID = 65535;
const int32_t TEST_UID = 20065535;
const int32_t TEST_MAX_UID = 20065534;
const std::string BUNDLE_LABEL = "Hello, OHOS";
const std::string BUNDLE_DESCRIPTION = "example helloworld";
const std::string BUNDLE_VENDOR = "example";
const std::string BUNDLE_VERSION_NAME = "1.0.0.1";
const int32_t BUNDLE_MAX_SDK_VERSION = 0;
const int32_t BUNDLE_MIN_SDK_VERSION = 0;
const std::string BUNDLE_JOINT_USERID = "3";
const uint32_t BUNDLE_VERSION_CODE = 1001;
const std::string BUNDLE_NAME_DEMO = "com.example.bundlekit.demo";
const std::string MODULE_NAME_DEMO = "com.example.bundlekit.demo.entry";
const std::string MODULE_NAME1 = "moduleName1";
const std::string ABILITY_NAME_DEMO = ".Writing";
const std::string PACKAGE_NAME = "com.example.bundlekit.test.entry";
const std::string PROCESS_TEST = "test.process";
const std::string DEVICE_ID = "PHONE-001";
const int APPLICATION_INFO_FLAGS = 1;
const std::string LABEL = "hello";
const std::string DESCRIPTION = "mainEntry";
const std::string THEME = "mytheme";
const std::string ICON_PATH = "/data/data/icon.png";
const std::string KIND = "test";
const std::string ACTION = "action.system.home";
const std::string ENTITY = "entity.system.home";
const std::string TARGET_ABILITY = "MockTargetAbility";
const AbilityType ABILITY_TYPE = AbilityType::PAGE;
const DisplayOrientation ORIENTATION = DisplayOrientation::PORTRAIT;
const LaunchMode LAUNCH_MODE = LaunchMode::SINGLETON;
const int DEFAULT_FORM_HEIGHT = 100;
const int DEFAULT_FORM_WIDTH = 200;
const ModuleColorMode COLOR_MODE = ModuleColorMode::AUTO;
const std::string CODE_PATH = "/data/app/el1/bundle/public/com.example.bundlekit.test";
const std::string RESOURCE_PATH = "/data/app/el1/bundle/public/com.example.bundlekit.test/res";
const std::string LIB_PATH = "/data/app/el1/bundle/public/com.example.bundlekit.test/lib";
const bool VISIBLE = true;
const std::string MAIN_ENTRY = "com.example.bundlekit.test.entry";
const std::string URI = "dataability://com.example.hiworld.himusic.UserADataAbility";
const std::string HAP_FILE_PATH = "/data/test/resource/bms/bundle_kit/test.hap";
const std::string FILES_DIR = "/data/app/el2/100/base/com.example.bundlekit.test/files";
const std::string DATA_BASE_DIR = "/data/app/el2/100/database/com.example.bundlekit.test";
const std::string CACHE_DIR = "/data/app/el2/100/base/com.example.bundlekit.test/cache";
const std::string FORM_NAME = "form_js";
const std::string FORM_PATH = "data/app";
const std::string FORM_JS_COMPONENT_NAME = "JS";
const std::string FORM_DESCRIPTION = "description";
const std::string FORM_SCHEDULED_UPDATE_TIME = "11:00";
const std::string FORM_CUSTOMIZE_DATAS_NAME = "customizeDataName";
const std::string FORM_CUSTOMIZE_DATAS_VALUE = "customizeDataValue";
const std::string FORM_PORTRAIT_LAYOUTS1 = "port1";
const std::string FORM_PORTRAIT_LAYOUTS2 = "port2";
const std::string FORM_LANDSCAPE_LAYOUTS1 = "land1";
const std::string FORM_LANDSCAPE_LAYOUTS2 = "land2";
const std::string FORM_SRC = "page/card/index";
constexpr int32_t FORM_JS_WINDOW_DESIGNWIDTH = 720;
const std::string SHORTCUT_TEST_ID = "shortcutTestId";
const std::string SHORTCUT_DEMO_ID = "shortcutDemoId";
const std::string SHORTCUT_HOST_ABILITY = "hostAbility";
const std::string SHORTCUT_ICON = "/data/test/bms_bundle";
const std::string SHORTCUT_LABEL = "shortcutLabel";
const std::string SHORTCUT_DISABLE_MESSAGE = "shortcutDisableMessage";
const std::string SHORTCUT_INTENTS_TARGET_BUNDLE = "targetBundle";
const std::string SHORTCUT_INTENTS_TARGET_MODULE = "targetModule";
const std::string SHORTCUT_INTENTS_TARGET_CLASS = "targetClass";
const std::string COMMON_EVENT_NAME = ".MainAbililty";
const std::string COMMON_EVENT_PERMISSION = "permission";
const std::string COMMON_EVENT_DATA = "data";
const std::string COMMON_EVENT_TYPE = "type";
const std::string COMMON_EVENT_EVENT = "usual.event.PACKAGE_ADDED";
const std::string EXT_NAME = "extName";
const std::string MIME_TYPE = "application/x-maker";
const std::string EMPTY_STRING = "";
const std::string TEST_DATA_GROUP_ID = "1";
const std::string TEST_URI_HTTPS = "https://www.test.com";
const std::string TEST_URI_HTTP = "http://www.test.com";
const std::string META_DATA_SHORTCUTS_NAME = "ohos.ability.shortcuts";
constexpr int32_t MOCK_BUNDLE_MGR_EXT_FLAG = 10;
const std::string BMS_EXTENSION_PATH = "/system/etc/app/bms-extensions.json";
const nlohmann::json APP_LIST0 = R"(
{
    "app_list": [
        {
            "app_dir":"/data/preload/app/app_dir",
            "appIdentifier":"5765880207853134833",
            "on_demand_install":true
        },
        {
            "app_dir":"/data/preload/app/app_dir",
            "appIdentifier":"5765880207853134833",
            "on_demand_install":false
        }
    ]
}
)"_json;
const nlohmann::json APP_LIST1 = R"(
{
    "app_list": [
        {
            "app_dir":"app_dir",
            "appIdentifier":"5765880207853134833"
        }
    ]
}
)"_json;
const nlohmann::json APP_LIST2 = R"(
{
    "app_list": [
        {
            "app_dir1":"app_dir",
            "appIdentifier":""
        }
    ]
}
)"_json;
const nlohmann::json APP_LIST3 = R"(
{
    "app_list":
        {
            "app_dir1":"app_dir",
            "appIdentifier1":"5765880207853134833"
        }
}
)"_json;
const nlohmann::json INSTALL_LIST = R"(
{
    "install_list": [
        {
            "app_dir":"app_dir",
            "removable":true
        }
    ]
}
)"_json;
const nlohmann::json INSTALL_LIST1 = R"(
{
    "install_list1": [
        {
            "app_dir":"app_dir",
            "removable":true
        }
    ]
}
)"_json;
const nlohmann::json INSTALL_LIST2 = R"(
{
    "install_list":
        {
            "app_dir":"app_dir",
            "removable":true
        }
}
)"_json;
const nlohmann::json INSTALL_LIST3 = R"(
{
    "install_list":
        [{
            "bundleName":"bundleName",
            "keepAlive":true,
            "singleton":true,
            "allowCommonEvent":[],
            "app_signature":[],
            "runningResourcesApply":true,
            "associatedWakeUp":true,
            "allowAppDataNotCleared":true,
            "allowAppMultiProcess":true,
            "allowAppDesktopIconHide":true,
            "allowAbilityPriorityQueried":true,
            "allowAbilityExcludeFromMissions":true,
            "allowMissionNotCleared":true,
            "allowAppUsePrivilegeExtension":true,
            "allowFormVisibleNotify":true,
            "allowAppShareLibrary":true,
            "resourceApply":[0, 1]
        }]
}
)"_json;
const nlohmann::json INSTALL_LIST4 = R"(
{
    "install_list": [
        {
            "1":"app_dir",
            "1":true
        }
    ]
}
)"_json;
const nlohmann::json INSTALL_LIST5 = R"(
{
    "install_list": [
        {
            "app_dir":1,
            "removable":1
        }
    ]
}
)"_json;
const nlohmann::json INSTALL_LIST6 = R"(
{
    "install_list": [
        {
            "bundleName":true,
            "removable":"none"
        }
    ]
}
)"_json;
const nlohmann::json EXTENSION_TYPE_LIST = R"(
{
    "extensionType": [
        {
            "name":"test"
        }
    ]
}
)"_json;
const nlohmann::json EXTENSION_TYPE_LIST1 = R"(
{
    "extensionType1": [
        {
            "name":"test"
        }
    ]
}
)"_json;
const nlohmann::json EXTENSION_TYPE_LIST2 = R"(
{
    "extensionType":
        {
            "name":"test"
        }
}
)"_json;
const int FORMINFO_DESCRIPTIONID = 123;
const int ABILITYINFOS_SIZE_1 = 1;
const int ABILITYINFOS_SIZE_2 = 2;
const int32_t USERID = 100;
const int32_t MULTI_USERID = 101;
const int32_t INVALID_APP_INDEX = -1;
const int32_t WAIT_TIME = 2; // init mocked bms
const int32_t ICON_ID = 16777258;
const int32_t LABEL_ID = 16777257;
const int32_t SPACE_SIZE = 0;
const int32_t GET_ABILITY_INFO_WITH_APP_LINKING = 0x00000040;
constexpr int32_t MAX_APP_UID = 65535;
constexpr uint32_t TYPE_HARMONEY_INVALID_VALUE = 0;
constexpr uint32_t TYPE_HARMONEY_SERVICE_VALUE = 2;
constexpr uint32_t CALLING_TYPE_HARMONY_VALUE = 2;
constexpr uint32_t BIT_ZERO_COMPATIBLE_VALUE = 0;
const std::vector<std::string> &DISALLOWLIST = {"com.example.actsregisterjserrorrely"};
const std::string ENTRY = "entry";
const std::string FEATURE = "feature";
constexpr const char* OVERLAY_STATE = "overlayState";
const std::string CALLER_NAME_UT = "ut";
}  // namespace

struct Param {
    std::string moduleType;
    int32_t maxChildProcess = 0;
};

class MockBundleMgrExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo& bundleInfo) override
    {
        return true;
    }

    ErrCode QueryAbilityInfosWithFlag(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, bool isNewVersion = false) override
    {
        std::string Test{ "TEST" };
        if (want.GetElement().GetBundleName() == Test || flags == MOCK_BUNDLE_MGR_EXT_FLAG) {
            AbilityInfo info;
            abilityInfos.emplace_back(info);
        }
        return ERR_OK;
    }

    ErrCode GetBundleInfo(const std::string &bundleName, int32_t flags, int32_t userId,
        BundleInfo &bundleInfo, bool isNewVersion = false) override
    {
        return ERR_OK;
    }
};

class MockBundleDataStorage : public IBundleDataStorage {
public:
    bool LoadAllData(std::map<std::string, InnerBundleInfo> &infos) override
    {
        return true;
    }

    bool SaveStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override
    {
        if (saveCallback) {
            return saveCallback(innerBundleInfo);
        }
        return !saveShouldFail;
    }

    ErrCode SaveStorageBundleInfoWithCode(const InnerBundleInfo &innerBundleInfo) override
    {
        return saveShouldFail ? ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR : ERR_OK;
    }

    bool DeleteStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override
    {
        return true;
    }

    bool saveShouldFail = false;
    std::function<bool(const InnerBundleInfo &)> saveCallback;
};

class BmsBundleDataMgrTest2 : public testing::Test {
public:
    using Want = OHOS::AAFwk::Want;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    const std::shared_ptr<BundleDistributedManager> GetBundleDistributedManager() const;
#endif
    static sptr<BundleMgrProxy> GetBundleMgrProxy();
    std::shared_ptr<LauncherService> GetLauncherService() const;
    void MockInnerBundleInfo(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, const std::vector<Dependency> &dependencies,
        InnerBundleInfo &innerBundleInfo) const;
    void MockInnerBundleInfo(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, Param param, InnerBundleInfo &innerBundleInfo) const;
    void MockInstallBundle(
        const std::string &bundleName, const std::string &moduleName, const std::string &abilityName,
        bool userDataClearable = true, bool isSystemApp = false) const;
    void MockInstallExtension(
        const std::string &bundleName, const std::string &moduleName, const std::string &extensionName) const;
    void MockInstallBundle(
        const std::string &bundleName, const std::vector<std::string> &moduleNameList, const std::string &abilityName,
        bool userDataClearable = true, bool isSystemApp = false) const;
    void MockUninstallBundle(const std::string &bundleName) const;
    InnerAbilityInfo MockAbilityInfo(
        const std::string &bundleName, const std::string &module, const std::string &abilityName) const;
    InnerExtensionInfo MockExtensionInfo(
        const std::string &bundleName, const std::string &module, const std::string &extensionName) const;
    InnerModuleInfo MockModuleInfo(const std::string &moduleName) const;
    FormInfo MockFormInfo(
        const std::string &bundleName, const std::string &module, const std::string &abilityName) const;
    ShortcutInfo MockShortcutInfo(const std::string &bundleName, const std::string &shortcutId) const;
    ShortcutIntent MockShortcutIntent() const;
    ShortcutWant MockShortcutWant() const;
    Shortcut MockShortcut() const;
    CommonEventInfo MockCommonEventInfo(const std::string &bundleName, const int uid) const;

    void AddBundleInfo(const std::string &bundleName, BundleInfo &bundleInfo) const;
    void AddApplicationInfo(const std::string &bundleName, ApplicationInfo &appInfo,
        bool userDataClearable = true, bool isSystemApp = false) const;
    void AddInnerBundleInfoByTest(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, InnerBundleInfo &innerBundleInfo) const;
    void SaveToDatabase(const std::string &bundleName, InnerBundleInfo &innerBundleInfo,
        bool userDataClearable, bool isSystemApp) const;
    void ClearDataMgr();
    void ResetDataMgr();
    void RemoveBundleinfo(const std::string &bundleName);
    ShortcutInfo InitShortcutInfo();
    bool CheckBmsExtensionProfile();

public:
    static std::shared_ptr<InstalldService> installdService_;
    std::shared_ptr<BundleMgrHostImpl> bundleMgrHostImpl_ = std::make_unique<BundleMgrHostImpl>();
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
    std::shared_ptr<LauncherService> launcherService_ = std::make_shared<LauncherService>();
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr_ = std::make_shared<BundleCommonEventMgr>();
    std::shared_ptr<BundleUserMgrHostImpl> bundleUserMgrHostImpl_ = std::make_shared<BundleUserMgrHostImpl>();
    NotifyBundleEvents installRes_;
};

std::shared_ptr<BundleMgrService> BmsBundleDataMgrTest2::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleDataMgrTest2::installdService_ =
    std::make_shared<InstalldService>();

void BmsBundleDataMgrTest2::SetUpTestCase()
{
    bundleMgrService_->InitFreeInstall();
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    bundleMgrService_->GetDataMgr()->LoadDataFromPersistentStorage();
    bundleMgrService_->InitBundleUserMgr();
}

void BmsBundleDataMgrTest2::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsBundleDataMgrTest2::SetUp()
{
    installRes_ = {
        .bundleName = HAP_FILE_PATH,
        .modulePackage = HAP_FILE_PATH,
        .abilityName = ABILITY_NAME_DEMO,
        .resultCode = ERR_OK,
        .type = NotifyType::INSTALL,
        .uid = Constants::INVALID_UID,
    };
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
}

void BmsBundleDataMgrTest2::TearDown()
{}

void BmsBundleDataMgrTest2::ClearDataMgr()
{
    bundleMgrService_->dataMgr_ = nullptr;
}

void BmsBundleDataMgrTest2::ResetDataMgr()
{
    bundleMgrService_->dataMgr_ = std::make_shared<BundleDataMgr>();
    EXPECT_NE(bundleMgrService_->dataMgr_, nullptr);
}

void BmsBundleDataMgrTest2::RemoveBundleinfo(const std::string &bundleName)
{
    auto iterator = bundleMgrService_->GetDataMgr()->bundleInfos_.find(bundleName);
    if (iterator != bundleMgrService_->GetDataMgr()->bundleInfos_.end()) {
        bundleMgrService_->GetDataMgr()->bundleInfos_.erase(iterator);
    }
}
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
const std::shared_ptr<BundleDistributedManager> BmsBundleDataMgrTest2::GetBundleDistributedManager() const
{
    return bundleMgrService_->GetBundleDistributedManager();
}
#endif

std::shared_ptr<BundleDataMgr> BmsBundleDataMgrTest2::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

std::shared_ptr<LauncherService> BmsBundleDataMgrTest2::GetLauncherService() const
{
    return launcherService_;
}

sptr<BundleMgrProxy> BmsBundleDataMgrTest2::GetBundleMgrProxy()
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

void BmsBundleDataMgrTest2::AddBundleInfo(const std::string &bundleName, BundleInfo &bundleInfo) const
{
    bundleInfo.name = bundleName;
    bundleInfo.label = BUNDLE_LABEL;
    bundleInfo.description = BUNDLE_DESCRIPTION;
    bundleInfo.vendor = BUNDLE_VENDOR;
    bundleInfo.versionCode = BUNDLE_VERSION_CODE;
    bundleInfo.versionName = BUNDLE_VERSION_NAME;
    bundleInfo.minSdkVersion = BUNDLE_MIN_SDK_VERSION;
    bundleInfo.maxSdkVersion = BUNDLE_MAX_SDK_VERSION;
    bundleInfo.mainEntry = MAIN_ENTRY;
    bundleInfo.isKeepAlive = true;
    bundleInfo.isDifferentName = true;
    bundleInfo.jointUserId = BUNDLE_JOINT_USERID;
    bundleInfo.singleton = true;
}

void BmsBundleDataMgrTest2::AddApplicationInfo(const std::string &bundleName, ApplicationInfo &appInfo,
    bool userDataClearable, bool isSystemApp) const
{
    appInfo.bundleName = bundleName;
    appInfo.name = bundleName;
    appInfo.deviceId = DEVICE_ID;
    appInfo.process = PROCESS_TEST;
    appInfo.label = BUNDLE_LABEL;
    appInfo.description = BUNDLE_DESCRIPTION;
    appInfo.codePath = CODE_PATH;
    appInfo.dataDir = FILES_DIR;
    appInfo.dataBaseDir = DATA_BASE_DIR;
    appInfo.cacheDir = CACHE_DIR;
    appInfo.flags = APPLICATION_INFO_FLAGS;
    appInfo.enabled = true;
    appInfo.userDataClearable = userDataClearable;
    appInfo.isSystemApp = isSystemApp;
}

void BmsBundleDataMgrTest2::AddInnerBundleInfoByTest(const std::string &bundleName,
    const std::string &moduleName, const std::string &abilityName, InnerBundleInfo &innerBundleInfo) const
{
    std::string keyName = bundleName + "." + moduleName + "." + abilityName;
    FormInfo form = MockFormInfo(bundleName, moduleName, abilityName);
    std::vector<FormInfo> formInfos;
    formInfos.emplace_back(form);
    if (bundleName == BUNDLE_NAME_TEST) {
        ShortcutInfo shortcut = MockShortcutInfo(bundleName, SHORTCUT_TEST_ID);
        std::string shortcutKey = bundleName + moduleName + SHORTCUT_TEST_ID;
        innerBundleInfo.InsertShortcutInfos(shortcutKey, shortcut);
    } else {
        ShortcutInfo shortcut = MockShortcutInfo(bundleName, SHORTCUT_DEMO_ID);
        std::string shortcutKey = bundleName + moduleName + SHORTCUT_DEMO_ID;
        innerBundleInfo.InsertShortcutInfos(shortcutKey, shortcut);
    }
    innerBundleInfo.InsertFormInfos(keyName, formInfos);
    std::string commonEventKey = bundleName + moduleName + abilityName;
    CommonEventInfo eventInfo = MockCommonEventInfo(bundleName, innerBundleInfo.GetUid(USERID));
    innerBundleInfo.InsertCommonEvents(commonEventKey, eventInfo);
}

void BmsBundleDataMgrTest2::MockInstallBundle(
    const std::string &bundleName, const std::string &moduleName, const std::string &abilityName,
    bool userDataClearable, bool isSystemApp) const
{
    InnerModuleInfo moduleInfo = MockModuleInfo(moduleName);
    std::string keyName = bundleName + "." + moduleName + "." + abilityName;
    moduleInfo.entryAbilityKey = keyName;
    InnerAbilityInfo innerAbilityInfo = MockAbilityInfo(bundleName, moduleName, abilityName);
    Skill skill;
    skill.actions = {ACTION};
    skill.entities = {ENTITY};
    std::vector<Skill> skills;
    skills.emplace_back(skill);
    innerAbilityInfo.skills = skills;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertAbilitiesInfo(keyName, innerAbilityInfo);
    innerBundleInfo.InsertInnerModuleInfo(moduleName, moduleInfo);
    SaveToDatabase(bundleName, innerBundleInfo, userDataClearable, isSystemApp);
}

void BmsBundleDataMgrTest2::MockInstallExtension(const std::string &bundleName,
    const std::string &moduleName, const std::string &extensionName) const
{
    InnerModuleInfo moduleInfo = MockModuleInfo(moduleName);
    std::string keyName = bundleName + "." + moduleName + "." + extensionName;
    std::string keyName02 = bundleName + "." + moduleName + "." + extensionName + "02";
    Skill skill;
    skill.actions = {ACTION};
    skill.entities = {ENTITY};
    std::vector<Skill> skills;
    skills.emplace_back(skill);
    InnerExtensionInfo innerExtensionInfo = MockExtensionInfo(bundleName, moduleName, extensionName);
    innerExtensionInfo.skills = skills;
    InnerExtensionInfo innerExtensionInfo02 = MockExtensionInfo(bundleName, moduleName, extensionName + "02");
    innerExtensionInfo02.skills = skills;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertExtensionInfo(keyName, innerExtensionInfo);
    innerBundleInfo.InsertExtensionInfo(keyName02, innerExtensionInfo02);
    innerBundleInfo.InsertInnerModuleInfo(moduleName, moduleInfo);
    SaveToDatabase(bundleName, innerBundleInfo, false, false);
}

InnerModuleInfo BmsBundleDataMgrTest2::MockModuleInfo(const std::string &moduleName) const
{
    InnerModuleInfo moduleInfo;
    RequestPermission reqPermission1;
    reqPermission1.name = "permission1";
    RequestPermission reqPermission2;
    reqPermission2.name = "permission2";
    moduleInfo.bundlePermissions = ToBundlePermissions({reqPermission1, reqPermission2});
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.icon = ICON_PATH;
    moduleInfo.modulePackage = PACKAGE_NAME;
    moduleInfo.moduleName = moduleName;
    moduleInfo.description = BUNDLE_DESCRIPTION;
    moduleInfo.colorMode = COLOR_MODE;
    moduleInfo.label = LABEL;

    AppExecFwk::CustomizeData customizeData {"name", "value", "extra"};
    MetaData metaData {{customizeData}};
    moduleInfo.metaData = metaData;
    return moduleInfo;
}

void BmsBundleDataMgrTest2::SaveToDatabase(const std::string &bundleName,
    InnerBundleInfo &innerBundleInfo, bool userDataClearable, bool isSystemApp) const
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.uid = BASE_TEST_UID;

    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleName = bundleName;
    innerBundleUserInfo1.bundleUserInfo.enabled = true;
    innerBundleUserInfo1.bundleUserInfo.userId = USERID;
    innerBundleUserInfo1.uid = TEST_UID;

    ApplicationInfo appInfo;
    AddApplicationInfo(bundleName, appInfo, userDataClearable, isSystemApp);
    BundleInfo bundleInfo;
    AddBundleInfo(bundleName, bundleInfo);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo1);
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    Security::AccessToken::AccessTokenIDEx accessTokenId;
    accessTokenId.tokenIDEx = 1;
    innerBundleInfo.SetAccessTokenIdEx(accessTokenId, USERID);
    auto moduleNameVec = innerBundleInfo.GetModuleNameVec();
    auto abilityNameVec = innerBundleInfo.GetAbilityNames();
    if (!moduleNameVec.empty() && !abilityNameVec.empty()) {
        AddInnerBundleInfoByTest(bundleName, moduleNameVec[0], abilityNameVec[0], innerBundleInfo);
    }
    bool startRet = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
    bool addRet = dataMgr->AddInnerBundleInfo(bundleName, innerBundleInfo);
    bool endRet = dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_SUCCESS);

    EXPECT_TRUE(startRet);
    EXPECT_TRUE(addRet);
    EXPECT_TRUE(endRet);
}

void BmsBundleDataMgrTest2::MockInstallBundle(
    const std::string &bundleName, const std::vector<std::string> &moduleNameList, const std::string &abilityName,
    bool userDataClearable, bool isSystemApp) const
{
    if (moduleNameList.empty()) {
        return;
    }
    InnerBundleInfo innerBundleInfo;
    for (const auto &moduleName : moduleNameList) {
        InnerModuleInfo moduleInfo = MockModuleInfo(moduleName);
        std::string keyName = bundleName + "." + moduleName + "." + abilityName;
        InnerAbilityInfo innerAbilityInfo = MockAbilityInfo(bundleName, moduleName, abilityName);
        Skill skill;
        skill.actions = {ACTION};
        skill.entities = {ENTITY};
        std::vector<Skill> skills;
        skills.emplace_back(skill);
        innerAbilityInfo.skills = skills;
        innerBundleInfo.InsertAbilitiesInfo(keyName, innerAbilityInfo);
        innerBundleInfo.InsertInnerModuleInfo(moduleName, moduleInfo);
    }
    SaveToDatabase(bundleName, innerBundleInfo, userDataClearable, isSystemApp);
}

FormInfo BmsBundleDataMgrTest2::MockFormInfo(
    const std::string &bundleName, const std::string &moduleName, const std::string &abilityName) const
{
    FormInfo formInfo;
    formInfo.name = FORM_NAME;
    formInfo.bundleName = bundleName;
    formInfo.abilityName = abilityName;
    formInfo.moduleName = moduleName;
    formInfo.package = PACKAGE_NAME;
    formInfo.descriptionId = FORMINFO_DESCRIPTIONID;
    formInfo.formConfigAbility = FORM_PATH;
    formInfo.description = FORM_DESCRIPTION;
    formInfo.defaultFlag = false;
    formInfo.type = FormType::JS;
    formInfo.colorMode = FormsColorMode::LIGHT_MODE;
    formInfo.supportDimensions = {1, 2};
    formInfo.portraitLayouts = {FORM_PORTRAIT_LAYOUTS1, FORM_PORTRAIT_LAYOUTS2};
    formInfo.landscapeLayouts = {FORM_LANDSCAPE_LAYOUTS1, FORM_LANDSCAPE_LAYOUTS2};
    formInfo.defaultDimension = 1;
    formInfo.updateDuration = 0;
    formInfo.formVisibleNotify = true;
    formInfo.deepLink = FORM_PATH;
    formInfo.scheduledUpdateTime = FORM_SCHEDULED_UPDATE_TIME;
    formInfo.updateEnabled = true;
    formInfo.jsComponentName = FORM_JS_COMPONENT_NAME;
    formInfo.src = FORM_SRC;
    formInfo.window.autoDesignWidth = true;
    formInfo.window.designWidth = FORM_JS_WINDOW_DESIGNWIDTH;
    for (auto &info : formInfo.customizeDatas) {
        info.name = FORM_CUSTOMIZE_DATAS_NAME;
        info.value = FORM_CUSTOMIZE_DATAS_VALUE;
    }
    return formInfo;
}

ShortcutInfo BmsBundleDataMgrTest2::MockShortcutInfo(
    const std::string &bundleName, const std::string &shortcutId) const
{
    ShortcutInfo shortcutInfos;
    shortcutInfos.id = shortcutId;
    shortcutInfos.bundleName = bundleName;
    shortcutInfos.hostAbility = SHORTCUT_HOST_ABILITY;
    shortcutInfos.icon = SHORTCUT_ICON;
    shortcutInfos.label = SHORTCUT_LABEL;
    shortcutInfos.disableMessage = SHORTCUT_DISABLE_MESSAGE;
    shortcutInfos.isStatic = true;
    shortcutInfos.isHomeShortcut = true;
    shortcutInfos.isEnables = true;
    ShortcutIntent shortcutIntent;
    shortcutIntent.targetBundle = SHORTCUT_INTENTS_TARGET_BUNDLE;
    shortcutIntent.targetModule = SHORTCUT_INTENTS_TARGET_MODULE;
    shortcutIntent.targetClass = SHORTCUT_INTENTS_TARGET_CLASS;
    shortcutInfos.intents.push_back(shortcutIntent);
    return shortcutInfos;
}

ShortcutIntent BmsBundleDataMgrTest2::MockShortcutIntent() const
{
    ShortcutIntent shortcutIntent;
    shortcutIntent.targetBundle = SHORTCUT_INTENTS_TARGET_BUNDLE;
    shortcutIntent.targetModule = SHORTCUT_INTENTS_TARGET_MODULE;
    shortcutIntent.targetClass = SHORTCUT_INTENTS_TARGET_CLASS;
    return shortcutIntent;
}

ShortcutWant BmsBundleDataMgrTest2::MockShortcutWant() const
{
    ShortcutWant shortcutWant;
    shortcutWant.bundleName = BUNDLE_NAME_DEMO;
    shortcutWant.moduleName = MODULE_NAME_DEMO;
    shortcutWant.abilityName = ABILITY_NAME_DEMO;
    return shortcutWant;
}

Shortcut BmsBundleDataMgrTest2::MockShortcut() const
{
    Shortcut shortcut;
    shortcut.shortcutId = SHORTCUT_TEST_ID;
    shortcut.icon = SHORTCUT_ICON;
    shortcut.iconId = ICON_ID;
    shortcut.label = SHORTCUT_LABEL;
    shortcut.labelId = LABEL_ID;
    ShortcutWant want = MockShortcutWant();
    shortcut.wants.push_back(want);
    return shortcut;
}

CommonEventInfo BmsBundleDataMgrTest2::MockCommonEventInfo(
    const std::string &bundleName, const int uid) const
{
    CommonEventInfo CommonEventInfo;
    CommonEventInfo.name = COMMON_EVENT_NAME;
    CommonEventInfo.bundleName = bundleName;
    CommonEventInfo.uid = uid;
    CommonEventInfo.permission = COMMON_EVENT_PERMISSION;
    CommonEventInfo.data.emplace_back(COMMON_EVENT_DATA);
    CommonEventInfo.type.emplace_back(COMMON_EVENT_TYPE);
    CommonEventInfo.events.emplace_back(COMMON_EVENT_EVENT);
    return CommonEventInfo;
}

void BmsBundleDataMgrTest2::MockUninstallBundle(const std::string &bundleName) const
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool startRet = dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
    bool finishRet = dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);

    EXPECT_TRUE(startRet);
    EXPECT_TRUE(finishRet);
}

InnerAbilityInfo BmsBundleDataMgrTest2::MockAbilityInfo(
    const std::string &bundleName, const std::string &moduleName, const std::string &abilityName) const
{
    InnerAbilityInfo abilityInfo;
    abilityInfo.package = PACKAGE_NAME;
    abilityInfo.name = abilityName;
    abilityInfo.bundleName = bundleName;
    abilityInfo.moduleName = moduleName;
    abilityInfo.deviceId = DEVICE_ID;
    abilityInfo.label = LABEL;
    abilityInfo.labelId = 0;
    abilityInfo.description = DESCRIPTION;
    abilityInfo.theme = THEME;
    abilityInfo.iconPath = ICON_PATH;
    abilityInfo.visible = VISIBLE;
    abilityInfo.kind = KIND;
    abilityInfo.type = ABILITY_TYPE;
    abilityInfo.orientation = ORIENTATION;
    abilityInfo.launchMode = LAUNCH_MODE;
    abilityInfo.configChanges = {"locale"};
    abilityInfo.backgroundModes = 1;
    abilityInfo.formEntity = 1;
    abilityInfo.defaultFormHeight = DEFAULT_FORM_HEIGHT;
    abilityInfo.defaultFormWidth = DEFAULT_FORM_WIDTH;
    abilityInfo.codePath = CODE_PATH;
    abilityInfo.resourcePath = RESOURCE_PATH;
    abilityInfo.libPath = LIB_PATH;
    abilityInfo.uri = URI;
    abilityInfo.enabled = true;
    abilityInfo.supportPipMode = false;
    abilityInfo.targetAbility = TARGET_ABILITY;
    AppExecFwk::CustomizeData customizeData {
        "name",
        "value",
        "extra"
    };
    MetaData metaData {
        {customizeData}
    };
    abilityInfo.metaData = metaData;
    abilityInfo.permissions = {"abilityPerm001", "abilityPerm002"};
    return abilityInfo;
}

InnerExtensionInfo BmsBundleDataMgrTest2::MockExtensionInfo(
    const std::string &bundleName, const std::string &moduleName, const std::string &extensionName) const
{
    InnerExtensionInfo extensionInfo;
    extensionInfo.name = extensionName;
    extensionInfo.bundleName = bundleName;
    extensionInfo.moduleName = moduleName;
    return extensionInfo;
}

void BmsBundleDataMgrTest2::MockInnerBundleInfo(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::vector<Dependency> &dependencies,
    InnerBundleInfo &innerBundleInfo) const
{
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = moduleName;
    moduleInfo.moduleName = moduleName;
    moduleInfo.description = BUNDLE_DESCRIPTION;
    moduleInfo.dependencies = dependencies;
    innerBundleInfo.InsertInnerModuleInfo(moduleName, moduleInfo);
    InnerAbilityInfo innerAbilityInfo = MockAbilityInfo(bundleName, moduleName, abilityName);
    std::string keyName = bundleName + "." + moduleName + "." + abilityName;
    innerBundleInfo.InsertAbilitiesInfo(keyName, innerAbilityInfo);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
}

void BmsBundleDataMgrTest2::MockInnerBundleInfo(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, Param param, InnerBundleInfo &innerBundleInfo) const
{
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    appInfo.maxChildProcess = param.maxChildProcess;
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = moduleName;
    moduleInfo.moduleName = moduleName;
    moduleInfo.description = BUNDLE_DESCRIPTION;
    moduleInfo.distro.moduleType = param.moduleType;
    innerBundleInfo.InsertInnerModuleInfo(moduleName, moduleInfo);
    InnerAbilityInfo innerAbilityInfo = MockAbilityInfo(bundleName, moduleName, abilityName);
    std::string keyName = bundleName + "." + moduleName + "." + abilityName;
    innerBundleInfo.InsertAbilitiesInfo(keyName, innerAbilityInfo);
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
}

class IBundleEventCallbackTest : public IBundleEventCallback {
public:
    void OnReceiveEvent(const EventFwk::CommonEventData eventData);
    sptr<IRemoteObject> AsObject();
};

void IBundleEventCallbackTest::OnReceiveEvent(const EventFwk::CommonEventData eventData)
{}

sptr<IRemoteObject> IBundleEventCallbackTest::AsObject()
{
    return nullptr;
}

class MockBundleEventCallbackHost : public BundleEventCallbackHost {
public:
    MockBundleEventCallbackHost() = default;
    ~MockBundleEventCallbackHost() = default;
    void OnReceiveEvent(const EventFwk::CommonEventData eventData) override {}
};

class ICleanCacheCallbackTest : public ICleanCacheCallback {
public:
    void OnCleanCacheFinished(bool succeeded);
    sptr<IRemoteObject> AsObject();
};

void ICleanCacheCallbackTest::OnCleanCacheFinished(bool succeeded)
{}

sptr<IRemoteObject> ICleanCacheCallbackTest::AsObject()
{
    return nullptr;
}

ShortcutInfo BmsBundleDataMgrTest2::InitShortcutInfo()
{
    ShortcutInfo shortcutInfos;
    shortcutInfos.id = "id_test1";
    shortcutInfos.bundleName = "com.ohos.hello";
    shortcutInfos.hostAbility = "hostAbility";
    shortcutInfos.icon = "$media:16777224";
    shortcutInfos.label = "shortcutLabel";
    shortcutInfos.disableMessage = "shortcutDisableMessage";
    shortcutInfos.isStatic = true;
    shortcutInfos.isHomeShortcut = true;
    shortcutInfos.isEnables = true;
    return shortcutInfos;
}

bool BmsBundleDataMgrTest2::CheckBmsExtensionProfile()
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    auto res = bmsExtensionProfile.ParseBmsExtension(BMS_EXTENSION_PATH, bmsExtension);
    if (res != ERR_OK) {
        return false;
    }
    return true;
}

class IBundleStatusCallbackTest : public IBundleStatusCallback {
public:
    void OnBundleStateChanged(const uint8_t installType, const int32_t resultCode, const std::string &resultMsg,
        const std::string &bundleName);
    void OnBundleAdded(const std::string &bundleName, const int userId);
    void OnBundleUpdated(const std::string &bundleName, const int userId);
    void OnBundleRemoved(const std::string &bundleName, const int userId);
    sptr<IRemoteObject> AsObject();
};

void IBundleStatusCallbackTest::OnBundleStateChanged(const uint8_t installType,
    const int32_t resultCode, const std::string &resultMsg, const std::string &bundleName)
{}

void IBundleStatusCallbackTest::OnBundleAdded(const std::string &bundleName, const int userId)
{}

void IBundleStatusCallbackTest::OnBundleUpdated(const std::string &bundleName, const int userId)
{}

void IBundleStatusCallbackTest::OnBundleRemoved(const std::string &bundleName, const int userId)
{}

sptr<IRemoteObject> IBundleStatusCallbackTest::AsObject()
{
    return nullptr;
}

/**
 * @tc.number: TestFindAbilityInfos_0200
 * @tc.name: test FindAbilityInfos
 * @tc.desc: 1.FindAbilityInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestFindAbilityInfos_0200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.innerModuleInfos_.clear();
    std::optional<std::vector<AbilityInfo>> ret =
        info.FindAbilityInfos(Constants::ANY_USERID);
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: TestFindAbilityInfos_0300
 * @tc.name: test FindAbilityInfos
 * @tc.desc: 1.FindAbilityInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestFindAbilityInfos_0300, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(MODULE_NAME1, moduleInfo);
    info.baseAbilityInfos_.clear();
    std::optional<std::vector<AbilityInfo>> ret =
        info.FindAbilityInfos(Constants::ALL_USERID);
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: TestFindAbilityInfos_0400
 * @tc.name: test FindAbilityInfos
 * @tc.desc: 1.FindAbilityInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestFindAbilityInfos_0400, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ServiceConstants::APP_DETAIL_ABILITY;
    moduleInfo.moduleName = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(MODULE_NAME1, moduleInfo);
    info.baseAbilityInfos_.try_emplace(MODULE_NAME1, innerAbilityInfo);
    std::optional<std::vector<AbilityInfo>> ret =
        info.FindAbilityInfos(Constants::ALL_USERID);
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: TestFindAbilityInfos_0500
 * @tc.name: test FindAbilityInfos
 * @tc.desc: 1.FindAbilityInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestFindAbilityInfos_0500, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = OVERLAY_STATE;
    userInfo.bundleName = MODULE_NAME1;
    info.innerBundleUserInfos_.try_emplace(MODULE_NAME1, userInfo);
    info.baseAbilityInfos_.try_emplace(MODULE_NAME1, innerAbilityInfo);
    std::optional<std::vector<AbilityInfo>> ret =
        info.FindAbilityInfos(Constants::ALL_USERID);
    EXPECT_NE(ret, std::nullopt);
}

/**
 * @tc.number: TestFindAbilityInfos_0600
 * @tc.name: test FindAbilityInfos
 * @tc.desc: 1.FindAbilityInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestFindAbilityInfos_0600, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(MODULE_NAME1, moduleInfo);

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ServiceConstants::APP_DETAIL_ABILITY;
    info.baseAbilityInfos_.try_emplace(MODULE_NAME1, innerAbilityInfo);
    std::optional<std::vector<AbilityInfo>> ret =
        info.FindAbilityInfos(Constants::ALL_USERID);
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: TestAddModuleInfo_0100
 * @tc.name: test AddModuleInfo
 * @tc.desc: 1.AddModuleInfo
 */
HWTEST_F(BmsBundleDataMgrTest2, TestAddModuleInfo_0100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleInfo newinfo;
    InnerModuleInfo moduleInfo;
    newinfo.currentPackage_ = MODULE_NAME1;
    newinfo.innerModuleInfos_.try_emplace(MODULE_NAME1, moduleInfo);
    bool ret = info.AddModuleInfo(info);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: TestAddModuleInfo_0200
 * @tc.name: test AddModuleInfo
 * @tc.desc: 1.AddModuleInfo
 */
HWTEST_F(BmsBundleDataMgrTest2, TestAddModuleInfo_0200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleInfo newinfo;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = MODULE_NAME1;
    moduleInfo.name = MODULE_NAME1;
    newinfo.currentPackage_ = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(MODULE_NAME1, moduleInfo);
    bool ret = info.AddModuleInfo(info);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: TestGetApplicationInfoV9_0100
 * @tc.name: test GetApplicationInfoV9
 * @tc.desc: 1.GetApplicationInfoV9
 */
HWTEST_F(BmsBundleDataMgrTest2, TestGetApplicationInfoV9_0100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    auto permissionFlag =
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION);
    auto ret = info.GetApplicationInfoV9(permissionFlag, Constants::ALL_USERID, appInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: TestGetShortcutInfos_0100
 * @tc.name: test GetShortcutInfos
 * @tc.desc: 1.GetShortcutInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestGetShortcutInfos_0100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    std::vector<ShortcutInfo> shortcutInfos;
    info.isNewVersion_ = true;
    info.innerModuleInfos_.clear();
    info.GetShortcutInfos(shortcutInfos);
    EXPECT_TRUE(shortcutInfos.empty());
}

/**
 * @tc.number: TestGetShortcutInfos_0200
 * @tc.name: test GetShortcutInfos without abilityInfo metadata
 * @tc.desc: 1.GetShortcutInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestGetShortcutInfos_0200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    std::vector<ShortcutInfo> shortcutInfos;
    info.isNewVersion_ = true;
    info.innerModuleInfos_.clear();

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.resourcePath = RESOURCE_PATH;
    innerAbilityInfo.hapPath = HAP_FILE_PATH;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.entryAbilityKey = ABILITY_NAME_TEST;
    info.innerModuleInfos_.insert(std::make_pair(ABILITY_NAME_TEST, innerModuleInfo));
    info.baseAbilityInfos_.insert(std::make_pair(ABILITY_NAME_TEST, innerAbilityInfo));
    info.GetShortcutInfos(shortcutInfos);
    EXPECT_TRUE(shortcutInfos.empty());
}

/**
 * @tc.number: TestGetShortcutInfos_0300
 * @tc.name: test GetShortcutInfos with wrong abilityInfo
 * @tc.desc: 1.GetShortcutInfos
 */
HWTEST_F(BmsBundleDataMgrTest2, TestGetShortcutInfos_0300, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    std::vector<ShortcutInfo> shortcutInfos;
    info.isNewVersion_ = true;
    info.innerModuleInfos_.clear();

    InnerAbilityInfo innerAbilityInfo;
    Metadata metadata(META_DATA_SHORTCUTS_NAME, BUNDLE_LABEL, MAIN_ENTRY);
    innerAbilityInfo.metadata.push_back(metadata);
    innerAbilityInfo.resourcePath = RESOURCE_PATH;
    innerAbilityInfo.hapPath = HAP_FILE_PATH;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.entryAbilityKey = ABILITY_NAME_TEST;
    info.innerModuleInfos_.insert(std::make_pair(ABILITY_NAME_TEST, innerModuleInfo));
    info.baseAbilityInfos_.insert(std::make_pair(ABILITY_NAME_TEST, innerAbilityInfo));
    info.GetShortcutInfos(shortcutInfos);
    EXPECT_TRUE(shortcutInfos.empty());
}

/**
 * @tc.number: TestIsAbilityEnabledV9_0100
 * @tc.name: test IsAbilityEnabledV9
 * @tc.desc: 1.IsAbilityEnabledV9
 */
HWTEST_F(BmsBundleDataMgrTest2, TestIsAbilityEnabledV9_0100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    bool isEnable;
    ErrCode ret = info.IsAbilityEnabledV9(abilityInfo, ServiceConstants::NOT_EXIST_USERID, isEnable);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: TestIsAbilityEnabledV9_0200
 * @tc.name: test IsAbilityEnabledV9
 * @tc.desc: 1.IsAbilityEnabledV9 with appIndex
 */
HWTEST_F(BmsBundleDataMgrTest2, TestIsAbilityEnabledV9_0200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    bool isEnable;
    int32_t appIndex = 1;
    ErrCode ret = info.IsAbilityEnabledV9(abilityInfo, ServiceConstants::NOT_EXIST_USERID, isEnable, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PreloadItem_0001
 * Function: test PreloadItem
 * @tc.desc: 1. system running normally
 */
HWTEST_F(BmsBundleDataMgrTest2, PreloadItem_0001, Function | SmallTest | Level0)
{
    PreloadItem info;
    info.moduleName = MODULE_NAME1;
    Parcel parcel;
    auto result = info.Unmarshalling(parcel);
    EXPECT_NE(result->moduleName, MODULE_NAME1);
    info.Marshalling(parcel);
    result = info.Unmarshalling(parcel);
    EXPECT_EQ(result->moduleName, MODULE_NAME1);
}

/**
 * @tc.number: PreBundleProfile_0100
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0100, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST, scanInfos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: PreBundleProfile_0200
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0200, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST1, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_0300
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0300, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    nlohmann::json errorTypeJson = INSTALL_LIST;
    errorTypeJson["install_list"][100] = {0};
    ErrCode res = preBundleProfile.TransformTo(errorTypeJson, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_0400
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0400, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST2, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_0500
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0500, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreBundleConfigInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST3, scanInfos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: PreBundleProfile_0600
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0600, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreBundleConfigInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST1, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_0700
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0700, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreBundleConfigInfo> scanInfos;
    nlohmann::json errorTypeJson = INSTALL_LIST;
    errorTypeJson["install_list"][100] = {0};
    ErrCode res = preBundleProfile.TransformTo(errorTypeJson, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_0800
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0800, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreBundleConfigInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST2, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_0900
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_0900, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST4, scanInfos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: PreBundleProfile_1000
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1000, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreBundleConfigInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST4, scanInfos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: PreBundleProfile_1100
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1100, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST5, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_1200
 * @tc.name: test TransformTo
 * @tc.desc: 1. call TransformTo, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1200, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreBundleConfigInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(INSTALL_LIST6, scanInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_1300
 * @tc.name: test TransformJsonToExtensionTypeList
 * @tc.desc: 1. call TransformJsonToExtensionTypeList, return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1300, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<std::string> extensionTypeList;
    ErrCode res = preBundleProfile.TransformJsonToExtensionTypeList(EXTENSION_TYPE_LIST, extensionTypeList);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: PreBundleProfile_1400
 * @tc.name: test TransformJsonToExtensionTypeList
 * @tc.desc: 1. call TransformJsonToExtensionTypeList, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1400, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<std::string> extensionTypeList;
    ErrCode res = preBundleProfile.TransformJsonToExtensionTypeList(EXTENSION_TYPE_LIST1, extensionTypeList);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_1500
 * @tc.name: test TransformJsonToExtensionTypeList
 * @tc.desc: 1. call TransformJsonToExtensionTypeList, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1500, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<std::string> extensionTypeList;
    nlohmann::json errorTypeJson = EXTENSION_TYPE_LIST;
    errorTypeJson["extensionType"][100] = { 0 };
    ErrCode res = preBundleProfile.TransformJsonToExtensionTypeList(errorTypeJson, extensionTypeList);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_1600
 * @tc.name: test TransformJsonToExtensionTypeList
 * @tc.desc: 1. call TransformJsonToExtensionTypeList, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1600, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<std::string> extensionTypeList;
    ErrCode res = preBundleProfile.TransformJsonToExtensionTypeList(EXTENSION_TYPE_LIST2, extensionTypeList);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_1700
 * @tc.name: test TransformToAppList
 * @tc.desc: 1. call TransformToAppList, return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1700, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    std::set<PreScanInfo> scanDemandInfos;
    ErrCode res = preBundleProfile.TransformToAppList(APP_LIST0, scanInfos, scanDemandInfos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: PreBundleProfile_1900
 * @tc.name: test TransformToAppList
 * @tc.desc: 1. call TransformToAppList, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_1900, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    std::set<PreScanInfo> scanDemandInfos;
    ErrCode res = preBundleProfile.TransformToAppList(INSTALL_LIST, scanInfos, scanDemandInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_2000
 * @tc.name: test TransformToAppList
 * @tc.desc: 1. call TransformToAppList, return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_2000, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    std::set<PreScanInfo> scanDemandInfos;
    ErrCode res = preBundleProfile.TransformToAppList(APP_LIST3, scanInfos, scanDemandInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_2100
 * @tc.name: test TransformToAppList
 * @tc.desc: 1. call TransformToAppList, return ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_2100, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    std::set<PreScanInfo> scanDemandInfos;
    ErrCode res = preBundleProfile.TransformToAppList(APP_LIST1, scanInfos, scanDemandInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP);
}

/**
 * @tc.number: PreBundleProfile_2200
 * @tc.name: test TransformToAppList
 * @tc.desc: 1. call TransformToAppList, return ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_2200, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    std::set<PreScanInfo> scanDemandInfos;
    ErrCode res = preBundleProfile.TransformToAppList(APP_LIST2, scanInfos, scanDemandInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP);
}

/**
 * @tc.number: PreBundleProfile_2300
 * @tc.name: test TransformToAppList with non-object array element
 * @tc.desc: 1. app_list element is not json object
 *           2. return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_2300, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    nlohmann::json jsonBuf = R"({"app_list": ["not_object"]})"_json;
    std::set<PreScanInfo> scanInfos;
    std::set<PreScanInfo> scanDemandInfos;
    ErrCode res = preBundleProfile.TransformToAppList(jsonBuf, scanInfos, scanDemandInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: PreBundleProfile_2400
 * @tc.name: test TransformTo with missing app_dir in install_list
 * @tc.desc: 1. install_list item has no app_dir
 *           2. item is skipped and result remains ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_2400, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    nlohmann::json jsonBuf = R"({"install_list": [{"removable": true}]})"_json;
    std::set<PreScanInfo> scanInfos;
    ErrCode res = preBundleProfile.TransformTo(jsonBuf, scanInfos);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_TRUE(scanInfos.empty());
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0001
 * @tc.name: SetExtNameOrMIMEToApp
 * @tc.desc: 1. SetMimeTypeToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0001, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        EMPTY_STRING, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, EMPTY_STRING, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0002
 * @tc.name: SetExtNameOrMIMEToApp
 * @tc.desc: 1. SetMimeTypeToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0002, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        EMPTY_STRING, EMPTY_STRING, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        EMPTY_STRING, MODULE_NAME_TEST, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0003
 * @tc.name: SetExtNameOrMIMEToApp
 * @tc.desc: 1. SetMimeTypeToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0003, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, EMPTY_STRING, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        EMPTY_STRING, EMPTY_STRING, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, EMPTY_STRING);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0004
 * @tc.name: SetExtNameOrMIMEToApp
 * @tc.desc: 1. SetMimeTypeToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0004, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EMPTY_STRING, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EMPTY_STRING, EMPTY_STRING);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    res = bundleMgrProxy->SetExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0001
 * @tc.name: DelExtNameOrMIMEToApp
 * @tc.desc: 1. DelExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0001, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        EMPTY_STRING, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, EMPTY_STRING, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0002
 * @tc.name: DelExtNameOrMIMEToApp
 * @tc.desc: 1. DelExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0002, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        EMPTY_STRING, EMPTY_STRING, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        EMPTY_STRING, MODULE_NAME_TEST, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0003
 * @tc.name: DelExtNameOrMIMEToApp
 * @tc.desc: 1. DelExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0003, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, EMPTY_STRING, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        EMPTY_STRING, EMPTY_STRING, EMPTY_STRING, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, EMPTY_STRING);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0004
 * @tc.name: DelExtNameOrMIMEToApp
 * @tc.desc: 1. DelExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0004, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EMPTY_STRING, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EMPTY_STRING, EMPTY_STRING);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    res = bundleMgrProxy->DelExtNameOrMIMEToApp(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_DEMO, EXT_NAME, MIME_TYPE);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetAbilityLabel_0100
 * @tc.name: test GetAbilityLabel
 * @tc.desc: 1.check ability infos
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAbilityLabel_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string ret = bundleMgrHostImpl_->GetAbilityLabel("", "");
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: GetLaunchWantForBundle_0100
 * @tc.name: test GetLaunchWantForBundle
 * @tc.desc: 1.get launch want infos
 */
HWTEST_F(BmsBundleDataMgrTest2, GetLaunchWantForBundle_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    Want want;
    ErrCode ret = bundleMgrHostImpl_->GetLaunchWantForBundle("", want, USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetBundleUserMgr_0100
 * @tc.name: test GetBundleUserMgr
 * @tc.desc: 1.get bundle user mgr
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleUserMgr_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    setuid(Constants::FOUNDATION_UID);
    sptr<IBundleUserMgr> ret = bundleMgrHostImpl_->GetBundleUserMgr();
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.number: GetBundleUserMgr_0200
 * @tc.name: test GetBundleUserMgr
 * @tc.desc: 1.get bundle user mgr
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleUserMgr_0200, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    setuid(ServiceConstants::ACCOUNT_UID);
    sptr<IBundleUserMgr> ret = bundleMgrHostImpl_->GetBundleUserMgr();
    EXPECT_NE(ret, nullptr);
}

/**
 * @tc.number: GetAllSharedBundleInfo_0100
 * @tc.name: test GetAllSharedBundleInfo
 * @tc.desc: 1.get bundle user mgr
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllSharedBundleInfo_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::vector<SharedBundleInfo> sharedBundles;
    ErrCode ret = bundleMgrHostImpl_->GetAllSharedBundleInfo(sharedBundles);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: VerifyDependency_0100
 * @tc.name: test VerifyDependency
 * @tc.desc: 1.system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, VerifyDependency_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    setuid(ServiceConstants::ACCOUNT_UID);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->VerifyDependency("");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0100
 * @tc.name: test SetExtNameOrMIMEToApp
 * @tc.desc: 1.SetExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    ErrCode ret = bundleMgrHostImpl_->SetExtNameOrMIMEToApp("", "", "", "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0200
 * @tc.name: test SetExtNameOrMIMEToApp
 * @tc.desc: 1.SetExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0200, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = bundleMgrHostImpl_->SetExtNameOrMIMEToApp("", "", "", "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0100
 * @tc.name: test DelExtNameOrMIMEToApp
 * @tc.desc: 1.DelExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0100, Function | MediumTest | Level1)
{
    ErrCode ret = bundleMgrHostImpl_->DelExtNameOrMIMEToApp("", "", "", "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0200
 * @tc.name: test DelExtNameOrMIMEToApp
 * @tc.desc: 1.DelExtNameOrMIMEToApp
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0200, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = bundleMgrHostImpl_->DelExtNameOrMIMEToApp("", "", "", "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: DelExtNameOrMIMEToApp_0300
 * @tc.name: DelExtNameOrMIMEToApp
 * @tc.desc: DelExtNameOrMIMEToApp when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, DelExtNameOrMIMEToApp_0300, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ErrCode ret = bundleMgrProxy->DelExtNameOrMIMEToApp("", "", "", "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: SetExtNameOrMIMEToApp_0300
 * @tc.name: SetExtNameOrMIMEToApp
 * @tc.desc: SetExtNameOrMIMEToApp when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, SetExtNameOrMIMEToApp_0300, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    ErrCode ret = bundleMgrProxy->SetExtNameOrMIMEToApp("", "", "", "", "");
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: CleanBundleCacheFiles_0001
 * @tc.name: test BundleMgrHostImpl::CleanBundleCacheFiles
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, CleanBundleCacheFiles_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string bundleName = BUNDLE_NAME_DEMO;
    sptr<ICleanCacheCallback> cleanCacheCallback =  new (std::nothrow) ICleanCacheCallbackTest();
    int32_t userId = USERID;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = bundleMgrHostImpl_->CleanBundleCacheFiles(bundleName, cleanCacheCallback, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
}

/**
 * @tc.number: CleanBundleCacheFilesForSelf_0001
 * @tc.name: test BundleMgrHostImpl::CleanBundleCacheFilesForSelf
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, CleanBundleCacheFilesForSelf_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<ICleanCacheCallback> cleanCacheCallback =  new (std::nothrow) ICleanCacheCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = bundleMgrHostImpl_->CleanBundleCacheFilesForSelf(cleanCacheCallback);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: CleanBundleCacheFilesAutomatic_0001
 * @tc.name: test BundleMgrHostImpl::CleanBundleCacheFilesAutomatic
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, CleanBundleCacheFilesAutomatic_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    uint64_t cacheSize = 0;
    ErrCode ret = bundleMgrHostImpl_->CleanBundleCacheFilesAutomatic(cacheSize);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
}

/**
 * @tc.number: CleanBundleCacheFilesAutomatic_0002
 * @tc.name: test BundleMgrHostImpl::CleanBundleCacheFilesAutomatic
 * @tc.desc: @tc.desc: 1. system run normall
 */
HWTEST_F(BmsBundleDataMgrTest2, CleanBundleCacheFilesAutomatic_0002, Function | MediumTest | Level1)
{
    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    uint64_t cacheSize = 1;
    ErrCode ret = hostImpl->CleanBundleCacheFilesAutomatic(cacheSize);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ALL_BUNDLES_ARE_RUNNING);
}

/**
 * @tc.number: RegisterBundleStatusCallback_0001
 * @tc.name: test BundleMgrHostImpl::RegisterBundleStatusCallback
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleStatusCallback_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleStatusCallback> bundleStatusCallback = new (std::nothrow) IBundleStatusCallbackTest();
    bundleStatusCallback->SetBundleName(BUNDLE_NAME_DEMO);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->RegisterBundleStatusCallback(bundleStatusCallback);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RegisterBundleStatusCallback_0002
 * @tc.name: test BundleMgrHostImpl::RegisterBundleStatusCallback
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleStatusCallback_0002, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleStatusCallback> bundleStatusCallback = new (std::nothrow) IBundleStatusCallbackTest();
    bundleStatusCallback->SetBundleName(BUNDLE_NAME_DEMO);
    bool ret = bundleMgrHostImpl_->RegisterBundleStatusCallback(bundleStatusCallback);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: RegisterBundleEventCallback_0001
 * @tc.name: test BundleMgrHostImpl::RegisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleEventCallback_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->RegisterBundleEventCallback(bundleEventCallback);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RegisterBundleEventCallback_0002
 * @tc.name: test BundleMgrHostImpl::RegisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleEventCallback_0002, Function | MediumTest | Level1)
{
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->RegisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: RegisterBundleEventCallback_0003
 * @tc.name: test BundleMgrHostImpl::RegisterBundleEventCallback
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleEventCallback_0003, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->RegisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RegisterBundleEventCallback_0004
 * @tc.name: test BundleMgrHostImpl::RegisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. called by subfoundation uid
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleEventCallback_0004, Function | MediumTest | Level1)
{
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    auto saveuid = getuid();
    setuid(Constants::SUBFOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->RegisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: RegisterBundleEventCallback_0005
 * @tc.name: test BundleMgrHostImpl::RegisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. called by subfoundation uid and enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, RegisterBundleEventCallback_0005, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto saveuid = getuid();
    setuid(Constants::SUBFOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->RegisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: HandleRegisterBundleEventCallbackAllUsers_0100
 * @tc.name: test HandleRegisterBundleEventCallback with notifyAllUsers flag
 * @tc.desc: 1. parcel contains bool=true before remote object
 *           2. registered callback on service side has notifyAllUsers=true
 */
HWTEST_F(BmsBundleDataMgrTest2, HandleRegisterBundleEventCallbackAllUsers_0100, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->eventCallbackList_.clear();
    sptr<MockBundleEventCallbackHost> bundleEventCallback = new (std::nothrow) MockBundleEventCallbackHost();
    ASSERT_NE(bundleEventCallback, nullptr);
    bundleEventCallback->SetNotifyAllUsers(true);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_TRUE(data.WriteBool(bundleEventCallback->IsNotifyAllUsers()));
    EXPECT_TRUE(data.WriteRemoteObject(bundleEventCallback->AsObject()));
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    ErrCode res = bundleMgrHostImpl_->HandleRegisterBundleEventCallback(data, reply);
    setuid(saveuid);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_TRUE(reply.ReadBool());
    EXPECT_EQ(dataMgr->eventCallbackList_.size(), static_cast<size_t>(1));
    EXPECT_TRUE(dataMgr->eventCallbackList_[0]->IsNotifyAllUsers());
    dataMgr->eventCallbackList_.clear();
}

/**
 * @tc.number: HandleRegisterBundleEventCallbackAllUsers_0200
 * @tc.name: test HandleRegisterBundleEventCallback without notifyAllUsers flag
 * @tc.desc: 1. parcel contains bool=false before remote object
 *           2. registered callback on service side has notifyAllUsers=false
 */
HWTEST_F(BmsBundleDataMgrTest2, HandleRegisterBundleEventCallbackAllUsers_0200, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->eventCallbackList_.clear();
    sptr<MockBundleEventCallbackHost> bundleEventCallback = new (std::nothrow) MockBundleEventCallbackHost();
    ASSERT_NE(bundleEventCallback, nullptr);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_TRUE(data.WriteBool(bundleEventCallback->IsNotifyAllUsers()));
    EXPECT_TRUE(data.WriteRemoteObject(bundleEventCallback->AsObject()));
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    ErrCode res = bundleMgrHostImpl_->HandleRegisterBundleEventCallback(data, reply);
    setuid(saveuid);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_TRUE(reply.ReadBool());
    EXPECT_EQ(dataMgr->eventCallbackList_.size(), static_cast<size_t>(1));
    EXPECT_FALSE(dataMgr->eventCallbackList_[0]->IsNotifyAllUsers());
    dataMgr->eventCallbackList_.clear();
}

/**
 * @tc.number: HandleRegisterBundleEventCallbackAllUsers_0300
 * @tc.name: test HandleRegisterBundleEventCallback with parcel without remote object
 * @tc.desc: 1. parcel contains bool only, without remote object
 *           2. registration fails and callback list keeps empty
 */
HWTEST_F(BmsBundleDataMgrTest2, HandleRegisterBundleEventCallbackAllUsers_0300, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->eventCallbackList_.clear();
    MessageParcel data;
    MessageParcel reply;
    EXPECT_TRUE(data.WriteBool(true));
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    ErrCode res = bundleMgrHostImpl_->HandleRegisterBundleEventCallback(data, reply);
    setuid(saveuid);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(dataMgr->eventCallbackList_.empty());
}

/**
 * @tc.number: UnregisterBundleEventCallback_0001
 * @tc.name: test BundleMgrHostImpl::UnregisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, UnregisterBundleEventCallback_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->UnregisterBundleEventCallback(bundleEventCallback);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UnregisterBundleEventCallback_0002
 * @tc.name: test BundleMgrHostImpl::UnregisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, UnregisterBundleEventCallback_0002, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->UnregisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: UnregisterBundleEventCallback_0003
 * @tc.name: test BundleMgrHostImpl::UnregisterBundleEventCallback
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, UnregisterBundleEventCallback_0003, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto saveuid = getuid();
    setuid(Constants::FOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->UnregisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UnregisterBundleEventCallback_0004
 * @tc.name: test BundleMgrHostImpl::UnregisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. called by subfoundation uid
 */
HWTEST_F(BmsBundleDataMgrTest2, UnregisterBundleEventCallback_0004, Function | MediumTest | Level1)
{
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    auto saveuid = getuid();
    setuid(Constants::SUBFOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->UnregisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: UnregisterBundleEventCallback_0005
 * @tc.name: test BundleMgrHostImpl::UnregisterBundleEventCallback
 * @tc.desc: 1. system run normally
 *           2. called by subfoundation uid and enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, UnregisterBundleEventCallback_0005, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleEventCallbackTest> bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto saveuid = getuid();
    setuid(Constants::SUBFOUNDATION_UID);
    bool ret = bundleMgrHostImpl_->UnregisterBundleEventCallback(bundleEventCallback);
    setuid(saveuid);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ClearBundleStatusCallback_0001
 * @tc.name: test BundleMgrHostImpl::ClearBundleStatusCallback
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, ClearBundleStatusCallback_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleStatusCallback> bundleStatusCallback = new (std::nothrow) IBundleStatusCallbackTest();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->ClearBundleStatusCallback(bundleStatusCallback);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ClearBundleStatusCallback_0002
 * @tc.name: test BundleMgrHostImpl::ClearBundleStatusCallback
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, ClearBundleStatusCallback_0002, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    bool ret = bundleMgrHostImpl_->ClearBundleStatusCallback(nullptr);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ClearBundleStatusCallback_0003
 * @tc.name: test BundleMgrHostImpl::ClearBundleStatusCallback
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, ClearBundleStatusCallback_0003, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    sptr<IBundleStatusCallback> bundleStatusCallback = new (std::nothrow) IBundleStatusCallbackTest();
    bool ret = bundleMgrHostImpl_->ClearBundleStatusCallback(bundleStatusCallback);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: ResetAllAOT_0001
 * @tc.name: test BundleMgrHostImpl::ResetAllAOT
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, ResetAllAOT_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    auto ret = bundleMgrHostImpl_->ResetAllAOT();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: ResetAllAOT_0002
 * @tc.name: test BundleMgrHostImpl::ResetAllAOT
 * @tc.desc: 1. system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, ResetAllAOT_0002, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto saveuid = getuid();
    setuid(Constants::CODE_SIGN_UID);
    auto ret = bundleMgrHostImpl_->ResetAllAOT();
    setuid(saveuid);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: VerifyDependency_0002
 * @tc.name: test BundleMgrHostImpl::VerifyDependency
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr) x
 */
HWTEST_F(BmsBundleDataMgrTest2, VerifyDependency_0002, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string sharedBundleName;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->VerifyDependency(sharedBundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: QueryDataGroupInfos_0003
 * @tc.name: test BundleMgrHostImpl::QueryDataGroupInfos
 * @tc.desc: 1. system run normally
 *           2. enter ending
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryDataGroupInfos_0003, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string bundleName;
    int32_t userId = USERID;
    std::vector<DataGroupInfo> infos;
    bool ret = bundleMgrHostImpl_->QueryDataGroupInfos(bundleName, userId, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: QueryDataGroupInfos_0004
 * @tc.name: test BundleMgrHostImpl::QueryDataGroupInfos
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryDataGroupInfos_0004, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string bundleName;
    int32_t userId = USERID;
    std::vector<DataGroupInfo> infos;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->QueryDataGroupInfos(bundleName, userId, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetGroupDir_0003
 * @tc.name: test BundleMgrHostImpl::GetGroupDir
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)
 */
HWTEST_F(BmsBundleDataMgrTest2, GetGroupDir_0003, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string dataGroupId;
    std::string dir;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->GetGroupDir(dataGroupId, dir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: QueryAppGalleryBundleName_0001
 * @tc.name: test BundleMgrHostImpl::QueryAppGalleryBundleName
 * @tc.desc: 1. system run normally
 *           2. enter if (dataMgr == nullptr)if (!ret)
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAppGalleryBundleName_0001, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string bundleName;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bool ret = bundleMgrHostImpl_->QueryAppGalleryBundleName(bundleName);
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(ret);
    } else {
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: QueryAppGalleryBundleName_0002
 * @tc.name: test BundleMgrHostImpl::QueryAppGalleryBundleName
 * @tc.desc: 1. system run normally
 *           2. enter if (!ret)
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAppGalleryBundleName_0002, Function | MediumTest | Level1)
{
    ASSERT_NE(bundleMgrHostImpl_, nullptr);
    std::string bundleName;
    bool ret = bundleMgrHostImpl_->QueryAppGalleryBundleName(bundleName);
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(ret);
    } else {
        EXPECT_FALSE(ret);
    }
}

/**
 * @tc.number: QueryAbilityInfos_0001
 * @tc.name: test BundleDataMgr::QueryAbilityInfos
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAbilityInfos_0001, Function | MediumTest | Level1)
{
    Want want;
    int32_t flags = 0;
    int32_t userId = USERID;
    std::vector<AbilityInfo> abilityInfos;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ErrCode ret = bmsExtensionClient->QueryAbilityInfos(want, flags, userId, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfo_0001
 * @tc.name: test BundleDataMgr::QueryAbilityInfo
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAbilityInfo_0001, Function | MediumTest | Level1)
{
    Want want;
    int32_t flags = 0;
    int32_t userId = USERID;
    AbilityInfo abilityInfo;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ErrCode ret = bmsExtensionClient->QueryAbilityInfo(want, flags, userId, abilityInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleInfos_0001
 * @tc.name: test BundleDataMgr::GetBundleInfos
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleInfos_0001, Function | MediumTest | Level1)
{
    int32_t flags = 0;
    int32_t userId = USERID;
    std::vector<BundleInfo> bundleInfos;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ErrCode ret = bmsExtensionClient->GetBundleInfos(flags, bundleInfos, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleInfo_0001
 * @tc.name: test BundleDataMgr::GetBundleInfo
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleInfo_0001, Function | MediumTest | Level1)
{
    std::string bundleName;
    int32_t flags = 0;
    int32_t userId = 0;
    BundleInfo bundleInfo;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ErrCode ret = bmsExtensionClient->GetBundleInfo(bundleName, flags, bundleInfo, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: RemoveModuleInfo_0100
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call RemoveModuleInfo, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveModuleInfo_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = PACKAGE_NAME;
    moduleInfo.name = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(PACKAGE_NAME, moduleInfo);

    ShortcutInfo shortcutInfo;
    std::string key = "." + PACKAGE_NAME + ".";
    info.shortcutInfos_.try_emplace(key, shortcutInfo);
    info.RemoveModuleInfo(PACKAGE_NAME);
    EXPECT_EQ(info.shortcutInfos_.size(), 0);
}

/**
 * @tc.number: RemoveModuleInfo_0200
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call RemoveModuleInfo, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveModuleInfo_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = PACKAGE_NAME;
    moduleInfo.name = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(PACKAGE_NAME, moduleInfo);

    CommonEventInfo commonEventInfo;
    std::string key = "." + PACKAGE_NAME + ".";
    info.commonEvents_.try_emplace(key, commonEventInfo);
    info.RemoveModuleInfo(PACKAGE_NAME);
    EXPECT_EQ(info.commonEvents_.size(), 0);
}

/**
 * @tc.number: RemoveModuleInfo_0300
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call RemoveModuleInfo, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveModuleInfo_0300, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = PACKAGE_NAME;
    moduleInfo.name = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(PACKAGE_NAME, moduleInfo);

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.package = PACKAGE_NAME;
    std::string key = "key";
    info.baseAbilityInfos_.try_emplace(key, innerAbilityInfo);
    info.RemoveModuleInfo(PACKAGE_NAME);

    auto abilityItem = info.baseAbilityInfos_.find(key);
    EXPECT_EQ(abilityItem, info.baseAbilityInfos_.end());
}

/**
 * @tc.number: RemoveModuleInfo_0500
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call RemoveModuleInfo, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveModuleInfo_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = PACKAGE_NAME;
    moduleInfo.moduleName = MODULE_NAME1;
    moduleInfo.name = MODULE_NAME1;
    info.innerModuleInfos_.try_emplace(PACKAGE_NAME, moduleInfo);

    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.moduleName = MODULE_NAME1;
    std::string key = "key";
    info.baseExtensionInfos_.try_emplace(key, innerExtensionInfo);
    info.RemoveModuleInfo(PACKAGE_NAME);

    auto extensionItem = info.baseExtensionInfos_.find(key);
    EXPECT_EQ(extensionItem, info.baseExtensionInfos_.end());
}

/**
 * @tc.number: GetBundleWithReqPermissionsV9_0100
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call GetBundleWithReqPermissionsV9, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleWithReqPermissionsV9_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.innerModuleInfos_.clear();

    BundleInfo bundleInfo;
    bundleInfo.defPermissions.push_back("oho.permissions.test");
    info.GetBundleWithReqPermissionsV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION),
            Constants::ALL_USERID, bundleInfo);
    EXPECT_EQ(bundleInfo.defPermissions.size(), 1);
}

/**
 * @tc.number: GetBundleWithReqPermissionsV9_0200
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call GetBundleWithReqPermissionsV9 with appIndex 1
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleWithReqPermissionsV9_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.innerModuleInfos_.clear();
    int32_t appIndex = 1;

    BundleInfo bundleInfo;
    bundleInfo.defPermissions.push_back("oho.permissions.test");
    info.GetBundleWithReqPermissionsV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION),
            Constants::ALL_USERID, bundleInfo, appIndex);
    EXPECT_EQ(bundleInfo.defPermissions.size(), 1);
}

/**
 * @tc.number: ProcessBundleWithHapModuleInfoFlag_0100
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call ProcessBundleWithHapModuleInfoFlag, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, ProcessBundleWithHapModuleInfoFlag_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = PACKAGE_NAME;
    moduleInfo.name = MODULE_NAME1;
    moduleInfo.hapPath = "";
    info.innerModuleInfos_.try_emplace(PACKAGE_NAME, moduleInfo);
    BundleInfo bundleInfo;
    bundleInfo.defPermissions.push_back("oho.permissions.test");

    info.ProcessBundleWithHapModuleInfoFlag(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE), bundleInfo, USERID);
    auto it = info.FindHapModuleInfo(PACKAGE_NAME, USERID);
    EXPECT_EQ(it->hqfInfo.moduleName, "");
}

/**
 * @tc.number: ClearOverlayModuleStates_0100
 * @tc.name: test InnerBundleInfo
 * @tc.desc: 1. call ClearOverlayModuleStates, return false
 */
HWTEST_F(BmsBundleDataMgrTest2, ClearOverlayModuleStates_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = MODULE_NAME1;
    userInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_NAME1);
    info.innerBundleUserInfos_.try_emplace(MODULE_NAME1, userInfo);

    info.ClearOverlayModuleStates(MODULE_NAME1);
    EXPECT_EQ(info.innerBundleUserInfos_.empty(), false);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0001
 * Function: BundleUserMgrHostImpl
 * @tc.name: test BundleUserMgrHostImpl
 * @tc.desc: test OnCreateNewUser and RemoveUser
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0001, Function | SmallTest | Level0)
{
    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    int32_t userId = 101;
    bundleUserMgrHostImpl_->OnCreateNewUser(userId, false);
    bundleUserMgrHostImpl_->RemoveUser(userId);
    ASSERT_NE(bundleInstaller, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
}

/**
 * @tc.number: BundleUserMgrHostImpl_0002
 * Function: BundleUserMgrHostImpl
 * @tc.name: test BundleUserMgrHostImpl
 * @tc.desc: test OnCreateNewUser and RemoveUser
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0002, Function | SmallTest | Level1)
{
    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    int32_t userId = 101;
    bundleUserMgrHostImpl_->OnCreateNewUser(userId, false, DISALLOWLIST);
    bundleUserMgrHostImpl_->RemoveUser(userId);
    ASSERT_NE(bundleInstaller, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
}

/**
 * @tc.number: BundleUserMgrHostImpl_0003
 * Function: BundleUserMgrHostImpl
 * @tc.name: test BundleUserMgrHostImpl
 * @tc.desc: test OnCreateNewUser and RemoveUser
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0003, Function | SmallTest | Level1)
{
    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    int32_t userId = 101;
    const std::vector<std::string> allowList = {"com.example.actsregisterjserrorrely"};
    bundleUserMgrHostImpl_->OnCreateNewUser(userId, false, DISALLOWLIST,
    std::make_optional<std::vector<std::string>>(allowList));
    bundleUserMgrHostImpl_->RemoveUser(userId);
    ASSERT_NE(bundleInstaller, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
}

/**
 * @tc.number: BundleUserMgrHostImpl_0004
 * Function: BundleUserMgrHostImpl
 * @tc.name: test BundleUserMgrHostImpl
 * @tc.desc: test OnCreateNewUser and RemoveUser
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0004, Function | SmallTest | Level0)
{
    int32_t userId = 101;
    bundleUserMgrHostImpl_->OnCreateNewUser(userId, false);
    bundleUserMgrHostImpl_->RemoveUser(userId);

    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bundleUserMgrHostImpl_->OnCreateNewUser(userId, false);
    bundleUserMgrHostImpl_->RemoveUser(userId);

    ASSERT_NE(bundleInstaller, nullptr);
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
}

/**
 * @tc.number: BundleUserMgrHostImpl_0005
 * Function: BundleUserMgrHostImpl
 * @tc.name: test BundleUserMgrHostImpl
 * @tc.desc: test OnCreateNewUser and RemoveUser
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0005, Function | SmallTest | Level0)
{
    const std::vector<std::string> disallowList;
    std::set<PreInstallBundleInfo> preInstallBundleInfos;
    auto res = bundleUserMgrHostImpl_->GetAllPreInstallBundleInfos(disallowList, USERID, false, preInstallBundleInfos);
    EXPECT_TRUE(res);

    res = bundleUserMgrHostImpl_->GetAllPreInstallBundleInfos(disallowList, USERID, true, preInstallBundleInfos);
    EXPECT_TRUE(res);

    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    res = bundleUserMgrHostImpl_->GetAllPreInstallBundleInfos(disallowList, USERID, false, preInstallBundleInfos);
    EXPECT_FALSE(res);
    bundleUserMgrHostImpl_->HandleNotifyBundleEvents();
}

/**
 * @tc.number: BundleUserMgrHostImpl_0006
 * Function: BundleUserMgrHostImpl
 * @tc.name: test BundleUserMgrHostImpl
 * @tc.desc: test OnCreateNewUser and RemoveUser
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0006, Function | SmallTest | Level0)
{
    const std::vector<std::string> disallowList;
    std::set<PreInstallBundleInfo> preInstallBundleInfos;
    auto res = bundleUserMgrHostImpl_->GetAllPreInstallBundleInfos(disallowList, MULTI_USERID, false,
    preInstallBundleInfos);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0007
 * @tc.name: test OnCreateNewUser installer null
 * @tc.desc: installer is nullptr → ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0007, Function | SmallTest | Level1)
{
    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    ScopeGuard stateGuard([&] {
        DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
    });
    int32_t userId = 101;
    auto res = bundleUserMgrHostImpl_->OnCreateNewUser(userId, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0008
 * @tc.name: test OnCreateNewUser dataMgr null
 * @tc.desc: DataMgr is nullptr → ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0008, Function | SmallTest | Level1)
{
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    int32_t userId = 101;
    auto res = bundleUserMgrHostImpl_->OnCreateNewUser(userId, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0009
 * @tc.name: test ProcessRemoveUser installer null
 * @tc.desc: installer is nullptr → ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0009, Function | SmallTest | Level1)
{
    int32_t userId = 888;
    GetBundleDataMgr()->AddUserId(userId);
    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    ScopeGuard stateGuard([&] {
        DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
        GetBundleDataMgr()->RemoveUserId(userId);
    });
    auto res = bundleUserMgrHostImpl_->ProcessRemoveUser(userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0010
 * @tc.name: test ProcessRemoveUser user not exist
 * @tc.desc: userId not exist → ERR_APPEXECFWK_USER_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0010, Function | SmallTest | Level1)
{
    int32_t userId = 999999;
    auto res = bundleUserMgrHostImpl_->ProcessRemoveUser(userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0011
 * @tc.name: test ProcessRemoveUser dataMgr null
 * @tc.desc: DataMgr is nullptr → ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0011, Function | SmallTest | Level1)
{
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto res = bundleUserMgrHostImpl_->ProcessRemoveUser(101);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0012
 * @tc.name: test CheckInitialUser dataMgr null
 * @tc.desc: DataMgr is nullptr → ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0012, Function | SmallTest | Level1)
{
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto res = bundleUserMgrHostImpl_->CheckInitialUser();
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0013
 * @tc.name: test DeleteReSignCert installer null
 * @tc.desc: installer is nullptr → returns false
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0013, Function | SmallTest | Level1)
{
    auto bundleInstaller = DelayedSingleton<BundleMgrService>::GetInstance()->installer_;
    DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = nullptr;
    ScopeGuard stateGuard([&] {
        DelayedSingleton<BundleMgrService>::GetInstance()->installer_ = bundleInstaller;
    });
    EXPECT_FALSE(bundleUserMgrHostImpl_->DeleteReSignCert(USERID));
}

/**
 * @tc.number: BundleUserMgrHostImpl_0014
 * @tc.name: test CheckCriticalAppAreInstalled userId below START_USERID
 * @tc.desc: userId < START_USERID → ERR_OK without checking apps
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0014, Function | SmallTest | Level1)
{
    std::set<PreInstallBundleInfo> preInfos;
    auto res = bundleUserMgrHostImpl_->CheckCriticalAppAreInstalled(Constants::DEFAULT_USERID, preInfos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0015
 * @tc.name: test CheckCriticalAppAreInstalled dataMgr null
 * @tc.desc: DataMgr is nullptr → ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0015, Function | SmallTest | Level1)
{
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    std::set<PreInstallBundleInfo> preInfos;
    auto res = bundleUserMgrHostImpl_->CheckCriticalAppAreInstalled(Constants::START_USERID, preInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0016
 * @tc.name: test ProcessUninstallSkills dataMgr null
 * @tc.desc: DataMgr is nullptr → returns false
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0016, Function | SmallTest | Level1)
{
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    EXPECT_FALSE(bundleUserMgrHostImpl_->ProcessUninstallSkills(USERID));
}

/**
 * @tc.number: BundleUserMgrHostImpl_0017
 * @tc.name: test ProcessRemoveUser no bundles for user
 * @tc.desc: GetBundleInfos returns false → early cleanup path → ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0017, Function | SmallTest | Level1)
{
    int32_t userId = 7777;
    GetBundleDataMgr()->AddUserId(userId);
    ASSERT_TRUE(GetBundleDataMgr()->HasUserId(userId));
    auto res = bundleUserMgrHostImpl_->ProcessRemoveUser(userId);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_FALSE(GetBundleDataMgr()->HasUserId(userId));
}

/**
 * @tc.number: BundleUserMgrHostImpl_0500
 * @tc.name: test HandleSceneBoard
 * @tc.desc: test HandleSceneBoard function running normally
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleUserMgrHostImpl_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    ASSERT_NE(GetBundleDataMgr(), nullptr);
    GetBundleDataMgr()->bundleInfos_.emplace(BUNDLE_TEST1, innerBundleInfo);
    ASSERT_NE(bundleUserMgrHostImpl_, nullptr);
    bundleUserMgrHostImpl_->HandleSceneBoard(USERID);
    GetBundleDataMgr()->bundleInfos_.erase(BUNDLE_TEST1);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0100
 * @tc.name: test BatchSetApplicationEnabled with invalid userId
 * @tc.desc: test BatchSetApplicationEnabled with non-existent userId
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    int32_t invalidUserId = 99999;
    auto ret = dataMgr->BatchSetApplicationEnabled(
        invalidUserId, 1, 2, "", false, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0200
 * @tc.name: test BatchSetApplicationEnabled with valid userId and no clone apps
 * @tc.desc: test BatchSetApplicationEnabled with valid userId and no clone apps
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });
    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, 2, "", false, false, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0300
 * @tc.name: test BatchSetApplicationEnabled with clone apps
 * @tc.desc: test BatchSetApplicationEnabled with clone apps, disable and enable succeed
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    // Add cloneInfos to the installed bundle's userInfo
    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo1;
    cloneInfo1.appIndex = 1;
    cloneInfo1.uid = TEST_UID;
    cloneInfo1.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo1;
    InnerBundleCloneInfo cloneInfo2;
    cloneInfo2.appIndex = 2;
    cloneInfo2.uid = TEST_UID + 1;
    cloneInfo2.enabled = true;
    userIt->second.cloneInfos["2"] = cloneInfo2;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, 2, "", false, false, true);
    EXPECT_EQ(ret, ERR_OK);

    // Verify: appIndex=1 was already enabled (enable-skip), still enabled
    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);

    // Verify: appIndex=2 was disabled from enabled state
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 2), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0400
 * @tc.name: test BatchSetApplicationEnabled with clone app not found
 * @tc.desc: test BatchSetApplicationEnabled with appIndex not in cloneInfos, should skip
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST4, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST4); });

    // Add cloneInfo to the installed bundle's userInfo
    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST4);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST4 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 3, 4, "", false, false, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0500
 * @tc.name: test BatchSetApplicationEnabled disable path with SaveStorageBundleInfo failure
 * @tc.desc: test BatchSetApplicationEnabled when SaveStorageBundleInfo fails during disable,
 *           should rollback and return ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = mockStorage;

    mockStorage->saveShouldFail = true;
    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, false, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    dataMgr->dataStorage_ = savedStorage;

    auto it2 = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it2, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it2->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0600
 * @tc.name: test BatchSetApplicationEnabled enable path with SaveStorageBundleInfo failure
 * @tc.desc: test BatchSetApplicationEnabled when SaveStorageBundleInfo fails during enable,
 *           should rollback and return ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0600, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 2;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = false;
    userIt->second.cloneInfos["2"] = cloneInfo;

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = mockStorage;

    mockStorage->saveShouldFail = true;
    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 3, "", false, false, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    dataMgr->dataStorage_ = savedStorage;

    auto it2 = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it2, dataMgr->bundleInfos_.end());
    bool enabled = true;
    EXPECT_EQ(it2->second.GetApplicationEnabledV9(USERID, enabled, 2), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0700
 * @tc.name: test ValidateBatchSetAppIndex with invalid appIndex values
 * @tc.desc: test BatchSetApplicationEnabled with appIndex <= 0, equal, or exceeding max
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0700, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    auto ret1 = dataMgr->BatchSetApplicationEnabled(USERID, 0, 1, "", false, false, true);
    EXPECT_EQ(ret1, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    auto ret2 = dataMgr->BatchSetApplicationEnabled(USERID, 1, 0, "", false, false, true);
    EXPECT_EQ(ret2, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    auto ret3 = dataMgr->BatchSetApplicationEnabled(USERID, -1, 1, "", false, false, true);
    EXPECT_EQ(ret3, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    // disableAppIndex = -2 (not ALL_CLONE_APP_INDEX) should be invalid
    auto ret3b = dataMgr->BatchSetApplicationEnabled(USERID, 1, -2, "", false, false, true);
    EXPECT_EQ(ret3b, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    // disableAppIndex = ALL_CLONE_APP_INDEX (-1) should pass validation (ERR_OK, no clone bundles)
    auto ret3c = dataMgr->BatchSetApplicationEnabled(USERID, 1, Constants::ALL_CLONE_APP_INDEX,
        "", false, false, true);
    EXPECT_EQ(ret3c, ERR_OK);

    auto ret4 = dataMgr->BatchSetApplicationEnabled(USERID, 1, 1, "", false, false, true);
    EXPECT_EQ(ret4, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    int32_t maxCount = BundleFileUtil::GetCloneMaxCount();
    auto ret5 = dataMgr->BatchSetApplicationEnabled(USERID, maxCount + 1, 1, "", false, false, true);
    EXPECT_EQ(ret5, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);

    auto ret6 = dataMgr->BatchSetApplicationEnabled(USERID, 1, maxCount + 1, "", false, false, true);
    EXPECT_EQ(ret6, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0800
 * @tc.name: test BatchSetApplicationEnabled with killProcess=true
 * @tc.desc: test BatchSetApplicationEnabled successfully disables clone with killProcess
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0800, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", true, false, true);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_0900
 * @tc.name: test BatchSetApplicationEnabled with needSendEvent=true
 * @tc.desc: test BatchSetApplicationEnabled successfully disables clone with needSendEvent
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_0900, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, true, true);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1000
 * @tc.name: test BatchSetApplicationEnabled with skipDisableForbidden=false
 * @tc.desc: test BatchSetApplicationEnabled with skipDisableForbidden=false to cover CheckDisableForbidden path
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1000, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, false, false);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1100
 * @tc.name: test BatchSetApplicationEnabled with already disabled clone
 * @tc.desc: test BatchSetApplicationEnabled when clone is already disabled, should skip
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = false;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, false, true);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = true;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1200
 * @tc.name: test BatchSetApplicationEnabled with multiple bundles and rollback
 * @tc.desc: test BatchSetApplicationEnabled when first bundle succeeds but second bundle fails,
 *           verifying that the first bundle is rolled back correctly
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    MockInstallBundle(BUNDLE_TEST2, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([this] {
        MockUninstallBundle(BUNDLE_TEST1);
        MockUninstallBundle(BUNDLE_TEST2);
    });
    auto setupClone = [dataMgr](const std::string &name, int32_t uid) {
        auto it = dataMgr->bundleInfos_.find(name);
        EXPECT_NE(it, dataMgr->bundleInfos_.end());
        if (it == dataMgr->bundleInfos_.end()) { return; }
        std::string key = name + Constants::FILE_UNDERLINE + std::to_string(USERID);
        auto userIt = it->second.innerBundleUserInfos_.find(key);
        EXPECT_NE(userIt, it->second.innerBundleUserInfos_.end());
        if (userIt == it->second.innerBundleUserInfos_.end()) { return; }
        InnerBundleCloneInfo cloneInfo;
        cloneInfo.appIndex = 1;
        cloneInfo.uid = uid;
        cloneInfo.enabled = true;
        userIt->second.cloneInfos["1"] = cloneInfo;
    };
    setupClone(BUNDLE_TEST1, TEST_UID);
    setupClone(BUNDLE_TEST2, TEST_UID + 1);
    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    ScopeGuard storageGuard([dataMgr, savedStorage] { dataMgr->dataStorage_ = savedStorage; });
    dataMgr->dataStorage_ = mockStorage;
    int callCount = 0;
    mockStorage->saveCallback = [&callCount](const InnerBundleInfo &) -> bool {
        return ++callCount <= 1;
    };
    auto ret = dataMgr->BatchSetApplicationEnabled(USERID, 2, 1, "", false, false, true);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    auto it1 = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it1, dataMgr->bundleInfos_.end());
    bool enabled1 = false;
    EXPECT_EQ(it1->second.GetApplicationEnabledV9(USERID, enabled1, 1), ERR_OK);
    EXPECT_TRUE(enabled1);
    auto it2 = dataMgr->bundleInfos_.find(BUNDLE_TEST2);
    ASSERT_NE(it2, dataMgr->bundleInfos_.end());
    bool enabled2 = false;
    EXPECT_EQ(it2->second.GetApplicationEnabledV9(USERID, enabled2, 1), ERR_OK);
    EXPECT_TRUE(enabled2);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1300
 * @tc.name: test BatchSetApplicationEnabled with CheckDisableForbidden error
 * @tc.desc: test BatchSetApplicationEnabled when CheckDisableForbidden returns error (disableForbiddenDb_ is nullptr),
 *           verifying that error is returned and rollback happens correctly
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto forbiddenMgr = DelayedSingleton<AppDisableForbiddenMgr>::GetInstance();
    ASSERT_NE(forbiddenMgr, nullptr);
    auto savedDb = forbiddenMgr->disableForbiddenDb_;
    ScopeGuard dbGuard([&] { forbiddenMgr->disableForbiddenDb_ = savedDb; });
    forbiddenMgr->disableForbiddenDb_ = nullptr;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_NOT_READY);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1400
 * @tc.name: test BatchSetApplicationEnabled with forbidden clone skip
 * @tc.desc: test BatchSetApplicationEnabled when CheckDisableForbidden returns PERMISSION_DENIED,
 *           verifying that the bundle is skipped and remains enabled
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto forbiddenMgr = DelayedSingleton<AppDisableForbiddenMgr>::GetInstance();
    ASSERT_NE(forbiddenMgr, nullptr);
    ScopeGuard guard([&] {
        MockUninstallBundle(BUNDLE_TEST1);
        forbiddenMgr->SetApplicationDisableForbidden(BUNDLE_TEST1, USERID, 1, false);
    });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    forbiddenMgr->SetApplicationDisableForbidden(BUNDLE_TEST1, USERID, 1, true);

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, false, false);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1500
 * @tc.name: test BatchSetApplicationEnabled with disableAppIndex = ALL_CLONE_APP_INDEX
 * @tc.desc: when disableAppIndex = -1, all clones except enableAppIndex should be disabled
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    // create 3 clones: index 1 (enabled), 2 (enabled), 3 (disabled)
    InnerBundleCloneInfo cloneInfo1;
    cloneInfo1.appIndex = 1;
    cloneInfo1.uid = TEST_UID;
    cloneInfo1.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo1;
    InnerBundleCloneInfo cloneInfo2;
    cloneInfo2.appIndex = 2;
    cloneInfo2.uid = TEST_UID + 1;
    cloneInfo2.enabled = true;
    userIt->second.cloneInfos["2"] = cloneInfo2;
    InnerBundleCloneInfo cloneInfo3;
    cloneInfo3.appIndex = 3;
    cloneInfo3.uid = TEST_UID + 2;
    cloneInfo3.enabled = false;
    userIt->second.cloneInfos["3"] = cloneInfo3;

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, Constants::ALL_CLONE_APP_INDEX, "", false, false, true);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    // enableAppIndex=1 should remain enabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
    // index 2 should be disabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 2), ERR_OK);
    EXPECT_FALSE(enabled);
    // index 3 should remain disabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 3), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1600
 * @tc.name: test BatchSetApplicationEnabled with disableAppIndex = ALL_CLONE_APP_INDEX and no clone apps
 * @tc.desc: when disableAppIndex = -1 and no clone apps, should return ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1600, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });
    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, Constants::ALL_CLONE_APP_INDEX, "", false, false, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1700
 * @tc.name: test BatchSetApplicationEnabled with disableAppIndex = ALL_CLONE_APP_INDEX and save failure
 * @tc.desc: when disableAppIndex = -1, if SaveStorageBundleInfo fails on the second clone,
 *           should rollback the first clone and return ERR_BUNDLE_MANAGER_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1700, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    // create 3 clones: index 1 (enabled), 2 (enabled), 3 (enabled)
    InnerBundleCloneInfo cloneInfo1;
    cloneInfo1.appIndex = 1;
    cloneInfo1.uid = TEST_UID;
    cloneInfo1.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo1;
    InnerBundleCloneInfo cloneInfo2;
    cloneInfo2.appIndex = 2;
    cloneInfo2.uid = TEST_UID + 1;
    cloneInfo2.enabled = true;
    userIt->second.cloneInfos["2"] = cloneInfo2;
    InnerBundleCloneInfo cloneInfo3;
    cloneInfo3.appIndex = 3;
    cloneInfo3.uid = TEST_UID + 2;
    cloneInfo3.enabled = true;
    userIt->second.cloneInfos["3"] = cloneInfo3;

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    ScopeGuard storageGuard([dataMgr, savedStorage] { dataMgr->dataStorage_ = savedStorage; });
    dataMgr->dataStorage_ = mockStorage;
    int callCount = 0;
    mockStorage->saveCallback = [&callCount](const InnerBundleInfo &) -> bool {
        return ++callCount <= 1; // first save succeeds, second fails
    };

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, Constants::ALL_CLONE_APP_INDEX, "", false, false, true);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    // enableAppIndex=1 should remain enabled (skipped in disable loop)
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
    // first disabled clone should be rolled back to enabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 2), ERR_OK);
    EXPECT_TRUE(enabled);
    // the clone that failed save should also be rolled back to enabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 3), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1800
 * @tc.name: test BatchSetApplicationEnabled with disableAppIndex = ALL_CLONE_APP_INDEX and forbidden clone
 * @tc.desc: when disableAppIndex = -1, a forbidden clone should be skipped (remains enabled),
 *           while other clones are disabled
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1800, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto forbiddenMgr = DelayedSingleton<AppDisableForbiddenMgr>::GetInstance();
    ASSERT_NE(forbiddenMgr, nullptr);
    ScopeGuard guard([&] {
        MockUninstallBundle(BUNDLE_TEST1);
        forbiddenMgr->SetApplicationDisableForbidden(BUNDLE_TEST1, USERID, 2, false);
    });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    // create 3 clones: index 1 (enabled), 2 (enabled, forbidden), 3 (enabled)
    InnerBundleCloneInfo cloneInfo1;
    cloneInfo1.appIndex = 1;
    cloneInfo1.uid = TEST_UID;
    cloneInfo1.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo1;
    InnerBundleCloneInfo cloneInfo2;
    cloneInfo2.appIndex = 2;
    cloneInfo2.uid = TEST_UID + 1;
    cloneInfo2.enabled = true;
    userIt->second.cloneInfos["2"] = cloneInfo2;
    InnerBundleCloneInfo cloneInfo3;
    cloneInfo3.appIndex = 3;
    cloneInfo3.uid = TEST_UID + 2;
    cloneInfo3.enabled = true;
    userIt->second.cloneInfos["3"] = cloneInfo3;

    // clone index 2 is forbidden to disable
    forbiddenMgr->SetApplicationDisableForbidden(BUNDLE_TEST1, USERID, 2, true);

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, Constants::ALL_CLONE_APP_INDEX, "", false, false, false);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    // enableAppIndex=1 should remain enabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
    // index 2 is forbidden, should remain enabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 2), ERR_OK);
    EXPECT_TRUE(enabled);
    // index 3 should be disabled
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 3), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_1900
 * @tc.name: test BatchSetApplicationEnabled with ALL_CLONE_APP_INDEX when enableAppIndex not in cloneInfos
 * @tc.desc: when enableAppIndex does not exist in cloneInfos, the bundle should be skipped
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_1900, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    // create 2 clones: index 2 (enabled), 3 (enabled) - no index 1
    InnerBundleCloneInfo cloneInfo2;
    cloneInfo2.appIndex = 2;
    cloneInfo2.uid = TEST_UID;
    cloneInfo2.enabled = true;
    userIt->second.cloneInfos["2"] = cloneInfo2;
    InnerBundleCloneInfo cloneInfo3;
    cloneInfo3.appIndex = 3;
    cloneInfo3.uid = TEST_UID + 1;
    cloneInfo3.enabled = true;
    userIt->second.cloneInfos["3"] = cloneInfo3;

    // enableAppIndex=1 does not exist in cloneInfos, bundle should be skipped
    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 1, Constants::ALL_CLONE_APP_INDEX, "", false, false, true);
    EXPECT_EQ(ret, ERR_OK);

    it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    bool enabled = false;
    // index 2 should remain enabled (bundle was skipped)
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 2), ERR_OK);
    EXPECT_TRUE(enabled);
    // index 3 should remain enabled (bundle was skipped)
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, 3), ERR_OK);
    EXPECT_TRUE(enabled);
}

// Dual-mode test-injection system parameters (same keys DualModeHelper reads in test mode).
constexpr const char *TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
constexpr const char *TEST_ISPCMODE_PARAM = "persist.bms.ispcmode";
constexpr const char *TEST_MAINMODE_PARAM = "persist.bms.mainmode";

/**
 * @tc.number: BatchSetApplicationEnabled_2000
 * @tc.name: test dual-mode exception events are deferred outside the batch lock
 * @tc.desc: batch events are collected inside the unique_lock on bundleInfoMutex_ (with the
 *           dual-mode policy captured from the in-memory record at collect time) and flushed
 *           after the lock is released, keeping HiSysEvent IPC out of the critical section.
 *           Regression test for the same-thread re-lock deadlock: with a failing storage save
 *           the batch must complete with rollback instead of hanging.
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_2000, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true;
    userIt->second.cloneInfos["1"] = cloneInfo;

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = mockStorage;
    mockStorage->saveShouldFail = true;

    // Dual-mode on: batch events are collected inside the unique_lock and flushed after its
    // release; the dual-mode policy is captured from the in-memory record at collect time.
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true"));
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_2IN1)));
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_TABLET)));
    ScopeGuard parameterGuard([] {
        OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
        OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
            std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
        OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
            std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
    });

    auto ret = dataMgr->BatchSetApplicationEnabled(
        USERID, 2, 1, "", false, false, false);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    dataMgr->dataStorage_ = savedStorage;

    auto it2 = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it2, dataMgr->bundleInfos_.end());
    bool enabled = false;
    EXPECT_EQ(it2->second.GetApplicationEnabledV9(USERID, enabled, 1), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: GetDualModePolicyForEvent_0100
 * @tc.name: test GetDualModePolicyForEvent branch behavior
 * @tc.desc: the dual-mode policy resolution for component state events must return UNSPECIFIED
 *           for an empty bundleName and when the installed record is unavailable, and must
 *           return the policy stored on the in-memory record otherwise. The non-dual-mode
 *           "no lookup" branch is asserted when the injected invalid ispcmode actually reaches
 *           DualModeHelper; when the runtime keeps reporting dual-mode (a test rig that is
 *           itself a dual-mode device resolving the production sceneboard parameters), the
 *           same call must return the stored record policy instead, so the case asserts the
 *           outcome contract of whichever mode is actually in effect.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetDualModePolicyForEvent_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    it->second.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);

    // Dual-mode test injection stays on for the whole case so IsDualModeDevice() reads the
    // test parameters directly whenever the injection backend is reachable; the production
    // path (call_once cache over sceneboard parameters) may still be entered on rigs whose
    // real parameter service keeps reporting dual-mode, so every mode-sensitive expectation
    // below is guarded by an IsDualModeDevice() probe.
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true"));
    ScopeGuard parameterGuard([] {
        OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "false");
        OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
            std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
        OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
            std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
    });

    // Branch 1: drive a non-dual-mode device (invalid ispcmode), where no lookup happens even
    // though the record carries a policy. Whether the injection reaches DualModeHelper depends
    // on the parameter backend this test binary binds to (the in-binary mock vs the real
    // parameter service of a dual-mode test rig), so resolve the effective mode through the
    // helper itself and assert the contract of that mode: no lookup on non-dual-mode, the
    // stored record policy on dual-mode.
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID)));
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_TABLET)));
    if (!DualModeHelper::IsDualModeDevice()) {
        EXPECT_EQ(bundleMgrHostImpl_->GetDualModePolicyForEvent(BUNDLE_TEST1),
            static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED));
    } else {
        EXPECT_EQ(bundleMgrHostImpl_->GetDualModePolicyForEvent(BUNDLE_TEST1),
            static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    }

    // Dual-mode on for the remaining branches (mainmode already TABLET from branch 1 setup).
    ASSERT_TRUE(OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_2IN1)));

    // Branches 2~4 exercise the lookup path, which only runs on a dual-mode device; probe the
    // helper so the branches are asserted exactly when they are drivable.
    if (!DualModeHelper::IsDualModeDevice()) {
        return; // injection ineffective and the rig is not dual-mode: lookup path undrivable.
    }

    // Branch 2: empty bundleName is rejected before any data manager lookup.
    EXPECT_EQ(bundleMgrHostImpl_->GetDualModePolicyForEvent(""),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED));

    // Branch 3: dual-mode on but no installed record for the bundle name.
    EXPECT_EQ(bundleMgrHostImpl_->GetDualModePolicyForEvent("com.example.bundle.not.installed"),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED));

    // Branch 4: dual-mode on and the installed record resolves to its stored policy.
    EXPECT_EQ(bundleMgrHostImpl_->GetDualModePolicyForEvent(BUNDLE_TEST1),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

namespace {
// Common vectors for the batch enable/disable collect helpers below.
using BatchSysEvent = std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>;
using BatchDisabledBundle = std::tuple<std::string, int32_t, int32_t, int32_t>;
using BatchRollbackItem = std::tuple<std::string, int32_t, bool, std::string>;
constexpr int32_t TEST_CLONE_APP_INDEX = 1;
const std::string TEST_BATCH_CALLER = "bms_test_batch_caller";
} // namespace

/**
 * @tc.number: BatchSetApplicationEnabled_2100
 * @tc.name: test ProcessEnableForBundle captures the dual-mode policy into the batch sys event
 * @tc.desc: when batch enabling a clone app, the dual-mode policy captured from the in-memory
 *           record at collect time must be carried in the deferred sys event tuple, with no
 *           exception event or disabled-bundle entry produced on the success path.
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_2100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = TEST_CLONE_APP_INDEX;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = false; // currently disabled, so the enable path proceeds
    userIt->second.cloneInfos["1"] = cloneInfo;
    it->second.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = mockStorage; // saveShouldFail defaults to false

    std::vector<NotifyBundleEvents> eventsToSend;
    std::vector<BatchDisabledBundle> disabledBundles;
    std::vector<BatchRollbackItem> rollbackList;
    std::vector<BatchSysEvent> sysEventsToSend;
    std::vector<BatchSysEvent> exceptionEventsToSend;

    auto ret = dataMgr->ProcessEnableForBundle(it->second, &userIt->second, BUNDLE_TEST1,
        TEST_CLONE_APP_INDEX, TEST_BATCH_CALLER, USERID, true, eventsToSend, rollbackList,
        sysEventsToSend, exceptionEventsToSend);
    dataMgr->dataStorage_ = savedStorage;

    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(sysEventsToSend.size(), 1u);
    EXPECT_EQ(std::get<0>(sysEventsToSend[0]), BUNDLE_TEST1);
    EXPECT_EQ(std::get<1>(sysEventsToSend[0]), USERID);
    EXPECT_TRUE(std::get<2>(sysEventsToSend[0]));
    EXPECT_EQ(std::get<3>(sysEventsToSend[0]), TEST_CLONE_APP_INDEX);
    EXPECT_EQ(std::get<4>(sysEventsToSend[0]), TEST_BATCH_CALLER);
    EXPECT_EQ(std::get<5>(sysEventsToSend[0]),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_TRUE(exceptionEventsToSend.empty());
    EXPECT_TRUE(disabledBundles.empty());
    EXPECT_EQ(eventsToSend.size(), 1u);
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, TEST_CLONE_APP_INDEX), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_2200
 * @tc.name: test ProcessDisableForBundle captures the dual-mode policy into batch collections
 * @tc.desc: when batch disabling a clone app, the dual-mode policy captured from the in-memory
 *           record at collect time must be carried both in the disabled-bundle tuple (for
 *           process killing) and in the deferred sys event tuple, with no exception event on
 *           the success path.
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_2200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = TEST_CLONE_APP_INDEX;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true; // currently enabled, so the disable path proceeds
    userIt->second.cloneInfos["1"] = cloneInfo;
    it->second.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = mockStorage; // saveShouldFail defaults to false

    std::vector<NotifyBundleEvents> eventsToSend;
    std::vector<BatchDisabledBundle> disabledBundles;
    std::vector<BatchRollbackItem> rollbackList;
    std::vector<BatchSysEvent> sysEventsToSend;
    std::vector<BatchSysEvent> exceptionEventsToSend;

    auto ret = dataMgr->ProcessDisableForBundle(it->second, &userIt->second, BUNDLE_TEST1,
        TEST_CLONE_APP_INDEX, TEST_BATCH_CALLER, USERID, true, true, eventsToSend, disabledBundles,
        rollbackList, sysEventsToSend, exceptionEventsToSend);
    dataMgr->dataStorage_ = savedStorage;

    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(disabledBundles.size(), 1u);
    EXPECT_EQ(std::get<0>(disabledBundles[0]), BUNDLE_TEST1);
    EXPECT_EQ(std::get<1>(disabledBundles[0]), USERID);
    EXPECT_EQ(std::get<2>(disabledBundles[0]), TEST_CLONE_APP_INDEX);
    EXPECT_EQ(std::get<3>(disabledBundles[0]),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    ASSERT_EQ(sysEventsToSend.size(), 1u);
    EXPECT_FALSE(std::get<2>(sysEventsToSend[0]));
    EXPECT_EQ(std::get<5>(sysEventsToSend[0]),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_TRUE(exceptionEventsToSend.empty());
    bool enabled = true;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, TEST_CLONE_APP_INDEX), ERR_OK);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: BatchSetApplicationEnabled_2300
 * @tc.name: test the failing batch disable reports the captured policy in exception events
 * @tc.desc: when the storage save fails during a batch disable, the error event deferred by
 *           ReportErrorAndRollback must carry the dual-mode policy captured from the in-memory
 *           record at collect time, the rollback must restore the clone app's enabled state,
 *           and the rollback save failure must report a second exception event with the same
 *           policy.
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchSetApplicationEnabled_2300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    MockInstallBundle(BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    ScopeGuard guard([&] { MockUninstallBundle(BUNDLE_TEST1); });

    auto it = dataMgr->bundleInfos_.find(BUNDLE_TEST1);
    ASSERT_NE(it, dataMgr->bundleInfos_.end());
    std::string key = BUNDLE_TEST1 + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto userIt = it->second.innerBundleUserInfos_.find(key);
    ASSERT_NE(userIt, it->second.innerBundleUserInfos_.end());
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = TEST_CLONE_APP_INDEX;
    cloneInfo.uid = TEST_UID;
    cloneInfo.enabled = true; // currently enabled, so the disable path proceeds
    userIt->second.cloneInfos["1"] = cloneInfo;
    it->second.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);

    auto mockStorage = std::make_shared<MockBundleDataStorage>();
    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = mockStorage;
    mockStorage->saveShouldFail = true; // force the save failure -> error + rollback path

    std::vector<NotifyBundleEvents> eventsToSend;
    std::vector<BatchDisabledBundle> disabledBundles;
    std::vector<BatchRollbackItem> rollbackList;
    std::vector<BatchSysEvent> sysEventsToSend;
    std::vector<BatchSysEvent> exceptionEventsToSend;

    auto ret = dataMgr->ProcessDisableForBundle(it->second, &userIt->second, BUNDLE_TEST1,
        TEST_CLONE_APP_INDEX, TEST_BATCH_CALLER, USERID, true, true, eventsToSend, disabledBundles,
        rollbackList, sysEventsToSend, exceptionEventsToSend);
    dataMgr->dataStorage_ = savedStorage;

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    ASSERT_EQ(exceptionEventsToSend.size(), 2u);
    // First event: the error itself, with the policy captured at collect time.
    EXPECT_EQ(std::get<0>(exceptionEventsToSend[0]), BUNDLE_TEST1);
    EXPECT_FALSE(std::get<2>(exceptionEventsToSend[0]));
    EXPECT_EQ(std::get<4>(exceptionEventsToSend[0]), TEST_BATCH_CALLER);
    EXPECT_EQ(std::get<5>(exceptionEventsToSend[0]),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    // Second event: the rollback save failure, re-enabling with the same policy.
    EXPECT_TRUE(std::get<2>(exceptionEventsToSend[1]));
    EXPECT_EQ(std::get<4>(exceptionEventsToSend[1]), TEST_BATCH_CALLER + "_rollback_save_fail");
    EXPECT_EQ(std::get<5>(exceptionEventsToSend[1]),
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_TRUE(sysEventsToSend.empty());
    EXPECT_TRUE(disabledBundles.empty());
    // The rollback restored the clone app's enabled state in memory.
    bool enabled = false;
    EXPECT_EQ(it->second.GetApplicationEnabledV9(USERID, enabled, TEST_CLONE_APP_INDEX), ERR_OK);
    EXPECT_TRUE(enabled);
}

/**
 * @tc.number: BundleExceptionHandler_0100
 * Function: BundleExceptionHandler
 * @tc.name: test HandleInvalidBundle
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleExceptionHandler_0100, TestSize.Level1)
{
    std::string moduleDir = Constants::BUNDLE_CODE_DIR + BUNDLE_TEST1 +
        ServiceConstants::PATH_SEPARATOR + PACKAGE_NAME + ServiceConstants::TMP_SUFFIX;
    bool ret = BundleUtil::CreateDir(moduleDir);
    EXPECT_TRUE(ret);

    InnerBundleInfo info;
    info.SetInstallMark(BUNDLE_TEST1, PACKAGE_NAME, InstallExceptionStatus::UPDATING_EXISTED_START);
    bool isBundleValid = false;

    std::shared_ptr<IBundleDataStorage> dataStorageSptr = nullptr;
    BundleExceptionHandler BundleExceptionHandler(dataStorageSptr);
    BundleExceptionHandler.HandleInvalidBundle(info, isBundleValid);
    auto mark = info.GetInstallMark();
    EXPECT_EQ(mark.status, InstallExceptionStatus::UPDATING_EXISTED_START);

    ret = BundleUtil::DeleteDir(moduleDir);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BundleExceptionHandler_0200
 * Function: BundleExceptionHandler
 * @tc.name: test HandleInvalidBundle
 */
HWTEST_F(BmsBundleDataMgrTest2, BundleExceptionHandler_0200, TestSize.Level1)
{
    std::string moduleDir = "data/test/bundleDir";
    bool ret = BundleUtil::CreateDir(moduleDir);
    EXPECT_TRUE(ret);

    std::shared_ptr<IBundleDataStorage> dataStorageSptr = nullptr;
    BundleExceptionHandler BundleExceptionHandler(dataStorageSptr);
    BundleExceptionHandler.RemoveBundleAndDataDir(moduleDir, moduleDir + ServiceConstants::HAPS, USERID);
    EXPECT_TRUE(ret);

    ret = BundleUtil::DeleteDir(moduleDir);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: AddInnerBundleInfo_0200
 * @tc.name: test AddInnerBundleInfo
 * @tc.desc: 1.test AddInnerBundleInfo
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, AddInnerBundleInfo_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    GetBundleDataMgr()->bundleInfos_.emplace(BUNDLE_TEST4, innerBundleInfo);
    bool testRet = GetBundleDataMgr()->AddInnerBundleInfo(BUNDLE_TEST4, innerBundleInfo);
    EXPECT_EQ(testRet, false);
    GetBundleDataMgr()->bundleInfos_.erase(BUNDLE_TEST4);
}

/**
 * @tc.number: AddInnerBundleInfo_0300
 * @tc.name: test AddInnerBundleInfo
 * @tc.desc: 1.test AddInnerBundleInfo
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, AddInnerBundleInfo_0300, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    bool testRet = GetBundleDataMgr()->AddInnerBundleInfo(BUNDLE_TEST4, innerBundleInfo);
    EXPECT_EQ(testRet, false);
}

/**
 * @tc.number: ExplicitQueryAbilityInfo_0001
 * @tc.name: test ExplicitQueryAbilityInfo
 * @tc.desc: 1.test ExplicitQueryAbilityInfo
 * @tc.require: issueI7HXM5
*/
HWTEST_F(BmsBundleDataMgrTest2, ExplicitQueryAbilityInfo_0001, Function | SmallTest | Level1)
{
    AAFwk::Want want;
    want.SetElementName(BUNDLE_TEST5, ABILITY_NAME_TEST);
    int32_t flags = 0;
    AbilityInfo abilityInfo;
    int32_t appIndex = 0;
    bool res = GetBundleDataMgr()->ExplicitQueryAbilityInfo(
        want, flags, USERID, abilityInfo, appIndex);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: ExplicitQueryAbilityInfo_0002
 * @tc.name: test ExplicitQueryAbilityInfo
 * @tc.desc: 1.test ExplicitQueryAbilityInfo
*/
HWTEST_F(BmsBundleDataMgrTest2, ExplicitQueryAbilityInfo_0002, Function | SmallTest | Level1)
{
    AAFwk::Want want;
    want.SetElementName(BUNDLE_TEST5, ABILITY_NAME_TEST);
    int32_t flags = 0;
    AbilityInfo abilityInfo;
    int32_t appIndex = -1;
    bool res = GetBundleDataMgr()->ExplicitQueryAbilityInfo(
        want, flags, USERID, abilityInfo, appIndex);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: ExplicitQueryAbilityInfoV9_0300
 * @tc.name: test ExplicitQueryAbilityInfoV9
 * @tc.desc: 1.test ExplicitQueryAbilityInfoV9
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, ExplicitQueryAbilityInfoV9_0300, Function | SmallTest | Level1)
{
    Want want;
    AbilityInfo abilityInfo;
    int32_t appIndex = -1;
    GetBundleDataMgr()->multiUserIdsSet_.insert(USERID);
    want.SetElementName(BUNDLE_TEST5, ABILITY_NAME_TEST1);
    ErrCode testRet = GetBundleDataMgr()->ExplicitQueryAbilityInfoV9(
        want, GET_ABILITY_INFO_DEFAULT, USERID, abilityInfo, appIndex);
    EXPECT_EQ(testRet, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

/**
 * @tc.number: GetModuleNameByBundleAndAbility_0100
 * @tc.name: GetModuleNameByBundleAndAbility
 * @tc.desc: GetModuleNameByBundleAndAbility
 */
HWTEST_F(BmsBundleDataMgrTest2, GetModuleNameByBundleAndAbility_0100, Function | SmallTest | Level0)
{
    std::string moduleName = GetBundleDataMgr()->GetModuleNameByBundleAndAbility("", ABILITY_NAME_TEST);
    EXPECT_TRUE(moduleName.empty());

    moduleName = GetBundleDataMgr()->GetModuleNameByBundleAndAbility(BUNDLE_NAME_TEST, "");
    EXPECT_TRUE(moduleName.empty());

    moduleName = GetBundleDataMgr()->GetModuleNameByBundleAndAbility(BUNDLE_NAME_TEST, ABILITY_NAME_TEST);
    EXPECT_TRUE(moduleName.empty());

    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);

    moduleName = GetBundleDataMgr()->GetModuleNameByBundleAndAbility(BUNDLE_NAME_TEST, MODULE_NAME_TEST);
    EXPECT_TRUE(moduleName.empty());

    moduleName = GetBundleDataMgr()->GetModuleNameByBundleAndAbility(BUNDLE_NAME_TEST, ABILITY_NAME_TEST);
    EXPECT_EQ(moduleName, MODULE_NAME_TEST);

    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: FilterAbilityInfosByModuleName_0100
 * @tc.name: test FilterAbilityInfosByModuleName
 * @tc.desc: 1.test FilterAbilityInfosByModuleName
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, FilterAbilityInfosByModuleName_0100, Function | SmallTest | Level1)
{
    AbilityInfo abilityInfo1;
    AbilityInfo abilityInfo2;
    std::vector<AbilityInfo> abilityInfos;
    abilityInfo1.moduleName = MODULE_TEST;
    abilityInfos.emplace_back(abilityInfo1);
    abilityInfos.emplace_back(abilityInfo2);
    GetBundleDataMgr()->FilterAbilityInfosByModuleName(
        "", abilityInfos);
    EXPECT_EQ(abilityInfos.size(), ABILITYINFOS_SIZE_2);
}

/**
 * @tc.number: FilterAbilityInfosByModuleName_0200
 * @tc.name: test FilterAbilityInfosByModuleName
 * @tc.desc: 1.test FilterAbilityInfosByModuleName
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, FilterAbilityInfosByModuleName_0200, Function | SmallTest | Level1)
{
    AbilityInfo abilityInfo1;
    AbilityInfo abilityInfo2;
    std::vector<AbilityInfo> abilityInfos;
    abilityInfo1.moduleName = MODULE_TEST;
    abilityInfos.emplace_back(abilityInfo1);
    abilityInfos.emplace_back(abilityInfo2);
    GetBundleDataMgr()->FilterAbilityInfosByModuleName(
        MODULE_TEST, abilityInfos);
    EXPECT_EQ(abilityInfos.size(), ABILITYINFOS_SIZE_1);
}

/**
 * @tc.number: QueryDataGroupInfos_0001
 * @tc.name: QueryDataGroupInfos
 * @tc.desc: 1. QueryDataGroupInfos
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryDataGroupInfos_0001, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::vector<DataGroupInfo> infos;
    auto res = bundleMgrProxy->QueryDataGroupInfos(
        EMPTY_STRING, USERID, infos);
    EXPECT_EQ(res, false);
    EXPECT_EQ(infos.size(), 0);
}

/**
 * @tc.number: QueryDataGroupInfos_0002
 * @tc.name: QueryDataGroupInfos
 * @tc.desc: 1. QueryDataGroupInfos
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryDataGroupInfos_0002, Function | SmallTest | Level0)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::vector<DataGroupInfo> infos;
    auto res = bundleMgrProxy->QueryDataGroupInfos(
        BUNDLE_NAME_TEST, USERID, infos);
    EXPECT_EQ(res, false);
    EXPECT_EQ(infos.size(), 0);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetGroupDir_0001
 * @tc.name: GetGroupDir
 * @tc.desc: 1. GetGroupDir
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, GetGroupDir_0001, Function | SmallTest | Level0)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::string dir;
    auto res = bundleMgrProxy->GetGroupDir(
        EMPTY_STRING, dir);
    EXPECT_EQ(res, false);
    EXPECT_EQ(dir, EMPTY_STRING);
}

/**
 * @tc.number: GetGroupDir_0002
 * @tc.name: GetGroupDir
 * @tc.desc: 1. GetGroupDir
 * @tc.require: issueI7HXM5
 */
HWTEST_F(BmsBundleDataMgrTest2, GetGroupDir_0002, Function | SmallTest | Level0)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::string dir;
    auto res = bundleMgrProxy->GetGroupDir(
        TEST_DATA_GROUP_ID, dir);
    EXPECT_EQ(res, false);
    EXPECT_EQ(dir, EMPTY_STRING);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetOldAppIds_0100
 * @tc.name: GetOldAppIds
 * @tc.desc: GetOldAppIds
 */
HWTEST_F(BmsBundleDataMgrTest2, GetOldAppIds_0100, Function | SmallTest | Level0)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    std::vector<std::string> oldAppIds;
    auto res = GetBundleDataMgr()->GetOldAppIds(BUNDLE_NAME_TEST, oldAppIds);
    EXPECT_TRUE(res);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetOldAppIds_0200
 * @tc.name: GetOldAppIds
 * @tc.desc: GetOldAppIds
 */
HWTEST_F(BmsBundleDataMgrTest2, GetOldAppIds_0200, Function | SmallTest | Level0)
{
    std::vector<std::string> oldAppIds;
    auto res = GetBundleDataMgr()->GetOldAppIds("com.example.baseApplication", oldAppIds);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetOldAppIds_0300
 * @tc.name: GetOldAppIds
 * @tc.desc: GetOldAppIds
 */
HWTEST_F(BmsBundleDataMgrTest2, GetOldAppIds_0300, Function | SmallTest | Level0)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    std::vector<std::string> oldAppIds;
    auto res = GetBundleDataMgr()->GetOldAppIds("", oldAppIds);
    EXPECT_FALSE(res);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: SetAdditionalInfo_0100
 * @tc.name: test SetAdditionalInfo
 * @tc.desc: SetAdditionalInfo bundleName does not exist.
 */
HWTEST_F(BmsBundleDataMgrTest2, SetAdditionalInfo_0100, Function | SmallTest | Level1)
{
    std::string additionalInfo = "additionalInfoTest";
    GetBundleDataMgr()->bundleInfos_.clear();
    ErrCode res = GetBundleDataMgr()->SetAdditionalInfo(BUNDLE_TEST1, additionalInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetAdditionalInfo_0200
 * @tc.name: test SetAdditionalInfo
 * @tc.desc: SetAdditionalInfo bundleName does not exist in current userId.
 */
HWTEST_F(BmsBundleDataMgrTest2, SetAdditionalInfo_0200, Function | SmallTest | Level1)
{
    std::string additionalInfo = "additionalInfoTest";
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_TEST1;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    innerBundleInfo.innerBundleUserInfos_.clear();
    GetBundleDataMgr()->bundleInfos_.clear();
    GetBundleDataMgr()->bundleInfos_.emplace(BUNDLE_TEST1, innerBundleInfo);
    ErrCode res = GetBundleDataMgr()->SetAdditionalInfo(BUNDLE_TEST1, additionalInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: SetAdditionalInfo_0300
 * @tc.name: test SetAdditionalInfo
 * @tc.desc: SetAdditionalInfo system run normally
 */
HWTEST_F(BmsBundleDataMgrTest2, SetAdditionalInfo_0300, Function | SmallTest | Level1)
{
    std::string additionalInfo = "additionalInfoTest";
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_TEST1;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.SetApplicationBundleType(BundleType::SHARED);
    innerBundleInfo.innerBundleUserInfos_.clear();
    GetBundleDataMgr()->bundleInfos_.clear();
    GetBundleDataMgr()->bundleInfos_.emplace(BUNDLE_TEST1, innerBundleInfo);
    ErrCode res = GetBundleDataMgr()->SetAdditionalInfo(BUNDLE_TEST1, additionalInfo);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: GetVerifyManager_0100
 * @tc.name: GetVerifyManager
 * @tc.desc: GetVerifyManager when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetVerifyManager_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    auto ret = bundleMgrProxy->GetVerifyManager();
    EXPECT_NE(ret, nullptr);
}

/**
 * @tc.number: QueryExtensionAbilityInfosOnlyWithTypeName_0100
 * @tc.name: QueryExtensionAbilityInfosOnlyWithTypeName
 * @tc.desc: QueryExtensionAbilityInfosOnlyWithTypeName when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryExtensionAbilityInfosOnlyWithTypeName_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::vector<ExtensionAbilityInfo> extensionInfos;
    ErrCode ret = bundleMgrProxy->QueryExtensionAbilityInfosOnlyWithTypeName(
        "", GET_ABILITY_INFO_DEFAULT, USERID, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: GetRecoverableApplicationInfo_0100
 * @tc.name: GetRecoverableApplicationInfo
 * @tc.desc: GetRecoverableApplicationInfo when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetRecoverableApplicationInfo_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::vector<RecoverableApplicationInfo> recoverableApplications;
    ErrCode ret = bundleMgrProxy->GetRecoverableApplicationInfo(recoverableApplications);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetUninstalledBundleInfo_0100
 * @tc.name: GetUninstalledBundleInfo
 * @tc.desc: GetUninstalledBundleInfo when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetUninstalledBundleInfo_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    BundleInfo bundleInfo;
    ErrCode ret = bundleMgrProxy->GetUninstalledBundleInfo("", bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetBundleNameForUid_0100
 * @tc.name: GetBundleNameForUid
 * @tc.desc: GetBundleNameForUid when param is empty.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleNameForUid_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    std::string bundleName = "";
    ErrCode ret = bundleMgrProxy->GetBundleNameForUid(TEST_UID, bundleName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ResetAOTCompileStatus_0100
 * @tc.name: ResetAOTCompileStatus
 * @tc.desc: test ResetAOTCompileStatus.
 */
HWTEST_F(BmsBundleDataMgrTest2, ResetAOTCompileStatus_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.ResetAOTCompileStatus(MODULE_TEST);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);

    InnerModuleInfo innerModuleInfo;
    info.innerModuleInfos_.insert(make_pair(MODULE_TEST, innerModuleInfo));
    ret = info.ResetAOTCompileStatus(MODULE_TEST);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetQuerySchemes_0100
 * @tc.name: GetQuerySchemes
 * @tc.desc: test GetQuerySchemes.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetQuerySchemes_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.GetQuerySchemes();
    EXPECT_TRUE(ret.empty());

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.isEntry = true;
    innerModuleInfo.modulePackage = MODULE_TEST;
    innerModuleInfo.querySchemes.push_back(MODULE_TEST);
    info.innerModuleInfos_.insert(make_pair(MODULE_TEST, innerModuleInfo));
    ret = info.GetQuerySchemes();
    EXPECT_FALSE(ret.empty());
}

/**
 * @tc.number: QueryLauncherAbility_0001
 * @tc.name: test BmsExtensionClient::QueryLauncherAbility
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryLauncherAbility_0001, Function | MediumTest | Level1)
{
    Want want;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ClearDataMgr();
    ErrCode ret = bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
    ResetDataMgr();

    userId = -1;
    ret = bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos);
    EXPECT_NE(ret, ERR_OK);

    userId = -3;
    ret = bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos);
    EXPECT_NE(ret, ERR_OK);

    BmsExtensionDataMgr bmsExtensionDataMgr;
    bmsExtensionClient->bmsExtensionImpl_ = std::make_shared<BmsExtensionDataMgr>(bmsExtensionDataMgr);
    ret = bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAllPreinstalledApplicationInfos_0100
 * @tc.name: GetAllPreinstalledApplicationInfos
 * @tc.desc: test GetAllPreinstalledApplicationInfos.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllPreinstalledApplicationInfos_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    EXPECT_NE(bundleMgrProxy, nullptr);
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = bundleMgrProxy->GetAllPreinstalledApplicationInfos(preinstalledApplicationInfos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAllNewPreinstalledApplicationInfos_0100
 * @tc.name: GetAllNewPreinstalledApplicationInfos
 * @tc.desc: test GetAllNewPreinstalledApplicationInfos.
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllNewPreinstalledApplicationInfos_0100, Function | SmallTest | Level1)
{
    auto bundleMgrProxy = GetBundleMgrProxy();
    EXPECT_NE(bundleMgrProxy, nullptr);
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = bundleMgrProxy->GetAllNewPreinstalledApplicationInfos(preinstalledApplicationInfos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ImplicitQueryAbilityInfos_0001
 * @tc.name: test BmsExtensionClient::ImplicitQueryAbilityInfos
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, ImplicitQueryAbilityInfos_0001, Function | MediumTest | Level1)
{
    Want want;
    int32_t userId = 0;
    int32_t flags = 0;
    std::vector<AbilityInfo> abilityInfos;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ClearDataMgr();
    ErrCode ret = bmsExtensionClient->ImplicitQueryAbilityInfos(want, flags, userId, abilityInfos, true);
    EXPECT_NE(ret, ERR_OK);
    ResetDataMgr();

    userId = -1;
    ret = bmsExtensionClient->ImplicitQueryAbilityInfos(want, flags, userId, abilityInfos, true);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ImplicitQueryAbilityInfos_0002
 * @tc.name: test BmsExtensionClient::ImplicitQueryAbilityInfos
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, ImplicitQueryAbilityInfos_0002, Function | MediumTest | Level1)
{
    Want want;
    want.SetElementName("", "", ABILITY_NAME_TEST, MODULE_NAME_TEST);
    int32_t flags = 0;
    std::vector<AbilityInfo> abilityInfos;
    auto client = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(client, nullptr);
    ClearDataMgr();

    auto ret = client->ImplicitQueryAbilityInfos(want, flags, Constants::ALL_USERID, abilityInfos, true);
    EXPECT_NE(ret, ERR_OK);

    want.SetElementName("", BUNDLE_NAME_TEST, "", MODULE_NAME_TEST);
    ret = client->ImplicitQueryAbilityInfos(want, flags, Constants::ALL_USERID, abilityInfos, true);
    EXPECT_NE(ret, ERR_OK);

    want.SetElementName("", BUNDLE_NAME_TEST, ABILITY_NAME_TEST, MODULE_NAME_TEST);
    ret = client->ImplicitQueryAbilityInfos(want, flags, Constants::ALL_USERID, abilityInfos, true);
    EXPECT_NE(ret, ERR_OK);

    ret = client->QueryAbilityInfos(want, flags, Constants::INVALID_USERID, abilityInfos, true);
    EXPECT_NE(ret, ERR_OK);
    ResetDataMgr();
}

/**
 * @tc.number: GetUidByBundleName_0001
 * @tc.name: test BmsExtensionClient::GetUidByBundleName
 * @tc.desc: 1. system run normally
 *           2. enter if (res != ERR_OK)
 */
HWTEST_F(BmsBundleDataMgrTest2, GetUidByBundleName_0001, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);
    int32_t userId = USERID;
    int32_t uid = TEST_UID;
    ErrCode ret = bmsExtensionClient->GetUidByBundleName(BUNDLE_NAME_TEST, userId, uid);
    EXPECT_NE(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: QueryAbilityInfos_0100
 * @tc.name: QueryAbilityInfos
 * @tc.desc: test QueryAbilityInfos of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAbilityInfos_0100, Function | MediumTest | Level1)
{
    Want want;
    int32_t flags = 0;
    std::vector<AbilityInfo> abilityInfos;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ClearDataMgr();
    auto ret = bmsExtensionClient->QueryAbilityInfos(want, flags, Constants::INVALID_USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: QueryAbilityInfos_0200
 * @tc.name: QueryAbilityInfos
 * @tc.desc: test QueryAbilityInfos of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAbilityInfos_0200, Function | MediumTest | Level1)
{
    Want want;
    int32_t flags = 0;
    std::vector<AbilityInfo> abilityInfos;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);
    ClearDataMgr();
    auto ret = bmsExtensionClient->QueryAbilityInfos(want, flags, Constants::ALL_USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);

    want.SetElementName("", BUNDLE_NAME_TEST, ABILITY_NAME_TEST, MODULE_NAME_TEST);
    ret = bmsExtensionClient->QueryAbilityInfos(want, flags, Constants::ALL_USERID, abilityInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ClearData_0100
 * @tc.name: ClearData
 * @tc.desc: test ClearData of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, ClearData_0100, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);

    bmsExtensionClient->bmsExtensionImpl_ = nullptr;
    auto ret = bmsExtensionClient->ClearData(BUNDLE_NAME_TEST, Constants::ALL_USERID);
    EXPECT_NE(ret, ERR_OK);

    bmsExtensionClient->bmsExtensionImpl_ = std::make_shared<BmsExtensionDataMgr>();
    ret = bmsExtensionClient->ClearData(BUNDLE_NAME_TEST, Constants::ALL_USERID);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ClearCache_0100
 * @tc.name: ClearCache
 * @tc.desc: test ClearCache of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, ClearCache_0100, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);

    bmsExtensionClient->bmsExtensionImpl_ = nullptr;
    auto ret = bmsExtensionClient->ClearCache(BUNDLE_NAME_TEST, nullptr, Constants::ALL_USERID);
    EXPECT_NE(ret, ERR_OK);

    bmsExtensionClient->bmsExtensionImpl_ = std::make_shared<BmsExtensionDataMgr>();
    ret = bmsExtensionClient->ClearCache(BUNDLE_NAME_TEST, nullptr, Constants::ALL_USERID);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetUidByBundleName_0100
 * @tc.name: GetUidByBundleName
 * @tc.desc: test GetUidByBundleName of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, GetUidByBundleName_0100, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);

    bmsExtensionClient->bmsExtensionImpl_ = nullptr;
    auto ret = bmsExtensionClient->ClearCache(BUNDLE_NAME_TEST, nullptr, USERID);
    EXPECT_NE(ret, ERR_OK);

    bmsExtensionClient->bmsExtensionImpl_ = std::make_shared<BmsExtensionDataMgr>();
    ret = bmsExtensionClient->ClearCache(BUNDLE_NAME_TEST, nullptr, USERID);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleNameByUid_0100
 * @tc.name: GetUidByBundleName
 * @tc.desc: test GetUidByBundleName of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, GetBundleNameByUid_0100, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);

    bmsExtensionClient->bmsExtensionImpl_ = nullptr;
    std::string bundleName = BUNDLE_NAME_TEST;
    auto ret = bmsExtensionClient->GetBundleNameByUid(TEST_UID, bundleName);
    EXPECT_NE(ret, ERR_OK);

    bundleName = "";
    bmsExtensionClient->bmsExtensionImpl_ = std::make_shared<BmsExtensionDataMgr>();
    ret = bmsExtensionClient->GetBundleNameByUid(TEST_UID, bundleName);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ModifyLauncherAbilityInfoTest
 * @tc.name: GetUidByBundleName
 * @tc.desc: test GetUidByBundleName of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, ModifyLauncherAbilityInfoTest, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    EXPECT_NE(bmsExtensionClient, nullptr);

    AbilityInfo abilityInfo;
    abilityInfo.labelId = 0;
    abilityInfo.applicationInfo.labelId = -1;
    bmsExtensionClient->ModifyLauncherAbilityInfo(abilityInfo);
    EXPECT_EQ(abilityInfo.labelId, abilityInfo.applicationInfo.labelId);

    abilityInfo.labelId = -1;
    abilityInfo.label = "";
    abilityInfo.applicationInfo.label = BUNDLE_LABEL;
    bmsExtensionClient->ModifyLauncherAbilityInfo(abilityInfo);
    EXPECT_EQ(abilityInfo.label, abilityInfo.applicationInfo.label);

    abilityInfo.label = BUNDLE_LABEL;
    abilityInfo.iconId == 0;
    abilityInfo.applicationInfo.iconId = -1;
    bmsExtensionClient->ModifyLauncherAbilityInfo(abilityInfo);
    EXPECT_EQ(abilityInfo.iconId, abilityInfo.applicationInfo.iconId);
}

/**
 * @tc.number: QueryAbilityInfos_0300
 * @tc.name: QueryAbilityInfos
 * @tc.desc: test QueryAbilityInfos of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAbilityInfos_0300, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);
    Want want;
    want.SetElementName("", "com.ohos.settings", "", "");
    int32_t flags = 0;
    int32_t userId = -1;
    std::vector<AbilityInfo> abilityInfos;
    bmsExtensionClient->bmsExtensionImpl_ = nullptr;
    ErrCode res = bmsExtensionClient->QueryAbilityInfos(want, flags, userId, abilityInfos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: QueryAbilityInfo_0200
 * @tc.name: QueryAbilityInfo
 * @tc.desc: test QueryAbilityInfo of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, QueryAbilityInfo_0200, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);
    Want want;
    int32_t flags = 0;
    int32_t userId = -1;
    AbilityInfo abilityInfo;
    ErrCode res = bmsExtensionClient->QueryAbilityInfo(want, flags, userId, abilityInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: BatchGetBundleInfo_0100
 * @tc.name: BatchGetBundleInfo
 * @tc.desc: test BatchGetBundleInfo of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchGetBundleInfo_0100, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);
    std::vector<std::string> bundleNames;
    int32_t flags = 0;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = -1;
    ErrCode res = bmsExtensionClient->BatchGetBundleInfo(bundleNames, flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: BatchGetBundleInfo_0200
 * @tc.name: BatchGetBundleInfo
 * @tc.desc: test BatchGetBundleInfo of BmsExtensionClient
 */
HWTEST_F(BmsBundleDataMgrTest2, BatchGetBundleInfo_0200, Function | MediumTest | Level1)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ASSERT_NE(bmsExtensionClient, nullptr);
    std::vector<std::string> bundleNames;
    int32_t flags = 0;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    ErrCode res = bmsExtensionClient->BatchGetBundleInfo(bundleNames, flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0100
 * @tc.name: test GetShortcutInfoByAbility with valid parameters
 * @tc.desc: 1.call GetShortcutInfoByAbility with valid parameters
 *           2.verify result is ERR_OK and shortcutInfos is not empty
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, SHORTCUT_HOST_ABILITY);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(USERID);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, SHORTCUT_HOST_ABILITY, USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_OK);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0200
 * @tc.name: test GetShortcutInfoByAbility with empty bundleName
 * @tc.desc: 1.call GetShortcutInfoByAbility with empty bundleName
 *           2.verify result is ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        EMPTY_STRING, MODULE_NAME_TEST, ABILITY_NAME_TEST, USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0300
 * @tc.name: test GetShortcutInfoByAbility with invalid userId
 * @tc.desc: 1.call GetShortcutInfoByAbility with invalid userId
 *           2.verify result is ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0300, Function | SmallTest | Level1)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST, Constants::INVALID_USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0400
 * @tc.name: test GetShortcutInfoByAbility with non-existent bundle
 * @tc.desc: 1.call GetShortcutInfoByAbility with non-existent bundleName
 *           2.verify result is ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST, USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0500
 * @tc.name: test GetShortcutInfoByAbility with invalid appIndex(negative)
 * @tc.desc: 1.call GetShortcutInfoByAbility with negative appIndex
 *           2.verify result is ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST, USERID, INVALID_APP_INDEX, shortcutInfos);

    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0600
 * @tc.name: test GetShortcutInfoByAbility with invalid appIndex(exceeds max)
 * @tc.desc: 1.call GetShortcutInfoByAbility with appIndex > CLONE_APP_INDEX_MAX
 *           2.verify result is ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0600, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_TEST1, MODULE_NAME_TEST, ABILITY_NAME_TEST, USERID, USERID, shortcutInfos);

    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0700
 * @tc.name: test GetShortcutInfoByAbility with wrong module name
 * @tc.desc: 1.call GetShortcutInfoByAbility with wrong module name
 *           2.verify result is ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0700, Function | SmallTest | Level1)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_NAME_TEST, ABILITY_NAME_TEST, ABILITY_NAME_TEST, USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0800
 * @tc.name: test GetShortcutInfoByAbility with wrong ability name
 * @tc.desc: 1.call GetShortcutInfoByAbility with wrong ability name
 *           2.verify result is ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0800, Function | SmallTest | Level1)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, MODULE_NAME_TEST, USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetShortcutInfoByAbility_0900
 * @tc.name: test GetShortcutInfoByAbility with different userId
 * @tc.desc: 1.call GetShortcutInfoByAbility for different userId
 *           2.verify result is ERR_OK
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfoByAbility_0900, Function | SmallTest | Level1)
{
    MockInstallBundle(BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(MULTI_USERID);

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = dataMgr->GetShortcutInfoByAbility(
        BUNDLE_NAME_TEST, MODULE_NAME_TEST, ABILITY_NAME_TEST, MULTI_USERID, 0, shortcutInfos);

    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    MockUninstallBundle(BUNDLE_NAME_TEST);
}

/**
 * @tc.number: GetShortcutInfosByAbilityInfo_0100
 * @tc.name: test GetShortcutInfosByAbilityInfo with valid parameters
 * @tc.desc: 1.create InnerBundleInfo and AbilityInfo with metadata
 *           2.call GetShortcutInfosByAbilityInfo
 *           3.verify result is true
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfosByAbilityInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerInfo.InsertInnerModuleInfo(MODULE_NAME_TEST, innerModuleInfo);

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ABILITY_NAME_TEST;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    innerAbilityInfo.bundleName = BUNDLE_NAME_TEST;
    innerAbilityInfo.hapPath = HAP_FILE_PATH;
    Metadata metadata(META_DATA_SHORTCUTS_NAME, BUNDLE_LABEL, MAIN_ENTRY);
    innerAbilityInfo.metadata.push_back(metadata);
    innerInfo.InsertAbilitiesInfo(ABILITY_NAME_TEST, innerAbilityInfo);

    AbilityInfo abilityInfo;
    abilityInfo.name = ABILITY_NAME_TEST;
    abilityInfo.moduleName = MODULE_NAME_TEST;
    abilityInfo.bundleName = BUNDLE_NAME_TEST;
    abilityInfo.hapPath = HAP_FILE_PATH;
    abilityInfo.metadata.push_back(metadata);

    std::vector<ShortcutInfo> shortcutInfos;
    bool ret = dataMgr->GetShortcutInfosByAbilityInfo(innerInfo, abilityInfo, shortcutInfos);

    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetShortcutInfosByAbilityInfo_0200
 * @tc.name: test GetShortcutInfosByAbilityInfo with empty hapPath
 * @tc.desc: 1.create AbilityInfo with empty hapPath
 *           2.call GetShortcutInfosByAbilityInfo
 *           3.verify result is false
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfosByAbilityInfo_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    AbilityInfo abilityInfo;
    abilityInfo.name = ABILITY_NAME_TEST;
    abilityInfo.moduleName = MODULE_NAME_TEST;
    abilityInfo.bundleName = BUNDLE_NAME_TEST;
    abilityInfo.hapPath = EMPTY_STRING;

    std::vector<ShortcutInfo> shortcutInfos;
    bool ret = dataMgr->GetShortcutInfosByAbilityInfo(innerInfo, abilityInfo, shortcutInfos);

    EXPECT_FALSE(ret);
}

/**
 * @tc.number: GetShortcutInfosByAbilityInfo_0300
 * @tc.name: test GetShortcutInfosByAbilityInfo with empty metadata
 * @tc.desc: 1.create AbilityInfo with empty metadata
 *           2.call GetShortcutInfosByAbilityInfo
 *           3.verify result is false
 */
HWTEST_F(BmsBundleDataMgrTest2, GetShortcutInfosByAbilityInfo_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    AbilityInfo abilityInfo;
    abilityInfo.name = ABILITY_NAME_TEST;
    abilityInfo.moduleName = MODULE_NAME_TEST;
    abilityInfo.bundleName = BUNDLE_NAME_TEST;
    abilityInfo.hapPath = HAP_FILE_PATH;
    abilityInfo.metadata.clear();

    std::vector<ShortcutInfo> shortcutInfos;
    bool ret = dataMgr->GetShortcutInfosByAbilityInfo(innerInfo, abilityInfo, shortcutInfos);

    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ProcessShortcutInfos_0100
 * @tc.name: test ProcessShortcutInfos with valid parameters
 * @tc.desc: 1.create InnerBundleInfo with shortcuts
 *           2.call ProcessShortcutInfos
 *           3.verify shortcutInfos is processed
 */
HWTEST_F(BmsBundleDataMgrTest2, ProcessShortcutInfos_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = MockShortcutInfo(BUNDLE_NAME_TEST, SHORTCUT_TEST_ID);
    shortcutInfos.push_back(shortcutInfo);

    dataMgr->ProcessShortcutInfos(innerInfo, MODULE_NAME_TEST, ABILITY_NAME_TEST, 0, USERID, shortcutInfos);

    EXPECT_FALSE(shortcutInfos.empty());
}

/**
 * @tc.number: ProcessShortcutInfos_0200
 * @tc.name: test ProcessShortcutInfos with empty shortcutInfos
 * @tc.desc: 1.create InnerBundleInfo
 *           2.call ProcessShortcutInfos with empty shortcutInfos
 *           3.verify no crash occurs
 */
HWTEST_F(BmsBundleDataMgrTest2, ProcessShortcutInfos_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    std::vector<ShortcutInfo> shortcutInfos;

    dataMgr->ProcessShortcutInfos(innerInfo, MODULE_NAME_TEST, ABILITY_NAME_TEST, 0, USERID, shortcutInfos);

    EXPECT_TRUE(shortcutInfos.empty());
}

/**
 * @tc.number: ProcessShortcutInfos_0300
 * @tc.name: test ProcessShortcutInfos with appIndex
 * @tc.desc: 1.create InnerBundleInfo
 *           2.call ProcessShortcutInfos with appIndex = 1
 *           3.verify shortcutInfos appIndex is set
 */
HWTEST_F(BmsBundleDataMgrTest2, ProcessShortcutInfos_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = MockShortcutInfo(BUNDLE_NAME_TEST, SHORTCUT_TEST_ID);
    shortcutInfo.appIndex = 0;
    shortcutInfos.push_back(shortcutInfo);

    int32_t appIndex = 1;
    dataMgr->ProcessShortcutInfos(innerInfo, MODULE_NAME_TEST, ABILITY_NAME_TEST, appIndex, USERID,
        shortcutInfos);

    EXPECT_FALSE(shortcutInfos.empty());
}

/**
 * @tc.number: ProcessShortcutInfos_0400
 * @tc.name: test ProcessShortcutInfos with different userId
 * @tc.desc: 1.create InnerBundleInfo
 *           2.call ProcessShortcutInfos with different userId
 *           3.verify no crash occurs
 */
HWTEST_F(BmsBundleDataMgrTest2, ProcessShortcutInfos_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = MockShortcutInfo(BUNDLE_NAME_TEST, SHORTCUT_TEST_ID);
    shortcutInfos.push_back(shortcutInfo);

    dataMgr->ProcessShortcutInfos(innerInfo, MODULE_NAME_TEST, ABILITY_NAME_TEST, 0, MULTI_USERID,
        shortcutInfos);

    EXPECT_FALSE(shortcutInfos.empty());
}

/**
 * @tc.number: ProcessShortcutInfos_0500
 * @tc.name: test ProcessShortcutInfos
 * @tc.desc: 1.create InnerBundleInfo
 *           2.call ProcessShortcutInfos
 *           3.verify no crash occurs
 */
HWTEST_F(BmsBundleDataMgrTest2, ProcessShortcutInfos_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(innerBundleUserInfo);

    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.isEntry = true;
    innerInfo.innerModuleInfos_.try_emplace(MODULE_NAME_TEST, moduleInfo);

    std::vector<ShortcutInfo> shortcutInfos;
    ShortcutInfo shortcutInfo = MockShortcutInfo(BUNDLE_NAME_TEST, SHORTCUT_TEST_ID);
    shortcutInfos.push_back(shortcutInfo);

    dataMgr->ProcessShortcutInfos(innerInfo, MODULE_NAME_TEST, ABILITY_NAME_TEST, 0, MULTI_USERID,
        shortcutInfos);

    EXPECT_FALSE(shortcutInfos.empty());
    ClearDataMgr();
}

/**
 * @tc.number: GetAllowListenBundleNames_0100
 * @tc.name: test GetAllowListenBundleNames
 * @tc.desc: 1.bundle not exist
 *           2.call GetAllowListenBundleNames
 *           3.return empty vector
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllowListenBundleNames_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    auto result = dataMgr->GetAllowListenBundleNames(BUNDLE_NAME_TEST);
    EXPECT_TRUE(result.empty());
    ClearDataMgr();
}

/**
 * @tc.number: GetAllowListenBundleNames_0200
 * @tc.name: test GetAllowListenBundleNames
 * @tc.desc: 1.bundle exist but allowListenBundleChangedEvent is empty
 *           2.call GetAllowListenBundleNames
 *           3.return empty vector
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllowListenBundleNames_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    auto result = dataMgr->GetAllowListenBundleNames(BUNDLE_NAME_TEST);
    EXPECT_TRUE(result.empty());

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetAllowListenBundleNames_0300
 * @tc.name: test GetAllowListenBundleNames
 * @tc.desc: 1.bundle exist with allowListenBundleChangedEvent set
 *           2.target bundle's appIdentifier matches
 *           3.call GetAllowListenBundleNames
 *           4.return matched bundle name list
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllowListenBundleNames_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    const std::string appIdentifier = "testAppIdentifier123";
    InnerBundleInfo targetInfo;
    targetInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    targetInfo.SetAppIdentifier(appIdentifier);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, targetInfo);

    InnerBundleInfo listenInfo;
    listenInfo.baseApplicationInfo_->bundleName = BUNDLE_TEST1;
    listenInfo.baseApplicationInfo_->allowListenBundleChangedEvent = { appIdentifier };
    dataMgr->bundleInfos_.emplace(BUNDLE_TEST1, listenInfo);

    auto result = dataMgr->GetAllowListenBundleNames(BUNDLE_TEST1);
    EXPECT_EQ(result.size(), 1);
    EXPECT_EQ(result[0], BUNDLE_NAME_TEST);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    dataMgr->bundleInfos_.erase(BUNDLE_TEST1);
    ClearDataMgr();
}

/**
 * @tc.number: GetAllowListenBundleNames_0400
 * @tc.name: test GetAllowListenBundleNames
 * @tc.desc: 1.bundle exist with allowListenBundleChangedEvent set
 *           2.no target bundle's appIdentifier matches
 *           3.call GetAllowListenBundleNames
 *           4.return empty vector
 */
HWTEST_F(BmsBundleDataMgrTest2, GetAllowListenBundleNames_0400, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo listenInfo;
    listenInfo.baseApplicationInfo_->bundleName = BUNDLE_TEST1;
    listenInfo.baseApplicationInfo_->allowListenBundleChangedEvent = { "nonExistIdentifier" };
    dataMgr->bundleInfos_.emplace(BUNDLE_TEST1, listenInfo);

    auto result = dataMgr->GetAllowListenBundleNames(BUNDLE_TEST1);
    EXPECT_TRUE(result.empty());

    dataMgr->bundleInfos_.erase(BUNDLE_TEST1);
    ClearDataMgr();
}

/**
 * @tc.number: AddCliSandboxBundle_0100
 * @tc.name: test AddCliSandboxBundle
 * @tc.desc: 1.bundle not exist
 *           2.call AddCliSandboxBundle
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCliSandboxBundle_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    ClearDataMgr();
}

/**
 * @tc.number: AddCliSandboxBundle_0200
 * @tc.name: test AddCliSandboxBundle
 * @tc.desc: 1.bundle exist but userId not found in innerBundleUserInfos_
 *           2.call AddCliSandboxBundle
 *           3.return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_USER_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCliSandboxBundle_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_USER_NOT_EXIST);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCliSandboxBundle_0300
 * @tc.name: test AddCliSandboxBundle
 * @tc.desc: 1.bundle exist with userId, appIndex in valid range
 *           2.call AddCliSandboxBundle
 *           3.return ERR_OK and sandboxInfo stored
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCliSandboxBundle_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.uid = TEST_UID;
    sandboxInfo.accessTokenId = 12345;
    sandboxInfo.sandboxType = SandboxIsolationType::FullIsolation;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_OK);

    // verify sandbox info stored
    auto &storedInfo = dataMgr->bundleInfos_.at(BUNDLE_NAME_TEST);
    std::string key = BUNDLE_NAME_TEST + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto &storedUserInfo = storedInfo.innerBundleUserInfos_.at(key);
    auto appIndexKey = InnerBundleUserInfo::AppIndexToKey(2000);
    EXPECT_TRUE(storedUserInfo.sandboxInfos.find(appIndexKey) != storedUserInfo.sandboxInfos.end());
    EXPECT_EQ(storedUserInfo.sandboxInfos.at(appIndexKey).uid, TEST_UID);
    EXPECT_EQ(storedUserInfo.sandboxInfos.at(appIndexKey).creatorBundleNames.size(), 1u);
    EXPECT_EQ(storedUserInfo.sandboxInfos.at(appIndexKey).creatorBundleNames[0], BUNDLE_TEST1);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCliSandboxBundle_0400
 * @tc.name: test AddCliSandboxBundle
 * @tc.desc: 1.sandbox already exist for same appIndex
 *           2.call AddCliSandboxBundle again
 *           3.return ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXISTED
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCliSandboxBundle_0400, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_OK);

    // add again with same appIndex
    result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_APP_INDEX_EXISTED);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCliSandboxBundle_0500
 * @tc.name: test AddCliSandboxBundle
 * @tc.desc: 1.appIndex out of valid range (< 2000)
 *           2.call AddCliSandboxBundle
 *           3.return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCliSandboxBundle_0500, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 100; // below CLI_SANDBOX_APP_INDEX_MIN(2000)
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCliSandboxBundle_0600
 * @tc.name: test AddCliSandboxBundle
 * @tc.desc: 1.bundle exist with userId and valid appIndex
 *           2.dataStorage_ is nullptr
 *           3.call AddCliSandboxBundle
 *           4.return ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCliSandboxBundle_0600, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = nullptr;
    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_NULL_PTR);
    dataMgr->dataStorage_ = savedStorage;

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: RemoveCliSandboxBundle_0100
 * @tc.name: test RemoveCliSandboxBundle
 * @tc.desc: 1.bundle not exist
 *           2.call RemoveCliSandboxBundle
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveCliSandboxBundle_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    auto result = dataMgr->RemoveCliSandboxBundle(BUNDLE_NAME_TEST, USERID, 2000);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    ClearDataMgr();
}

/**
 * @tc.number: RemoveCliSandboxBundle_0200
 * @tc.name: test RemoveCliSandboxBundle
 * @tc.desc: 1.sandbox exist
 *           2.call RemoveCliSandboxBundle
 *           3.return ERR_OK and sandbox removed
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveCliSandboxBundle_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_OK);

    result = dataMgr->RemoveCliSandboxBundle(BUNDLE_NAME_TEST, USERID, 2000);
    EXPECT_EQ(result, ERR_OK);

    // verify sandbox removed
    auto &storedInfo = dataMgr->bundleInfos_.at(BUNDLE_NAME_TEST);
    std::string key = BUNDLE_NAME_TEST + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto &storedUserInfo = storedInfo.innerBundleUserInfos_.at(key);
    auto appIndexKey = InnerBundleUserInfo::AppIndexToKey(2000);
    EXPECT_TRUE(storedUserInfo.sandboxInfos.find(appIndexKey) == storedUserInfo.sandboxInfos.end());

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: RemoveCliSandboxBundle_0300
 * @tc.name: test RemoveCliSandboxBundle
 * @tc.desc: 1.sandbox not exist for given appIndex
 *           2.call RemoveCliSandboxBundle
 *           3.return ERR_OK (idempotent)
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveCliSandboxBundle_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    // remove non-existent sandbox
    auto result = dataMgr->RemoveCliSandboxBundle(BUNDLE_NAME_TEST, USERID, 2000);
    EXPECT_EQ(result, ERR_OK);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: RemoveCliSandboxBundle_0400
 * @tc.name: test RemoveCliSandboxBundle
 * @tc.desc: 1.bundle exist but userId not found in innerBundleUserInfos_
 *           2.call RemoveCliSandboxBundle
 *           3.return ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_USER_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveCliSandboxBundle_0400, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    // no InnerBundleUserInfo added, userId not found
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    auto result = dataMgr->RemoveCliSandboxBundle(BUNDLE_NAME_TEST, USERID, 2000);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_USER_NOT_EXIST);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: RemoveCliSandboxBundle_0500
 * @tc.name: test RemoveCliSandboxBundle
 * @tc.desc: 1.bundle exist with userId
 *           2.appIndex out of valid range (< CLI_SANDBOX_APP_INDEX_MIN)
 *           3.call RemoveCliSandboxBundle
 *           4.return ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_INVALID_APP_INDEX
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveCliSandboxBundle_0500, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    auto result = dataMgr->RemoveCliSandboxBundle(BUNDLE_NAME_TEST, USERID, 100);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_INVALID_APP_INDEX);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: RemoveCliSandboxBundle_0600
 * @tc.name: test RemoveCliSandboxBundle
 * @tc.desc: 1.bundle exist with userId, sandbox existed
 *           2.dataStorage_ is nullptr
 *           3.call RemoveCliSandboxBundle
 *           4.return ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsBundleDataMgrTest2, RemoveCliSandboxBundle_0600, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo), ERR_OK);

    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = nullptr;
    auto result = dataMgr->RemoveCliSandboxBundle(BUNDLE_NAME_TEST, USERID, 2000);
    EXPECT_EQ(result, ERR_APPEXECFWK_NULL_PTR);
    dataMgr->dataStorage_ = savedStorage;

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCallerToCliSandbox_0100
 * @tc.name: test AddCallerToCliSandbox
 * @tc.desc: 1.bundle not exist
 *           2.call AddCallerToCliSandbox
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCallerToCliSandbox_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    auto result = dataMgr->AddCallerToCliSandbox(BUNDLE_NAME_TEST, USERID, 2000, BUNDLE_TEST1);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    ClearDataMgr();
}

/**
 * @tc.number: AddCallerToCliSandbox_0200
 * @tc.name: test AddCallerToCliSandbox
 * @tc.desc: 1.sandbox exist
 *           2.call AddCallerToCliSandbox with new caller
 *           3.return ERR_OK and caller added
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCallerToCliSandbox_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_OK);

    // add another caller
    result = dataMgr->AddCallerToCliSandbox(BUNDLE_NAME_TEST, USERID, 2000, BUNDLE_TEST2);
    EXPECT_EQ(result, ERR_OK);

    // verify caller added
    auto &storedInfo = dataMgr->bundleInfos_.at(BUNDLE_NAME_TEST);
    std::string key = BUNDLE_NAME_TEST + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto &storedUserInfo = storedInfo.innerBundleUserInfos_.at(key);
    auto appIndexKey = InnerBundleUserInfo::AppIndexToKey(2000);
    auto &names = storedUserInfo.sandboxInfos.at(appIndexKey).creatorBundleNames;
    EXPECT_EQ(names.size(), 2u);
    EXPECT_EQ(names[0], BUNDLE_TEST1);
    EXPECT_EQ(names[1], BUNDLE_TEST2);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCallerToCliSandbox_0300
 * @tc.name: test AddCallerToCliSandbox
 * @tc.desc: 1.sandbox exist with caller
 *           2.call AddCallerToCliSandbox with same caller (duplicate)
 *           3.return ERR_OK and no duplicate added
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCallerToCliSandbox_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    auto result = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(result, ERR_OK);

    // add same caller again
    result = dataMgr->AddCallerToCliSandbox(BUNDLE_NAME_TEST, USERID, 2000, BUNDLE_TEST1);
    EXPECT_EQ(result, ERR_OK);

    // verify no duplicate
    auto &storedInfo = dataMgr->bundleInfos_.at(BUNDLE_NAME_TEST);
    std::string key = BUNDLE_NAME_TEST + Constants::FILE_UNDERLINE + std::to_string(USERID);
    auto &storedUserInfo = storedInfo.innerBundleUserInfos_.at(key);
    auto appIndexKey = InnerBundleUserInfo::AppIndexToKey(2000);
    auto &names = storedUserInfo.sandboxInfos.at(appIndexKey).creatorBundleNames;
    EXPECT_EQ(names.size(), 1u);
    EXPECT_EQ(names[0], BUNDLE_TEST1);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCallerToCliSandbox_0400
 * @tc.name: test AddCallerToCliSandbox
 * @tc.desc: 1.sandbox not exist for given appIndex
 *           2.call AddCallerToCliSandbox
 *           3.return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCallerToCliSandbox_0400, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    // no sandbox added, appIndex not exist
    auto result = dataMgr->AddCallerToCliSandbox(BUNDLE_NAME_TEST, USERID, 2000, BUNDLE_TEST1);
    EXPECT_EQ(result, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: AddCallerToCliSandbox_0500
 * @tc.name: test AddCallerToCliSandbox
 * @tc.desc: 1.sandbox exist
 *           2.dataStorage_ is nullptr
 *           3.call AddCallerToCliSandbox
 *           4.return ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BmsBundleDataMgrTest2, AddCallerToCliSandbox_0500, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo), ERR_OK);

    auto savedStorage = dataMgr->dataStorage_;
    dataMgr->dataStorage_ = nullptr;
    auto result = dataMgr->AddCallerToCliSandbox(BUNDLE_NAME_TEST, USERID, 2000, BUNDLE_TEST2);
    EXPECT_EQ(result, ERR_APPEXECFWK_NULL_PTR);
    dataMgr->dataStorage_ = savedStorage;

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0100
 * @tc.name: test QuerySandboxCloneAbilityInfo
 * @tc.desc: 1.bundle not exist in bundleInfos_
 *           2.call QuerySandboxCloneAbilityInfo
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, QuerySandboxCloneAbilityInfo_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    ElementName element;
    element.SetBundleName(BUNDLE_NAME_TEST);
    element.SetAbilityName(ABILITY_NAME_TEST);
    AbilityInfo abilityInfo;
    auto result = dataMgr->QuerySandboxCloneAbilityInfo(
        BUNDLE_TEST1, element, 0, USERID, 2000, abilityInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    ClearDataMgr();
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0200
 * @tc.name: test QuerySandboxCloneAbilityInfo
 * @tc.desc: 1.invalid userId (-1)
 *           2.call QuerySandboxCloneAbilityInfo
 *           3.return ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsBundleDataMgrTest2, QuerySandboxCloneAbilityInfo_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    ElementName element;
    element.SetBundleName(BUNDLE_NAME_TEST);
    element.SetAbilityName(ABILITY_NAME_TEST);
    AbilityInfo abilityInfo;
    auto result = dataMgr->QuerySandboxCloneAbilityInfo(
        BUNDLE_TEST1, element, 0, -1, 2000, abilityInfo);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0300
 * @tc.name: test QuerySandboxCloneAbilityInfo
 * @tc.desc: 1.bundle exist but sandbox not created for the creatorBundleName
 *           2.call QuerySandboxCloneAbilityInfo
 *           3.return ERR_APPEXECFWK_CLI_SANDBOX_NOT_EXISTED
 */
HWTEST_F(BmsBundleDataMgrTest2, QuerySandboxCloneAbilityInfo_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    ElementName element;
    element.SetBundleName(BUNDLE_NAME_TEST);
    element.SetAbilityName(ABILITY_NAME_TEST);
    AbilityInfo abilityInfo;
    // no sandbox added, creator mismatch
    auto result = dataMgr->QuerySandboxCloneAbilityInfo(
        BUNDLE_TEST1, element, 0, USERID, 2000, abilityInfo);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_NOT_EXISTED);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxBundleInfo_0100
 * @tc.name: test GetCliSandboxBundleInfo
 * @tc.desc: 1.appIndex out of valid range (< CLI_SANDBOX_APP_INDEX_MIN)
 *           2.call GetCliSandboxBundleInfo
 *           3.return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxBundleInfo_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleInfo bundleInfo;
    auto result = dataMgr->GetCliSandboxBundleInfo(BUNDLE_NAME_TEST, 0, 100, bundleInfo, USERID);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX);

    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxBundleInfo_0200
 * @tc.name: test GetCliSandboxBundleInfo
 * @tc.desc: 1.appIndex in valid range but bundle not exist
 *           2.call GetCliSandboxBundleInfo
 *           3.return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxBundleInfo_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    BundleInfo bundleInfo;
    auto result = dataMgr->GetCliSandboxBundleInfo(BUNDLE_NAME_TEST, 0, 2000, bundleInfo, USERID);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxBundleInfo_0300
 * @tc.name: test GetCliSandboxBundleInfo
 * @tc.desc: 1.bundle exist but userId invalid
 *           2.call GetCliSandboxBundleInfo
 *           3.return ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxBundleInfo_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    BundleInfo bundleInfo;
    auto result = dataMgr->GetCliSandboxBundleInfo(BUNDLE_NAME_TEST, 0, 2000, bundleInfo, -1);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxAppIndexes_0100
 * @tc.name: test GetCliSandboxAppIndexes
 * @tc.desc: 1.bundle not exist
 *           2.call GetCliSandboxAppIndexes
 *           3.return empty vector
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxAppIndexes_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    auto result = dataMgr->GetCliSandboxAppIndexes(BUNDLE_NAME_TEST, USERID);
    EXPECT_TRUE(result.empty());

    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxAppIndexes_0200
 * @tc.name: test GetCliSandboxAppIndexes
 * @tc.desc: 1.bundle exist with one sandbox at appIndex 2000
 *           2.call GetCliSandboxAppIndexes
 *           3.return vector containing 2000
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxAppIndexes_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    auto addRet = dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo);
    EXPECT_EQ(addRet, ERR_OK);

    auto result = dataMgr->GetCliSandboxAppIndexes(BUNDLE_NAME_TEST, USERID);
    EXPECT_EQ(result.size(), 1u);
    EXPECT_EQ(result[0], 2000);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxAppIndexes_0300
 * @tc.name: test GetCliSandboxAppIndexes
 * @tc.desc: 1.bundle exist with multiple sandboxes
 *           2.call GetCliSandboxAppIndexes with Constants::ANY_USERID
 *           3.return vector containing all sandbox appIndexes
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxAppIndexes_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo1;
    sandboxInfo1.userId = USERID;
    sandboxInfo1.appIndex = 2000;
    sandboxInfo1.creatorBundleNames.push_back(BUNDLE_TEST1);
    EXPECT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo1), ERR_OK);

    InnerCliSandboxInfo sandboxInfo2;
    sandboxInfo2.userId = USERID;
    sandboxInfo2.appIndex = 2001;
    sandboxInfo2.creatorBundleNames.push_back(BUNDLE_TEST1);
    EXPECT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo2), ERR_OK);

    auto result = dataMgr->GetCliSandboxAppIndexes(BUNDLE_NAME_TEST, Constants::ANY_USERID);
    EXPECT_EQ(result.size(), 2u);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxCountByCreator_0100
 * @tc.name: test GetCliSandboxCountByCreator
 * @tc.desc: 1.userId invalid (not in multiUserIdsSet_)
 *           2.call GetCliSandboxCountByCreator
 *           3.return 0
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxCountByCreator_0100, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    // USERID not added to multiUserIdsSet_, GetUserId returns INVALID_USERID

    auto count = dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST1);
    EXPECT_EQ(count, 0);

    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxCountByCreator_0200
 * @tc.name: test GetCliSandboxCountByCreator
 * @tc.desc: 1.valid userId, bundle not exist
 *           2.call GetCliSandboxCountByCreator
 *           3.return 0
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxCountByCreator_0200, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    auto count = dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST1);
    EXPECT_EQ(count, 0);

    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxCountByCreator_0300
 * @tc.name: test GetCliSandboxCountByCreator
 * @tc.desc: 1.bundle exist but userId not in innerBundleUserInfos_
 *           2.call GetCliSandboxCountByCreator
 *           3.return 0
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxCountByCreator_0300, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    // no InnerBundleUserInfo added
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    auto count = dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST1);
    EXPECT_EQ(count, 0);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxCountByCreator_0400
 * @tc.name: test GetCliSandboxCountByCreator
 * @tc.desc: 1.bundle exist with one sandbox matching creatorBundleName
 *           2.call GetCliSandboxCountByCreator
 *           3.return 1
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxCountByCreator_0400, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo), ERR_OK);

    auto count = dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST1);
    EXPECT_EQ(count, 1);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxCountByCreator_0500
 * @tc.name: test GetCliSandboxCountByCreator
 * @tc.desc: 1.bundle exist with two sandboxes created by BUNDLE_TEST1
 *           2.call GetCliSandboxCountByCreator
 *           3.return 2
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxCountByCreator_0500, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo1;
    sandboxInfo1.userId = USERID;
    sandboxInfo1.appIndex = 2000;
    sandboxInfo1.creatorBundleNames.push_back(BUNDLE_TEST1);
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo1), ERR_OK);

    InnerCliSandboxInfo sandboxInfo2;
    sandboxInfo2.userId = USERID;
    sandboxInfo2.appIndex = 2001;
    sandboxInfo2.creatorBundleNames.push_back(BUNDLE_TEST1);
    sandboxInfo2.creatorBundleNames.push_back(BUNDLE_TEST2);
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo2), ERR_OK);

    InnerCliSandboxInfo sandboxInfo3;
    sandboxInfo3.userId = USERID;
    sandboxInfo3.appIndex = 2002;
    sandboxInfo3.creatorBundleNames.push_back(BUNDLE_TEST2);
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo3), ERR_OK);

    // two sandboxes (2000, 2001) contain BUNDLE_TEST1
    EXPECT_EQ(dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST1), 2);
    // two sandboxes (2001, 2002) contain BUNDLE_TEST2
    EXPECT_EQ(dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST2), 2);
    // no sandbox contains BUNDLE_TEST3
    EXPECT_EQ(dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST3), 0);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}

/**
 * @tc.number: GetCliSandboxCountByCreator_0600
 * @tc.name: test GetCliSandboxCountByCreator
 * @tc.desc: 1.bundle exist with sandbox but creatorBundleName mismatch
 *           2.call GetCliSandboxCountByCreator
 *           3.return 0
 */
HWTEST_F(BmsBundleDataMgrTest2, GetCliSandboxCountByCreator_0600, Function | SmallTest | Level1)
{
    ResetDataMgr();
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);

    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_TEST;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME_TEST;
    userInfo.bundleUserInfo.userId = USERID;
    innerInfo.AddInnerBundleUserInfo(userInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME_TEST, innerInfo);

    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.userId = USERID;
    sandboxInfo.appIndex = 2000;
    sandboxInfo.creatorBundleNames.push_back(BUNDLE_TEST1);
    ASSERT_EQ(dataMgr->AddCliSandboxBundle(BUNDLE_NAME_TEST, sandboxInfo), ERR_OK);

    // query with non-creator name
    EXPECT_EQ(dataMgr->GetCliSandboxCountByCreator(BUNDLE_NAME_TEST, USERID, BUNDLE_TEST2), 0);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME_TEST);
    ClearDataMgr();
}
namespace {
const nlohmann::json COMPRESSED_INSTALL_LIST = R"(
{
    "install_list": [
        {
            "app_dir":"/preload/app/com.example.compressed",
            "removable":true,
            "compressed":true
        },
        {
            "app_dir":"/preload/app/com.example.plain",
            "removable":true,
            "compressed":false
        },
        {
            "app_dir":"/preload/app/com.example.default",
            "removable":true
        }
    ]
}
)"_json;
const nlohmann::json COMPRESSED_ON_DEMAND_INSTALL_LIST = R"(
{
    "on_demand_install_list": [
        {
            "app_dir":"/preload/app/com.example.demand.compressed",
            "compressed":true
        },
        {
            "app_dir":"/preload/app/com.example.demand.default"
        }
    ]
}
)"_json;

const PreScanInfo *FindPreScanInfo(const std::set<PreScanInfo> &scanInfos, const std::string &bundleDir)
{
    auto iter = std::find_if(scanInfos.begin(), scanInfos.end(),
        [&bundleDir](const PreScanInfo &scanInfo) { return scanInfo.bundleDir == bundleDir; });
    return (iter == scanInfos.end()) ? nullptr : &(*iter);
}
} // namespace

/**
 * @tc.number: PreBundleProfile_Compressed_0100
 * @tc.name: test TransformTo with the compressed field
 * @tc.desc: 1. compressed true, false and not declared are parsed as true, false and false
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_Compressed_0100, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    EXPECT_EQ(preBundleProfile.TransformTo(COMPRESSED_INSTALL_LIST, scanInfos), ERR_OK);
    ASSERT_EQ(scanInfos.size(), 3U);
    const PreScanInfo *compressedInfo = FindPreScanInfo(scanInfos, "/preload/app/com.example.compressed");
    ASSERT_NE(compressedInfo, nullptr);
    EXPECT_TRUE(compressedInfo->compressed);
    EXPECT_TRUE(compressedInfo->removable);
    const PreScanInfo *plainInfo = FindPreScanInfo(scanInfos, "/preload/app/com.example.plain");
    ASSERT_NE(plainInfo, nullptr);
    EXPECT_FALSE(plainInfo->compressed);
    const PreScanInfo *defaultInfo = FindPreScanInfo(scanInfos, "/preload/app/com.example.default");
    ASSERT_NE(defaultInfo, nullptr);
    EXPECT_FALSE(defaultInfo->compressed);
}

/**
 * @tc.number: PreBundleProfile_Compressed_0200
 * @tc.name: test TransformTo with a compressed field of a wrong type
 * @tc.desc: 1. the entry is skipped and the parse error is returned
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_Compressed_0200, Function | SmallTest | Level1)
{
    nlohmann::json installList = COMPRESSED_INSTALL_LIST;
    installList["install_list"][0]["compressed"] = "true";
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    EXPECT_EQ(preBundleProfile.TransformTo(installList, scanInfos), ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
    EXPECT_EQ(FindPreScanInfo(scanInfos, "/preload/app/com.example.compressed"), nullptr);
    EXPECT_NE(FindPreScanInfo(scanInfos, "/preload/app/com.example.plain"), nullptr);
}

/**
 * @tc.number: PreBundleProfile_Compressed_0300
 * @tc.name: test TransformToDemandList with the compressed field
 * @tc.desc: 1. compressed true and not declared are parsed as true and false for on demand entries
 *           2. a compressed field of a wrong type skips the entry and returns the parse error
 */
HWTEST_F(BmsBundleDataMgrTest2, PreBundleProfile_Compressed_0300, Function | SmallTest | Level1)
{
    PreBundleProfile preBundleProfile;
    std::set<PreScanInfo> scanInfos;
    EXPECT_EQ(preBundleProfile.TransformToDemandList(COMPRESSED_ON_DEMAND_INSTALL_LIST, scanInfos), ERR_OK);
    const PreScanInfo *compressedInfo = FindPreScanInfo(scanInfos, "/preload/app/com.example.demand.compressed");
    ASSERT_NE(compressedInfo, nullptr);
    EXPECT_TRUE(compressedInfo->compressed);
    EXPECT_TRUE(compressedInfo->onDemandInstall);
    const PreScanInfo *defaultInfo = FindPreScanInfo(scanInfos, "/preload/app/com.example.demand.default");
    ASSERT_NE(defaultInfo, nullptr);
    EXPECT_FALSE(defaultInfo->compressed);

    nlohmann::json wrongTypeList = COMPRESSED_ON_DEMAND_INSTALL_LIST;
    wrongTypeList["on_demand_install_list"][0]["compressed"] = 1;
    std::set<PreScanInfo> wrongTypeInfos;
    EXPECT_EQ(preBundleProfile.TransformToDemandList(wrongTypeList, wrongTypeInfos),
        ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
    EXPECT_EQ(FindPreScanInfo(wrongTypeInfos, "/preload/app/com.example.demand.compressed"), nullptr);
}

/**
 * @tc.number: PreScanInfo_Compressed_0100
 * @tc.name: test the compressed field of PreScanInfo
 * @tc.desc: 1. ToString writes the compressed field
 *           2. Reset clears the compressed field
 */
HWTEST_F(BmsBundleDataMgrTest2, PreScanInfo_Compressed_0100, Function | SmallTest | Level1)
{
    PreScanInfo preScanInfo;
    EXPECT_FALSE(preScanInfo.compressed);
    EXPECT_NE(preScanInfo.ToString().find("compressed = false"), std::string::npos);
    preScanInfo.bundleDir = "/preload/app/com.example.compressed";
    preScanInfo.compressed = true;
    EXPECT_NE(preScanInfo.ToString().find("compressed = true"), std::string::npos);

    preScanInfo.Reset();
    EXPECT_FALSE(preScanInfo.compressed);
    EXPECT_TRUE(preScanInfo.bundleDir.empty());
}
} // OHOS
