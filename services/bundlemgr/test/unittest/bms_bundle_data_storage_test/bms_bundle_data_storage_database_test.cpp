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
#include <gtest/gtest.h>

#include "ability_info.h"
#include "access_token.h"
#include "account_helper.h"
#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "bundle_info.h"
#include "common_json_converter.h"
#include "first_install_bundle_info.h"
#include "inner_bundle_user_info.h"
#include "inner_bundle_info.h"
#include "json_constants.h"
#include "json_serializer.h"
#include "nlohmann/json.hpp"
#include "plugin/plugin_bundle_info.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::JsonConstants;
namespace OHOS {
namespace {
const std::string BUNDLE_NAME{"com.ohos.test"};
const std::string BUNDLE_NAME_WITH_USERID{"com.ohos.test_100"};
const std::string NORMAL_BUNDLE_NAME{"com.example.test"};
const std::string MODULE_NAME_TEST{"test"};
const std::string MODULE_PACKGE{"com.example.test.entry"};
const std::string MODULE_STATE_0{"test_0"};
const std::string MODULE_STATE_1{"test_1"};
const std::string MODULE_STATE_2{"test2"};
const std::string MODULE_NAME{"entry"};
const std::string TEST_PACK_AGE = "modulePackage";
const std::string TEST_NAME = "com.ohos.launcher";
const std::string TEST_ABILITY_NAME = "com.ohos.launcher.MainAbility";
const std::string TEST_BUNDLE_NAME = "bundleName";
const std::string TEST_UID = "uid";
const std::string TEST_KEY = "key";
const std::string TEST_KEY1 = "key1";
const std::string TEST_KEY2 = "key2";
const std::string USER = "100";
const std::string NAME = "name";
const std::string NAME_UID = "name_100";
const std::string ABILITY_NAME = "MainAbility";
const std::string SETTINGS = "settings";
const std::string WRONG_MODULEPACKAGE = ".modulePackage.";
const std::string WRONG = ".wrong.";
const std::string APP_INDEX = "appIndex";
const std::string USERID = "userId";
const std::string DEPENDENT_NAME = "DependentModule";
const std::string CONTINUE_TYPES = "Test";
const std::string HNPPACKAGE = "hnpPackage";
const std::string HNPPACKAGETYPE = "type";
const std::string URI = "dataability://test";
int32_t state = 0;
int32_t versionCode = 0;
int32_t userId = 1;
int32_t userId2 = 2;
int32_t appIndex = 1;
const int32_t FLAG = 0;
const int32_t INFO_COUNT = 16;
const std::string BUNDLE_NAME_VAL = "com.example.bundle";
const std::string MODULE_NAME_VAL = "mainModule";
const std::string NAME_VAL = "MyExtension";
const std::string SRC_ENTRANCE_VAL = "entry";
const std::string ICON_VAL = "icon";
const uint32_t ICON_ID_VAL = 123;
const std::string LABEL_VAL = "label";
const uint32_t LABEL_ID_VAL = 456;
const std::string DESCRIPTION_VAL = "desc";
const uint32_t DESCRIPTION_ID_VAL = 789;
const int32_t PRIORITY_VAL = 10;
const int32_t TYPE_VAL = 1;
const std::string EXT_TYPE_NAME_VAL = "extType";
const std::string READ_PERMISSION_VAL = "perm.read";
const std::string WRITE_PERMISSION_VAL = "perm.write";
const std::string URI_VAL = "myuri";
const std::vector<std::string> PERMISSIONS_VAL = {"p1", "p2"};
const std::vector<std::string> APPID_ALLOW_LIST_VAL = {"id1", "id2"};
const bool VISIBLE_VAL = true;
const std::vector<Metadata> METADATA_VAL = {};
const std::string RESOURCE_PATH_VAL = "/res";
const std::string HAP_PATH_VAL = "/hap";
const bool ENABLED_VAL = true;
const std::string PROCESS_VAL = "proc";
const int32_t COMPILE_MODE_VAL = 1;
const int32_t UID_VAL = 1000;
const int32_t APP_INDEX_VAL = 2;
const bool NEED_CREATE_SANDBOX_VAL = true;
const std::vector<std::string> DATA_GROUP_IDS_VAL = {"dg1", "dg2"};
const std::vector<std::string> VALID_DATA_GROUP_IDS_VAL = {"vdg1", "vdg2"};
const std::string CUSTOM_PROCESS_VAL = "cp";
const bool ISOLATION_PROCESS_VAL = true;
const bool SKIP_ABILITY_STAGE_LIFECYCLE_VAL = true;
const std::string ARKTS_MODE_VAL = "static";
const bool ABILITY_VISIBLE = true;
const bool ABILITY_IS_LAUNCHER_ABILITY = true;
const bool ABILITY_IS_NATIVE_ABILITY = true;
const bool ABILITY_ENABLED = true;
const bool ABILITY_SUPPORT_PIP_MODE = true;
const bool ABILITY_FORM_ENABLED = true;
const bool ABILITY_REMOVE_MISSION_AFTER_TERMINATE = true;
const bool ABILITY_ALLOW_SELF_REDIRECT = true;
const bool ABILITY_IS_MODULE_JSON = true;
const bool ABILITY_IS_STAGE_BASED_MODEL = true;
const bool ABILITY_CONTINUABLE = true;
const bool ABILITY_EXCLUDE_FROM_MISSIONS = true;
const bool ABILITY_UNCLEARABLE_MISSION = true;
const bool ABILITY_EXCLUDE_FROM_DOCK = true;
const bool ABILITY_RECOVERABLE = true;
const bool ABILITY_ISOLATION_PROCESS = true;
const bool ABILITY_MULTI_USER_SHARED = true;
const bool ABILITY_GRANT_PERMISSION = true;
const bool ABILITY_DIRECT_LAUNCH = true;
const LinkType ABILITY_LINK_TYPE = LinkType::DEEP_LINK;
const uint32_t ABILITY_LABEL_ID = 111;
const uint32_t ABILITY_DESCRIPTION_ID = 222;
const uint32_t ABILITY_ICON_ID = 333;
const uint32_t ABILITY_ORIENTATION_ID = 444;
const uint32_t ABILITY_FORM_ENTITY = 555;
const uint32_t ABILITY_BACKGROUND_MODES = 666;
const uint32_t ABILITY_START_WINDOW_ID = 777;
const uint32_t ABILITY_START_WINDOW_ICON_ID = 888;
const uint32_t ABILITY_START_WINDOW_BACKGROUND_ID = 999;
const uint32_t ABILITY_MAX_WINDOW_WIDTH = 100;
const uint32_t ABILITY_MIN_WINDOW_WIDTH = 200;
const uint32_t ABILITY_MAX_WINDOW_HEIGHT = 300;
const uint32_t ABILITY_MIN_WINDOW_HEIGHT = 400;
const uint32_t ABILITY_PACKAGE_SIZE = 500;
const int32_t ABILITY_MIN_FORM_HEIGHT = 600;
const int32_t ABILITY_DEFAULT_FORM_HEIGHT = 700;
const int32_t ABILITY_MIN_FORM_WIDTH = 800;
const int32_t ABILITY_DEFAULT_FORM_WIDTH = 900;
const int32_t ABILITY_PRIORITY = 10;
const int32_t ABILITY_APP_INDEX = 2;
const int32_t ABILITY_UID = 1000;
const int32_t BUNDLE_UID = 2000;
const AbilityType ABILITY_TYPE = AbilityType::PAGE;
const ExtensionAbilityType ABILITY_EXTENSION_ABILITY_TYPE = ExtensionAbilityType::SERVICE;
const DisplayOrientation ABILITY_ORIENTATION = DisplayOrientation::PORTRAIT;
const LaunchMode ABILITY_LAUNCH_MODE = LaunchMode::STANDARD;
const CompileMode ABILITY_COMPILE_MODE = CompileMode::JS_BUNDLE;
const AbilitySubType ABILITY_SUB_TYPE = AbilitySubType::UNSPECIFIED;
const int64_t ABILITY_INSTALL_TIME = 123456789;
const double ABILITY_MAX_WINDOW_RATIO = 1.5;
const double ABILITY_MIN_WINDOW_RATIO = 0.5;
const std::string ABILITY_LABEL = "TestLabel";
const std::string ABILITY_DESCRIPTION = "TestDescription";
const std::string ABILITY_ICON_PATH = "/icon/path";
const std::string ABILITY_THEME = "TestTheme";
const std::string ABILITY_KIND = "TestKind";
const std::string ABILITY_EXTENSION_TYPE_NAME = "TestExtensionType";
const std::string ABILITY_SRC_PATH = "/src/path";
const std::string ABILITY_SRC_LANGUAGE = "js";
const std::string ABILITY_ARKTS_MODE = "static";
const std::string ABILITY_PROCESS = "TestProcess";
const std::string ABILITY_URI = "test://uri";
const std::string ABILITY_TARGET_ABILITY = "TargetAbility";
const std::string ABILITY_READ_PERMISSION = "read.permission";
const std::string ABILITY_WRITE_PERMISSION = "write.permission";
const std::string ABILITY_PACKAGE = "TestPackage";
const std::string ABILITY_BUNDLE_NAME = "TestBundle";
const std::string ABILITY_MODULE_NAME = "TestModule";
const std::string ABILITY_APPLICATION_NAME = "TestApp";
const std::string ABILITY_CODE_PATH = "/code/path";
const std::string ABILITY_RESOURCE_PATH = "/resource/path";
const std::string ABILITY_HAP_PATH = "/hap/path";
const std::string ABILITY_SRC_ENTRANCE = "main.js";
const std::string ABILITY_START_WINDOW = "StartWindow";
const std::string ABILITY_START_WINDOW_ICON = "StartWindowIcon";
const std::string ABILITY_START_WINDOW_BACKGROUND = "StartWindowBackground";
const std::string ABILITY_PREFER_MULTI_WINDOW_ORIENTATION = "landscape";
const std::string ABILITY_ORIGINAL_BUNDLE_NAME = "OriginalBundle";
const std::string ABILITY_APP_NAME = "TestAppName";
const std::string ABILITY_PRIVACY_URL = "http://privacy";
const std::string ABILITY_PRIVACY_NAME = "PrivacyName";
const std::string ABILITY_DOWNLOAD_URL = "http://download";
const std::string ABILITY_VERSION_NAME = "1.0.0";
const std::string ABILITY_CLASS_NAME = "TestClass";
const std::string ABILITY_ORIGINAL_CLASS_NAME = "OriginalClass";
const std::string ABILITY_URI_PERMISSION_MODE = "mode";
const std::string ABILITY_URI_PERMISSION_PATH = "/uri/path";
const std::string ABILITY_LIB_PATH = "/lib/path";
const std::string ABILITY_DEVICE_ID = "device123";
const std::vector<std::string> ABILITY_PERMISSIONS = {};
const std::vector<std::string> ABILITY_DEVICE_TYPES = {};
const std::vector<std::string> ABILITY_DEVICE_CAPABILITIES = {};
const std::vector<std::string> ABILITY_CONFIG_CHANGES = {};
const std::vector<SkillUriForAbilityAndExtension> ABILITY_SKILL_URI = {};
const std::vector<Skill> ABILITY_SKILLS = {};
const std::vector<Metadata> ABILITY_METADATA = {};
const std::vector<SupportWindowMode> ABILITY_WINDOW_MODES = {};
const std::vector<std::string> ABILITY_SUPPORT_EXT_NAMES = {};
const std::vector<std::string> ABILITY_SUPPORT_MIME_TYPES = {};
const std::vector<std::string> ABILITY_CONTINUE_TYPE = {};
const std::unordered_set<std::string> ABILITY_CONTINUE_BUNDLE_NAMES = {};
const nlohmann::json EXTEND_RESOURCE_INFO_ERROR_JSON = R"(
{
    "moduleName":[]
})"_json;
const nlohmann::json INNER_MODULE_INFO_ERROR_JSON = R"(
{
    "name":[]
})"_json;
const nlohmann::json DISTRO_ERROR_JSON = R"(
{
    "deliveryWithInstall":[]
})"_json;
const nlohmann::json INSTALL_MARK_ERROR_JSON = R"(
{
    "installMarkBundle":[]
})"_json;
const nlohmann::json DEFINE_PERMISSION_ERROR_JSON = R"(
{
    "name":[]
})"_json;
const nlohmann::json DEPENDENCY_ERROR_JSON = R"(
{
    "moduleName":[]
})"_json;
const nlohmann::json SKILL_PROFILE_JSON = R"(
{
    "name":"testSkill",
    "abilityName":"TestAbility",
    "version":"1.0.0",
    "srcEntries":["entry/src/main/ets/TestAbility.ts"],
    "permissions":["ohos.permission.PERMISSION1"],
    "visibility":"public"
})"_json;
const nlohmann::json SKILL_PROFILES_ARRAY_JSON = R"(
{
    "skillProfiles":[
        {
            "name":"skill1",
            "abilityName":"Ability1",
            "version":"1.0.0",
            "srcEntries":["entry/src/main/ets/Ability1.ts"],
            "permissions":["ohos.permission.PERMISSION1"],
            "visibility":"system"
        },
        {
            "name":"skill2",
            "abilityName":"Ability2",
            "version":"2.0.0",
            "srcEntries":["entry/src/main/ets/Ability2.ts"],
            "permissions":["ohos.permission.PERMISSION1", "ohos.permission.PERMISSION2"],
            "visibility":"public"
        }
    ]
})"_json;
const nlohmann::json INNER_BUNDLE_INFO_ERROR_JSON = R"(
{
    "appType":0,
	"allowedAcls":[],
	"bundleStatus":1,
	"baseBundleInfo":{},
    "baseApplicationInfo":{},
    "baseAbilityInfos":{},
    "innerModuleInfos":{},
	"innerSharedModuleInfos":{},
    "skillInfos":{},
    "userId_":0,
	"appFeature":"hos_system_app",
    "formInfos":{},
    "shortcutInfos":{},
    "commonEvents":{},
    "installMark":{}
})"_json;
// This field is used to ensure OTA upgrade and cannot be added randomly.
const nlohmann::json INNER_BUNDLE_INFO_JSON_3_2 = R"(
{
    "allowedAcls":[],
    "appFeature":"hos_system_app",
    "appIndex":0,
    "appType":0,
    "baseAbilityInfos":{
        "com.example.myapplication.entry.MainAbility":{
            "applicationInfo":{
                "accessTokenId":0,
                "accessible":false,
                "allowCommonEvent":[

                ],
                "assetAccessGroups":[],
                "apiCompatibleVersion":0,
                "compatibleMinorVersion":0,
                "compatiblePatchVersion":0,
                "apiReleaseType":"",
                "apiTargetVersion":0,
                "appDetailAbilityLibraryPath":"",
                "appDistributionType":"none",
                "appPrivilegeLevel":"normal",
                "appProvisionType":"release",
                "appQuickFix":{
                    "bundleName":"",
                    "deployedAppqfInfo":{
                        "cpuAbi":"",
                        "hqfInfos":[

                        ],
                        "nativeLibraryPath":"",
                        "type":0,
                        "versionCode":0,
                        "versionName":""
                    },
                    "deployingAppqfInfo":{
                        "cpuAbi":"",
                        "hqfInfos":[

                        ],
                        "nativeLibraryPath":"",
                        "type":0,
                        "versionCode":0,
                        "versionName":""
                    },
                    "versionCode":0,
                    "versionName":""
                },
                "arkNativeFileAbi":"",
                "arkNativeFilePath":"",
                "associatedWakeUp":false,
                "bundleName":"",
                "cacheDir":"",
                "codePath":"",
                "cpuAbi":"",
                "crowdtestDeadline":-1,
                "dataBaseDir":"",
                "dataDir":"",
                "debug":false,
                "description":"",
                "descriptionId":0,
                "descriptionResource":{
                    "bundleName":"",
                    "id":0,
                    "moduleName":""
                },
                "deviceId":"",
                "distributedNotificationEnabled":true,
                "enabled":false,
                "entityType":"unspecified",
                "entryDir":"",
                "entryModuleName":"",
                "fingerprint":"",
                "flags":0,
                "formVisibleNotify":false,
                "hideDesktopIcon":false,
                "icon":"",
                "iconId":0,
                "iconPath":"",
                "iconResource":{
                    "bundleName":"",
                    "id":0,
                    "moduleName":""
                },
                "isCompressNativeLibs":true,
                "isFreeInstallApp":false,
                "isLauncherApp":false,
                "isSystemApp":false,
                "keepAlive":false,
                "label":"",
                "labelId":0,
                "labelResource":{
                    "bundleName":"",
                    "id":0,
                    "moduleName":""
                },
                "metaData":{

                },
                "metadata":{

                },
                "minCompatibleVersionCode":0,
                "moduleInfos":[

                ],
                "moduleSourceDirs":[

                ],
                "multiProjects":false,
                "name":"",
                "nativeLibraryPath":"",
                "needAppDetail":false,
                "permissions":[

                ],
                "process":"",
                "removable":true,
                "runningResourcesApply":false,
                "signatureKey":"",
                "singleton":false,
                "supportedModes":0,
                "targetBundleList":[

                ],
                "uid":-1,
                "userDataClearable":true,
                "vendor":"",
                "versionCode":0,
                "versionName":"",
                "multiAppMode": {
                    "multiAppModeType":2,
                    "maxCount":5
                }
            },
            "applicationName":"com.example.myapplication",
            "backgroundModes":0,
            "bundleName":"com.example.myapplication",
            "codePath":"",
            "compileMode":0,
            "configChanges":[

            ],
            "continuable":false,
            "defaultFormHeight":0,
            "defaultFormWidth":0,
            "description":"$string:MainAbility_desc",
            "descriptionId":16777218,
            "deviceCapabilities":[

            ],
            "deviceTypes":[
                "default",
                "tablet"
            ],
            "enabled":true,
            "excludeFromMissions":false,
            "extensionAbilityType":255,
            "formEnabled":false,
            "formEntity":0,
            "hapPath":"/data/app/el1/bundle/public/com.example.myapplication/entry.hap",
            "iconId":16777222,
            "iconPath":"$media:icon",
            "isLauncherAbility":false,
            "isModuleJson":true,
            "isNativeAbility":false,
            "isStageBasedModel":true,
            "kind":"",
            "label":"$string:MainAbility_label",
            "labelId":16777219,
            "launchMode":0,
            "maxWindowHeight":0,
            "maxWindowRatio":0,
            "maxWindowWidth":0,
            "metaData":{
                "customizeData":[

                ]
            },
            "metadata":[

            ],
            "minFormHeight":0,
            "minFormWidth":0,
            "minWindowHeight":0,
            "minWindowRatio":0,
            "minWindowWidth":0,
            "moduleName":"entry",
            "name":"MainAbility",
            "orientation":0,
            "package":"entry",
            "permissions":[

            ],
            "priority":0,
            "process":"",
            "readPermission":"",
            "removeMissionAfterTerminate":false,
            "allowSelfRedirect":true,
            "resourcePath":"/data/app/el1/bundle/public/com.example.myapplication/entry/resources.index",
            "srcEntrance":"./ets/MainAbility/MainAbility.ts",
            "srcLanguage":"js",
            "srcPath":"",
            "startWindowBackground":"$color:white",
            "startWindowBackgroundId":16777221,
            "startWindowIcon":"$media:icon",
            "startWindowIconId":16777222,
            "supportPipMode":false,
            "supportWindowMode":[
                0,
                1,
                2
            ],
            "targetAbility":"",
            "theme":"",
            "type":1,
            "uid":-1,
            "uri":"",
            "visible":true,
            "writePermission":"",
            "supportExtNames": [],
            "supportMimeTypes": []
        }
    },
    "baseApplicationInfo":{
        "accessTokenId":0,
        "accessible":false,
        "allowCommonEvent":[

        ],
        "allowMultiProcess":false,
        "assetAccessGroups":[],
        "apiCompatibleVersion":9,
        "apiReleaseType":"Beta3",
        "apiTargetVersion":9,
        "appDetailAbilityLibraryPath":"",
        "appDistributionType":"os_integration",
        "appPrivilegeLevel":"system_core",
        "appProvisionType":"release",
        "appQuickFix":{
            "bundleName":"",
            "deployedAppqfInfo":{
                "cpuAbi":"",
                "hqfInfos":[

                ],
                "nativeLibraryPath":"",
                "type":0,
                "versionCode":0,
                "versionName":""
            },
            "deployingAppqfInfo":{
                "cpuAbi":"",
                "hqfInfos":[

                ],
                "nativeLibraryPath":"",
                "type":0,
                "versionCode":0,
                "versionName":""
            },
            "versionCode":0,
            "versionName":""
        },
        "arkNativeFileAbi":"",
        "arkNativeFilePath":"",
        "associatedWakeUp":false,
        "bundleName":"com.example.myapplication",
        "cacheDir":"",
        "codePath":"/data/app/el1/bundle/public/com.example.myapplication",
        "cpuAbi":"arm64-v8a",
        "crowdtestDeadline":-1,
        "dataBaseDir":"/data/app/el2/database/com.example.myapplication",
        "dataDir":"",
        "debug":true,
        "description":"",
        "descriptionId":0,
        "descriptionResource":{
            "bundleName":"com.example.myapplication",
            "id":0,
            "moduleName":"entry"
        },
        "deviceId":"PHONE-001",
        "distributedNotificationEnabled":true,
        "enabled":true,
        "entityType":"unspecified",
        "entryDir":"",
        "entryModuleName":"",
        "fingerprint":"8E93863FC32EE238060BF69A9B37E2608FFFB21F93C862DD511CBAC9F30024B5",
        "flags":0,
        "formVisibleNotify":false,
        "hideDesktopIcon":false,
        "icon":"",
        "iconId":16777217,
        "iconPath":"$media:app_icon",
        "iconResource":{
            "bundleName":"com.example.myapplication",
            "id":16777217,
            "moduleName":"entry"
        },
        "isCompressNativeLibs":true,
        "isFreeInstallApp":false,
        "isLauncherApp":false,
        "isSystemApp":true,
        "keepAlive":false,
        "label":"$string:app_name",
        "labelId":16777216,
        "labelResource":{
            "bundleName":"com.example.myapplication",
            "id":16777216,
            "moduleName":"entry"
        },
        "metaData":{},
        "metadata":{},
        "minCompatibleVersionCode":1000000,
        "moduleInfos":[],
        "moduleSourceDirs":[],
        "multiProjects":false,
        "name":"com.example.myapplication",
        "nativeLibraryPath":"",
        "needAppDetail":false,
        "permissions":[],
        "process":"com.example.myapplication",
        "removable":true,
        "runningResourcesApply":false,
        "signatureKey":"",
        "singleton":false,
        "supportedModes":0,
        "targetBundleList":[],
        "uid":-1,
        "userDataClearable":true,
        "vendor":"example",
        "versionCode":1000000,
        "versionName":"1.0.0",
        "resourcesApply":[],
        "multiAppMode": {
            "multiAppModeType":2,
            "maxCount":5
        },
        "configuration":"",
        "applicationFlags":1,
        "startMode":1
    },
    "baseBundleInfo":{
        "abilityInfos":[],
        "appId":"com.example.myapplication",
        "appIndex":0,
        "applicationInfo":{
            "accessTokenId":0,
            "accessible":false,
            "allowCommonEvent":[

            ],
            "assetAccessGroups":[],
            "apiCompatibleVersion":0,
            "apiReleaseType":"",
            "apiTargetVersion":0,
            "appDetailAbilityLibraryPath":"",
            "appDistributionType":"none",
            "appPrivilegeLevel":"normal",
            "appProvisionType":"release",
            "appQuickFix":{
                "bundleName":"",
                "deployedAppqfInfo":{
                    "cpuAbi":"",
                    "hqfInfos":[

                    ],
                    "nativeLibraryPath":"",
                    "type":0,
                    "versionCode":0,
                    "versionName":""
                },
                "deployingAppqfInfo":{
                    "cpuAbi":"",
                    "hqfInfos":[

                    ],
                    "nativeLibraryPath":"",
                    "type":0,
                    "versionCode":0,
                    "versionName":""
                },
                "versionCode":0,
                "versionName":""
            },
            "arkNativeFileAbi":"",
            "arkNativeFilePath":"",
            "associatedWakeUp":false,
            "bundleName":"",
            "cacheDir":"",
            "codePath":"",
            "cpuAbi":"",
            "crowdtestDeadline":-1,
            "dataBaseDir":"",
            "dataDir":"",
            "debug":false,
            "description":"",
            "descriptionId":0,
            "descriptionResource":{
                "bundleName":"",
                "id":0,
                "moduleName":""
            },
            "deviceId":"",
            "distributedNotificationEnabled":true,
            "enabled":false,
            "entityType":"unspecified",
            "entryDir":"",
            "entryModuleName":"",
            "fingerprint":"",
            "flags":0,
            "formVisibleNotify":false,
            "hideDesktopIcon":false,
            "icon":"",
            "iconId":0,
            "iconPath":"",
            "iconResource":{
                "bundleName":"",
                "id":0,
                "moduleName":""
            },
            "isCompressNativeLibs":true,
            "isFreeInstallApp":false,
            "isLauncherApp":false,
            "isSystemApp":false,
            "keepAlive":false,
            "label":"",
            "labelId":0,
            "labelResource":{
                "bundleName":"",
                "id":0,
                "moduleName":""
            },
            "metaData":{},
            "metadata":{},
            "minCompatibleVersionCode":0,
            "moduleInfos":[],
            "moduleSourceDirs":[],
            "multiProjects":false,
            "name":"",
            "nativeLibraryPath":"",
            "needAppDetail":false,
            "permissions":[],
            "process":"",
            "removable":true,
            "runningResourcesApply":false,
            "signatureKey":"",
            "singleton":false,
            "supportedModes":0,
            "targetBundleList":[],
            "uid":-1,
            "userDataClearable":true,
            "vendor":"",
            "versionCode":0,
            "versionName":"",
            "resourcesApply":[],
            "multiAppMode": {
                "multiAppModeType":2,
                "maxCount":5
            },
            "configuration":"",
            "applicationFlags":1
        },
        "compatibleVersion":9,
        "cpuAbi":"",
        "defPermissions":[],
        "description":"",
        "entryInstallationFree":false,
        "entryModuleName":"entry",
        "extensionAbilityInfo":[],
        "firstInstallTime":0,
        "gid":-1,
        "hapModuleInfos":[

        ],
        "hapModuleNames":[],
        "installTime":0,
        "isDifferentName":false,
        "isKeepAlive":false,
        "isNativeApp":false,
        "isPreInstallApp":false,
        "jointUserId":"",
        "label":"",
        "mainEntry":"entry",
        "maxSdkVersion":-1,
        "minCompatibleVersionCode":1000000,
        "minSdkVersion":-1,
        "moduleDirs":[],
        "moduleNames":[],
        "modulePublicDirs":[],
        "moduleResPaths":[],
        "name":"com.example.myapplication",
        "releaseType":"Beta3",
        "reqPermissionDetails":[],
        "reqPermissionStates":[],
        "reqPermissions":[],
        "seInfo":"",
        "signatureInfo":{
            "appId":"",
            "fingerprint":""
        },
        "singleton":false,
        "targetVersion":9,
        "uid":-1,
        "updateTime":0,
        "vendor":"example",
        "versionCode":1000000,
        "versionName":"1.0.0",
        "sandboxCreatorBundleName":"",
        "deviceModeDistributionPolicy": 1,
        "appSandboxPolicy":1
    },
    "baseDataDir":"",
    "baseExtensionInfos":{},
    "bundlePackInfo":{
        "packages":[
            {
                "deliveryWithInstall":true,
                "deviceType":[
                    "default",
                    "tablet"
                ],
                "moduleType":"entry",
                "name":"entry-default"
            }
        ],
        "summary":{
            "app":{
                "bundleName":"com.example.myapplication",
                "version":{
                    "code":1000000,
                    "minCompatibleVersionCode":0,
                    "name":"1.0.0"
                }
            },
            "modules":[
                {
                    "abilities":[
                        {
                            "forms":[],
                            "label":"$string:MainAbility_label",
                            "name":"MainAbility",
                            "visible":true
                        }
                    ],
                    "apiVersion":{
                        "compatible":9,
                        "releaseType":"Beta3",
                        "target":9
                    },
                    "deviceType":[
                        "default",
                        "tablet"
                    ],
                    "distro":{
                        "deliveryWithInstall":true,
                        "installationFree":false,
                        "moduleName":"entry",
                        "moduleType":"entry"
                    },
                    "extensionAbilities":[],
                    "mainAbility":"MainAbility"
                }
            ]
        }
    },
    "bundleStatus":1,
    "commonEvents":{},
    "disposedStatus":0,
    "extensionSkillInfos":{},
    "formInfos":{},
    "hqfInfos":[],
    "innerBundleUserInfos":{
        "com.example.myapplication_100":{
            "accessTokenId":537285595,
            "bundleName":"com.example.myapplication",
            "bundleUserInfo":{
                "disabledAbilities":[],
                "enabled":true,
                "userId":100
            },
            "firstInstallTime":1678677771,
            "gids":[
                20010065
            ],
            "installTime":1678677771,
            "uid":20010065,
            "updateTime":1678677771,
            "cloneInfos":{},
            "sandboxInfos":{}
        }
    },
    "innerModuleInfos":{
        "entry":{
            "abilityKeys":[
                "com.example.myapplication.entry.MainAbility"
            ],
            "colorMode":-1,
            "compileMode":"jsbundle",
            "cpuAbi":"",
            "definePermissions":[],
            "dependencies":[],
            "description":"$string:entry_desc",
            "descriptionId":16777220,
            "deviceTypes":[
                "default",
                "tablet"
            ],
            "distro":{
                "deliveryWithInstall":true,
                "installationFree":false,
                "moduleName":"entry",
                "moduleType":"entry"
            },
            "entryAbilityKey":"com.example.myapplication.entry.MainAbility",
            "extensionKeys":[],
            "extensionSkillKeys":[],
            "hapPath":"/data/app/el1/bundle/public/com.example.myapplication/entry.hap",
            "hashValue":"",
            "icon":"$media:icon",
            "iconId":16777222,
            "installationFree":false,
            "isEntry":true,
            "isLibIsolated":false,
            "isModuleJson":true,
            "isRemovable":{},
            "isStageBasedModel":true,
            "label":"$string:MainAbility_label",
            "labelId":16777219,
            "mainAbility":"MainAbility",
            "metaData":{
                "customizeData":[]
            },
            "metadata":[],
            "moduleDataDir":"",
            "moduleName":"entry",
            "modulePackage":"entry",
            "modulePath":"/data/app/el1/bundle/public/com.example.myapplication/entry",
            "moduleResPath":"/data/app/el1/bundle/public/com.example.myapplication/entry/resources.index",
            "name":"entry",
            "nativeLibraryPath":"",
            "pages":"$profile:main_pages",
            "process":"com.example.myapplication",
            "reqCapabilities":[],
            "requestPermissions":[],
            "skillKeys":[
                "com.example.myapplication.entry.MainAbility"
            ],
            "srcEntrance":"./ets/Application/MyAbilityStage.ts",
            "srcPath":"",
            "uiSyntax":"hml",
            "upgradeFlag":0,
            "virtualMachine":"ark",
            "compressNativeLibs": true,
            "nativeLibraryFileNames": [],
            "librarySupportDirectory": []
        }
    },
    "installMark":{
        "installMarkBundle":"com.example.myapplication",
        "installMarkPackage":"entry",
        "installMarkStatus":2
    },
    "isNewVersion":true,
    "isSandboxApp":false,
    "sandboxPersistentInfo":[
    ],
    "shortcutInfos":{
    },
    "skillInfos":{
        "com.example.myapplication.entry.MainAbility":[
            {
                "actions":[
                    "action.system.home"
                ],
                "entities":[
                    "entity.system.home"
                ],
                "uris":[

                ]
            }
        ]
    },
    "userId_":0,
    "uninstallState":true
})"_json;

const nlohmann::json EXTENSION_SKILL_JSON = R"([
    {
        "actions": ["ext.action.legacy"],
        "entities": [],
        "uris": [],
        "permissions": [],
        "domainVerify": false
    }
])"_json;

InnerBundleInfo CreateBundleInfoForBundleInfoV9Test(const std::string &bundleName,
    const std::string &modulePackage, const std::string &moduleName, int32_t userId, int32_t uid)
{
    InnerBundleInfo info;

    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    info.SetBaseApplicationInfo(applicationInfo);

    BundleInfo sourceBundleInfo;
    sourceBundleInfo.name = bundleName;
    info.SetBaseBundleInfo(sourceBundleInfo);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.uid = uid;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.modulePackage = modulePackage;
    innerModuleInfo.moduleName = moduleName;
    innerModuleInfo.name = moduleName;
    info.InsertInnerModuleInfo(modulePackage, innerModuleInfo);
    return info;
}

void AddAbilityAndExtensionForBundleInfoV9Test(InnerBundleInfo &info, const std::string &bundleName,
    const std::string &moduleName, const std::string &abilityName, const std::string &extensionName)
{
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.bundleName = bundleName;
    innerAbilityInfo.moduleName = moduleName;
    innerAbilityInfo.name = abilityName;
    info.InsertAbilitiesInfo(bundleName + "." + moduleName + "." + innerAbilityInfo.name, innerAbilityInfo);

    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.bundleName = bundleName;
    innerExtensionInfo.moduleName = moduleName;
    innerExtensionInfo.name = extensionName;
    info.InsertExtensionInfo(bundleName + "." + moduleName + "." + innerExtensionInfo.name, innerExtensionInfo);
}

InnerBundleInfo CreateInnerBundleInfoForBundleInfoV9Test(int32_t userId)
{
    InnerBundleInfo info;

    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);

    BundleInfo sourceBundleInfo;
    sourceBundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(sourceBundleInfo);

    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    innerBundleUserInfo.bundleUserInfo.enabled = true;
    innerBundleUserInfo.uid = BUNDLE_UID;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);

    InnerModuleInfo entryModuleInfo;
    entryModuleInfo.modulePackage = "entry.pkg";
    entryModuleInfo.moduleName = "entry";
    entryModuleInfo.name = "entry";
    entryModuleInfo.distro.moduleType = Profile::MODULE_TYPE_ENTRY;
    info.InsertInnerModuleInfo(entryModuleInfo.modulePackage, entryModuleInfo);

    InnerModuleInfo featureModuleInfo;
    featureModuleInfo.modulePackage = "feature.pkg";
    featureModuleInfo.moduleName = "feature";
    featureModuleInfo.name = "feature";
    featureModuleInfo.distro.moduleType = Profile::MODULE_TYPE_FEATURE;
    info.InsertInnerModuleInfo(featureModuleInfo.modulePackage, featureModuleInfo);

    InnerAbilityInfo entryAbilityInfo;
    entryAbilityInfo.bundleName = BUNDLE_NAME;
    entryAbilityInfo.moduleName = entryModuleInfo.moduleName;
    entryAbilityInfo.name = ".EntryAbility";
    info.InsertAbilitiesInfo(BUNDLE_NAME + "." + entryModuleInfo.moduleName + "." + entryAbilityInfo.name,
        entryAbilityInfo);

    InnerAbilityInfo featureAbilityInfo;
    featureAbilityInfo.bundleName = BUNDLE_NAME;
    featureAbilityInfo.moduleName = featureModuleInfo.moduleName;
    featureAbilityInfo.name = ".FeatureAbility";
    info.InsertAbilitiesInfo(BUNDLE_NAME + "." + featureModuleInfo.moduleName + "." + featureAbilityInfo.name,
        featureAbilityInfo);
    return info;
}
}  // namespace

class BmsBundleDataStorageDatabaseTest : public testing::Test {
public:
    BmsBundleDataStorageDatabaseTest();
    ~BmsBundleDataStorageDatabaseTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

protected:
    enum class InfoType {
        BUNDLE_INFO,
        APPLICATION_INFO,
        ABILITY_INFO,
    };
    void CheckInvalidPropDeserialize(const nlohmann::json infoJson, const InfoType infoType) const;
    void CheckOverlayModuleState(
            const InnerBundleInfo &info, const std::string &moduleName, int32_t state) const;

protected:
    nlohmann::json innerBundleInfoJson_ = R"(
        {
            "allowedAcls": [],
            "appFeature": "hos_system_app",
            "appType": 0,
            "baseAbilityInfos": {
                "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility": {
                    "extensionAbilityType": 9,
                    "priority": 0,
                    "startWindow": "",
                    "startWindowId": 0,
                    "startWindowIcon":"",
                    "startWindowIconId":0,
                    "startWindowBackground":"",
                    "startWindowBackgroundId":0,
                    "startWindowResource": {
                        "startWindowAppIconId":0,
                        "startWindowBackgroundColorId": 0,
                        "startWindowBackgroundImageFit": "Cover",
                        "startWindowBackgroundImageId": 0,
                        "startWindowBrandingImageId": 0,
                        "startWindowIllustrationId": 0
                    },
                    "supportWindowMode": [],
                    "maxWindowRatio":0,
                    "minWindowRatio":0,
                    "maxWindowWidth":0,
                    "minWindowWidth":0,
                    "maxWindowHeight":0,
                    "minWindowHeight":0,
                    "uid": -1,
                    "applicationName": "com.ohos.launcher",
                    "backgroundModes": 0,
                    "bundleName": "com.ohos.launcher",
                    "arkTSMode": "dynamic",
                    "codePath": "",
                    "compileMode": 0,
                    "configChanges": [
                    ],
                    "continuable": false,
                    "defaultFormHeight": 0,
                    "defaultFormWidth": 0,
                    "description": "$string:mainability_description",
                    "descriptionId": 218103837,
                    "deviceCapabilities": [
                    ],
                    "deviceTypes": [
                        "phone"
                    ],
                    "enabled": true,
                    "formEnabled": false,
                    "formEntity": 0,
                    "iconId": 218103847,
                    "iconPath": "$media:icon",
                    "isLauncherAbility": true,
                    "removeMissionAfterTerminate":false,
                    "allowSelfRedirect":true,
                    "excludeFromMissions":false,
                    "recoverable":false,
                    "isModuleJson": false,
                    "isNativeAbility": false,
                    "isStageBasedModel": true,
                    "kind": "page",
                    "label": "$string:entry_MainAbility",
                    "labelId": 218103828,
                    "launchMode": 0,
                    "metaData": {
                        "customizeData": [
                            {
                                "extra": "",
                                "name": "",
                                "value": ""
                            }
                        ]
                    },
                    "metadata": [
                    ],
                    "minFormHeight": 0,
                    "minFormWidth": 0,
                    "moduleName": "phone",
                    "name": "com.ohos.launcher.MainAbility",
                    "orientation": 0,
                    "package": "com.ohos.launcher",
                    "permissions": [
                    ],
                    "process": "",
                    "readPermission": "",
                    "resourcePath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher/assets/phone/resources.index",
                    "hapPath" : "",
                    "skills" : [],
                    "srcEntrance": "",
                    "srcLanguage": "ets",
                    "srcPath": "MainAbility",
                    "supportPipMode": false,
                    "targetAbility": "",
                    "theme": "",
                    "type": 1,
                    "unclearableMission": false,
                    "excludeFromDock": false,
                    "preferMultiWindowOrientation": "default",
                    "uri": "",
                    "visible": true,
                    "writePermission": "",
                    "supportExtNames": [],
                    "supportMimeTypes": [],
                    "isolationProcess": false,
                    "continueType": [],
                    "continueBundleName": [],
                    "appIndex": 0,
                    "orientationId": 0,
                    "process": ""
                },
                "com.ohos.launcher.com.ohos.launcher.recents.com.ohos.launcher.recents.MainAbility": {
                    "applicationName": "com.ohos.launcher",
                    "backgroundModes": 0,
                    "bundleName": "com.ohos.launcher",
                    "codePath": "",
                    "configChanges": [
                    ],
                    "continuable": false,
                    "defaultFormHeight": 0,
                    "defaultFormWidth": 0,
                    "description": "$string: mainability_description",
                    "descriptionId": 251658241,
                    "deviceCapabilities": [
                    ],
                    "deviceId": "",
                    "deviceTypes": [
                        "phone"
                    ],
                    "enabled": true,
                    "formEnabled": false,
                    "formEntity": 0,
                    "iconId": 251658246,
                    "iconPath": "$media: icon",
                    "isLauncherAbility": false,
                    "removeMissionAfterTerminate":false,
                    "allowSelfRedirect":true,
                    "excludeFromMissions":false,
                    "recoverable": false,
                    "isModuleJson": false,
                    "isNativeAbility": false,
                    "isStageBasedModel": true,
                    "kind": "page",
                    "label": "$string: recents_MainAbility",
                    "labelId": 251658242,
                    "launchMode": 0,
                    "libPath": "",
                    "metaData": {
                        "customizeData": [
                            {
                                "extra": "",
                                "name": "",
                                "value": ""
                            }
                        ]
                    },
                    "metadata": [
                    ],
                    "minFormHeight": 0,
                    "minFormWidth": 0,
                    "moduleName": "recents",
                    "name": "com.ohos.launcher.recents.MainAbility",
                    "orientation": 0,
                    "package": "com.ohos.launcher.recents",
                    "permissions": [
                    ],
                    "process": "",
                    "readPermission": "",
                    "resourcePath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher.recents/assets/recents/resources.index",
                    "hapPath" : "",
                    "srcEntrance": "",
                    "srcLanguage": "ets",
                    "srcPath": "MainAbility",
                    "supportPipMode": false,
                    "targetAbility": "",
                    "theme": "",
                    "type": 1,
                    "uri": "",
                    "visible": true,
                    "writePermission": "",
                    "orientationId": 0
                },
                "com.ohos.launcher.com.ohos.launcher.settings.com.ohos.launcher.settings.MainAbility": {
                    "applicationName": "com.ohos.launcher",
                    "backgroundModes": 0,
                    "bundleName": "com.ohos.launcher",
                    "codePath": "",
                    "configChanges": [
                    ],
                    "continuable": false,
                    "defaultFormHeight": 0,
                    "defaultFormWidth": 0,
                    "description": "$string: mainability_description",
                    "descriptionId": 285212677,
                    "deviceCapabilities": [
                    ],
                    "deviceId": "",
                    "deviceTypes": [
                        "phone"
                    ],
                    "enabled": true,
                    "formEnabled": false,
                    "formEntity": 0,
                    "iconId": 285212682,
                    "iconPath": "$media: icon",
                    "isLauncherAbility": false,
                    "removeMissionAfterTerminate":false,
                    "allowSelfRedirect":true,
                    "excludeFromMissions":false,
                    "recoverable": false,
                    "isModuleJson": false,
                    "isNativeAbility": false,
                    "isStageBasedModel": true,
                    "kind": "page",
                    "label": "$string: settings_MainAbility",
                    "labelId": 285212679,
                    "launchMode": 0,
                    "libPath": "",
                    "metaData": {
                        "customizeData": [
                        ]
                    },
                    "metadata": [
                    ],
                    "minFormHeight": 0,
                    "minFormWidth": 0,
                    "moduleName": "settings",
                    "name": "com.ohos.launcher.settings.MainAbility",
                    "orientation": 0,
                    "package": "com.ohos.launcher.settings",
                    "permissions": [
                    ],
                    "process": "",
                    "readPermission": "",
                    "resourcePath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher.settings/assets/settings/resources.index",
                    "hapPath" : "",
                    "srcEntrance": "",
                    "srcLanguage": "ets",
                    "srcPath": "MainAbility",
                    "supportPipMode": false,
                    "targetAbility": "",
                    "theme": "",
                    "type": 1,
                    "uri": "",
                    "visible": true,
                    "writePermission": "",
                    "orientationId": 0
                }
            },
            "baseApplicationInfo": {
                "accessTokenId": 0,
                "accessTokenIdEx": 0,
                "accessible": false,
                "allowEnableNotification": false,
                "allowAppRunWhenDeviceFirstLocked": false,
                "allowArkTsLargeHeap": false,
                "allowMultiProcess":false,
                "apiCompatibleVersion": 8,
                "compatibleMinorVersion":0,
                "compatiblePatchVersion":0,
                "apiReleaseType": "Beta1",
                "apiTargetVersion": 8,
                "targetMinorApiVersion": 1,
                "targetPatchApiVersion": 1,
                "appPrivilegeLevel": "normal",
                "hnpPackages": {},
                "appQuickFix": {
                    "bundleName": "",
                    "versionCode": 0,
                    "versionName": "",
                    "deployedAppqfInfo": {
                        "cpuAbi": "",
                        "hqfInfos": [],
                        "nativeLibraryPath": "",
                        "type": 0,
                        "versionCode": 0,
                        "versionName": ""
                    },
                    "deployingAppqfInfo": {
                        "cpuAbi": "",
                        "hqfInfos": [],
                        "nativeLibraryPath": "",
                        "type": 0,
                        "versionCode": 0,
                        "versionName": ""
                    }
                },
                "applicationReservedFlag": 0,
                "arkNativeFileAbi": "",
                "arkNativeFilePath": "",
                "asanEnabled": false,
                "bundleType": "app",
                "asanLogPath": "",
                "bundleName": "com.ohos.launcher",
                "cacheDir": "/data/app/el2/100/base/com.ohos.launcher/cache",
                "arkTSMode": "dynamic",
                "codePath": "/data/app/el1/bundle/public/com.ohos.launcher",
                "compileSdkType":"OpenHarmony",
                "compileSdkVersion":"",
                "cpuAbi": "armeabi-v7a",
                "dataBaseDir": "/data/app/el2/100/database/com.ohos.launcher",
                "dataDir": "/data/app/el2/100/base/com.ohos.launcher",
                "debug": false,
                "description": "$string: mainability_description",
                "descriptionId": 218103837,
                "descriptionResource": {
                    "bundleName": "",
                    "id": 0,
                    "moduleName": ""
                },
                "deviceId": "PHONE-001",
                "distributedNotificationEnabled": true,
                "enabled": true,
                "entityType": "unspecified",
                "entryDir": "",
                "entryModuleName": "",
                "flags": 0,
                "icon": "",
                "iconId": 218103847,
                "iconPath": "$media: icon",
                "alternateIcons": [
                    {
                        "icon": "icon",
                        "iconId": 218103847,
                        "name": "$media: icon"
                    },
                    {
                        "icon": "icon2",
                        "iconId": 218103847,
                        "name": "$media: icon"
                    }
                ],
                "iconResource": {
                    "bundleName": "",
                    "id": 0,
                    "moduleName": ""
                },
                "fingerprint":"",
                "isCompressNativeLibs": true,
                "isLauncherApp": true,
                "isSystemApp": true,
                "keepAlive": false,
                "label": "$string: entry_MainAbility",
                "labelId": 218103828,
                "labelResource": {
                    "bundleName": "",
                    "id": 0,
                    "moduleName": ""
                },
                "metaData": {
                },
                "metadata": {
                },
                "minCompatibleVersionCode": 1000000,
                "moduleInfos": [
                ],
                "moduleSourceDirs": [
                ],
                "name": "com.ohos.launcher",
                "nativeLibraryPath": "",
                "permissions": [
                ],
                "targetBundleList": [
                ],
                "isFreeInstallApp": false,
                "process": "",
                "removable": false,
                "signatureKey": "",
                "multiProjects":false,
                "singleton": false,
                "supportedModes": 0,
                "uid": -1,
                "userDataClearable": true,
                "vendor": "ohos",
                "versionCode": 1000000,
                "versionName": "1.0.0",
                "appDistributionType": "none",
                "appProvisionType": "release",
                "notarizationCredentialStatus":0,
                "appQuickFix": {
                    "bundleName": "",
                    "deployedAppqfInfo": {
                        "cpuAbi": "",
                        "hqfInfos": [],
                        "nativeLibraryPath": "",
                        "type": 0,
                        "versionCode": 0,
                        "versionName": ""
                    },
                    "deployingAppqfInfo": {
                        "cpuAbi": "",
                        "hqfInfos": [],
                        "nativeLibraryPath": "",
                        "type": 0,
                        "versionCode": 0,
                        "versionName": ""
                    },
                    "versionCode": 0,
                    "versionName": ""
                },
                "crowdtestDeadline": -1,
                "runningResourcesApply": false,
                "associatedWakeUp": false,
                "hideDesktopIcon": false,
                "formVisibleNotify": false,
                "allowCommonEvent": [],
                "assetAccessGroups":[],
                "needAppDetail": false,
                "appDetailAbilityLibraryPath": "",
                "bundleType": 0,
                "targetBundleName": "",
                "targetPriority": 0,
                "overlayState": 0,
                "resourcesApply":[],
                "GWPAsanEnabled": false,
                "tsanEnabled": false,
                "hwasanEnabled": false,
                "ubsanEnabled": false,
                "organization": "",
                "appEnvironments": [],
                "multiAppMode": {
                    "multiAppModeType":2,
                    "maxCount":5
                },
                "appIndex":0,
                "maxChildProcess": 0,
                "installSource": "unknown",
                "configuration":"",
                "curAlternateIconModuleName":"",
                "cloudFileSyncEnabled": false,
                "cloudStructuredDataSyncEnabled": false,
                "keepDataOnUninstall": false,
                "applicationFlags":1,
                "installedForAllUser": false,
                "isForceRotate": false,
                "profileable": false,
                "allowAutoControlIntent": false,
                "hasPlugin": false,
                "startMode":1,
                "appPreloadPhase":0,
                "appSignType": "none",
                "allowListenBundleChangedEvent": [],
                "sharedUID": false,
                "appUid": -1,
                "nativeChildProcessPreloadSoList": []
            },
            "baseBundleInfo": {
                "abilityInfos": [
                ],
                "appId": "com.ohos.launcher_BNtg4JBClbl92Rgc3jm/RfcAdrHXaM8F0QOiwVEhnV5ebE5jNIYnAx+weFRT3QTyUjRNdhmc2aAzWyi+5t5CoBM=",
                "compatibleVersion": 8,
                "compatibleMinorVersion":0,
                "compatiblePatchVersion":0,
                "cpuAbi": "",
                "defPermissions": [
                ],
                "description": "",
                "entryInstallationFree": true,
                "entryModuleName": "phone",
                "extensionAbilityInfo": [
                ],
                "firstInstallTime": 0,
                "gid": -1,
                "hapModuleInfos": [
                ],
                "hapModuleNames": [
                ],
                "installTime": 0,
                "isDifferentName": false,
                "isKeepAlive": false,
                "isNativeApp": false,
                "isPreInstallApp": true,
                "jointUserId": "",
                "label": "",
                "mainEntry": "com.ohos.launcher",
                "maxSdkVersion": -1,
                "minCompatibleVersionCode": 1000000,
                "minSdkVersion": -1,
                "moduleDirs": [
                ],
                "moduleNames": [
                ],
                "modulePublicDirs": [
                ],
                "moduleResPaths": [
                ],
                "name": "com.ohos.launcher",
                "overlayType": 3,
                "overlayBundleInfos": [
                ],
                "releaseType": "Beta1",
                "reqPermissionDetails": [
                ],
                "reqPermissionStates": [
                ],
                "reqPermissions": [
                ],
                "signatureInfo": {
                    "appId": "",
                    "fingerprint": "",
                    "appIdentifier": ""
                },
                "seInfo": "",
                "singleton": false,
                "targetVersion": 8,
                "targetMinorApiVersion": 1,
                "targetPatchApiVersion": 1,
                "uid": -1,
                "appUid": -1,
                "updateTime": 0,
                "appIndex": 0,
                "vendor": "ohos",
                "versionCode": 1000000,
                "versionName": "1.0.0",
                "oldAppIds":[],
                "routerArray": [],
                "isNewVersion": false,
                "buildVersion": "",
                "sandboxCreatorBundleName": "",
                "deviceModeDistributionPolicy": 1,
                "appSandboxPolicy":1
            },
            "baseExtensionInfos_": {
            },
            "bundleStatus": 1,
            "commonEvents": {
            },
            "innerSharedModuleInfos": {
            },
            "formInfos": {
                "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility": [
                ],
                "com.ohos.launcher.com.ohos.launcher.recents.com.ohos.launcher.recents.MainAbility": [
                ],
                "com.ohos.launcher.com.ohos.launcher.settings.com.ohos.launcher.settings.MainAbility": [
                ]
            },
            "gid": -1,
            "hasEntry": true,
            "innerBundleUserInfos": {
                "com.ohos.launcher_100": {
                    "accessTokenId": 537510556,
                    "bundleName": "com.ohos.launcher",
                    "bundleUserInfo": {
                        "abilities": [
                        ],
                        "disabledAbilities": [
                        ],
                        "enabled": true,
                        "userId": 100
                    },
                    "firstInstallTime": 1503988035,
                    "gids": [
                        20010012
                    ],
                    "installTime": 1503988035,
                    "uid": 20010012,
                    "updateTime": 1503988036
                }
            },
            "innerModuleInfos": {
                "com.ohos.launcher": {
                    "abilityKeys": [
                        "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility"
                    ],
                    "colorMode": -1,
                    "defPermissions": [
                    ],
                    "definePermissions": [
                    ],
                    "description": "",
                    "descriptionId": 0,
                    "deviceTypes": [
                    ],
                    "distro": {
                        "deliveryWithInstall": true,
                        "installationFree": true,
                        "moduleName": "phone",
                        "moduleType": "entry"
                    },
                    "extensionKeys": [
                    ],
                    "extensionSkillKeys": [
                    ],
                    "hapPath": "/data/app/el1/bundle/public/com.ohos.launcher/com_ohos_launcher.hap",
                    "hashValue": "",
                    "installationFree": true,
                    "isEntry": true,
                    "isModuleJson": false,
                    "isStageBasedModel": true,
                    "label": "$string: entry_MainAbility",
                    "labelId": 218103828,
                    "mainAbility": "com.ohos.launcher.MainAbility",
                    "metaData": {
                        "customizeData": [
                        ]
                    },
                    "metadata": [
                    ],
                    "moduleDataDir": "/data/app/el2/100/base/com.ohos.launcher/haps/com.ohos.launcher",
                    "moduleName": "phone",
                    "modulePackage": "com.ohos.launcher",
                    "modulePath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher",
                    "moduleResPath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher/assets/phone/resources.index",
                    "pages": "",
                    "process": "",
                    "reqCapabilities": [
                    ],
                    "requestPermissions": [
                        {
                            "name": "ohos.permission.GET_BUNDLE_INFO_PRIVILEGED",
                            "reason": "",
                            "reasonId": 0,
                            "usedScene": {
                                "abilities": [
                                ],
                                "when": ""
                            }
                        },
                        {
                            "name": "ohos.permission.INSTALL_BUNDLE",
                            "reason": "",
                            "reasonId": 0,
                            "usedScene": {
                                "abilities": [
                                ],
                                "when": ""
                            }
                        },
                        {
                            "name": "ohos.permission.LISTEN_BUNDLE_CHANGE",
                            "reason": "",
                            "reasonId": 0,
                            "usedScene": {
                                "abilities": [
                                ],
                                "when": ""
                            }
                        },
                        {
                            "name": "ohos.permission.MANAGE_MISSIONS",
                            "reason": "",
                            "reasonId": 0,
                            "usedScene": {
                                "abilities": [
                                ],
                                "when": ""
                            }
                        },
                        {
                            "name": "ohos.permission.REQUIRE_FORM",
                            "reason": "",
                            "reasonId": 0,
                            "usedScene": {
                                "abilities": [
                                ],
                                "when": ""
                            }
                        }
                    ],
                    "skillKeys": [
                        "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility"
                    ],
                    "srcEntrance": "",
                    "srcPath": "",
                    "uiSyntax": "",
                    "virtualMachine": "",
                    "compressNativeLibs": true,
                    "nativeLibraryFileNames": []
                },
                "com.ohos.launcher.recents": {
                    "abilityKeys": [
                        "com.ohos.launcher.com.ohos.launcher.recents.com.ohos.launcher.recents.MainAbility"
                    ],
                    "colorMode": -1,
                    "defPermissions": [
                    ],
                    "definePermissions": [
                    ],
                    "description": "",
                    "descriptionId": 0,
                    "deviceTypes": [
                    ],
                    "distro": {
                        "deliveryWithInstall": true,
                        "installationFree": true,
                        "moduleName": "recents",
                        "moduleType": "feature"
                    },
                    "extensionKeys": [
                    ],
                    "extensionSkillKeys": [
                    ],
                    "hapPath": "/data/app/el1/bundle/public/com.ohos.launcher/com_ohos_launcher_recents.hap",
                    "hashValue": "",
                    "installationFree": true,
                    "isEntry": false,
                    "isModuleJson": false,
                    "isStageBasedModel": true,
                    "label": "",
                    "labelId": 0,
                    "mainAbility": "com.ohos.launcher.recents.MainAbility",
                    "metaData": {
                        "customizeData": [
                        ]
                    },
                    "metadata": [
                    ],
                    "moduleDataDir": "/data/app/el2/100/base/com.ohos.launcher/haps/com.ohos.launcher.recents",
                    "moduleName": "recents",
                    "modulePackage": "com.ohos.launcher.recents",
                    "modulePath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher.recents",
                    "moduleResPath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher.recents/assets/recents/resources.index",
                    "pages": "",
                    "process": "",
                    "reqCapabilities": [
                    ],
                    "requestPermissions": [
                    ],
                    "skillKeys": [
                        "com.ohos.launcher.com.ohos.launcher.recents.com.ohos.launcher.recents.MainAbility"
                    ],
                    "srcEntrance": "",
                    "srcPath": "",
                    "uiSyntax": "",
                    "virtualMachine": "",
                    "compressNativeLibs": true,
                    "nativeLibraryFileNames": []
                },
                "com.ohos.launcher.settings": {
                    "abilityKeys": [
                        "com.ohos.launcher.com.ohos.launcher.settings.com.ohos.launcher.settings.MainAbility"
                    ],
                    "colorMode": -1,
                    "defPermissions": [
                    ],
                    "definePermissions": [
                    ],
                    "description": "",
                    "descriptionId": 0,
                    "deviceTypes": [
                    ],
                    "distro": {
                        "deliveryWithInstall": true,
                        "installationFree": true,
                        "moduleName": "settings",
                        "moduleType": "feature"
                    },
                    "extensionKeys": [
                    ],
                    "extensionSkillKeys": [
                    ],
                    "hapPath": "/data/app/el1/bundle/public/com.ohos.launcher/com_ohos_launcher_settings.hap",
                    "hashValue": "",
                    "installationFree": true,
                    "isEntry": false,
                    "isModuleJson": false,
                    "isStageBasedModel": true,
                    "label": "",
                    "labelId": 0,
                    "mainAbility": "com.ohos.launcher.settings.MainAbility",
                    "metaData": {
                        "customizeData": [
                        ]
                    },
                    "metadata": [
                    ],
                    "moduleDataDir": "/data/app/el2/100/base/com.ohos.launcher/haps/com.ohos.launcher.settings",
                    "moduleName": "settings",
                    "modulePackage": "com.ohos.launcher.settings",
                    "modulePath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher.settings",
                    "moduleResPath": "/data/app/el1/bundle/public/com.ohos.launcher/com.ohos.launcher.settings/assets/settings/resources.index",
                    "pages": "",
                    "process": "",
                    "reqCapabilities": [
                    ],
                    "requestPermissions": [
                    ],
                    "skillKeys": [
                        "com.ohos.launcher.com.ohos.launcher.settings.com.ohos.launcher.settings.MainAbility"
                    ],
                    "srcEntrance": "",
                    "srcPath": "",
                    "uiSyntax": "",
                    "virtualMachine": "",
                    "compressNativeLibs": true,
                    "nativeLibraryFileNames": []
                }
            },
            "installMark": {
                "installMarkBundle": "com.ohos.launcher",
                "installMarkPackage": "com.ohos.launcher.settings",
                "installMarkStatus": 2
            },
            "isNewVersion_": false,
            "isSupportBackup": false,
            "mainAbility": "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility",
            "mainAbilityName": "com.ohos.launcher.MainAbility",
            "shortcutInfos": {
            },
            "skillInfos": {
                "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility": [
                    {
                        "actions": [
                            "action.system.home",
                            "com.ohos.action.main"
                        ],
                        "entities": [
                            "entity.system.home",
                            "flag.home.intent.from.system"
                        ],
                        "uris": [
                        ]
                    }
                ],
                "com.ohos.launcher.com.ohos.launcher.recents.com.ohos.launcher.recents.MainAbility": [
                ],
                "com.ohos.launcher.com.ohos.launcher.settings.com.ohos.launcher.settings.MainAbility": [
                ]
            },
            "uid": -1,
            "userId_": 100,
            "provisionMetadatas": {},
            "innerSharedBundleModuleInfos": {}
        }
    )"_json;

    nlohmann::json moduleInfoJson_ = R"(
        {
            "moduleName": "entry",
            "moduleSourceDir": "",
            "preloads": []
        }
    )"_json;

    nlohmann::json metadataJson_ = R"(
        {
            "name": "test_metadata",
            "resource": "$profile:backup_config",
            "value": "$string: test_metadata_value",
            "valueId": 218104525
        }
    )"_json;

    nlohmann::json firstInstallBundleInfoJson_ = R"(
        {
            "firstInstallTime": 1501953431745
        }
    )"_json;
    const std::string BASE_ABILITY_INFO = "baseAbilityInfos";
    // need modify with innerBundleInfoJson_
    const std::string abilityName = "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility";
    const std::string BASE_BUNDLE_INFO = "baseBundleInfo";
    const std::string BASE_APPLICATION_INFO = "baseApplicationInfo";
    const std::string NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST = "nativeChildProcessPreloadSoList";
    const std::string CALLER_NAME_UT = "ut";
};

BmsBundleDataStorageDatabaseTest::BmsBundleDataStorageDatabaseTest()
{}

BmsBundleDataStorageDatabaseTest::~BmsBundleDataStorageDatabaseTest()
{}

void BmsBundleDataStorageDatabaseTest::CheckInvalidPropDeserialize(
    const nlohmann::json infoJson, const InfoType infoType) const
{
    APP_LOGI("deserialize infoJson = %{public}s", infoJson.dump().c_str());
    nlohmann::json innerBundleInfoJson;
    nlohmann::json bundleInfoJson = innerBundleInfoJson_.at(BASE_BUNDLE_INFO);

    switch (infoType) {
        case InfoType::BUNDLE_INFO: {
            bundleInfoJson = infoJson;
            BundleInfo bundleInfo = infoJson;
            break;
        }
        case InfoType::APPLICATION_INFO: {
            bundleInfoJson["appInfo"] = infoJson;
            ApplicationInfo applicationInfo = infoJson;
            break;
        }
        case InfoType::ABILITY_INFO: {
            bundleInfoJson["abilityInfos"].push_back(infoJson);
            AbilityInfo abilityInfo = infoJson;
            break;
        }
        default:
            break;
    }

    innerBundleInfoJson["baseBundleInfo"] = bundleInfoJson;
    InnerBundleInfo fromJsonInfo;
    EXPECT_FALSE(fromJsonInfo.FromJson(innerBundleInfoJson));
}

void BmsBundleDataStorageDatabaseTest::CheckOverlayModuleState(
    const InnerBundleInfo &info, const std::string &moduleName, int32_t state) const
{
    for (auto &innerUserInfo : info.GetInnerBundleUserInfos()) {
        auto &overlayStates = innerUserInfo.second.bundleUserInfo.overlayModulesState;
        std::any_of(overlayStates.begin(), overlayStates.end(), [&moduleName, &state](auto &item) {
            if (item.find(moduleName + Constants::FILE_UNDERLINE) == std::string::npos) {
                EXPECT_FALSE(true);
                return false;
            }
            EXPECT_EQ(item, MODULE_STATE_0);
            return true;
        });
    }
}

void BmsBundleDataStorageDatabaseTest::SetUpTestCase()
{}

void BmsBundleDataStorageDatabaseTest::TearDownTestCase()
{}

void BmsBundleDataStorageDatabaseTest::SetUp()
{}

void BmsBundleDataStorageDatabaseTest::TearDown()
{}

template<typename T>
T MakeExtensionInfo()
{
    T info;
    info.bundleName = BUNDLE_NAME_VAL;
    info.moduleName = MODULE_NAME_VAL;
    info.name = NAME_VAL;
    info.srcEntrance = SRC_ENTRANCE_VAL;
    info.icon = ICON_VAL;
    info.iconId = ICON_ID_VAL;
    info.label = LABEL_VAL;
    info.labelId = LABEL_ID_VAL;
    info.description = DESCRIPTION_VAL;
    info.descriptionId = DESCRIPTION_ID_VAL;
    info.priority = PRIORITY_VAL;
    info.type = static_cast<ExtensionAbilityType>(TYPE_VAL);
    info.extensionTypeName = EXT_TYPE_NAME_VAL;
    info.readPermission = READ_PERMISSION_VAL;
    info.writePermission = WRITE_PERMISSION_VAL;
    info.uri = URI_VAL;
    info.permissions = PERMISSIONS_VAL;
    info.appIdentifierAllowList = APPID_ALLOW_LIST_VAL;
    info.visible = VISIBLE_VAL;
    info.metadata = METADATA_VAL;
    info.resourcePath = RESOURCE_PATH_VAL;
    info.hapPath = HAP_PATH_VAL;
    info.enabled = ENABLED_VAL;
    info.process = PROCESS_VAL;
    info.compileMode = static_cast<CompileMode>(COMPILE_MODE_VAL);
    info.uid = UID_VAL;
    info.appIndex = APP_INDEX_VAL;
    info.needCreateSandbox = NEED_CREATE_SANDBOX_VAL;
    info.dataGroupIds = DATA_GROUP_IDS_VAL;
    info.validDataGroupIds = VALID_DATA_GROUP_IDS_VAL;
    info.customProcess = CUSTOM_PROCESS_VAL;
    info.isolationProcess = ISOLATION_PROCESS_VAL;
    info.skipAbilityStageLifecycle = SKIP_ABILITY_STAGE_LIFECYCLE_VAL;
    info.arkTSMode = ARKTS_MODE_VAL;
    return info;
}

nlohmann::json MakeExtensionJson()
{
    nlohmann::json jsonObject = {
        {Constants::BUNDLE_NAME, BUNDLE_NAME_VAL},
        {Constants::MODULE_NAME, MODULE_NAME_VAL},
        {Constants::NAME, NAME_VAL},
        {Constants::SRC_ENTRANCE, SRC_ENTRANCE_VAL},
        {Constants::ICON, ICON_VAL},
        {Constants::ICON_ID, ICON_ID_VAL},
        {Constants::LABEL, LABEL_VAL},
        {Constants::LABEL_ID, LABEL_ID_VAL},
        {Constants::DESCRIPTION, DESCRIPTION_VAL},
        {Constants::DESCRIPTION_ID, DESCRIPTION_ID_VAL},
        {Constants::PRIORITY, PRIORITY_VAL},
        {Constants::TYPE, TYPE_VAL},
        {Constants::EXTENSION_TYPE_NAME, EXT_TYPE_NAME_VAL},
        {Constants::READ_PERMISSION, READ_PERMISSION_VAL},
        {Constants::WRITE_PERMISSION, WRITE_PERMISSION_VAL},
        {Constants::URI, URI_VAL},
        {Constants::PERMISSIONS, PERMISSIONS_VAL},
        {Constants::APPIDENTIFIER_ALLOW_LIST, APPID_ALLOW_LIST_VAL},
        {Constants::VISIBLE, VISIBLE_VAL},
        {Constants::META_DATA, METADATA_VAL},
        {Constants::RESOURCE_PATH, RESOURCE_PATH_VAL},
        {Constants::HAP_PATH, HAP_PATH_VAL},
        {Constants::ENABLED, ENABLED_VAL},
        {Constants::PROCESS, PROCESS_VAL},
        {Constants::COMPILE_MODE, COMPILE_MODE_VAL},
        {Constants::UID, UID_VAL},
        {Constants::APP_INDEX, APP_INDEX_VAL},
        {Constants::NEED_CREATE_SANDBOX, NEED_CREATE_SANDBOX_VAL},
        {Constants::DATA_GROUP_IDS, DATA_GROUP_IDS_VAL},
        {Constants::VALID_DATA_GROUP_IDS, VALID_DATA_GROUP_IDS_VAL},
        {Constants::CUSTOM_PROCESS, CUSTOM_PROCESS_VAL},
        {Constants::ISOLATION_PROCESS, ISOLATION_PROCESS_VAL},
        {Constants::SKIP_ABILITY_STAGE_LIFECYCLE, SKIP_ABILITY_STAGE_LIFECYCLE_VAL},
        {Constants::ARKTS_MODE, ARKTS_MODE_VAL}
    };
    return jsonObject;
}

template<typename T>
void CheckExtensionInfo(const T& info)
{
    EXPECT_EQ(info.bundleName, BUNDLE_NAME_VAL);
    EXPECT_EQ(info.moduleName, MODULE_NAME_VAL);
    EXPECT_EQ(info.name, NAME_VAL);
    EXPECT_EQ(info.srcEntrance, SRC_ENTRANCE_VAL);
    EXPECT_EQ(info.icon, ICON_VAL);
    EXPECT_EQ(info.iconId, ICON_ID_VAL);
    EXPECT_EQ(info.label, LABEL_VAL);
    EXPECT_EQ(info.labelId, LABEL_ID_VAL);
    EXPECT_EQ(info.description, DESCRIPTION_VAL);
    EXPECT_EQ(info.descriptionId, DESCRIPTION_ID_VAL);
    EXPECT_EQ(info.priority, PRIORITY_VAL);
    EXPECT_EQ(static_cast<int32_t>(info.type), TYPE_VAL);
    EXPECT_EQ(info.extensionTypeName, EXT_TYPE_NAME_VAL);
    EXPECT_EQ(info.readPermission, READ_PERMISSION_VAL);
    EXPECT_EQ(info.writePermission, WRITE_PERMISSION_VAL);
    EXPECT_EQ(info.uri, URI_VAL);
    EXPECT_EQ(info.permissions, PERMISSIONS_VAL);
    EXPECT_EQ(info.appIdentifierAllowList, APPID_ALLOW_LIST_VAL);
    EXPECT_EQ(info.visible, VISIBLE_VAL);
    EXPECT_EQ(info.enabled, ENABLED_VAL);
    EXPECT_EQ(info.resourcePath, RESOURCE_PATH_VAL);
    EXPECT_EQ(info.hapPath, HAP_PATH_VAL);
    EXPECT_EQ(info.process, PROCESS_VAL);
    EXPECT_EQ(static_cast<int32_t>(info.compileMode), COMPILE_MODE_VAL);
    EXPECT_EQ(info.uid, UID_VAL);
    EXPECT_EQ(info.appIndex, APP_INDEX_VAL);
    EXPECT_EQ(info.needCreateSandbox, NEED_CREATE_SANDBOX_VAL);
    EXPECT_EQ(info.dataGroupIds, DATA_GROUP_IDS_VAL);
    EXPECT_EQ(info.validDataGroupIds, VALID_DATA_GROUP_IDS_VAL);
    EXPECT_EQ(info.customProcess, CUSTOM_PROCESS_VAL);
    EXPECT_EQ(info.isolationProcess, ISOLATION_PROCESS_VAL);
    EXPECT_EQ(info.skipAbilityStageLifecycle, SKIP_ABILITY_STAGE_LIFECYCLE_VAL);
    EXPECT_EQ(info.arkTSMode, ARKTS_MODE_VAL);
}

void CheckExtensionJson(const nlohmann::json& jsonObject)
{
    EXPECT_EQ(jsonObject[Constants::BUNDLE_NAME], BUNDLE_NAME_VAL);
    EXPECT_EQ(jsonObject[Constants::MODULE_NAME], MODULE_NAME_VAL);
    EXPECT_EQ(jsonObject[Constants::NAME], NAME_VAL);
    EXPECT_EQ(jsonObject[Constants::SRC_ENTRANCE], SRC_ENTRANCE_VAL);
    EXPECT_EQ(jsonObject[Constants::ICON], ICON_VAL);
    EXPECT_EQ(jsonObject[Constants::ICON_ID], ICON_ID_VAL);
    EXPECT_EQ(jsonObject[Constants::LABEL], LABEL_VAL);
    EXPECT_EQ(jsonObject[Constants::LABEL_ID], LABEL_ID_VAL);
    EXPECT_EQ(jsonObject[Constants::DESCRIPTION], DESCRIPTION_VAL);
    EXPECT_EQ(jsonObject[Constants::DESCRIPTION_ID], DESCRIPTION_ID_VAL);
    EXPECT_EQ(jsonObject[Constants::PRIORITY], PRIORITY_VAL);
    EXPECT_EQ(jsonObject[Constants::TYPE], TYPE_VAL);
    EXPECT_EQ(jsonObject[Constants::EXTENSION_TYPE_NAME], EXT_TYPE_NAME_VAL);
    EXPECT_EQ(jsonObject[Constants::READ_PERMISSION], READ_PERMISSION_VAL);
    EXPECT_EQ(jsonObject[Constants::WRITE_PERMISSION], WRITE_PERMISSION_VAL);
    EXPECT_EQ(jsonObject[Constants::URI], URI_VAL);
    EXPECT_EQ(jsonObject[Constants::PERMISSIONS], PERMISSIONS_VAL);
    EXPECT_EQ(jsonObject[Constants::APPIDENTIFIER_ALLOW_LIST], APPID_ALLOW_LIST_VAL);
    EXPECT_EQ(jsonObject[Constants::VISIBLE], VISIBLE_VAL);
    EXPECT_EQ(jsonObject[Constants::META_DATA], METADATA_VAL);
    EXPECT_EQ(jsonObject[Constants::RESOURCE_PATH], RESOURCE_PATH_VAL);
    EXPECT_EQ(jsonObject[Constants::HAP_PATH], HAP_PATH_VAL);
    EXPECT_EQ(jsonObject[Constants::ENABLED], ENABLED_VAL);
    EXPECT_EQ(jsonObject[Constants::PROCESS], PROCESS_VAL);
    EXPECT_EQ(jsonObject[Constants::COMPILE_MODE], COMPILE_MODE_VAL);
    EXPECT_EQ(jsonObject[Constants::UID], UID_VAL);
    EXPECT_EQ(jsonObject[Constants::APP_INDEX], APP_INDEX_VAL);
    EXPECT_EQ(jsonObject[Constants::NEED_CREATE_SANDBOX], NEED_CREATE_SANDBOX_VAL);
    EXPECT_EQ(jsonObject[Constants::DATA_GROUP_IDS], DATA_GROUP_IDS_VAL);
    EXPECT_EQ(jsonObject[Constants::VALID_DATA_GROUP_IDS], VALID_DATA_GROUP_IDS_VAL);
    EXPECT_EQ(jsonObject[Constants::CUSTOM_PROCESS], CUSTOM_PROCESS_VAL);
    EXPECT_EQ(jsonObject[Constants::ISOLATION_PROCESS], ISOLATION_PROCESS_VAL);
    EXPECT_EQ(jsonObject[Constants::SKIP_ABILITY_STAGE_LIFECYCLE], SKIP_ABILITY_STAGE_LIFECYCLE_VAL);
    EXPECT_EQ(jsonObject[Constants::ARKTS_MODE], ARKTS_MODE_VAL);
}

template<typename T>
T MakeAbilityInfo()
{
    T info;
    info.name = ABILITY_NAME;
    info.label = ABILITY_LABEL;
    info.description = ABILITY_DESCRIPTION;
    info.iconPath = ABILITY_ICON_PATH;
    info.labelId = ABILITY_LABEL_ID;
    info.descriptionId = ABILITY_DESCRIPTION_ID;
    info.iconId = ABILITY_ICON_ID;
    info.theme = ABILITY_THEME;
    info.visible = ABILITY_VISIBLE;
    info.kind = ABILITY_KIND;
    info.type = ABILITY_TYPE;
    info.extensionAbilityType = ABILITY_EXTENSION_ABILITY_TYPE;
    info.orientation = ABILITY_ORIENTATION;
    info.launchMode = ABILITY_LAUNCH_MODE;
    info.srcPath = ABILITY_SRC_PATH;
    info.srcLanguage = ABILITY_SRC_LANGUAGE;
    info.arkTSMode = ABILITY_ARKTS_MODE;
    info.permissions = ABILITY_PERMISSIONS;
    info.process = ABILITY_PROCESS;
    info.deviceTypes = ABILITY_DEVICE_TYPES;
    info.deviceCapabilities = ABILITY_DEVICE_CAPABILITIES;
    info.uri = ABILITY_URI;
    info.targetAbility = ABILITY_TARGET_ABILITY;
    info.isLauncherAbility = ABILITY_IS_LAUNCHER_ABILITY;
    info.isNativeAbility = ABILITY_IS_NATIVE_ABILITY;
    info.enabled = ABILITY_ENABLED;
    info.supportPipMode = ABILITY_SUPPORT_PIP_MODE;
    info.formEnabled = ABILITY_FORM_ENABLED;
    info.readPermission = ABILITY_READ_PERMISSION;
    info.writePermission = ABILITY_WRITE_PERMISSION;
    info.configChanges = ABILITY_CONFIG_CHANGES;
    info.formEntity = ABILITY_FORM_ENTITY;
    info.minFormHeight = ABILITY_MIN_FORM_HEIGHT;
    info.defaultFormHeight = ABILITY_DEFAULT_FORM_HEIGHT;
    info.minFormWidth = ABILITY_MIN_FORM_WIDTH;
    info.defaultFormWidth = ABILITY_DEFAULT_FORM_WIDTH;
    info.backgroundModes = ABILITY_BACKGROUND_MODES;
    info.package = ABILITY_PACKAGE;
    info.bundleName = ABILITY_BUNDLE_NAME;
    info.moduleName = ABILITY_MODULE_NAME;
    info.applicationName = ABILITY_APPLICATION_NAME;
    info.codePath = ABILITY_CODE_PATH;
    info.resourcePath = ABILITY_RESOURCE_PATH;
    info.hapPath = ABILITY_HAP_PATH;
    info.srcEntrance = ABILITY_SRC_ENTRANCE;
    info.metadata = ABILITY_METADATA;
    info.isModuleJson = ABILITY_IS_MODULE_JSON;
    info.isStageBasedModel = ABILITY_IS_STAGE_BASED_MODEL;
    info.continuable = ABILITY_CONTINUABLE;
    info.priority = ABILITY_PRIORITY;
    info.startWindow = ABILITY_START_WINDOW;
    info.startWindowId = ABILITY_START_WINDOW_ID;
    info.startWindowIcon = ABILITY_START_WINDOW_ICON;
    info.startWindowIconId = ABILITY_START_WINDOW_ICON_ID;
    info.startWindowBackground = ABILITY_START_WINDOW_BACKGROUND;
    info.startWindowBackgroundId = ABILITY_START_WINDOW_BACKGROUND_ID;
    info.removeMissionAfterTerminate = ABILITY_REMOVE_MISSION_AFTER_TERMINATE;
    info.allowSelfRedirect = ABILITY_ALLOW_SELF_REDIRECT;
    info.compileMode = ABILITY_COMPILE_MODE;
    info.windowModes = ABILITY_WINDOW_MODES;
    info.maxWindowWidth = ABILITY_MAX_WINDOW_WIDTH;
    info.minWindowWidth = ABILITY_MIN_WINDOW_WIDTH;
    info.maxWindowHeight = ABILITY_MAX_WINDOW_HEIGHT;
    info.minWindowHeight = ABILITY_MIN_WINDOW_HEIGHT;
    info.uid = ABILITY_UID;
    info.excludeFromMissions = ABILITY_EXCLUDE_FROM_MISSIONS;
    info.unclearableMission = ABILITY_UNCLEARABLE_MISSION;
    info.excludeFromDock = ABILITY_EXCLUDE_FROM_DOCK;
    info.preferMultiWindowOrientation = ABILITY_PREFER_MULTI_WINDOW_ORIENTATION;
    info.recoverable = ABILITY_RECOVERABLE;
    info.supportExtNames = ABILITY_SUPPORT_EXT_NAMES;
    info.supportMimeTypes = ABILITY_SUPPORT_MIME_TYPES;
    info.isolationProcess = ABILITY_ISOLATION_PROCESS;
    info.continueType = ABILITY_CONTINUE_TYPE;
    info.continueBundleNames = ABILITY_CONTINUE_BUNDLE_NAMES;
    info.skills = ABILITY_SKILLS;
    info.appIndex = ABILITY_APP_INDEX;
    info.orientationId = ABILITY_ORIENTATION_ID;
    info.maxWindowRatio = ABILITY_MAX_WINDOW_RATIO;
    info.minWindowRatio = ABILITY_MIN_WINDOW_RATIO;
    return info;
}

nlohmann::json MakeAbilityJson()
{
    nlohmann::json jsonObject = {
        {Constants::NAME, ABILITY_NAME},
        {Constants::LABEL, ABILITY_LABEL},
        {Constants::DESCRIPTION, ABILITY_DESCRIPTION},
        {JSON_KEY_ICON_PATH, ABILITY_ICON_PATH},
        {Constants::LABEL_ID, ABILITY_LABEL_ID},
        {Constants::DESCRIPTION_ID, ABILITY_DESCRIPTION_ID},
        {Constants::ICON_ID, ABILITY_ICON_ID},
        {JSON_KEY_THEME, ABILITY_THEME},
        {Constants::VISIBLE, ABILITY_VISIBLE},
        {JSON_KEY_KIND, ABILITY_KIND},
        {Constants::TYPE, ABILITY_TYPE},
        {JSON_KEY_EXTENSION_ABILITY_TYPE, ABILITY_EXTENSION_ABILITY_TYPE},
        {JSON_KEY_ORIENTATION, ABILITY_ORIENTATION},
        {JSON_KEY_LAUNCH_MODE, ABILITY_LAUNCH_MODE},
        {JSON_KEY_SRC_PATH, ABILITY_SRC_PATH},
        {JSON_KEY_SRC_LANGUAGE, ABILITY_SRC_LANGUAGE},
        {Constants::ARKTS_MODE, ABILITY_ARKTS_MODE},
        {Constants::PERMISSIONS, nlohmann::json::array()},
        {Constants::PROCESS, ABILITY_PROCESS},
        {JSON_KEY_DEVICE_TYPES, nlohmann::json::array()},
        {JSON_KEY_DEVICE_CAPABILITIES, nlohmann::json::array()},
        {Constants::URI, ABILITY_URI},
        {JSON_KEY_TARGET_ABILITY, ABILITY_TARGET_ABILITY},
        {JSON_KEY_IS_LAUNCHER_ABILITY, ABILITY_IS_LAUNCHER_ABILITY},
        {JSON_KEY_IS_NATIVE_ABILITY, ABILITY_IS_NATIVE_ABILITY},
        {Constants::ENABLED, ABILITY_ENABLED},
        {JSON_KEY_SUPPORT_PIP_MODE, ABILITY_SUPPORT_PIP_MODE},
        {JSON_KEY_FORM_ENABLED, ABILITY_FORM_ENABLED},
        {Constants::READ_PERMISSION, ABILITY_READ_PERMISSION},
        {Constants::WRITE_PERMISSION, ABILITY_WRITE_PERMISSION},
        {JSON_KEY_CONFIG_CHANGES, nlohmann::json::array()},
        {JSON_KEY_FORM_ENTITY, ABILITY_FORM_ENTITY},
        {JSON_KEY_MIN_FORM_HEIGHT, ABILITY_MIN_FORM_HEIGHT},
        {JSON_KEY_DEFAULT_FORM_HEIGHT, ABILITY_DEFAULT_FORM_HEIGHT},
        {JSON_KEY_MIN_FORM_WIDTH, ABILITY_MIN_FORM_WIDTH},
        {JSON_KEY_DEFAULT_FORM_WIDTH, ABILITY_DEFAULT_FORM_WIDTH},
        {JSON_KEY_BACKGROUND_MODES, ABILITY_BACKGROUND_MODES},
        {JSON_KEY_PACKAGE, ABILITY_PACKAGE},
        {Constants::BUNDLE_NAME, ABILITY_BUNDLE_NAME},
        {Constants::MODULE_NAME, ABILITY_MODULE_NAME},
        {JSON_KEY_APPLICATION_NAME, ABILITY_APPLICATION_NAME},
        {JSON_KEY_CODE_PATH, ABILITY_CODE_PATH},
        {Constants::RESOURCE_PATH, ABILITY_RESOURCE_PATH},
        {Constants::HAP_PATH, ABILITY_HAP_PATH},
        {Constants::SRC_ENTRANCE, ABILITY_SRC_ENTRANCE},
        {Constants::META_DATA, nlohmann::json::array()},
        {JSON_KEY_IS_MODULE_JSON, ABILITY_IS_MODULE_JSON},
        {JSON_KEY_IS_STAGE_BASED_MODEL, ABILITY_IS_STAGE_BASED_MODEL},
        {JSON_KEY_IS_CONTINUABLE, ABILITY_CONTINUABLE},
        {Constants::PRIORITY, ABILITY_PRIORITY},
        {JSON_KEY_START_WINDOW, ABILITY_START_WINDOW},
        {JSON_KEY_START_WINDOW_ID, ABILITY_START_WINDOW_ID},
        {JSON_KEY_START_WINDOW_ICON, ABILITY_START_WINDOW_ICON},
        {JSON_KEY_START_WINDOW_ICON_ID, ABILITY_START_WINDOW_ICON_ID},
        {JSON_KEY_START_WINDOW_BACKGROUND, ABILITY_START_WINDOW_BACKGROUND},
        {JSON_KEY_START_WINDOW_BACKGROUND_ID, ABILITY_START_WINDOW_BACKGROUND_ID},
        {JSON_KEY_REMOVE_MISSION_AFTER_TERMINATE, ABILITY_REMOVE_MISSION_AFTER_TERMINATE},
        {Constants::COMPILE_MODE, ABILITY_COMPILE_MODE},
        {JSON_KEY_SUPPORT_WINDOW_MODE, nlohmann::json::array()},
        {JSON_KEY_MAX_WINDOW_WIDTH, ABILITY_MAX_WINDOW_WIDTH},
        {JSON_KEY_MIN_WINDOW_WIDTH, ABILITY_MIN_WINDOW_WIDTH},
        {JSON_KEY_MAX_WINDOW_HEIGHT, ABILITY_MAX_WINDOW_HEIGHT},
        {JSON_KEY_MIN_WINDOW_HEIGHT, ABILITY_MIN_WINDOW_HEIGHT},
        {Constants::UID, ABILITY_UID},
        {JSON_KEY_EXCLUDE_FROM_MISSIONS, ABILITY_EXCLUDE_FROM_MISSIONS},
        {JSON_KEY_UNCLEARABLE_MISSION, ABILITY_UNCLEARABLE_MISSION},
        {JSON_KEY_EXCLUDE_FROM_DOCK_MISSION, ABILITY_EXCLUDE_FROM_DOCK},
        {JSON_KEY_PREFER_MULTI_WINDOW_ORIENTATION_MISSION, ABILITY_PREFER_MULTI_WINDOW_ORIENTATION},
        {JSON_KEY_RECOVERABLE, ABILITY_RECOVERABLE},
        {JSON_KEY_SUPPORT_EXT_NAMES, nlohmann::json::array()},
        {JSON_KEY_SUPPORT_MIME_TYPES, nlohmann::json::array()},
        {JSON_KEY_ISOLATION_PROCESS, ABILITY_ISOLATION_PROCESS},
        {JSON_KEY_CONTINUE_TYPE, nlohmann::json::array()},
        {JSON_KEY_CONTINUE_BUNDLE_NAME, nlohmann::json::array()},
        {Constants::SKILLS, nlohmann::json::array()},
        {Constants::APP_INDEX, ABILITY_APP_INDEX},
        {JSON_KEY_ORIENTATION_ID, ABILITY_ORIENTATION_ID},
        {JSON_KEY_MAX_WINDOW_RATIO, ABILITY_MAX_WINDOW_RATIO},
        {JSON_KEY_MIN_WINDOW_RATIO, ABILITY_MIN_WINDOW_RATIO}
    };
    return jsonObject;
}

template<typename T>
void CheckAbilityInfo(const T& info)
{
    EXPECT_EQ(info.name, ABILITY_NAME);
    EXPECT_EQ(info.label, ABILITY_LABEL);
    EXPECT_EQ(info.description, ABILITY_DESCRIPTION);
    EXPECT_EQ(info.iconPath, ABILITY_ICON_PATH);
    EXPECT_EQ(info.labelId, ABILITY_LABEL_ID);
    EXPECT_EQ(info.descriptionId, ABILITY_DESCRIPTION_ID);
    EXPECT_EQ(info.iconId, ABILITY_ICON_ID);
    EXPECT_EQ(info.theme, ABILITY_THEME);
    EXPECT_EQ(info.visible, ABILITY_VISIBLE);
    EXPECT_EQ(info.kind, ABILITY_KIND);
    EXPECT_EQ(info.type, ABILITY_TYPE);
    EXPECT_EQ(info.extensionAbilityType, ABILITY_EXTENSION_ABILITY_TYPE);
    EXPECT_EQ(info.orientation, ABILITY_ORIENTATION);
    EXPECT_EQ(info.launchMode, ABILITY_LAUNCH_MODE);
    EXPECT_EQ(info.srcPath, ABILITY_SRC_PATH);
    EXPECT_EQ(info.srcLanguage, ABILITY_SRC_LANGUAGE);
    EXPECT_EQ(info.arkTSMode, ABILITY_ARKTS_MODE);
    EXPECT_EQ(info.permissions.size(), 0);
    EXPECT_EQ(info.process, ABILITY_PROCESS);
    EXPECT_EQ(info.deviceTypes.size(), 0);
    EXPECT_EQ(info.deviceCapabilities.size(), 0);
    EXPECT_EQ(info.uri, ABILITY_URI);
    EXPECT_EQ(info.targetAbility, ABILITY_TARGET_ABILITY);
    EXPECT_EQ(info.isLauncherAbility, ABILITY_IS_LAUNCHER_ABILITY);
    EXPECT_EQ(info.isNativeAbility, ABILITY_IS_NATIVE_ABILITY);
    EXPECT_EQ(info.enabled, ABILITY_ENABLED);
    EXPECT_EQ(info.supportPipMode, ABILITY_SUPPORT_PIP_MODE);
    EXPECT_EQ(info.formEnabled, ABILITY_FORM_ENABLED);
    EXPECT_EQ(info.readPermission, ABILITY_READ_PERMISSION);
    EXPECT_EQ(info.writePermission, ABILITY_WRITE_PERMISSION);
    EXPECT_EQ(info.configChanges.size(), 0);
    EXPECT_EQ(info.formEntity, ABILITY_FORM_ENTITY);
    EXPECT_EQ(info.minFormHeight, ABILITY_MIN_FORM_HEIGHT);
    EXPECT_EQ(info.defaultFormHeight, ABILITY_DEFAULT_FORM_HEIGHT);
    EXPECT_EQ(info.minFormWidth, ABILITY_MIN_FORM_WIDTH);
    EXPECT_EQ(info.defaultFormWidth, ABILITY_DEFAULT_FORM_WIDTH);
    EXPECT_EQ(info.backgroundModes, ABILITY_BACKGROUND_MODES);
    EXPECT_EQ(info.package, ABILITY_PACKAGE);
    EXPECT_EQ(info.bundleName, ABILITY_BUNDLE_NAME);
    EXPECT_EQ(info.moduleName, ABILITY_MODULE_NAME);
    EXPECT_EQ(info.applicationName, ABILITY_APPLICATION_NAME);
    EXPECT_EQ(info.codePath, ABILITY_CODE_PATH);
    EXPECT_EQ(info.resourcePath, ABILITY_RESOURCE_PATH);
    EXPECT_EQ(info.hapPath, ABILITY_HAP_PATH);
    EXPECT_EQ(info.srcEntrance, ABILITY_SRC_ENTRANCE);
    EXPECT_EQ(info.metadata.size(), 0);
    EXPECT_EQ(info.isModuleJson, ABILITY_IS_MODULE_JSON);
    EXPECT_EQ(info.isStageBasedModel, ABILITY_IS_STAGE_BASED_MODEL);
    EXPECT_EQ(info.continuable, ABILITY_CONTINUABLE);
    EXPECT_EQ(info.priority, ABILITY_PRIORITY);
    EXPECT_EQ(info.startWindow, ABILITY_START_WINDOW);
    EXPECT_EQ(info.startWindowId, ABILITY_START_WINDOW_ID);
    EXPECT_EQ(info.startWindowIcon, ABILITY_START_WINDOW_ICON);
    EXPECT_EQ(info.startWindowIconId, ABILITY_START_WINDOW_ICON_ID);
    EXPECT_EQ(info.startWindowBackground, ABILITY_START_WINDOW_BACKGROUND);
    EXPECT_EQ(info.startWindowBackgroundId, ABILITY_START_WINDOW_BACKGROUND_ID);
    EXPECT_EQ(info.removeMissionAfterTerminate, ABILITY_REMOVE_MISSION_AFTER_TERMINATE);
    EXPECT_EQ(info.compileMode, ABILITY_COMPILE_MODE);
    EXPECT_EQ(info.windowModes.size(), 0);
    EXPECT_EQ(info.maxWindowWidth, ABILITY_MAX_WINDOW_WIDTH);
    EXPECT_EQ(info.minWindowWidth, ABILITY_MIN_WINDOW_WIDTH);
    EXPECT_EQ(info.maxWindowHeight, ABILITY_MAX_WINDOW_HEIGHT);
    EXPECT_EQ(info.minWindowHeight, ABILITY_MIN_WINDOW_HEIGHT);
    EXPECT_EQ(info.uid, ABILITY_UID);
    EXPECT_EQ(info.excludeFromMissions, ABILITY_EXCLUDE_FROM_MISSIONS);
    EXPECT_EQ(info.unclearableMission, ABILITY_UNCLEARABLE_MISSION);
    EXPECT_EQ(info.excludeFromDock, ABILITY_EXCLUDE_FROM_DOCK);
    EXPECT_EQ(info.preferMultiWindowOrientation, ABILITY_PREFER_MULTI_WINDOW_ORIENTATION);
    EXPECT_EQ(info.recoverable, ABILITY_RECOVERABLE);
    EXPECT_EQ(info.supportExtNames.size(), 0);
    EXPECT_EQ(info.supportMimeTypes.size(), 0);
    EXPECT_EQ(info.isolationProcess, ABILITY_ISOLATION_PROCESS);
    EXPECT_EQ(info.continueType.size(), 0);
    EXPECT_EQ(info.continueBundleNames.size(), 0);
    EXPECT_EQ(info.skills.size(), 0);
    EXPECT_EQ(info.appIndex, ABILITY_APP_INDEX);
    EXPECT_EQ(info.orientationId, ABILITY_ORIENTATION_ID);
    EXPECT_EQ(info.maxWindowRatio, ABILITY_MAX_WINDOW_RATIO);
    EXPECT_EQ(info.minWindowRatio, ABILITY_MIN_WINDOW_RATIO);
}

void CheckAbilityJson(const nlohmann::json& jsonObject)
{
    EXPECT_EQ(jsonObject[Constants::NAME], ABILITY_NAME);
    EXPECT_EQ(jsonObject[Constants::LABEL], ABILITY_LABEL);
    EXPECT_EQ(jsonObject[Constants::DESCRIPTION], ABILITY_DESCRIPTION);
    EXPECT_EQ(jsonObject[JSON_KEY_ICON_PATH], ABILITY_ICON_PATH);
    EXPECT_EQ(jsonObject[Constants::LABEL_ID], ABILITY_LABEL_ID);
    EXPECT_EQ(jsonObject[Constants::DESCRIPTION_ID], ABILITY_DESCRIPTION_ID);
    EXPECT_EQ(jsonObject[Constants::ICON_ID], ABILITY_ICON_ID);
    EXPECT_EQ(jsonObject[JSON_KEY_THEME], ABILITY_THEME);
    EXPECT_EQ(jsonObject[Constants::VISIBLE], ABILITY_VISIBLE);
    EXPECT_EQ(jsonObject[JSON_KEY_KIND], ABILITY_KIND);
    EXPECT_EQ(jsonObject[Constants::TYPE], ABILITY_TYPE);
    EXPECT_EQ(jsonObject[JSON_KEY_EXTENSION_ABILITY_TYPE], ABILITY_EXTENSION_ABILITY_TYPE);
    EXPECT_EQ(jsonObject[JSON_KEY_ORIENTATION], ABILITY_ORIENTATION);
    EXPECT_EQ(jsonObject[JSON_KEY_LAUNCH_MODE], ABILITY_LAUNCH_MODE);
    EXPECT_EQ(jsonObject[JSON_KEY_SRC_PATH], ABILITY_SRC_PATH);
    EXPECT_EQ(jsonObject[JSON_KEY_SRC_LANGUAGE], ABILITY_SRC_LANGUAGE);
    EXPECT_EQ(jsonObject[Constants::ARKTS_MODE], ABILITY_ARKTS_MODE);
    EXPECT_EQ(jsonObject[Constants::PERMISSIONS].is_array() && jsonObject[Constants::PERMISSIONS].empty(), true);
    EXPECT_EQ(jsonObject[Constants::PROCESS], ABILITY_PROCESS);
    EXPECT_EQ(jsonObject[JSON_KEY_DEVICE_TYPES].is_array() && jsonObject[JSON_KEY_DEVICE_TYPES].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_DEVICE_CAPABILITIES].is_array() &&
        jsonObject[JSON_KEY_DEVICE_CAPABILITIES].empty(), true);
    EXPECT_EQ(jsonObject[Constants::URI], ABILITY_URI);
    EXPECT_EQ(jsonObject[JSON_KEY_TARGET_ABILITY], ABILITY_TARGET_ABILITY);
    EXPECT_EQ(jsonObject[JSON_KEY_IS_LAUNCHER_ABILITY], ABILITY_IS_LAUNCHER_ABILITY);
    EXPECT_EQ(jsonObject[JSON_KEY_IS_NATIVE_ABILITY], ABILITY_IS_NATIVE_ABILITY);
    EXPECT_EQ(jsonObject[Constants::ENABLED], ABILITY_ENABLED);
    EXPECT_EQ(jsonObject[JSON_KEY_SUPPORT_PIP_MODE], ABILITY_SUPPORT_PIP_MODE);
    EXPECT_EQ(jsonObject[JSON_KEY_FORM_ENABLED], ABILITY_FORM_ENABLED);
    EXPECT_EQ(jsonObject[Constants::READ_PERMISSION], ABILITY_READ_PERMISSION);
    EXPECT_EQ(jsonObject[Constants::WRITE_PERMISSION], ABILITY_WRITE_PERMISSION);
    EXPECT_EQ(jsonObject[JSON_KEY_CONFIG_CHANGES].is_array() && jsonObject[JSON_KEY_CONFIG_CHANGES].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_FORM_ENTITY], ABILITY_FORM_ENTITY);
    EXPECT_EQ(jsonObject[JSON_KEY_MIN_FORM_HEIGHT], ABILITY_MIN_FORM_HEIGHT);
    EXPECT_EQ(jsonObject[JSON_KEY_DEFAULT_FORM_HEIGHT], ABILITY_DEFAULT_FORM_HEIGHT);
    EXPECT_EQ(jsonObject[JSON_KEY_MIN_FORM_WIDTH], ABILITY_MIN_FORM_WIDTH);
    EXPECT_EQ(jsonObject[JSON_KEY_DEFAULT_FORM_WIDTH], ABILITY_DEFAULT_FORM_WIDTH);
    EXPECT_EQ(jsonObject[JSON_KEY_BACKGROUND_MODES], ABILITY_BACKGROUND_MODES);
    EXPECT_EQ(jsonObject[JSON_KEY_PACKAGE], ABILITY_PACKAGE);
    EXPECT_EQ(jsonObject[Constants::BUNDLE_NAME], ABILITY_BUNDLE_NAME);
    EXPECT_EQ(jsonObject[Constants::MODULE_NAME], ABILITY_MODULE_NAME);
    EXPECT_EQ(jsonObject[JSON_KEY_APPLICATION_NAME], ABILITY_APPLICATION_NAME);
    EXPECT_EQ(jsonObject[JSON_KEY_CODE_PATH], ABILITY_CODE_PATH);
    EXPECT_EQ(jsonObject[Constants::RESOURCE_PATH], ABILITY_RESOURCE_PATH);
    EXPECT_EQ(jsonObject[Constants::HAP_PATH], ABILITY_HAP_PATH);
    EXPECT_EQ(jsonObject[Constants::SRC_ENTRANCE], ABILITY_SRC_ENTRANCE);
    EXPECT_EQ(jsonObject[Constants::META_DATA].is_array() && jsonObject[Constants::META_DATA].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_IS_MODULE_JSON], ABILITY_IS_MODULE_JSON);
    EXPECT_EQ(jsonObject[JSON_KEY_IS_STAGE_BASED_MODEL], ABILITY_IS_STAGE_BASED_MODEL);
    EXPECT_EQ(jsonObject[JSON_KEY_IS_CONTINUABLE], ABILITY_CONTINUABLE);
    EXPECT_EQ(jsonObject[Constants::PRIORITY], ABILITY_PRIORITY);
    EXPECT_EQ(jsonObject[JSON_KEY_START_WINDOW], ABILITY_START_WINDOW);
    EXPECT_EQ(jsonObject[JSON_KEY_START_WINDOW_ID], ABILITY_START_WINDOW_ID);
    EXPECT_EQ(jsonObject[JSON_KEY_START_WINDOW_ICON], ABILITY_START_WINDOW_ICON);
    EXPECT_EQ(jsonObject[JSON_KEY_START_WINDOW_ICON_ID], ABILITY_START_WINDOW_ICON_ID);
    EXPECT_EQ(jsonObject[JSON_KEY_START_WINDOW_BACKGROUND], ABILITY_START_WINDOW_BACKGROUND);
    EXPECT_EQ(jsonObject[JSON_KEY_START_WINDOW_BACKGROUND_ID], ABILITY_START_WINDOW_BACKGROUND_ID);
    EXPECT_EQ(jsonObject[JSON_KEY_REMOVE_MISSION_AFTER_TERMINATE], ABILITY_REMOVE_MISSION_AFTER_TERMINATE);
    EXPECT_EQ(jsonObject[Constants::COMPILE_MODE], ABILITY_COMPILE_MODE);
    EXPECT_EQ(jsonObject[JSON_KEY_SUPPORT_WINDOW_MODE].is_array() &&
        jsonObject[JSON_KEY_SUPPORT_WINDOW_MODE].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_MAX_WINDOW_WIDTH], ABILITY_MAX_WINDOW_WIDTH);
    EXPECT_EQ(jsonObject[JSON_KEY_MIN_WINDOW_WIDTH], ABILITY_MIN_WINDOW_WIDTH);
    EXPECT_EQ(jsonObject[JSON_KEY_MAX_WINDOW_HEIGHT], ABILITY_MAX_WINDOW_HEIGHT);
    EXPECT_EQ(jsonObject[JSON_KEY_MIN_WINDOW_HEIGHT], ABILITY_MIN_WINDOW_HEIGHT);
    EXPECT_EQ(jsonObject[Constants::UID], ABILITY_UID);
    EXPECT_EQ(jsonObject[JSON_KEY_EXCLUDE_FROM_MISSIONS], ABILITY_EXCLUDE_FROM_MISSIONS);
    EXPECT_EQ(jsonObject[JSON_KEY_UNCLEARABLE_MISSION], ABILITY_UNCLEARABLE_MISSION);
    EXPECT_EQ(jsonObject[JSON_KEY_EXCLUDE_FROM_DOCK_MISSION], ABILITY_EXCLUDE_FROM_DOCK);
    EXPECT_EQ(jsonObject[JSON_KEY_PREFER_MULTI_WINDOW_ORIENTATION_MISSION], ABILITY_PREFER_MULTI_WINDOW_ORIENTATION);
    EXPECT_EQ(jsonObject[JSON_KEY_RECOVERABLE], ABILITY_RECOVERABLE);
    EXPECT_EQ(jsonObject[JSON_KEY_SUPPORT_EXT_NAMES].is_array() &&
        jsonObject[JSON_KEY_SUPPORT_EXT_NAMES].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_SUPPORT_MIME_TYPES].is_array() &&
        jsonObject[JSON_KEY_SUPPORT_MIME_TYPES].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_ISOLATION_PROCESS], ABILITY_ISOLATION_PROCESS);
    EXPECT_EQ(jsonObject[JSON_KEY_CONTINUE_TYPE].is_array() && jsonObject[JSON_KEY_CONTINUE_TYPE].empty(), true);
    EXPECT_EQ(jsonObject[JSON_KEY_CONTINUE_BUNDLE_NAME].is_array() &&
        jsonObject[JSON_KEY_CONTINUE_BUNDLE_NAME].empty(), true);
    EXPECT_EQ(jsonObject[Constants::SKILLS].is_array() && jsonObject[Constants::SKILLS].empty(), true);
    EXPECT_EQ(jsonObject[Constants::APP_INDEX], ABILITY_APP_INDEX);
    EXPECT_EQ(jsonObject[JSON_KEY_ORIENTATION_ID], ABILITY_ORIENTATION_ID);
    EXPECT_EQ(jsonObject[JSON_KEY_MAX_WINDOW_RATIO], ABILITY_MAX_WINDOW_RATIO);
    EXPECT_EQ(jsonObject[JSON_KEY_MIN_WINDOW_RATIO], ABILITY_MIN_WINDOW_RATIO);
}

/**
 * @tc.number: BundleInfoJsonSerializer_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.successfully serialize and deserialize all right props in BundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, BundleInfoJsonSerializer_0100, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = innerBundleInfoJson_.at(BASE_BUNDLE_INFO);
    // deserialize BundleInfo from json
    BundleInfo fromJsonInfo = sourceInfoJson;
    // serialize fromJsonInfo to json
    nlohmann::json toJsonObject = fromJsonInfo;

    EXPECT_TRUE(toJsonObject.dump() == sourceInfoJson.dump());
}

/**
 * @tc.number: BundleInfoJsonSerializer_0200
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.test can catch deserialize error for type error for name prop in BundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, BundleInfoJsonSerializer_0200, Function | SmallTest | Level1)
{
    nlohmann::json typeErrorProps;
    nlohmann::json infoJson;
    typeErrorProps["name"] = NOT_STRING_TYPE;
    typeErrorProps["label"] = NOT_STRING_TYPE;
    typeErrorProps["description"] = NOT_STRING_TYPE;
    typeErrorProps["vendor"] = NOT_STRING_TYPE;
    typeErrorProps["mainEntry"] = NOT_STRING_TYPE;
    typeErrorProps["versionName"] = NOT_STRING_TYPE;
    typeErrorProps["versionCode"] = NOT_NUMBER_TYPE;
    typeErrorProps["minSdkVersion"] = NOT_NUMBER_TYPE;

    for (nlohmann::json::iterator iter = typeErrorProps.begin(); iter != typeErrorProps.end(); iter++) {
        for (auto valueIter = iter.value().begin(); valueIter != iter.value().end(); valueIter++) {
            infoJson = innerBundleInfoJson_.at(BASE_BUNDLE_INFO);
            infoJson[iter.key()] = valueIter.value();
        }
    }
    EXPECT_EQ(infoJson[NAME], TEST_NAME);
}

/**
 * @tc.number: AbilityInfoJsonSerializer_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.successfully serialize and deserialize all right props in AbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityInfoJsonSerializer_0100, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = innerBundleInfoJson_.at(BASE_ABILITY_INFO).at(abilityName);
    // deserialize AbilityInfo from json
    AbilityInfo fromJsonInfo = sourceInfoJson;
    // serialize fromJsonInfo to json
    nlohmann::json toJsonObject = fromJsonInfo;
    EXPECT_TRUE(toJsonObject.dump() == sourceInfoJson.dump());
}

/**
 * @tc.number: AbilityInfoJsonSerializer_0200
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.test can catch deserialize error for type error for name prop in AbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityInfoJsonSerializer_0200, Function | SmallTest | Level1)
{
    nlohmann::json typeErrorProps;
    nlohmann::json infoJson;
    typeErrorProps["package"] = NOT_STRING_TYPE;
    typeErrorProps["name"] = NOT_STRING_TYPE;
    typeErrorProps["bundleName"] = NOT_STRING_TYPE;
    typeErrorProps["applicationName"] = NOT_STRING_TYPE;
    typeErrorProps["label"] = NOT_STRING_TYPE;
    typeErrorProps["description"] = NOT_STRING_TYPE;
    typeErrorProps["iconPath"] = NOT_STRING_TYPE;
    typeErrorProps["visible"] = NOT_BOOL_TYPE;
    typeErrorProps["kind"] = NOT_STRING_TYPE;
    typeErrorProps["type"] = NOT_NUMBER_TYPE;
    typeErrorProps["orientation"] = NOT_NUMBER_TYPE;
    typeErrorProps["launchMode"] = NOT_NUMBER_TYPE;
    typeErrorProps["codePath"] = NOT_STRING_TYPE;
    typeErrorProps["resourcePath"] = NOT_STRING_TYPE;
    typeErrorProps["libPath"] = NOT_STRING_TYPE;

    for (nlohmann::json::iterator iter = typeErrorProps.begin(); iter != typeErrorProps.end(); iter++) {
        for (auto valueIter = iter.value().begin(); valueIter != iter.value().end(); valueIter++) {
            APP_LOGD("deserialize check prop key = %{public}s, type = %{public}s",
                iter.key().c_str(),
                valueIter.key().c_str());
            infoJson = innerBundleInfoJson_.at(BASE_ABILITY_INFO).at(abilityName);
            infoJson[iter.key()] = valueIter.value();
        }
    }
    EXPECT_EQ(infoJson[NAME], TEST_ABILITY_NAME);
}

/**
 * @tc.number: ApplicationInfoJsonSerializer_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.successfully serialize and deserialize all right props in ApplicationInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfoJsonSerializer_0100, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = innerBundleInfoJson_.at(BASE_APPLICATION_INFO);
    // deserialize ApplicationInfo from json
    ApplicationInfo fromJsonInfo = sourceInfoJson;
    // serialize fromJsonInfo to json
    nlohmann::json toJsonObject = fromJsonInfo;
    EXPECT_TRUE(toJsonObject.dump() == sourceInfoJson.dump());

    // Old persisted records omit the field and retain the default false value.
    sourceInfoJson.erase("keepDataOnUninstall");
    ApplicationInfo oldInfo = sourceInfoJson;
    EXPECT_FALSE(oldInfo.keepDataOnUninstall);
    oldInfo.keepDataOnUninstall = true;
    nlohmann::json updatedJson = oldInfo;
    ApplicationInfo restoredInfo = updatedJson;
    EXPECT_TRUE(restoredInfo.keepDataOnUninstall);
}

/**
 * @tc.number: ApplicationInfoJsonSerializer_0300
 * @tc.name: serialize and deserialize declared nativeChildProcessPreloadSoList
 * @tc.desc: 1.applicationInfo json declares nativeChildProcessPreloadSoList
 *           2.round-trip keeps the same values and order
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfoJsonSerializer_0300, Function | SmallTest | Level1)
{
    const std::vector<std::string> expected = {"libfoo.so", "libbar.so"};
    nlohmann::json sourceInfoJson = innerBundleInfoJson_.at(BASE_APPLICATION_INFO);
    sourceInfoJson[NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST] = expected;

    ApplicationInfo fromJsonInfo = sourceInfoJson;
    EXPECT_EQ(fromJsonInfo.nativeChildProcessPreloadSoList, expected);

    nlohmann::json toJsonObject = fromJsonInfo;
    EXPECT_EQ(toJsonObject[NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST].get<std::vector<std::string>>(), expected);
    EXPECT_TRUE(toJsonObject.dump() == sourceInfoJson.dump());
}

/**
 * @tc.number: ApplicationInfoJsonSerializer_0400
 * @tc.name: deserialize application info without nativeChildProcessPreloadSoList
 * @tc.desc: 1.applicationInfo json does not declare nativeChildProcessPreloadSoList
 *           2.deserialize succeeds and the field defaults to empty list
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfoJsonSerializer_0400, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = innerBundleInfoJson_.at(BASE_APPLICATION_INFO);
    sourceInfoJson.erase(NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST);

    ApplicationInfo fromJsonInfo;
    ASSERT_NO_THROW(fromJsonInfo = sourceInfoJson);
    EXPECT_TRUE(fromJsonInfo.nativeChildProcessPreloadSoList.empty());

    nlohmann::json toJsonObject = fromJsonInfo;
    EXPECT_TRUE(toJsonObject[NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST].is_array());
    EXPECT_TRUE(toJsonObject[NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST].empty());
}

/**
 * @tc.number: ApplicationInfoJsonSerializer_0500
 * @tc.name: persist nativeChildProcessPreloadSoList through InnerBundleInfo json
 * @tc.desc: 1.inner bundle info json declares nativeChildProcessPreloadSoList
 *           2.FromJson keeps the value and ToJson writes it back
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfoJsonSerializer_0500, Function | SmallTest | Level1)
{
    const std::vector<std::string> expected = {"libfoo.so", "libbar.so"};
    nlohmann::json sourceInfoJson = innerBundleInfoJson_;
    sourceInfoJson[BASE_APPLICATION_INFO][NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST] = expected;

    InnerBundleInfo innerBundleInfo;
    EXPECT_EQ(innerBundleInfo.FromJson(sourceInfoJson), OHOS::ERR_OK);
    EXPECT_EQ(innerBundleInfo.GetBaseApplicationInfo().nativeChildProcessPreloadSoList, expected);

    nlohmann::json toJsonObject;
    innerBundleInfo.ToJson(toJsonObject);
    EXPECT_EQ(toJsonObject[BASE_APPLICATION_INFO][NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST].get<std::vector<std::string>>(),
        expected);
}

/**
 * @tc.number: ApplicationInfoJsonSerializer_0600
 * @tc.name: load old inner bundle info json without nativeChildProcessPreloadSoList
 * @tc.desc: 1.inner bundle info json does not contain nativeChildProcessPreloadSoList
 *           2.FromJson succeeds and the field defaults to empty list
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfoJsonSerializer_0600, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = innerBundleInfoJson_;
    sourceInfoJson[BASE_APPLICATION_INFO].erase(NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST);

    InnerBundleInfo innerBundleInfo;
    EXPECT_EQ(innerBundleInfo.FromJson(sourceInfoJson), OHOS::ERR_OK);
    EXPECT_TRUE(innerBundleInfo.GetBaseApplicationInfo().nativeChildProcessPreloadSoList.empty());
}

/**
 * @tc.number: ApplicationInfoJsonSerializer_0200
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.test can catch deserialize error for type error for name prop in ApplicationInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfoJsonSerializer_0200, Function | SmallTest | Level1)
{
    nlohmann::json typeErrorProps;
    nlohmann::json infoJson;
    typeErrorProps["name"] = NOT_STRING_TYPE;
    typeErrorProps["bundleName"] = NOT_STRING_TYPE;
    typeErrorProps["sandboxId"] = NOT_NUMBER_TYPE;
    typeErrorProps["signatureKey"] = NOT_STRING_TYPE;

    for (nlohmann::json::iterator iter = typeErrorProps.begin(); iter != typeErrorProps.end(); iter++) {
        for (auto valueIter = iter.value().begin(); valueIter != iter.value().end(); valueIter++) {
            APP_LOGD("deserialize check prop key = %{public}s, type = %{public}s",
                iter.key().c_str(),
                valueIter.key().c_str());
            infoJson = innerBundleInfoJson_.at(BASE_APPLICATION_INFO);
            infoJson[iter.key()] = valueIter.value();
        }
    }
    EXPECT_EQ(infoJson[NAME], TEST_NAME);
}

/**
 * @tc.number: ModuleInfoJsonSerializer_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.successfully serialize and deserialize all right props in ModuleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ModuleInfoJsonSerializer_0100, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = moduleInfoJson_;
    // deserialize ModuleInfo from json
    ModuleInfo fromJsonInfo = sourceInfoJson;
    // serialize fromJsonInfo to json
    nlohmann::json toJsonObject = fromJsonInfo;

    EXPECT_TRUE(toJsonObject.dump() == sourceInfoJson.dump());
}

/**
 * @tc.number: MetadataJsonSerializer_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.successfully serialize and deserialize all right props in Metadata
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, MetadataJsonSerializer_0100, Function | SmallTest | Level1)
{
    nlohmann::json sourceInfoJson = metadataJson_;
    // deserialize Metadata from json
    Metadata fromJsonInfo = sourceInfoJson;
    // serialize fromJsonInfo to json
    nlohmann::json toJsonObject = fromJsonInfo;
    EXPECT_TRUE(toJsonObject.dump() == sourceInfoJson.dump());
}

/**
 * @tc.number: SaveMetadata_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.successfully save a new bundle installation information for the first time
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveMetadata_0100, Function | SmallTest | Level0)
{
    Metadata metadata;
    nlohmann::json jsonObject = metadataJson_;
    from_json(jsonObject, metadata);
    EXPECT_EQ(metadata.name, "test_metadata");
    EXPECT_EQ(metadata.resource, "$profile:backup_config");
    EXPECT_EQ(metadata.value, "$string: test_metadata_value");
    EXPECT_EQ(metadata.valueId, 218104525);
}

/**
 * @tc.number: SaveMetadata_0200
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.successfully save a new bundle installation information for the first time
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveMetadata_0200, Function | SmallTest | Level0)
{
    nlohmann::json jsonObject;
    Metadata metadata;
    metadata.name = "test_metadata";
    metadata.resource = "$profile:backup_config";
    metadata.value = "$string: test_metadata_value";
    metadata.valueId = 218104525;
    to_json(jsonObject, metadata);
    EXPECT_EQ(jsonObject["name"], "test_metadata");
    EXPECT_EQ(jsonObject["resource"], "$profile:backup_config");
    EXPECT_EQ(jsonObject["value"], "$string: test_metadata_value");
    EXPECT_EQ(jsonObject["valueId"], 218104525);
}

/**
 * @tc.number: SaveFirstInstallBundle_0100
 * @tc.name: save bundle first installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.successfully save a new bundle installation information for the first time
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveFirstInstallBundle_0100, Function | SmallTest | Level0)
{
    FirstInstallBundleInfo firstInstallBundleInfo;
    firstInstallBundleInfo.firstInstallTime = 1501953461745;
    nlohmann::json jsonObject;
    to_json(jsonObject, firstInstallBundleInfo);
    EXPECT_EQ(jsonObject["firstInstallTime"], 1501953461745);
}

/**
 * @tc.number: SaveFirstInstallBundle_0200
 * @tc.name: save bundle first installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.successfully save a new bundle installation information for the first time
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveFirstInstallBundle_0200, Function | SmallTest | Level0)
{
    FirstInstallBundleInfo firstInstallBundleInfo;
    nlohmann::json jsonObject = firstInstallBundleInfoJson_;
    from_json(jsonObject, firstInstallBundleInfo);
    EXPECT_EQ(firstInstallBundleInfo.firstInstallTime, 1501953431745);
}

/**
 * @tc.number: SaveData_0100
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.successfully save a new bundle installation information for the first time
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveData_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    EXPECT_EQ(innerBundleInfo.FromJson(innerBundleInfoJson_), OHOS::ERR_OK);
}

/**
 * @tc.number: SaveData_0200
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.save a new bundle installation information fail by wrong parameter
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveData_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.ToJson(innerBundleInfoJson_);
    EXPECT_EQ(innerBundleInfo.FromJson(false), OHOS::ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP);
}

/**
 * @tc.number: SaveData_0300
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally and no saved any bundle data
 *           2.successfully save a new bundle installation information for the first time
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SaveData_0300, Function | SmallTest | Level0)
{
    nlohmann::json jsonObject;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = Constants::INVALID_UID;
    userInfo.accessTokenId = 0;
    userInfo.gids.push_back(0);
    userInfo.installTime = 0;
    userInfo.updateTime = 0;
    userInfo.firstInstallTime = 0;
    userInfo.bundleUserInfo.userId = 100;
    to_json(jsonObject, userInfo);
    EXPECT_EQ(jsonObject[TEST_BUNDLE_NAME], TEST_BUNDLE_NAME);
    EXPECT_EQ(jsonObject[TEST_UID], Constants::INVALID_UID);
}

/**
 * @tc.number: InnerBundleInfo_0100
 * @tc.name: Test MatchLauncher
 * @tc.desc: 1.Test the MatchLauncher of InnerBundleInfoCpp
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0100, Function | SmallTest | Level1)
{
    OHOS::AAFwk::Want want;
    want.SetAction("");
    Skill skill;
    bool ret = skill.MatchLauncher(want);
    EXPECT_EQ(ret, false);

    std::vector<std::string> actions;
    actions.emplace_back(NAME);
    skill.actions = actions;
    want.SetAction(NAME);
    ret = skill.MatchLauncher(want);
    EXPECT_EQ(ret, true);

    want.AddEntity(MODULE_NAME);
    ret = skill.MatchLauncher(want);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_0200
 * @tc.name: Test Match
 * @tc.desc: Use Match to match different Uri And Type of InnerBundleInfoCpp
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0200, Function | SmallTest | Level1)
{
    OHOS::AAFwk::Want want;
    want.SetAction("action1");
    Skill skill;
    std::vector<std::string> actions;
    actions.emplace_back("action1");
    skill.actions = actions;

    std::vector<SkillUri> uris;
    SkillUri uri1;
    uri1.scheme = "uriString";
    uri1.type = "image/*";
    uris.emplace_back(uri1);
    skill.uris = uris;
    bool ret = skill.Match(want);
    EXPECT_EQ(ret, false);

    SkillUri uri2;
    uris.emplace_back(uri2);
    skill.uris = uris;
    ret = skill.Match(want);
    EXPECT_EQ(ret, true);

    std::string type = "text/xml";
    std::string uri = "uriString://";
    want.SetUri(uri);
    want.SetType(type);
    ret = skill.Match(want);
    EXPECT_EQ(ret, false);

    type = "*/*";
    want.SetType(type);
    ret = skill.Match(want);
    EXPECT_EQ(ret, true);

    SkillUri uri3;
    uri3.host = "host";
    uris.insert(uris.begin(), uri3);
    skill.uris = uris;
    ret = skill.Match(want);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InnerBundleInfo_0400
 * @tc.name: Test BuildDefaultUserInfo
 * @tc.desc: 1.Use FromJson to call BuildDefaultUserInfo of InnerBundleInfoCpp
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = NAME;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    nlohmann::json jsonObject;
    info.FromJson(jsonObject);
    EXPECT_EQ(info.baseApplicationInfo_->bundleName, NAME);
}

/**
 * @tc.number: InnerBundleInfo_0500
 * @tc.name: Test FindHapModuleInfo
 * @tc.desc: 1.Test the FindHapModuleInfo of InnerBundleInfoCpp
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::vector<HqfInfo> hqfInfos;
    HqfInfo hqfInfo;
    hqfInfo.moduleName = TEST_PACK_AGE;
    hqfInfos.emplace_back(hqfInfo);
    info.SetQuickFixHqfInfos(hqfInfos);
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = TEST_PACK_AGE;
    moduleInfo.distro.moduleType = Profile::MODULE_TYPE_ENTRY;
    innerModuleInfos[TEST_PACK_AGE] = moduleInfo;
    info.AddInnerModuleInfo(innerModuleInfos);
    auto it = info.FindHapModuleInfo(TEST_PACK_AGE, 100);
    EXPECT_EQ(it->hqfInfo.moduleName, TEST_PACK_AGE);
}

/**
 * @tc.number: InnerBundleInfo_0700
 * @tc.name: Test RemoveModuleInfo
 * @tc.desc: 1.Test the RemoveModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    ShortcutInfo shortcutInfo1;
    ShortcutInfo shortcutInfo2;
    CommonEventInfo commonEvent1;
    CommonEventInfo commonEvent2;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.name = TEST_KEY;
    innerExtensionInfo.moduleName = WRONG_MODULEPACKAGE;
    std::vector<Skill> skill;
    innerModuleInfo.moduleName = WRONG_MODULEPACKAGE;
    info.InsertExtensionInfo(TEST_KEY1, innerExtensionInfo);
    innerExtensionInfo.skills = skill;
    info.InsertExtensionInfo(TEST_KEY2, innerExtensionInfo);
    info.InsertInnerModuleInfo(WRONG_MODULEPACKAGE, innerModuleInfo);
    info.InsertShortcutInfos(WRONG, shortcutInfo1);
    info.InsertShortcutInfos(WRONG_MODULEPACKAGE, shortcutInfo2);
    info.InsertCommonEvents(WRONG, commonEvent1);
    info.InsertCommonEvents(WRONG_MODULEPACKAGE, commonEvent2);
    info.RemoveModuleInfo(WRONG_MODULEPACKAGE);
    auto ret1 = info.GetInnerExtensionInfos();
    EXPECT_EQ(ret1[TEST_KEY1].name, "");
    EXPECT_EQ(ret1[TEST_KEY2].skills.empty(), true);
}

/**
 * @tc.number: InnerBundleInfo_0800
 * @tc.name: Test GetApplicationInfo
 * @tc.desc: 1.Test the GetApplicationInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = WRONG_MODULEPACKAGE;
    innerModuleInfo.isModuleJson = true;
    std::vector<Metadata> data;
    Metadata data1;
    data1.name = NAME;
    data.emplace_back(data1);
    innerModuleInfo.metadata = data;
    info.InsertInnerModuleInfo(WRONG_MODULEPACKAGE, innerModuleInfo);
    ApplicationInfo appInfo1;
    appInfo1.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo1);
    const int32_t failedId = -5;
    const int32_t flags = 0;
    ApplicationInfo appInfo2;
    info.GetApplicationInfo(flags, failedId, appInfo2);
    EXPECT_EQ(appInfo2.metadata[WRONG_MODULEPACKAGE].empty(), true);
}

/**
 * @tc.number: InnerBundleInfo_0900
 * @tc.name: Test GetModuleWithHashValue
 * @tc.desc: 1.Test the GetModuleWithHashValue of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_0900, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    HapModuleInfo hapModuleInfo;
    hapModuleInfo.name = NAME;
    const int32_t flags = 0;
    info.GetModuleWithHashValue(flags, "", hapModuleInfo);
    EXPECT_FALSE(hapModuleInfo.isLibIsolated);
}

/**
 * @tc.number: InnerBundleInfo_1000
 * @tc.name: Test GetInnerModuleInfoByModuleName
 * @tc.desc: 1.Test the GetInnerModuleInfoByModuleName of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1000, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.GetInnerModuleInfoByModuleName("");
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: InnerBundleInfo_1100
 * @tc.name: Test GetModuleNames
 * @tc.desc: 1.Test the GetModuleNames of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    info.InsertInnerModuleInfo(TEST_KEY, innerModuleInfo);
    std::vector<std::string> moduleNames;
    info.GetModuleNames(moduleNames);
    EXPECT_EQ(moduleNames[0], MODULE_NAME);
}

/**
 * @tc.number: InnerBundleInfo_1200
 * @tc.name: Test GetInnerBundleUserInfos
 * @tc.desc: 1.Test the GetInnerBundleUserInfos of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo1;
    appInfo1.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo1);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 100;
    innerBundleUserInfo.bundleUserInfo.enabled = false;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    const int32_t userId1 = -1;
    const int32_t userId2 = 100;
    info.ResetBundleState(userId1);
    auto ret = info.GetInnerBundleUserInfos();
    EXPECT_EQ(ret[BUNDLE_NAME_WITH_USERID].bundleUserInfo.enabled, false);
    info.ResetBundleState(userId2);
    ret = info.GetInnerBundleUserInfos();
    EXPECT_EQ(ret[BUNDLE_NAME_WITH_USERID].bundleUserInfo.enabled, true);
}

/**
 * @tc.number: InnerBundleInfo_1300
 * @tc.name: Test RemoveInnerBundleUserInfo
 * @tc.desc: 1.Test the RemoveInnerBundleUserInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1300, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo1;
    appInfo1.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo1);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 100;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerModuleInfo.isRemovable[USER] = true;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    info.InsertInnerModuleInfo(NAME_UID, innerModuleInfo);
    const int32_t userId1 = -1;
    const int32_t userId2 = 100;
    info.RemoveInnerBundleUserInfo(userId1);
    auto ret = info.GetInnerModuleInfos();
    EXPECT_EQ(ret[NAME_UID].isRemovable[USER], true);
    info.RemoveInnerBundleUserInfo(userId2);
    ret = info.GetInnerModuleInfos();
    EXPECT_EQ(ret[NAME_UID].isRemovable[USER], false);
}

/**
 * @tc.number: InnerBundleInfo_1400
 * @tc.name: Test GetInnerBundleUserInfo
 * @tc.desc: 1.Test the GetInnerBundleUserInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = 100;
    int32_t userId = ServiceConstants::NOT_EXIST_USERID;
    auto ret = info.GetInnerBundleUserInfo(userId, userInfo);
    EXPECT_EQ(ret, true);
    userId = 100;
    ret = info.GetInnerBundleUserInfo(userId, userInfo);
    EXPECT_EQ(ret, false);
    userId = Constants::ALL_USERID;
    ret = info.GetInnerBundleUserInfo(userId, userInfo);
    EXPECT_EQ(ret, false);
    ApplicationInfo appInfo;
    info.SetBaseApplicationInfo(appInfo);
    info.AddInnerBundleUserInfo(userInfo);
    ret = info.GetInnerBundleUserInfo(userId, userInfo);
    EXPECT_EQ(ret, true);
    userId = 100;
    ret = info.GetInnerBundleUserInfo(userId, userInfo);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InnerBundleInfo_1500
 * @tc.name: Test IsAbilityEnabled
 * @tc.desc: 1.Test the IsAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    int32_t userId = Constants::ALL_USERID;
    bool ret = info.HasInnerBundleUserInfo(userId);
    EXPECT_EQ(ret, false);
    const int64_t time = 1;
    uint32_t accessToken = 1;
    info.SetBundleInstallTime(time, userId);
    info.SetAccessTokenId(accessToken, userId);
    info.SetBundleUpdateTime(time, userId);
    userId = ServiceConstants::NOT_EXIST_USERID;
    AbilityInfo abilityInfo;
    ret = info.IsAbilityEnabled(abilityInfo, userId);
    EXPECT_EQ(ret, true);
    userId = Constants::ALL_USERID;
    ret = info.IsAbilityEnabled(abilityInfo, userId);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_1700
 * @tc.name: Test IsBundleRemovable
 * @tc.desc: 1.Test the IsBundleRemovable of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    bool isEnabled = true;
    int32_t userId = Constants::ALL_USERID;
    auto ret = info.SetAbilityEnabled("", "", isEnabled, userId);
    EXPECT_NE(ret, OHOS::ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_1800
 * @tc.name: Test FindExtensionInfo
 * @tc.desc: 1.Test the FindExtensionInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_1800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string bundleName = BUNDLE_NAME;
    std::string moduleName = "";
    std::string extensionName = "";
    auto ret = info.FindExtensionInfo(moduleName, extensionName);
    EXPECT_EQ(ret, std::nullopt);

    InnerExtensionInfo innerExtensionInfo;
    moduleName = MODULE_NAME;
    extensionName = bundleName;
    innerExtensionInfo.bundleName = bundleName;
    innerExtensionInfo.moduleName = moduleName;
    innerExtensionInfo.name = extensionName;
    info.InsertExtensionInfo(TEST_KEY, innerExtensionInfo);
    ret = info.FindExtensionInfo(moduleName, extensionName);
    EXPECT_EQ((*ret).bundleName, bundleName);
}

/**
 * @tc.number: InnerBundleInfo_2000
 * @tc.name: Test IsBundleRemovable
 * @tc.desc: 1.Test the IsBundleRemovable of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2000, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetIsPreInstallApp(false);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    info.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    bool ret = info.IsBundleRemovable();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_2100
 * @tc.name: Test IsUserExistModule
 * @tc.desc: 1.Test the IsUserExistModule of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    info.SetBaseBundleInfo(bundleInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerModuleInfo.isRemovable.try_emplace(USER, true);
    info.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    bool ret = info.IsUserExistModule(MODULE_NAME, Constants::START_USERID);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InnerBundleInfo_2200
 * @tc.name: Test AddModuleRemovableInfo
 * @tc.desc: 1.Test the AddModuleRemovableInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    bool ret = info.SetModuleRemovable(MODULE_NAME, false, Constants::START_USERID);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_2300
 * @tc.name: Test ProcessBundleWithHapModuleInfoFlag
 * @tc.desc: 1.Test the ProcessBundleWithHapModuleInfoFlag of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    info.ProcessBundleWithHapModuleInfoFlag(FLAG, bundleInfo, Constants::START_USERID);
    EXPECT_EQ(bundleInfo.hapModuleInfos.empty(), true);

    int32_t flag = 2;
    std::vector<HqfInfo> hqfInfos;
    HqfInfo hqfInfo;
    hqfInfo.moduleName = TEST_PACK_AGE;
    hqfInfos.emplace_back(hqfInfo);
    info.SetQuickFixHqfInfos(hqfInfos);
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = TEST_PACK_AGE;
    moduleInfo.distro.moduleType = Profile::MODULE_TYPE_ENTRY;
    innerModuleInfos[TEST_PACK_AGE] = moduleInfo;
    info.AddInnerModuleInfo(innerModuleInfos);
    info.InsertInnerModuleInfo(TEST_PACK_AGE, moduleInfo);
    info.ProcessBundleWithHapModuleInfoFlag(flag, bundleInfo, ServiceConstants::NOT_EXIST_USERID);
    EXPECT_EQ(bundleInfo.hapModuleInfos.empty(), true);
}

/**
 * @tc.number: InnerBundleInfo_2500
 * @tc.name: Test GetBundleWithAbilitiesV9
 * @tc.desc: 1.Test the GetBundleWithAbilitiesV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    HapModuleInfo hapModuleInfo;
    info.GetBundleWithAbilitiesV9(FLAG, hapModuleInfo, Constants::START_USERID);
    EXPECT_EQ(hapModuleInfo.abilityInfos.empty(), true);

    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.moduleName = hapModuleInfo.moduleName;
    innerAbilityInfo.name = "";
    info.InsertAbilitiesInfo(TEST_KEY, innerAbilityInfo);
    int32_t flag = 4;
    info.GetBundleWithAbilitiesV9(flag, hapModuleInfo, Constants::START_USERID);
    EXPECT_EQ(hapModuleInfo.abilityInfos.empty(), true);

    info.GetBundleWithAbilitiesV9(flag, hapModuleInfo, ServiceConstants::NOT_EXIST_USERID);
    EXPECT_EQ(hapModuleInfo.abilityInfos.empty(), false);

    innerAbilityInfo.moduleName = BUNDLE_NAME;
    innerAbilityInfo.name = ServiceConstants::APP_DETAIL_ABILITY;
    hapModuleInfo.moduleName = MODULE_NAME;
    info.InsertAbilitiesInfo(TEST_KEY, innerAbilityInfo);
    info.GetBundleWithAbilitiesV9(flag, hapModuleInfo, Constants::START_USERID);
    EXPECT_EQ(hapModuleInfo.abilityInfos.empty(), true);
}

/**
 * @tc.number: InnerBundleInfo_2600
 * @tc.name: Test GetBundleWithExtensionAbilitiesV9
 * @tc.desc: 1.Test the GetBundleWithExtensionAbilitiesV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    HapModuleInfo hapModuleInfo;
    std::string moduleName = MODULE_NAME;
    info.GetBundleWithExtensionAbilitiesV9(FLAG, hapModuleInfo);
    EXPECT_EQ(hapModuleInfo.extensionInfos.empty(), true);

    InnerExtensionInfo innerExtensionInfo;
    int32_t flag = 8;
    innerExtensionInfo.moduleName = moduleName;
    innerExtensionInfo.enabled = false;
    info.InsertExtensionInfo(TEST_KEY, innerExtensionInfo);
    info.GetBundleWithExtensionAbilitiesV9(flag, hapModuleInfo);
    EXPECT_EQ(hapModuleInfo.extensionInfos.empty(), true);

    std::map<std::string, InnerExtensionInfo> extensionInfos;
    innerExtensionInfo.enabled = true;
    hapModuleInfo.moduleName = innerExtensionInfo.moduleName;
    extensionInfos["baseExtensionInfos_"] = innerExtensionInfo;
    info.AddModuleExtensionInfos(extensionInfos);
    info.GetBundleWithExtensionAbilitiesV9(flag, hapModuleInfo);
    EXPECT_EQ(hapModuleInfo.extensionInfos.empty(), false);
}

/**
 * @tc.number: InnerBundleInfo_2700
 * @tc.name: Test GetRemovableModules
 * @tc.desc: 1.Test the GetRemovableModules of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::vector<std::string> moduleToDelete;
    bool ret = info.GetRemovableModules(moduleToDelete);
    EXPECT_EQ(ret, false);

    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = TEST_PACK_AGE;
    moduleInfo.installationFree = false;
    moduleInfo.distro.moduleType = Profile::MODULE_TYPE_ENTRY;
    innerModuleInfos[TEST_PACK_AGE] = moduleInfo;
    info.AddInnerModuleInfo(innerModuleInfos);
    ret = info.GetRemovableModules(moduleToDelete);
    EXPECT_EQ(ret, false);

    moduleInfo.installationFree = true;
    ret = info.GetRemovableModules(moduleToDelete);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_2800
 * @tc.name: Test IsBundleRemovable
 * @tc.desc: 1.Test the IsBundleRemovable of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    int32_t currentUserId = AccountHelper::GetCurrentActiveUserId();
    std::string stringUserId = std::to_string(currentUserId);
    moduleInfo.moduleName = MODULE_NAME;
    moduleInfo.installationFree = true;
    moduleInfo.isRemovable.try_emplace(stringUserId, false);
    moduleInfo.isRemovable.try_emplace(MODULE_NAME_TEST, true);
    info.innerModuleInfos_.try_emplace(MODULE_NAME, moduleInfo);
    bool ret = info.IsBundleRemovable();
    EXPECT_EQ(ret, false);

    std::vector<std::string> moduleToDelete;
    ret = info.GetRemovableModules(moduleToDelete);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_2900
 * @tc.name: Test GetInnerModuleInfoHnpInfo
 * @tc.desc: 1.Test the GetInnerModuleInfoHnpInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_2900, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.GetInnerModuleInfoHnpInfo("");
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: InnerBundleInfo_3000
 * @tc.name: Test GetInnerModuleInfoHnpPath
 * @tc.desc: 1.Test the GetInnerModuleInfoHnpPath of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3000, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string ret = info.GetInnerModuleInfoHnpPath("");
    EXPECT_EQ(ret, "");
}

/**
 * @tc.number: InnerBundleInfo_3100
 * @tc.name: Test GetAllDependentModuleNames
 * @tc.desc: 1.Test the GetAllDependentModuleNames of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3100, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME;
    Dependency dependency;
    dependency.moduleName = DEPENDENT_NAME;
    moduleInfo.dependencies.push_back(dependency);
    bundleInfo.innerModuleInfos_[TEST_KEY] = moduleInfo;
    std::vector<std::string> dependentModuleNames;
    bool ret = bundleInfo.GetAllDependentModuleNames(MODULE_NAME, dependentModuleNames);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InnerBundleInfo_3200
 * @tc.name: Test FindAbilityInfo
 * @tc.desc: 1.Test the FindAbilityInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3200, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    auto ret = bundleInfo.FindAbilityInfo(CONTINUE_TYPES, userId);
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: InnerBundleInfo_3300
 * @tc.name: Test FindAbilityInfo
 * @tc.desc: 1.Test the FindAbilityInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3300, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    std::vector<std::string> continueTypes;
    continueTypes.push_back(CONTINUE_TYPES);
    innerAbilityInfo.continueType = continueTypes;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(BUNDLE_NAME, innerAbilityInfo));
    auto ret = bundleInfo.FindAbilityInfo(CONTINUE_TYPES, userId);
    EXPECT_NE(ret, std::nullopt);
}

/**
 * @tc.number: InnerBundleInfo_3400
 * @tc.name: Test GetAllSharedDependencies
 * @tc.desc: 1.Test the GetAllSharedDependencies of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3400, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME;
    Dependency dependency;
    dependency.moduleName = DEPENDENT_NAME;
    moduleInfo.dependencies.push_back(dependency);
    bundleInfo.innerModuleInfos_[MODULE_NAME] = moduleInfo;
    std::vector<Dependency> dependencies;
    bool ret = bundleInfo.GetAllSharedDependencies(MODULE_NAME, dependencies);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InnerBundleInfo_3500
 * @tc.name: Test GetApplicationInfo
 * @tc.desc: 1.Test the GetApplicationInfo with baseApplicationInfo_ == nullptr
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = WRONG_MODULEPACKAGE;
    std::vector<Metadata> data;
    Metadata data1;
    data1.name = NAME;
    data.emplace_back(data1);
    innerModuleInfo.metadata = data;
    info.InsertInnerModuleInfo(WRONG_MODULEPACKAGE, innerModuleInfo);
    const int32_t failedId = -5;
    const int32_t flags = 0;
    ApplicationInfo appInfo2;
    info.GetApplicationInfo(flags, failedId, appInfo2);
    EXPECT_EQ(appInfo2.metadata[WRONG_MODULEPACKAGE].empty(), true);
}

/**
 * @tc.number: InnerBundleInfo_3600
 * @tc.name: Test GetInnerModuleInfoHnpInfo
 * @tc.desc: 1.Test the GetInnerModuleInfoHnpInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.innerModuleInfos_.clear();
    InnerModuleInfo innerModuleInfo;
    HnpPackage hnpPackage;
    std::vector<HnpPackage> hnpPackages;
    hnpPackage.package = HNPPACKAGE;
    hnpPackage.type = HNPPACKAGETYPE;
    hnpPackages.push_back(hnpPackage);
    innerModuleInfo.hnpPackages = hnpPackages;
    innerModuleInfo.moduleName = MODULE_NAME;
    info.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfo));
    auto ret = info.GetInnerModuleInfoHnpInfo(MODULE_NAME);
    EXPECT_NE(ret, std::nullopt);
}

/**
 * @tc.number: InnerBundleInfo_3700
 * @tc.name: Test GetInnerModuleInfoHnpPath
 * @tc.desc: 1.Test the GetInnerModuleInfoHnpPath of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.innerModuleInfos_.clear();
    InnerModuleInfo innerModuleInfo;
    HnpPackage hnpPackage;
    std::vector<HnpPackage> hnpPackages;
    hnpPackage.package = HNPPACKAGE;
    hnpPackage.type = HNPPACKAGETYPE;
    hnpPackages.push_back(hnpPackage);
    innerModuleInfo.hnpPackages = hnpPackages;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerModuleInfo.moduleHnpsPath = MODULE_PACKGE;
    info.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfo));
    auto ret = info.GetInnerModuleInfoHnpPath(MODULE_NAME);
    EXPECT_NE(ret, "");
}

/**
 * @tc.number: InnerBundleInfo_3800
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: 1.Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3800, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ABILITY_NAME;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(ABILITY_NAME, innerAbilityInfo));
    auto ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleInfo.baseAbilityInfos_.clear();
    InnerAbilityInfo innerAbilityInfo2;
    innerAbilityInfo2.name = ABILITY_NAME;
    innerAbilityInfo2.moduleName = BUNDLE_NAME;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(ABILITY_NAME, innerAbilityInfo2));
    ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    bundleInfo.baseAbilityInfos_.clear();
    InnerAbilityInfo innerAbilityInfo3;
    innerAbilityInfo3.name = ABILITY_NAME;
    innerAbilityInfo3.moduleName = MODULE_NAME_TEST;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(ABILITY_NAME, innerAbilityInfo3));
    ret = bundleInfo.SetCloneAbilityEnabled("", ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfo_3900
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: 1.Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_3900, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    bundleInfo.baseAbilityInfos_.clear();
    auto ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfo_4000
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: 1.Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4000, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ABILITY_NAME;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(ABILITY_NAME, innerAbilityInfo));
    auto ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, "", true, userId, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfo_4100
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: 1.Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4100, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ABILITY_NAME;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair("_1", innerAbilityInfo));
    InnerBundleUserInfo innerBundleUserInfo;
    bundleInfo.innerBundleUserInfos_.insert(std::make_pair("_1", innerBundleUserInfo));
    auto ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: InnerBundleInfo_4200
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: 1.Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4200, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ABILITY_NAME;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair("_1", innerAbilityInfo));
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    std::vector<std::string> disabledAbilities;
    disabledAbilities.push_back(ABILITY_NAME);
    innerBundleCloneInfo.disabledAbilities = disabledAbilities;
    cloneInfos.insert(std::make_pair("1", innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    bundleInfo.innerBundleUserInfos_.insert(std::make_pair("_1", innerBundleUserInfo));
    auto ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_4300
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: 1.Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4300, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ABILITY_NAME;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair("_1", innerAbilityInfo));
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    std::vector<std::string> disabledAbilities;
    disabledAbilities.push_back("");
    innerBundleCloneInfo.disabledAbilities = disabledAbilities;
    cloneInfos.insert(std::make_pair("1", innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    bundleInfo.innerBundleUserInfos_.insert(std::make_pair("_1", innerBundleUserInfo));
    auto ret = bundleInfo.SetCloneAbilityEnabled(MODULE_NAME_TEST, ABILITY_NAME, true, userId, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_4400
 * @tc.name: Test SetInnerModuleNeedDelete
 * @tc.desc: 1.Test the SetInnerModuleNeedDelete of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.innerModuleInfos_.clear();
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    info.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfo));
    info.SetInnerModuleNeedDelete(MODULE_NAME, true);
    EXPECT_TRUE(info.innerModuleInfos_.at(MODULE_NAME).needDelete);
}

/**
 * @tc.number: InnerBundleInfo_4500
 * @tc.name: Test SetCloneApplicationEnabled
 * @tc.desc: 1.Test the SetCloneApplicationEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4500, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    bundleInfo.innerBundleUserInfos_.insert(std::make_pair(MODULE_NAME, innerBundleUserInfo));
    auto ret = bundleInfo.SetCloneApplicationEnabled(true, appIndex, CALLER_NAME_UT, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InnerBundleInfo_4600
 * @tc.name: Test SetCloneApplicationEnabled
 * @tc.desc: 1.Test the SetCloneApplicationEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4600, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    std::vector<std::string> disabledAbilities;
    disabledAbilities.push_back(MODULE_NAME);
    innerBundleCloneInfo.disabledAbilities = disabledAbilities;
    cloneInfos.insert(std::make_pair(MODULE_NAME, innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    bundleInfo.innerBundleUserInfos_.insert(std::make_pair("_1", innerBundleUserInfo));
    auto ret = bundleInfo.SetCloneApplicationEnabled(true, appIndex, CALLER_NAME_UT, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: InnerBundleInfo_4700
 * @tc.name: Test SetCloneApplicationEnabled
 * @tc.desc: 1.Test the SetCloneApplicationEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4700, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    std::vector<std::string> disabledAbilities;
    disabledAbilities.push_back("");
    innerBundleCloneInfo.disabledAbilities = disabledAbilities;
    cloneInfos.insert(std::make_pair("1", innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    bundleInfo.innerBundleUserInfos_.insert(std::make_pair("_1", innerBundleUserInfo));
    auto ret = bundleInfo.SetCloneApplicationEnabled(true, appIndex, CALLER_NAME_UT, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_4800
 * @tc.name: Test GetQuickFixHqfInfos
 * @tc.desc: 1.Test the GetQuickFixHqfInfos of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4800, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    HqfInfo hqfInfo;
    hqfInfo.moduleName = MODULE_NAME;
    bundleInfo.hqfInfos_.push_back(hqfInfo);
    std::vector<HqfInfo> hqfInfos;
    hqfInfos = bundleInfo.GetQuickFixHqfInfos();
    EXPECT_FALSE(hqfInfos.empty());
}

/**
 * @tc.number: InnerBundleInfo_4900
 * @tc.name: Test RemoveOverlayModuleInfo
 * @tc.desc: 1.Test the RemoveOverlayModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_4900, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo innerModuleInfo;
    bundleInfo.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfo));
    bundleInfo.RemoveOverlayModuleInfo(MODULE_NAME, BUNDLE_NAME, MODULE_NAME);
    EXPECT_FALSE(bundleInfo.innerModuleInfos_.empty());
}

/**
 * @tc.number: InnerBundleInfo_5000
 * @tc.name: Test RemoveOverlayModuleInfo
 * @tc.desc: 1.Test the RemoveOverlayModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5000, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo innerModuleInfo;
    std::vector<OverlayModuleInfo> overlayModuleInfos;
    OverlayModuleInfo overlayModuleInfo;
    overlayModuleInfo.bundleName = BUNDLE_NAME;
    overlayModuleInfo.moduleName = MODULE_NAME;
    overlayModuleInfos.push_back(overlayModuleInfo);
    innerModuleInfo.overlayModuleInfo = overlayModuleInfos;
    bundleInfo.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfo));
    bundleInfo.RemoveOverlayModuleInfo(MODULE_NAME, BUNDLE_NAME, MODULE_NAME);
    EXPECT_FALSE(bundleInfo.innerModuleInfos_.empty());
}

/**
 * @tc.number: InnerBundleInfo_5100
 * @tc.name: Test KeepOldOverlayConnection
 * @tc.desc: 1.Test the KeepOldOverlayConnection of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5100, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerBundleInfo bundleInfoNew;
    InnerModuleInfo innerModuleInfo;
    InnerModuleInfo innerModuleInfoNew;
    std::vector<OverlayModuleInfo> overlayModuleInfos;
    OverlayModuleInfo overlayModuleInfo;
    overlayModuleInfo.bundleName = BUNDLE_NAME;
    overlayModuleInfo.moduleName = MODULE_NAME;
    overlayModuleInfos.push_back(overlayModuleInfo);
    innerModuleInfo.overlayModuleInfo = overlayModuleInfos;
    innerModuleInfo.moduleName = MODULE_NAME;
    bundleInfo.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfo));
    bundleInfoNew.innerModuleInfos_.insert(std::make_pair(MODULE_NAME, innerModuleInfoNew));
    bundleInfo.KeepOldOverlayConnection(bundleInfoNew);
    EXPECT_FALSE(bundleInfoNew.innerModuleInfos_[MODULE_NAME].overlayModuleInfo.empty());
}

/**
 * @tc.number: InnerBundleInfo_5200
 * @tc.name: Test FindExtensionAbilityInfoByUri
 * @tc.desc: 1.Test the FindExtensionAbilityInfoByUri of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5200, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.uri = URI;
    ExtensionAbilityInfo extensionAbilityInfo;
    bundleInfo.baseExtensionInfos_.insert(std::make_pair(MODULE_NAME, innerExtensionInfo));
    bool ret = bundleInfo.FindExtensionAbilityInfoByUri(URI, extensionAbilityInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_5300
 * @tc.name: Test FindExtensionAbilityInfoByUri
 * @tc.desc: 1.Test the FindExtensionAbilityInfoByUri of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5300, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    bundleInfo.baseExtensionInfos_.clear();
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.uri = URI;
    ExtensionAbilityInfo extensionAbilityInfo;
    bool ret = bundleInfo.FindExtensionAbilityInfoByUri(URI, extensionAbilityInfo);
    EXPECT_FALSE(ret);
    bundleInfo.baseExtensionInfos_.insert(std::make_pair(MODULE_NAME, innerExtensionInfo));
    ret = bundleInfo.FindExtensionAbilityInfoByUri("URI", extensionAbilityInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_5400
 * @tc.name: Test FindAbilityInfosByUri
 * @tc.desc: 1.Test the FindAbilityInfosByUri of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5400, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.uri = URI;
    std::vector<InnerAbilityInfo> innerAbilityInfos;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(TEST_ABILITY_NAME, innerAbilityInfo));
    std::vector<AbilityInfo> abilityInfos;
    bundleInfo.FindAbilityInfosByUri("test", abilityInfos, userId);
    EXPECT_FALSE(abilityInfos.empty());
}

/**
 * @tc.number: InnerBundleInfo_5500
 * @tc.name: Test FindAbilityInfosByUri
 * @tc.desc: 1.Test the FindAbilityInfosByUri of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5500, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.uri = URI;
    std::vector<InnerAbilityInfo> innerAbilityInfos;
    bundleInfo.baseAbilityInfos_.insert(std::make_pair(TEST_ABILITY_NAME, innerAbilityInfo));
    std::vector<AbilityInfo> abilityInfos;
    bundleInfo.FindAbilityInfosByUri(URI, abilityInfos, userId);
    EXPECT_TRUE(abilityInfos.empty());
}

/**
 * @tc.number: InnerBundleInfo_5600
 * @tc.name: Test RemoveGroupInfos
 * @tc.desc: 1.Test the RemoveGroupInfos of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5600, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    std::vector<DataGroupInfo> dataGroupInfos;
    DataGroupInfo dataGroupInfo;
    dataGroupInfo.userId = userId;
    dataGroupInfos.push_back(dataGroupInfo);
    bundleInfo.dataGroupInfos_.insert(std::make_pair(TEST_NAME, dataGroupInfos));
    bundleInfo.RemoveGroupInfos(userId, "1");
    EXPECT_FALSE(bundleInfo.dataGroupInfos_.empty());
    bundleInfo.RemoveGroupInfos(userId2, TEST_NAME);
    EXPECT_FALSE(bundleInfo.dataGroupInfos_.empty());
    bundleInfo.RemoveGroupInfos(userId, TEST_NAME);
    EXPECT_FALSE(bundleInfo.dataGroupInfos_.empty());
}

/**
 * @tc.number: InnerBundleInfo_5700
 * @tc.name: Test UpdateDataGroupInfos
 * @tc.desc: 1.Test the UpdateDataGroupInfos of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5700, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    std::vector<DataGroupInfo> dataGroupInfos;
    DataGroupInfo dataGroupInfo;
    dataGroupInfo.userId = userId;
    dataGroupInfos.push_back(dataGroupInfo);
    bundleInfo.dataGroupInfos_.insert(std::make_pair(TEST_NAME, dataGroupInfos));
    std::vector<DataGroupInfo> dataGroupInfosNew;
    DataGroupInfo dataGroupInfoNew;
    std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfoMapNew;
    dataGroupInfoNew.userId = userId;
    dataGroupInfosNew.push_back(dataGroupInfoNew);
    dataGroupInfoMapNew.insert(std::make_pair(TEST_NAME, dataGroupInfosNew));
    bundleInfo.UpdateDataGroupInfos(dataGroupInfoMapNew);
    EXPECT_FALSE(dataGroupInfoMapNew.empty());
}

/**
 * @tc.number: InnerBundleInfo_5800
 * @tc.name: Test UpdateDataGroupInfos
 * @tc.desc: 1.Test the UpdateDataGroupInfos with empty input
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5800, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    std::vector<DataGroupInfo> dataGroupInfos;
    DataGroupInfo dataGroupInfo;
    dataGroupInfo.userId = userId;
    dataGroupInfos.push_back(dataGroupInfo);
    bundleInfo.dataGroupInfos_.insert(std::make_pair(TEST_NAME, dataGroupInfos));
    std::vector<DataGroupInfo> dataGroupInfosNew;
    std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfoMapNew;
    bundleInfo.UpdateDataGroupInfos(dataGroupInfoMapNew);
    EXPECT_FALSE(bundleInfo.dataGroupInfos_.empty());
}

/**
 * @tc.number: InnerBundleInfo_5900
 * @tc.name: Test IsAsanEnabled
 * @tc.desc: 1.Test the IsAsanEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_5900, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo innerModuleInfo;
    std::vector<InnerModuleInfo> innerModuleInfos;
    innerModuleInfo.asanEnabled = true;
    innerModuleInfos.push_back(innerModuleInfo);
    bundleInfo.innerSharedModuleInfos_.insert(std::make_pair(TEST_NAME, innerModuleInfos));
    bool ret = bundleInfo.IsAsanEnabled();
    EXPECT_TRUE(ret);
    innerModuleInfo.asanEnabled = false;
    innerModuleInfos.clear();
    innerModuleInfos.push_back(innerModuleInfo);
    bundleInfo.innerSharedModuleInfos_.clear();
    bundleInfo.innerSharedModuleInfos_.insert(std::make_pair(TEST_NAME, innerModuleInfos));
    ret = bundleInfo.IsAsanEnabled();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_6000
 * @tc.name: Test IsGwpAsanEnabled
 * @tc.desc: 1.Test the IsGwpAsanEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6000, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo innerModuleInfo;
    std::vector<InnerModuleInfo> innerModuleInfos;
    innerModuleInfo.gwpAsanEnabled = true;
    innerModuleInfos.push_back(innerModuleInfo);
    bundleInfo.innerSharedModuleInfos_.insert(std::make_pair(TEST_NAME, innerModuleInfos));
    bool ret = bundleInfo.IsGwpAsanEnabled();
    EXPECT_TRUE(ret);
    innerModuleInfo.gwpAsanEnabled = false;
    innerModuleInfos.clear();
    innerModuleInfos.push_back(innerModuleInfo);
    bundleInfo.innerSharedModuleInfos_.clear();
    bundleInfo.innerSharedModuleInfos_.insert(std::make_pair(TEST_NAME, innerModuleInfos));
    ret = bundleInfo.IsGwpAsanEnabled();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_6100
 * @tc.name: Test SetUninstallState
 * @tc.desc: 1.Test the SetUninstallState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6100, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    bundleInfo.SetUninstallState(false);
    EXPECT_FALSE(bundleInfo.uninstallState_);
}

/**
 * @tc.number: InnerBundleInfo_6200
 * @tc.name: Test GetAllExtensionDirsInSpecifiedModule
 * @tc.desc: 1.Test the GetAllExtensionDirsInSpecifiedModule of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6200, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.moduleName = MODULE_NAME;
    innerExtensionInfo.needCreateSandbox = true;
    bundleInfo.baseExtensionInfos_.insert(std::make_pair(MODULE_NAME, innerExtensionInfo));
    auto ret = bundleInfo.GetAllExtensionDirsInSpecifiedModule(MODULE_NAME);
    EXPECT_FALSE(ret.empty());
}

/**
 * @tc.number: InnerBundleInfo_6300
 * @tc.name: Test GetAllExtensionDirs
 * @tc.desc: 1.Test the GetAllExtensionDirs of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6300, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.needCreateSandbox = true;
    bundleInfo.baseExtensionInfos_.insert(std::make_pair(MODULE_NAME, innerExtensionInfo));
    auto ret = bundleInfo.GetAllExtensionDirs();
    EXPECT_FALSE(ret.empty());
}

/**
 * @tc.number: InnerBundleInfo_6400
 * @tc.name: Test GetExtensionSandboxDataDir
 * @tc.desc: Verify exact extension-name and input-method filtering.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6400, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerExtensionInfo inputMethodExtension;
    inputMethodExtension.moduleName = MODULE_NAME;
    inputMethodExtension.name = "inputMethodExtAbility";
    inputMethodExtension.bundleName = BUNDLE_NAME;
    inputMethodExtension.type = ExtensionAbilityType::INPUTMETHOD;
    inputMethodExtension.needCreateSandbox = true;
    bundleInfo.baseExtensionInfos_.emplace("input-method", inputMethodExtension);

    std::string dir;
    EXPECT_EQ(bundleInfo.GetExtensionSandboxDataDir("inputMethodExtAbility", BUNDLE_NAME, dir), ERR_OK);
    EXPECT_EQ(dir, "+extension-" + MODULE_NAME + "-inputMethodExtAbility+" + BUNDLE_NAME);

    EXPECT_EQ(bundleInfo.GetExtensionSandboxDataDir("otherExtension", BUNDLE_NAME, dir),
        ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: InnerBundleInfo_6500
 * @tc.name: Test GetExtensionSandboxDataDir rejects non-sandbox extensions
 * @tc.desc: Verify extensions without independent sandbox directories are rejected.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6500, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerExtensionInfo extensionInfo;
    extensionInfo.moduleName = MODULE_NAME;
    extensionInfo.name = "inputMethodExtAbility";
    extensionInfo.bundleName = BUNDLE_NAME;
    extensionInfo.type = ExtensionAbilityType::INPUTMETHOD;
    extensionInfo.needCreateSandbox = false;
    bundleInfo.baseExtensionInfos_.emplace("input-method", extensionInfo);

    std::string dir = "stale-dir";
    EXPECT_EQ(bundleInfo.GetExtensionSandboxDataDir("inputMethodExtAbility", BUNDLE_NAME, dir),
        ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: InnerBundleInfo_6600
 * @tc.name: Test GetExtensionSandboxDataDir filters invalid entries
 * @tc.desc: Verify empty, non-input-method, incomplete, and mixed extension collections.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6600, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    std::string dir = "stale-dir";
    EXPECT_EQ(bundleInfo.GetExtensionSandboxDataDir("inputMethodExtAbility", BUNDLE_NAME, dir),
        ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
    EXPECT_TRUE(dir.empty());

    InnerExtensionInfo invalidExtension;
    invalidExtension.moduleName = MODULE_NAME;
    invalidExtension.name = "inputMethodExtAbility";
    invalidExtension.bundleName = BUNDLE_NAME;
    invalidExtension.type = ExtensionAbilityType::SERVICE;
    invalidExtension.needCreateSandbox = true;
    bundleInfo.baseExtensionInfos_.emplace("a-non-input-method", invalidExtension);

    invalidExtension.type = ExtensionAbilityType::INPUTMETHOD;
    invalidExtension.moduleName.clear();
    bundleInfo.baseExtensionInfos_.emplace("b-empty-module", invalidExtension);

    invalidExtension.moduleName = MODULE_NAME;
    invalidExtension.bundleName.clear();
    bundleInfo.baseExtensionInfos_.emplace("c-empty-bundle", invalidExtension);
    EXPECT_EQ(bundleInfo.GetExtensionSandboxDataDir("inputMethodExtAbility", BUNDLE_NAME, dir),
        ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
    EXPECT_TRUE(dir.empty());

    invalidExtension.bundleName = BUNDLE_NAME;
    bundleInfo.baseExtensionInfos_.emplace("z-valid-input-method", invalidExtension);
    EXPECT_EQ(bundleInfo.GetExtensionSandboxDataDir("inputMethodExtAbility", BUNDLE_NAME, dir), ERR_OK);
    EXPECT_EQ(dir, "+extension-" + MODULE_NAME + "-inputMethodExtAbility+" + BUNDLE_NAME);
}

/**
 * @tc.number: InnerBundleInfo_6700
 * @tc.name: Test UpdateExtensionDataGroupInfo
 * @tc.desc: 1.Test the UpdateExtensionDataGroupInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6700, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerExtensionInfo innerExtensionInfo;
    std::vector<std::string> dataGroupIds;
    dataGroupIds.push_back(TEST_UID);
    bundleInfo.baseExtensionInfos_.insert(std::make_pair(TEST_NAME, innerExtensionInfo));
    bundleInfo.UpdateExtensionDataGroupInfo("1", dataGroupIds);
    EXPECT_TRUE(bundleInfo.baseExtensionInfos_[TEST_NAME].validDataGroupIds.empty());
    bundleInfo.UpdateExtensionDataGroupInfo(TEST_NAME, dataGroupIds);
    EXPECT_FALSE(bundleInfo.baseExtensionInfos_[TEST_NAME].validDataGroupIds.empty());
}

/**
 * @tc.number: Test_0500
 * @tc.name: Test Unmarshalling
 * @tc.desc: 1.Test the Unmarshalling of Parcel
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, Parcel_0100, Function | SmallTest | Level1)
{
    uint32_t b = 0;
    int32_t maxInt = (b - 1) / 2;
    OHOS::Parcel parcel;
    bool ret = parcel.WriteInt32(maxInt - 10);
    EXPECT_EQ(ret, true);
    for (int i = 0; i < 10; i++) {
        ret = parcel.WriteString(NORMAL_BUNDLE_NAME);
        EXPECT_EQ(ret, true);
    }

    RequestPermissionUsedScene *requestPermissionUsedScene = RequestPermissionUsedScene::Unmarshalling(parcel);
    EXPECT_EQ(requestPermissionUsedScene, nullptr);
}

/**
 * @tc.number: FormInfo_0200
 * @tc.name: Test FormInfo
 * @tc.desc: 1.Test the IsValid of FormInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, FormInfo_0200, Function | SmallTest | Level1)
{
    FormInfo formInfo;
    formInfo.window.autoDesignWidth = false;
    formInfo.window.designWidth = -1;
    bool ret = formInfo.IsValid();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: DistributedModuleInfo_0100
 * @tc.name: Test FormInfo
 * @tc.desc: 1.Test Unmarshalling and Dump of DistributedModuleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, DistributedModuleInfo_0100, Function | SmallTest | Level1)
{
    DistributedModuleInfo info1;
    info1.moduleName = MODULE_NAME;
    OHOS::Parcel parcel;
    bool result = info1.Marshalling(parcel);
    ASSERT_TRUE(result);
    auto info2 = DistributedModuleInfo::Unmarshalling(parcel);
    ASSERT_NE(info2, nullptr);
    delete(info2);
}

/**
 * @tc.number: DistributedAbilityInfo_0100
 * @tc.name: Test FormInfo
 * @tc.desc: 1.Test Unmarshalling and Dump of DistributedAbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, DistributedAbilityInfo_0100, Function | SmallTest | Level1)
{
    DistributedAbilityInfo info;
    info.abilityName = ABILITY_NAME;
    OHOS::Parcel parcel;
    auto res = info.Marshalling(parcel);
    ASSERT_TRUE(res);

    auto info2 = DistributedAbilityInfo::Unmarshalling(parcel);
    ASSERT_NE(info2, nullptr);
    delete(info2);
}

/**
 * @tc.number: CommonEventInfo_0100
 * @tc.name: Test FormInfo
 * @tc.desc: 1.Test Unmarshalling of CommonEventInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, CommonEventInfo_0100, Function | SmallTest | Level1)
{
    CommonEventInfo info;
    info.uid = 0;
    OHOS::Parcel parcel;
    bool res = info.Marshalling(parcel);
    ASSERT_TRUE(res);

    auto info2 = CommonEventInfo::Unmarshalling(parcel);
    ASSERT_NE(info2, nullptr);
    delete(info2);
}

/**
 * @tc.number: CheckNeedPreloadTest
 * @tc.name: Test CheckNeedPreload
 * @tc.desc: 1.Test CheckNeedPreload of ApplicationInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, CheckNeedPreloadTest, Function | SmallTest | Level1)
{
    ApplicationInfo applicationInfo;
    std::vector<ModuleInfo> moduleInfos;
    ModuleInfo info1;
    info1.moduleName = SETTINGS;
    moduleInfos.emplace_back(info1);
    applicationInfo.moduleInfos = moduleInfos;
    std::string moduleName = MODULE_NAME;
    bool ret = applicationInfo.CheckNeedPreload(moduleName);
    EXPECT_EQ(ret, false);
    ModuleInfo info2;
    info2.moduleName = MODULE_NAME;
    info2.preloads.emplace_back(MODULE_NAME);
    moduleInfos.emplace_back(info2);
    applicationInfo.moduleInfos = moduleInfos;
    ret = applicationInfo.CheckNeedPreload(moduleName);
    EXPECT_EQ(ret, false);

    moduleInfos.clear();
    info2.preloads.emplace_back(SETTINGS);
    moduleInfos.emplace_back(info2);
    applicationInfo.moduleInfos = moduleInfos;
    ret = applicationInfo.CheckNeedPreload(moduleName);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: SetAccessTokenIdEx_0100
 * @tc.name: Test SetAccessTokenIdEx
 * @tc.desc: 1.Test the SetAccessTokenIdEx
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SetAccessTokenIdEx_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = NORMAL_BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);

    OHOS::Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    accessTokenIdEx.tokenIDEx = 100;
    int32_t userId = Constants::DEFAULT_USERID;
    info.SetAccessTokenIdEx(accessTokenIdEx, userId);
    uint64_t tokenIdEx = info.GetAccessTokenIdEx(userId);
    EXPECT_EQ(tokenIdEx, 0);

    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = userId;
    info.AddInnerBundleUserInfo(userInfo);
    info.SetAccessTokenIdEx(accessTokenIdEx, userId);
    tokenIdEx = info.GetAccessTokenIdEx(userId);
    EXPECT_EQ(tokenIdEx, accessTokenIdEx.tokenIDEx);
}

/**
 * @tc.number: GetMaxVerBaseSharedBundleInfoTest
 * @tc.name: Test GetMaxVerBaseSharedBundleInfo
 * @tc.desc: Test the GetMaxVerBaseSharedBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetMaxVerBaseSharedBundleInfoTest, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BaseSharedBundleInfo sharedBundleInfo;
    bool ret = info.GetMaxVerBaseSharedBundleInfo(MODULE_NAME_TEST, sharedBundleInfo);
    EXPECT_EQ(ret, false);
    std::vector<InnerModuleInfo> moduleInfos;
    info.innerSharedModuleInfos_[MODULE_NAME_TEST] = moduleInfos;
    ret = info.GetMaxVerBaseSharedBundleInfo(MODULE_NAME_TEST, sharedBundleInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InsertInnerSharedModuleInfo
 * @tc.name: Test InsertInnerSharedModuleInfo
 * @tc.desc: Test the InsertInnerSharedModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InsertInnerSharedModuleInfo, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.versionCode = Constants::ALL_VERSIONCODE;
    info.InsertInnerSharedModuleInfo(MODULE_NAME_TEST, innerModuleInfo);
    EXPECT_EQ(info.GetInnerSharedModuleInfos().empty(), false);
    std::vector<InnerModuleInfo> moduleInfos;
    info.innerSharedModuleInfos_[MODULE_NAME_TEST] = moduleInfos;
    info.InsertInnerSharedModuleInfo(MODULE_NAME_TEST, innerModuleInfo);
    EXPECT_EQ(info.GetInnerSharedModuleInfos().empty(), false);
    moduleInfos.emplace_back(innerModuleInfo);
    info.innerSharedModuleInfos_[MODULE_NAME_TEST] = moduleInfos;
    info.InsertInnerSharedModuleInfo(MODULE_NAME_TEST, innerModuleInfo);
    EXPECT_EQ(info.GetInnerSharedModuleInfos().empty(), false);
    moduleInfos.clear();
    InnerModuleInfo newInfo;
    newInfo.versionCode = versionCode;
    moduleInfos.emplace_back(newInfo);
    info.InsertInnerSharedModuleInfo(MODULE_NAME_TEST, innerModuleInfo);
    EXPECT_EQ(info.GetInnerSharedModuleInfos().empty(), false);
}

/**
 * @tc.number: SharedModuleNativeLibraryPathTest
 * @tc.name: Test different nativeLibraryPath param
 * @tc.desc: Test the SetSharedModuleNativeLibraryPath of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SharedModuleNativeLibraryPathTest, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.SetCurrentModulePackage(MODULE_PACKGE);
    info.SetSharedModuleNativeLibraryPath(MODULE_PACKGE);
    EXPECT_EQ(info.GetInnerSharedModuleInfos().empty(), true);

    std::vector<InnerModuleInfo> moduleInfos;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.versionCode = versionCode;
    moduleInfos.emplace_back(innerModuleInfo);
    info.InsertInnerModuleInfo(MODULE_PACKGE, innerModuleInfo);
    info.innerSharedModuleInfos_[MODULE_PACKGE] = moduleInfos;
    info.SetSharedModuleNativeLibraryPath(MODULE_PACKGE);
    EXPECT_EQ(info.GetInnerSharedModuleInfos().empty(), false);
}

/**
 * @tc.number: SetOverlayModuleState_0100
 * @tc.name: Test different moduleName and state param
 * @tc.desc: Test the SetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SetOverlayModuleState_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    info.SetOverlayModuleState(MODULE_NAME_TEST, state, Constants::START_USERID);
    CheckOverlayModuleState(info, MODULE_NAME_TEST, state);

    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = Constants::START_USERID;
    InnerBundleUserInfo newInfo;
    newInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    newInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_0);
    innerBundleUserInfos[MODULE_NAME] = userInfo;
    innerBundleUserInfos[MODULE_NAME_TEST] = newInfo;
    info.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    info.SetOverlayModuleState(MODULE_NAME_TEST, state, Constants::DEFAULT_USERID);
    CheckOverlayModuleState(info, MODULE_NAME_TEST, state);
}

/**
 * @tc.number: SetOverlayModuleState_0200
 * @tc.name: Test different moduleName and state param
 * @tc.desc: Test the SetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SetOverlayModuleState_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.SetOverlayModuleState(MODULE_NAME_TEST, state);
    CheckOverlayModuleState(info, MODULE_NAME_TEST, state);

    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo newInfo;
    newInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_0);
    info.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    innerBundleUserInfos[MODULE_NAME_TEST] = newInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    info.SetOverlayModuleState(MODULE_NAME_TEST, state);
    CheckOverlayModuleState(info, MODULE_NAME_TEST, state);

    info.overlayType_ = OverlayType::NON_OVERLAY_TYPE;
    info.SetOverlayModuleState(MODULE_NAME_TEST, state);
    CheckOverlayModuleState(info, MODULE_NAME_TEST, state);
}

/**
 * @tc.number: GetOverlayModuleStateTest
 * @tc.name: Test use different param with GetOverlayModuleState
 * @tc.desc: Test the GetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetOverlayModuleStateTest, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    int userId = ServiceConstants::NOT_EXIST_USERID;
    bool ret = info.GetOverlayModuleState("", userId, state);
    EXPECT_EQ(ret, false);

    userId = Constants::START_USERID;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo oldInfo;
    innerBundleUserInfos[MODULE_NAME] = oldInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    ret = info.GetOverlayModuleState(MODULE_NAME_TEST, userId, state);
    EXPECT_EQ(ret, false);

    InnerBundleUserInfo newInfo;
    innerBundleUserInfos[BUNDLE_NAME_WITH_USERID] = newInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    ret = info.GetOverlayModuleState(MODULE_NAME_TEST, userId, state);
    EXPECT_EQ(ret, false);

    newInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_1);
    innerBundleUserInfos[BUNDLE_NAME_WITH_USERID] = newInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    ret = info.GetOverlayModuleState(MODULE_NAME_TEST, userId, state);
    EXPECT_EQ(ret, true);

    newInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_0);
    newInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_2);
    innerBundleUserInfos[BUNDLE_NAME_WITH_USERID] = newInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    ret = info.GetOverlayModuleState(MODULE_NAME_TEST, userId, state);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ClearOverlayModuleStatesTest
 * @tc.name: Test use different param with ClearOverlayModuleStates
 * @tc.desc: Test the ClearOverlayModuleStates of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ClearOverlayModuleStatesTest, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo newInfo;
    newInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_0);
    innerBundleUserInfos[MODULE_NAME_TEST] = newInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;
    bool ret =
        info.innerBundleUserInfos_[MODULE_NAME_TEST].bundleUserInfo.overlayModulesState.empty();
    EXPECT_EQ(ret, false);
    info.ClearOverlayModuleStates(MODULE_NAME_TEST);
    ret = info.innerBundleUserInfos_[MODULE_NAME_TEST].bundleUserInfo.overlayModulesState.empty();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: OTA_InnerBundleInfoJsonSerializer_0001
 * @tc.name: save bundle installation information to persist storage
 * @tc.desc: 1.system running normally
 *           2.successfully deserialize InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, OTA_InnerBundleInfoJsonSerializer_0001, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    // deserialize BundleInfo from json, test OTA
    auto ret = innerBundleInfo.FromJson(INNER_BUNDLE_INFO_JSON_3_2);
    EXPECT_EQ(ret, 0);
}

/**
 * @tc.number: InnerProcessRequestPermissions_0001
 * @tc.name: test InnerProcessRequestPermissions
 * @tc.desc: 1.system running normally
 *           2.InnerProcessRequestPermissions
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerProcessRequestPermissions_0001, Function | SmallTest | Level1)
{
    std::vector<RequestPermission> requestPermissions;
    RequestPermission permission;
    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 0;
    requestPermissions.emplace_back(permission);

    RequestPermission permission_1;
    permission_1.name = "aaa";
    permission_1.moduleName = "entry";
    permission_1.reasonId = 0;
    requestPermissions.emplace_back(permission_1);

    RequestPermission permission_2;
    permission_2.name = "aaa";
    permission_2.moduleName = "entry";
    permission_2.reasonId = 100;
    requestPermissions.emplace_back(permission_2);

    RequestPermission permission_3;
    permission_3.name = "aaa";
    permission_3.moduleName = "entry";
    permission_3.reasonId = 200;
    requestPermissions.emplace_back(permission_3);

    RequestPermission permission_4;
    permission_4.name = "aaa";
    permission_4.moduleName = "feature";
    permission_4.reasonId = 300;
    requestPermissions.emplace_back(permission_4);

    RequestPermission permission_5;
    permission_5.name = "aaa";
    permission_5.moduleName = "feature";
    permission_5.reasonId = 400;
    requestPermissions.emplace_back(permission_5);

    RequestPermission permission_6;
    permission_6.name = "aaa";
    permission_6.moduleName = "feature";
    permission_6.reasonId = 500;
    requestPermissions.emplace_back(permission_6);

    RequestPermission permission_7;
    permission_7.name = "aaa";
    permission_7.moduleName = "entry";
    permission_7.reasonId = 600;
    requestPermissions.emplace_back(permission_7);

    std::unordered_map<std::string, std::string> moduleNameMap;
    moduleNameMap["entry"] = "entry";
    moduleNameMap["feature"] = "feature";

    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InnerProcessRequestPermissions(moduleNameMap, requestPermissions);
    EXPECT_EQ(requestPermissions.size(), 1);
    if (!requestPermissions.empty()) {
        EXPECT_EQ(requestPermissions[0].reasonId, permission_7.reasonId);
        EXPECT_EQ(requestPermissions[0].moduleName, permission_7.moduleName);
    }
}

/**
 * @tc.number: ShouldReplace_0001
 * @tc.name: test function ShouldReplace
 * @tc.desc: test function ShouldReplace
 */
 HWTEST_F(BmsBundleDataStorageDatabaseTest, ShouldReplace_0001, Function | SmallTest | Level1)
 {
    std::unordered_map<std::string, std::string> moduleNameMap;
    moduleNameMap["entry"] = "entry";
    moduleNameMap["feature"] = "feature";
    moduleNameMap["shared"] = "shared";

    InnerBundleInfo innerBundleInfo;
    RequestPermission permission;
    RequestPermission permission2;

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 0;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 0;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 0;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 0;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 0;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 0;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 0;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 100;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 0;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 100;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 0;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 0;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 0;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 0;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 100;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 200;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 100;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 100;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "feature";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 200;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 100;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "entry";
    permission2.reasonId = 200;
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 100;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));

    permission.name = "aaa";
    permission.moduleName = "entry";
    permission.reasonId = 100;
    permission2.name = "aaa";
    permission2.moduleName = "feature";
    permission2.reasonId = 200;
    EXPECT_FALSE(innerBundleInfo.ShouldReplacePermission(permission, permission2, moduleNameMap));
    EXPECT_TRUE(innerBundleInfo.ShouldReplacePermission(permission2, permission, moduleNameMap));
}

/**
 * @tc.number: InnerBundleInfo_6800
 * @tc.name: Test to_json and from_json
 * @tc.desc: 1.Test convert extendResourceInfo to json
 *           2.Test get extendResourceInfo from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6800, Function | SmallTest | Level1)
{
    ExtendResourceInfo extendResourceInfo;
    extendResourceInfo.moduleName = MODULE_NAME;
    nlohmann::json jsonObject;
    to_json(jsonObject, extendResourceInfo);
    ExtendResourceInfo result;
    from_json(jsonObject, result);
    EXPECT_EQ(result.moduleName, MODULE_NAME);
}

/**
 * @tc.number: InnerBundleInfo_6900
 * @tc.name: Test innerBundleInfo equal operator
 * @tc.desc: Test the equal operator of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_6900, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.UpdateOdid("developerId", "odid");
    InnerBundleInfo innerBundleInfoOther(innerBundleInfo);
    std::string odid;
    innerBundleInfo.GetOdid(odid);
    std::string otherOdid;
    innerBundleInfoOther.GetOdid(otherOdid);
    EXPECT_EQ(odid, otherOdid);
}

/**
 * @tc.number: InnerBundleInfo_7000
 * @tc.name: Test from_json
 * @tc.desc: Test get InnerModuleInfo from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7000, Function | SmallTest | Level1)
{
    InnerModuleInfo result;
    from_json(INNER_MODULE_INFO_ERROR_JSON, result);
    EXPECT_FALSE(result.isEntry);
}

/**
 * @tc.number: InnerBundleInfo_7100
 * @tc.name: Test from_json
 * @tc.desc: Test get Distro from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7100, Function | SmallTest | Level1)
{
    Distro result;
    from_json(DISTRO_ERROR_JSON, result);
    EXPECT_FALSE(result.deliveryWithInstall);
}

/**
 * @tc.number: InnerBundleInfo_7200
 * @tc.name: Test from_json
 * @tc.desc: Test get InstallMark from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7200, Function | SmallTest | Level1)
{
    InstallMark result;
    from_json(INSTALL_MARK_ERROR_JSON, result);
    EXPECT_EQ(result.status, InstallExceptionStatus::UNKNOWN_STATUS);
}

/**
 * @tc.number: InnerBundleInfo_7300
 * @tc.name: Test from_json
 * @tc.desc: Test get DefinePermission from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7300, Function | SmallTest | Level1)
{
    DefinePermission result;
    from_json(DEFINE_PERMISSION_ERROR_JSON, result);
    EXPECT_TRUE(result.provisionEnable);
}

/**
 * @tc.number: InnerBundleInfo_7400
 * @tc.name: Test from_json
 * @tc.desc: Test get Dependency from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7400, Function | SmallTest | Level1)
{
    Dependency result;
    from_json(DEPENDENCY_ERROR_JSON, result);
    EXPECT_EQ(result.versionCode, 0);
}

/**
 * @tc.number: InnerBundleInfo_7500
 * @tc.name: Test FromJson
 * @tc.desc: Test get InnerBundleInfo from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7500, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    EXPECT_FALSE(innerBundleInfo.FromJson(INNER_BUNDLE_INFO_ERROR_JSON));
}

/**
 * @tc.number: InnerBundleInfo_7600
 * @tc.name: Test from_json
 * @tc.desc: Test get ExtendResourceInfo from json
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7600, Function | SmallTest | Level1)
{
    ExtendResourceInfo result;
    from_json(EXTEND_RESOURCE_INFO_ERROR_JSON, result);
    EXPECT_EQ(result.iconId, 0);
}

/**
 * @tc.number: InnerBundleInfo_7700
 * @tc.name: Test FindHapModuleInfo
 * @tc.desc: Test the FindHapModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::vector<HqfInfo> hqfInfos;
    HqfInfo hqfInfo;
    hqfInfo.moduleName = TEST_PACK_AGE;
    hqfInfos.push_back(hqfInfo);
    info.SetQuickFixHqfInfos(hqfInfos);
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = TEST_PACK_AGE;
    moduleInfo.distro.moduleType = Profile::MODULE_TYPE_ENTRY;
    moduleInfo.preloads.push_back(TEST_KEY);
    innerModuleInfos[TEST_PACK_AGE] = moduleInfo;
    info.AddInnerModuleInfo(innerModuleInfos);
    auto it = info.FindHapModuleInfo(TEST_PACK_AGE, 100);
    EXPECT_EQ(it->hqfInfo.moduleName, TEST_PACK_AGE);
}

/**
 * @tc.number: InnerBundleInfo_7800
 * @tc.name: Test FindAbilityInfos
 * @tc.desc: Test the FindAbilityInfos of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7800, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ServiceConstants::APP_DETAIL_ABILITY;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    info.baseAbilityInfos_.try_emplace(TEST_BUNDLE_NAME, innerAbilityInfo);
    std::optional<std::vector<AbilityInfo>> ret = info.FindAbilityInfos(Constants::ALL_USERID);
    EXPECT_EQ(ret, std::nullopt);
}

/**
 * @tc.number: InnerBundleInfo_7900
 * @tc.name: Test AddModuleInfo
 * @tc.desc: Test the AddModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_7900, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleInfo newinfo;
    InnerModuleInfo moduleInfo;
    newinfo.currentPackage_ = TEST_PACK_AGE;
    info.innerModuleInfos_.try_emplace(TEST_PACK_AGE, moduleInfo);
    bool ret = info.AddModuleInfo(newinfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_8000
 * @tc.name: Test GetApplicationEnabledV9
 * @tc.desc: Test the GetApplicationEnabledV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8000, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    bool isEnabled = false;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    auto ret = info.GetApplicationEnabledV9(ServiceConstants::NOT_EXIST_USERID, isEnabled, 1100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

/**
 * @tc.number: InnerBundleInfo_8003
 * @tc.name: Test GetApplicationEnabledV9 with CLI sandbox appIndex at max boundary
 * @tc.desc: 1.Set sandboxInfo at appIndex=3000 (CLI_SANDBOX_APP_INDEX_MAX)
 *           2.GetApplicationEnabledV9 with appIndex=3000 returns ERR_OK
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8003, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    bool isEnabled = false;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.enabled = false;
    InnerCliSandboxInfo sandboxInfo;
    const int32_t boundaryAppIndex = 3000;
    userInfo.sandboxInfos.try_emplace(
        InnerBundleUserInfo::AppIndexToKey(boundaryAppIndex), sandboxInfo);
    std::string key = BUNDLE_NAME + std::string("_") + std::to_string(userId);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    auto ret = info.GetApplicationEnabledV9(userId, isEnabled, boundaryAppIndex);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isEnabled);
}

/**
 * @tc.number: InnerBundleInfo_8100
 * @tc.name: Test InsertInnerSharedModuleInfo
 * @tc.desc: Test the InsertInnerSharedModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    std::vector<InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.versionCode = 10;
    innerModuleInfos.push_back(innerModuleInfo);
    info.innerSharedModuleInfos_.insert(std::make_pair(MODULE_PACKGE, innerModuleInfos));
    InnerModuleInfo insertInnerModuleInfo;
    insertInnerModuleInfo.versionCode = versionCode;
    info.InsertInnerSharedModuleInfo(MODULE_PACKGE, insertInnerModuleInfo);
    auto iterator = info.innerSharedModuleInfos_.find(MODULE_PACKGE);
    auto innerModuleInfoVector = iterator->second;
    EXPECT_EQ(innerModuleInfoVector.size(), 2);
}

/**
 * @tc.number: InnerBundleInfo_8200
 * @tc.name: Test SetSharedModuleNativeLibraryPath
 * @tc.desc: Test the SetSharedModuleNativeLibraryPath of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.SetCurrentModulePackage(MODULE_PACKGE);
    std::vector<InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.versionCode = 10;
    innerModuleInfos.push_back(innerModuleInfo);
    info.innerSharedModuleInfos_.insert(std::make_pair(MODULE_PACKGE, innerModuleInfos));
    innerModuleInfo.versionCode = versionCode;
    info.innerModuleInfos_.try_emplace(MODULE_PACKGE, innerModuleInfo);
    info.SetSharedModuleNativeLibraryPath(MODULE_PACKGE);
    auto sharedModuleInfoIterator = info.innerSharedModuleInfos_.find(MODULE_PACKGE);
    auto innerModuleInfoVector = sharedModuleInfoIterator->second;
    std::string nativeLibraryPath = innerModuleInfoVector.at(0).nativeLibraryPath;
    EXPECT_NE(nativeLibraryPath, MODULE_PACKGE);
}

/**
 * @tc.number: InnerBundleInfo_8300
 * @tc.name: Test GetAllSharedDependencies
 * @tc.desc: Test the GetAllSharedDependencies of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8300, Function | SmallTest | Level1)
{
    InnerBundleInfo bundleInfo;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME;
    Dependency dependency;
    dependency.moduleName = DEPENDENT_NAME;
    dependency.bundleName = BUNDLE_NAME;
    dependency.versionCode = versionCode;
    moduleInfo.dependencies.push_back(dependency);
    moduleInfo.dependencies.push_back(dependency);
    bundleInfo.innerModuleInfos_[MODULE_NAME] = moduleInfo;
    moduleInfo.dependencies.clear();
    bundleInfo.innerModuleInfos_[DEPENDENT_NAME] = moduleInfo;
    std::vector<Dependency> dependencies;
    bool ret = bundleInfo.GetAllSharedDependencies(MODULE_NAME, dependencies);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InnerBundleInfo_8400
 * @tc.name: Test GetApplicationInfo
 * @tc.desc: Test the GetApplicationInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    info.baseApplicationInfo_ = nullptr;
    const int32_t flags = 0;
    ApplicationInfo applicationInfo;
    info.GetApplicationInfo(flags, ServiceConstants::NOT_EXIST_USERID, applicationInfo);
    auto size = info.GetInnerBundleUserInfos().size();
    EXPECT_EQ(size, 1);
}

/**
 * @tc.number: InnerBundleInfo_8500
 * @tc.name: Test GetApplicationInfo
 * @tc.desc: Test the GetApplicationInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    ApplicationInfo resultAppInfo;
    info.GetApplicationInfo(0, Constants::ALL_USERID, resultAppInfo, appIndex);
    EXPECT_EQ(resultAppInfo.bundleName, BUNDLE_NAME);
}

/**
 * @tc.number: InnerBundleInfo_8600
 * @tc.name: Test GetApplicationInfo
 * @tc.desc: Test the GetApplicationInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    HnpPackage hnpPackage;
    std::vector<HnpPackage> hnpPackages;
    hnpPackage.package = HNPPACKAGE;
    hnpPackage.type = HNPPACKAGETYPE;
    hnpPackages.push_back(hnpPackage);
    innerModuleInfo.hnpPackages = hnpPackages;
    innerModuleInfo.isModuleJson = true;
    std::vector<Metadata> metadatas;
    Metadata metadata;
    metadata.name = NAME;
    metadatas.push_back(metadata);
    innerModuleInfo.metadata = metadatas;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    ApplicationInfo resultAppInfo;
    info.GetApplicationInfo(GET_APPLICATION_INFO_WITH_METADATA, Constants::ALL_USERID, resultAppInfo);
    EXPECT_EQ(resultAppInfo.bundleName, BUNDLE_NAME);
}

/**
 * @tc.number: InnerBundleInfo_8700
 * @tc.name: Test GetApplicationInfoV9
 * @tc.desc: Test the GetApplicationInfoV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    ApplicationInfo resultAppInfo;
    auto ret = info.GetApplicationInfoV9(0, Constants::ALL_USERID, resultAppInfo, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: InnerBundleInfo_8800
 * @tc.name: Test GetApplicationInfoV9
 * @tc.desc: Test the GetApplicationInfoV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    HnpPackage hnpPackage;
    std::vector<HnpPackage> hnpPackages;
    hnpPackage.package = HNPPACKAGE;
    hnpPackage.type = HNPPACKAGETYPE;
    hnpPackages.push_back(hnpPackage);
    innerModuleInfo.hnpPackages = hnpPackages;
    innerModuleInfo.isModuleJson = true;
    innerModuleInfo.isEntry = true;
    std::vector<RequestPermission> requestPermissions;
    RequestPermission requestPermission;
    requestPermission.name = TEST_NAME;
    requestPermissions.push_back(requestPermission);
    innerModuleInfo.bundlePermissions = ToBundlePermissions(requestPermissions);
    std::vector<Metadata> metadatas;
    Metadata metadata;
    metadata.name = NAME;
    metadatas.push_back(metadata);
    innerModuleInfo.metadata = metadatas;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    ApplicationInfo resultAppInfo;
    auto ret = info.GetApplicationInfoV9(GET_APPLICATION_INFO_WITH_PERMISSION | GET_APPLICATION_INFO_WITH_METADATA,
        Constants::ALL_USERID, resultAppInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_8900
 * @tc.name: Test GetBundleInfo
 * @tc.desc: Test the GetBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_8900, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    BundleInfo bundleInfo;
    auto ret = info.GetBundleInfo(0, bundleInfo, Constants::ALL_USERID, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_9300
 * @tc.name: Test GetBundleInfo
 * @tc.desc: Test the GetBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9300, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    BundleInfo bundleInfo;
    auto ret = info.GetBundleInfo(GET_BUNDLE_WITH_REQUESTED_PERMISSION, bundleInfo, Constants::ALL_USERID);
    EXPECT_TRUE(ret);
    ret = info.GetBundleInfo(GET_BUNDLE_WITH_REQUESTED_PERMISSION_NO_DETAILED, bundleInfo, Constants::ALL_USERID);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_9400
 * @tc.name: Test GetBundleWithReqPermissionsV9
 * @tc.desc: Test the GetBundleWithReqPermissionsV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    std::vector<DefinePermission> definePermissions;
    DefinePermission definePermission;
    definePermission.name = TEST_NAME;
    definePermissions.push_back(definePermission);
    innerModuleInfo.definePermissions = definePermissions;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, innerBundleUserInfo);
    BundleInfo bundleInfo;
    info.GetBundleWithReqPermissionsV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION), Constants::ALL_USERID,
        bundleInfo, appIndex);
    EXPECT_TRUE(bundleInfo.reqPermissions.empty());
}

/**
 * @tc.number: InnerBundleInfo_9500
 * @tc.name: Test GetBundleWithReqPermissionsV9
 * @tc.desc: Test the GetBundleWithReqPermissionsV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    std::vector<DefinePermission> definePermissions;
    DefinePermission definePermission;
    definePermission.name = TEST_NAME;
    definePermissions.push_back(definePermission);
    innerModuleInfo.definePermissions = definePermissions;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleCloneInfo.encryptedKeyExisted = true;
    cloneInfos.insert(std::make_pair(std::to_string(appIndex), innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, innerBundleUserInfo);
    BundleInfo bundleInfo;
    info.GetBundleWithReqPermissionsV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION), Constants::ALL_USERID,
        bundleInfo, appIndex);
    EXPECT_TRUE(bundleInfo.reqPermissions.empty());
}

/**
 * @tc.number: InnerBundleInfo_9600
 * @tc.name: Test GetModuleWithHashValue
 * @tc.desc: Test the GetModuleWithHashValue of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    HapModuleInfo hapModuleInfo;
    info.GetModuleWithHashValue(GET_BUNDLE_WITH_HASH_VALUE, MODULE_PACKGE, hapModuleInfo);
    EXPECT_FALSE(hapModuleInfo.isLibIsolated);
}

/**
 * @tc.number: InnerBundleInfo_9700
 * @tc.name: Test GetBundleWithAbilities
 * @tc.desc: Test the GetBundleWithAbilities of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9700, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = ServiceConstants::APP_DETAIL_ABILITY;
    info.baseAbilityInfos_.try_emplace(TEST_KEY, innerAbilityInfo);
    innerAbilityInfo.name = TEST_NAME;
    info.baseAbilityInfos_.try_emplace(TEST_KEY1, innerAbilityInfo);
    BundleInfo bundleInfo;
    info.GetBundleWithAbilities(GET_BUNDLE_WITH_ABILITIES, bundleInfo, appIndex, Constants::ALL_USERID);
    EXPECT_EQ(bundleInfo.abilityInfos.size(), 0);
}

/**
 * @tc.number: InnerBundleInfo_9800
 * @tc.name: Test GetBundleWithExtension
 * @tc.desc: Test the GetBundleWithExtension of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9800, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.enabled = false;
    info.baseExtensionInfos_.insert(std::make_pair(MODULE_NAME, innerExtensionInfo));
    BundleInfo bundleInfo;
    info.GetBundleWithExtension(GET_BUNDLE_WITH_EXTENSION_INFO, bundleInfo, appIndex, Constants::ALL_USERID);
    EXPECT_EQ(bundleInfo.abilityInfos.size(), 0);
}

/**
 * @tc.number: InnerBundleInfo_9900
 * @tc.name: Test CheckSpecialMetaData
 * @tc.desc: Test the CheckSpecialMetaData of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_9900, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.isNewVersion_ = true;
    InnerModuleInfo innerModuleInfo;
    std::vector<Metadata> metadatas;
    Metadata metadata;
    metadata.name = TEST_NAME;
    metadatas.push_back(metadata);
    innerModuleInfo.metadata = metadatas;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    auto ret = info.CheckSpecialMetaData(TEST_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_10000
 * @tc.name: Test GetInnerModuleInfoHnpPath
 * @tc.desc: Test the GetInnerModuleInfoHnpPath of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10000, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    auto ret = info.GetInnerModuleInfoHnpPath(MODULE_NAME);
    EXPECT_EQ(ret, "");
}

/**
 * @tc.number: InnerBundleInfo_10100
 * @tc.name: Test GetInnerModuleInfoHnpPath
 * @tc.desc: Test the GetInnerModuleInfoHnpPath of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    std::vector<HnpPackage> hnpPackages;
    HnpPackage hnpPackage;
    hnpPackage.package = HNPPACKAGE;
    hnpPackage.type = HNPPACKAGETYPE;
    hnpPackages.push_back(hnpPackage);
    innerModuleInfo.hnpPackages = hnpPackages;
    innerModuleInfo.moduleName = TEST_NAME;
    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    auto ret = info.GetInnerModuleInfoHnpPath(MODULE_NAME);
    EXPECT_EQ(ret, "");
}

/**
 * @tc.number: InnerBundleInfo_10200
 * @tc.name: Test SetAccessTokenId
 * @tc.desc: Test the SetAccessTokenId of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    uint32_t accessToken = 1;
    info.SetAccessTokenId(accessToken, Constants::ALL_USERID);
    auto infoItem = info.innerBundleUserInfos_.find(key);
    EXPECT_EQ(infoItem->second.accessTokenId, accessToken);
}

/**
 * @tc.number: InnerBundleInfo_10300
 * @tc.name: Test SetAccessTokenIdExWithAppIndex
 * @tc.desc: Test the SetAccessTokenIdExWithAppIndex of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10300, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    OHOS::Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    info.SetAccessTokenIdExWithAppIndex(accessTokenIdEx, Constants::ALL_USERID, appIndex);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 0);
}

/**
 * @tc.number: InnerBundleInfo_10400
 * @tc.name: Test SetAccessTokenIdExWithAppIndex
 * @tc.desc: Test the SetAccessTokenIdExWithAppIndex of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10400, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    OHOS::Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    info.SetAccessTokenIdExWithAppIndex(accessTokenIdEx, Constants::ALL_USERID, appIndex);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_10500
 * @tc.name: Test SetAccessTokenIdExWithAppIndex
 * @tc.desc: Test the SetAccessTokenIdExWithAppIndex of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10500, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleCloneInfo.encryptedKeyExisted = true;
    cloneInfos.insert(std::make_pair(std::to_string(appIndex), innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    OHOS::Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    info.SetAccessTokenIdExWithAppIndex(accessTokenIdEx, Constants::ALL_USERID, appIndex);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_10900
 * @tc.name: Test IsAbilityEnabled
 * @tc.desc: Test the IsAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_10900, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    auto ret = info.IsAbilityEnabled(abilityInfo, Constants::ALL_USERID, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_11000
 * @tc.name: Test IsAbilityEnabled
 * @tc.desc: Test the IsAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11000, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = TEST_BUNDLE_NAME;
    abilityInfo.name = TEST_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleCloneInfo.disabledAbilities.push_back(TEST_NAME);
    cloneInfos.insert(std::make_pair(std::to_string(appIndex), innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    auto ret = info.IsAbilityEnabled(abilityInfo, Constants::ALL_USERID, appIndex);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_11100
 * @tc.name: Test SetOverlayModuleState
 * @tc.desc: Test the SetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.overlayType_ = OVERLAY_INTERNAL_BUNDLE;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::ALL_USERID;
    info.innerBundleUserInfos_.try_emplace(TEST_KEY, innerBundleUserInfo);
    info.SetOverlayModuleState(MODULE_NAME_TEST, state, Constants::ALL_USERID);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_11200
 * @tc.name: Test SetOverlayModuleState
 * @tc.desc: Test the SetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11200, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.overlayType_ = OVERLAY_INTERNAL_BUNDLE;
    InnerBundleUserInfo innerBundleUserInfo;
    info.innerBundleUserInfos_.try_emplace(TEST_KEY, innerBundleUserInfo);
    info.SetOverlayModuleState(MODULE_NAME_TEST, state);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_11300
 * @tc.name: Test GetOverlayModuleState
 * @tc.desc: Test the GetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11300, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_NAME);
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    auto ret = info.GetOverlayModuleState(MODULE_NAME_TEST, Constants::ALL_USERID, state);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_11400
 * @tc.name: Test IsAbilityEnabledV9
 * @tc.desc: Test the IsAbilityEnabledV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11400, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    bool isEnable = false;
    auto ret = info.IsAbilityEnabledV9(abilityInfo, Constants::ALL_USERID, isEnable, appIndex);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_QUERY_NO_CLONE_APP);
}

/**
 * @tc.number: InnerBundleInfo_11500
 * @tc.name: Test IsAbilityEnabledV9
 * @tc.desc: Test the IsAbilityEnabledV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11500, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = TEST_BUNDLE_NAME;
    abilityInfo.name = TEST_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleCloneInfo.disabledAbilities.push_back(TEST_NAME);
    cloneInfos.insert(std::make_pair(std::to_string(appIndex), innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    bool isEnable = false;
    auto ret = info.IsAbilityEnabledV9(abilityInfo, Constants::ALL_USERID, isEnable, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_11600
 * @tc.name: Test IsAbilityEnabledV9
 * @tc.desc: Test the IsAbilityEnabledV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11600, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = TEST_BUNDLE_NAME;
    abilityInfo.name = TEST_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;
    InnerBundleCloneInfo innerBundleCloneInfo;
    cloneInfos.insert(std::make_pair(std::to_string(appIndex), innerBundleCloneInfo));
    innerBundleUserInfo.cloneInfos = cloneInfos;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    bool isEnable = false;
    auto ret = info.IsAbilityEnabledV9(abilityInfo, Constants::ALL_USERID, isEnable, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_11700
 * @tc.name: Test SetCloneAbilityEnabled
 * @tc.desc: Test the SetCloneAbilityEnabled of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11700, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.name = TEST_NAME;
    innerAbilityInfo.moduleName = MODULE_NAME_TEST;
    info.baseAbilityInfos_.try_emplace(TEST_KEY1, innerAbilityInfo);
    info.baseApplicationInfo_->bundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleUserInfo.cloneInfos.insert(std::make_pair(std::to_string(appIndex), innerBundleCloneInfo));
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::ALL_USERID);
    info.innerBundleUserInfos_.try_emplace(key, innerBundleUserInfo);
    auto ret = info.SetCloneAbilityEnabled(MODULE_NAME_TEST, TEST_NAME, false, Constants::ALL_USERID, appIndex);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_11800
 * @tc.name: Test SetInnerModuleNeedDelete
 * @tc.desc: Test the SetInnerModuleNeedDelete of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11800, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    info.SetInnerModuleNeedDelete(MODULE_NAME_TEST, false);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 0);
}

/**
 * @tc.number: InnerBundleInfo_11900
 * @tc.name: Test GetInnerModuleNeedDelete
 * @tc.desc: Test the GetInnerModuleNeedDelete of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_11900, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.GetInnerModuleNeedDelete(MODULE_NAME_TEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_12000
 * @tc.name: Test GetInnerModuleNeedDelete
 * @tc.desc: Test the GetInnerModuleNeedDelete of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12000, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    info.innerModuleInfos_.try_emplace(MODULE_NAME_TEST, innerModuleInfo);
    auto ret = info.GetInnerModuleNeedDelete(MODULE_NAME_TEST);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_12100
 * @tc.name: Test GetAllDefinePermissions
 * @tc.desc: Test the GetAllDefinePermissions of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    DefinePermission definePermission;
    definePermission.name = TEST_NAME;
    innerModuleInfo.definePermissions.push_back(definePermission);
    innerModuleInfo.definePermissions.push_back(definePermission);
    definePermission.name = TEST_BUNDLE_NAME;
    innerModuleInfo.definePermissions.push_back(definePermission);
    info.innerModuleInfos_.try_emplace(MODULE_NAME_TEST, innerModuleInfo);
    auto definePermissions = info.GetAllDefinePermissions();
    EXPECT_EQ(definePermissions.size(), 2);
}

/**
 * @tc.number: InnerBundleInfo_12200
 * @tc.name: Test InnerProcessRequestPermissions
 * @tc.desc: Test the InnerProcessRequestPermissions of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12200, Function | SmallTest | Level1)
{
    std::vector<RequestPermission> requestPermissions;
    RequestPermission firstPermission;
    firstPermission.name = TEST_NAME;
    firstPermission.moduleName = MODULE_NAME;
    firstPermission.reasonId = 100;
    requestPermissions.emplace_back(firstPermission);
    RequestPermission secondPermission;
    secondPermission.name = TEST_NAME;
    secondPermission.moduleName = MODULE_NAME_TEST;
    secondPermission.reasonId = 200;
    requestPermissions.emplace_back(secondPermission);
    std::unordered_map<std::string, std::string> moduleNameMap;
    moduleNameMap[MODULE_NAME] = MODULE_NAME;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InnerProcessRequestPermissions(moduleNameMap, requestPermissions);
    EXPECT_EQ(requestPermissions.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_12300
 * @tc.name: Test InnerProcessRequestPermissions
 * @tc.desc: Test the InnerProcessRequestPermissions of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12300, Function | SmallTest | Level1)
{
    std::vector<RequestPermission> requestPermissions;
    RequestPermission firstPermission;
    firstPermission.name = TEST_NAME;
    firstPermission.moduleName = MODULE_NAME;
    firstPermission.reasonId = 100;
    requestPermissions.emplace_back(firstPermission);
    RequestPermission secondPermission;
    secondPermission.name = TEST_NAME;
    secondPermission.moduleName = MODULE_NAME_TEST;
    secondPermission.reasonId = 200;
    requestPermissions.emplace_back(secondPermission);
    std::unordered_map<std::string, std::string> moduleNameMap;
    moduleNameMap[MODULE_NAME_TEST] = MODULE_NAME_TEST;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InnerProcessRequestPermissions(moduleNameMap, requestPermissions);
    EXPECT_EQ(requestPermissions.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_12400
 * @tc.name: Test IsBundleRemovable
 * @tc.desc: Test the IsBundleRemovable of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.SetIsPreInstallApp(true);
    auto ret = info.IsBundleRemovable();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_12500
 * @tc.name: Test IsBundleRemovable
 * @tc.desc: Test the IsBundleRemovable of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.SetIsPreInstallApp(false);
    auto ret = info.IsBundleRemovable();
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_12600
 * @tc.name: Test GetLastInstallationTime
 * @tc.desc: Test the GetLastInstallationTime of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.GetLastInstallationTime();
    EXPECT_EQ(ret, 0);

    InnerBundleUserInfo innerBundleUserInfo;
    info.innerBundleUserInfos_.try_emplace(TEST_KEY, innerBundleUserInfo);
    ret = info.GetLastInstallationTime();
    EXPECT_EQ(ret, 0);

    innerBundleUserInfo.updateTime = 100;
    info.innerBundleUserInfos_.clear();
    info.innerBundleUserInfos_.try_emplace(TEST_KEY1, innerBundleUserInfo);
    ret = info.GetLastInstallationTime();
    EXPECT_EQ(ret, 100);
}

/**
 * @tc.number: InnerBundleInfo_12700
 * @tc.name: Test GetRemovableModules
 * @tc.desc: Test the GetRemovableModules of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.installationFree = true;
    info.innerModuleInfos_.try_emplace(MODULE_NAME_TEST, innerModuleInfo);
    std::vector<std::string> moduleToDelete;
    auto ret = info.GetRemovableModules(moduleToDelete);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_12800
 * @tc.name: Test UpdateAppEncryptedStatus
 * @tc.desc: Test the UpdateAppEncryptedStatus of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    auto ret = info.UpdateAppEncryptedStatus(BUNDLE_NAME, false, 0);
    EXPECT_EQ(ret, ERR_OK);
    ret = info.UpdateAppEncryptedStatus(BUNDLE_NAME, true, 0);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerBundleInfo_12900
 * @tc.name: Test GetAllDependentModuleNames
 * @tc.desc: Test the GetAllDependentModuleNames of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_12900, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::vector<std::string> dependentModuleNames;
    auto ret = info.GetAllDependentModuleNames(MODULE_NAME, dependentModuleNames);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_13000
 * @tc.name: Test DeleteHspModuleByVersion
 * @tc.desc: Test the DeleteHspModuleByVersion of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13000, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::vector<InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.versionCode = versionCode;
    innerModuleInfos.push_back(innerModuleInfo);
    info.innerSharedModuleInfos_.try_emplace(TEST_KEY, innerModuleInfos);
    info.DeleteHspModuleByVersion(versionCode);
    EXPECT_EQ(info.innerSharedModuleInfos_.size(), 0);
}

/**
 * @tc.number: InnerBundleInfo_13100
 * @tc.name: Test ConvertPluginBundleInfo
 * @tc.desc: Test the ConvertPluginBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    EXPECT_EQ(info.FromJson(innerBundleInfoJson_), OHOS::ERR_OK);
    PluginBundleInfo pluginBundleInfo;
    info.ConvertPluginBundleInfo(BUNDLE_NAME, pluginBundleInfo);
    EXPECT_EQ(pluginBundleInfo.pluginBundleName, info.GetBundleName());
    EXPECT_EQ(pluginBundleInfo.pluginModuleInfos.size(), info.innerModuleInfos_.size());
}

/**
 * @tc.number: InnerBundleInfo_13200
 * @tc.name: Test AddPluginBundleInfo
 * @tc.desc: Test the AddPluginBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    PluginBundleInfo pluginBundleInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 100;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);

    bool result = true;
    result = info.AddPluginBundleInfo(pluginBundleInfo, 100);
    EXPECT_EQ(result, true);

    result = info.AddPluginBundleInfo(pluginBundleInfo, 101);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: InnerBundleInfo_13300
 * @tc.name: Test RemovePluginBundleInfo
 * @tc.desc: Test the RemovePluginBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13300, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    PluginBundleInfo pluginBundleInfo;
    pluginBundleInfo.pluginBundleName = TEST_BUNDLE_NAME;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 100;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);

    bool result = true;
    result = info.AddPluginBundleInfo(pluginBundleInfo, 100);
    EXPECT_EQ(result, true);
    result = info.RemovePluginBundleInfo(TEST_BUNDLE_NAME, 101);
    EXPECT_EQ(result, false);
    result = info.RemovePluginBundleInfo(BUNDLE_NAME, 100);
    EXPECT_EQ(result, true);
    result = info.RemovePluginBundleInfo(TEST_BUNDLE_NAME, 100);
    EXPECT_EQ(result, true);
}

/**
 * @tc.number: InnerBundleInfo_13400
 * @tc.name: Test HasMultiUserPlugin
 * @tc.desc: Test the HasMultiUserPlugin of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleUserInfo.userId = 100;
    info.AddInnerBundleUserInfo(innerBundleUserInfo1);

    bool result = true;
    result = info.HasMultiUserPlugin(TEST_BUNDLE_NAME);
    EXPECT_EQ(result, false);

    InnerBundleUserInfo innerBundleUserInfo2;
    innerBundleUserInfo2.bundleUserInfo.userId = 101;
    info.AddInnerBundleUserInfo(innerBundleUserInfo2);

    result = info.HasMultiUserPlugin(TEST_BUNDLE_NAME);
    EXPECT_EQ(result, false);
}

/**
 * @tc.number: InnerBundleInfo_13600
 * @tc.name: Test UpdateHasCloudkitConfig
 * @tc.desc: Test the UpdateHasCloudkitConfig of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.UpdateHasCloudkitConfig();

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    innerModuleInfo.isEntry = true;
    info.innerModuleInfos_.try_emplace(MODULE_NAME, innerModuleInfo);
    info.UpdateHasCloudkitConfig();
    EXPECT_EQ(info.innerModuleInfos_[MODULE_NAME].boolSet, 0);
}

/**
 * @tc.number: GetApplicationInfoV9_0001
 * @tc.name: Test GetApplicationInfoV9
 * @tc.desc: Test the GetApplicationInfoV9 of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetApplicationInfoV9_0001, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    int32_t flags = static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION) |
    static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_METADATA);

    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    HnpPackage hnpPackage;
    std::vector<HnpPackage> hnpPackages;
    hnpPackage.package = HNPPACKAGE;
    hnpPackage.type = HNPPACKAGETYPE;
    hnpPackages.push_back(hnpPackage);
    innerModuleInfo.hnpPackages = hnpPackages;
    innerModuleInfo.isModuleJson = false;
    innerModuleInfo.isEntry = true;
    std::vector<RequestPermission> requestPermissions;
    RequestPermission requestPermission;
    requestPermission.name = TEST_NAME;
    requestPermissions.push_back(requestPermission);
    innerModuleInfo.bundlePermissions = ToBundlePermissions(requestPermissions);
    CustomizeData customizeData1;
    customizeData1.name = NAME;
    customizeData1.value = "test";
    innerModuleInfo.metaData.customizeData.emplace_back(customizeData1);

    info.innerModuleInfos_.try_emplace(TEST_BUNDLE_NAME, innerModuleInfo);
    ApplicationInfo resultAppInfo;
    auto ret = info.GetApplicationInfoV9(flags, Constants::ALL_USERID, applicationInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetApplicationInfoV9_NativeChildProcessPreloadSoList_0100
 * @tc.name: Test GetApplicationInfoV9 returns nativeChildProcessPreloadSoList
 * @tc.desc: 1.inner bundle info declares nativeChildProcessPreloadSoList
 *           2.GetApplicationInfoV9 returns the same values and order
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetApplicationInfoV9_NativeChildProcessPreloadSoList_0100,
    Function | SmallTest | Level1)
{
    const std::vector<std::string> expected = {"libfoo.so", "libbar.so"};
    InnerBundleInfo info;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = userId;
    info.innerBundleUserInfos_.try_emplace(TEST_BUNDLE_NAME, userInfo);

    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.nativeChildProcessPreloadSoList = expected;
    info.SetBaseApplicationInfo(applicationInfo);

    ApplicationInfo resultAppInfo;
    auto ret = info.GetApplicationInfoV9(
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT),
        Constants::ALL_USERID, resultAppInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(resultAppInfo.nativeChildProcessPreloadSoList, expected);
}

/**
 * @tc.number: SetMoudleIsEncrpted_0001
 * @tc.name: Test SetMoudleIsEncrpted
 * @tc.desc: Test the SetMoudleIsEncrpted of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SetMoudleIsEncrpted_0001, Function | SmallTest | Level1)
{
    std::string packageName = "test";
    InnerBundleInfo info;
    info.SetMoudleIsEncrpted(packageName, true);
    EXPECT_TRUE(info.innerModuleInfos_.find(packageName) == info.innerModuleInfos_.end());
}

/**
 * @tc.number: SetOverlayModuleState_0001
 * @tc.name: Test SetOverlayModuleState
 * @tc.desc: Test the SetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SetOverlayModuleState_0001, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo userInfo;

    info.overlayType_ = OverlayType::NON_OVERLAY_TYPE + 1;
    userInfo.bundleUserInfo.userId = 1;
    userInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_1);
    innerBundleUserInfos[BUNDLE_NAME_WITH_USERID] = userInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;

    std::string moduleName = "testModule";
    int32_t state = 2;
    int32_t userId = 1;
    info.SetOverlayModuleState(moduleName, state, userId);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 1);
}

/**
 * @tc.number: SetOverlayModuleState_0002
 * @tc.name: Test SetOverlayModuleState
 * @tc.desc: Test the SetOverlayModuleState of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SetOverlayModuleState_0002, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo userInfo;

    info.overlayType_ = OverlayType::NON_OVERLAY_TYPE + 1;
    userInfo.bundleUserInfo.overlayModulesState.emplace_back(MODULE_STATE_1);
    innerBundleUserInfos[BUNDLE_NAME_WITH_USERID] = userInfo;
    info.innerBundleUserInfos_ = innerBundleUserInfos;

    std::string moduleName = "testModule";
    int32_t state = 1;
    info.SetOverlayModuleState(moduleName, state);
    EXPECT_EQ(info.innerBundleUserInfos_.size(), 1);
}

/**
 * @tc.number: GetModuleArkTSMode_0001
 * @tc.name: test GetModuleArkTSMode
 * @tc.desc: 1. test GetModuleArkTSMode of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetModuleArkTSMode_0001, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;

    for (int32_t i = 0; i < INFO_COUNT; ++i) {
        InnerModuleInfo innerModuleInfo;
        innerModuleInfo.moduleArkTSMode = i % 3 == 0 ? Constants::ARKTS_MODE_STATIC : Constants::ARKTS_MODE_DYNAMIC;
        innerBundleInfo.innerModuleInfos_.insert(std::make_pair(std::to_string(i), innerModuleInfo));
    }

    std::string result = innerBundleInfo.GetModuleArkTSMode(std::to_string(INFO_COUNT));
    EXPECT_EQ(result, Constants::EMPTY_STRING);
    for (int32_t i = 0; i < INFO_COUNT; ++i) {
        result = innerBundleInfo.GetModuleArkTSMode(std::to_string(i));
        EXPECT_EQ(result, i % 3 == 0 ? Constants::ARKTS_MODE_STATIC : Constants::ARKTS_MODE_DYNAMIC);
    }
}

/**
 * @tc.number: InnerBundleInfo_13500
 * @tc.name: Test FindHapModuleInfo
 * @tc.desc: Test the FindHapModuleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo moduleInfo1;
    moduleInfo1.moduleName = TEST_PACK_AGE;

    InnerModuleInfo moduleInfo2;
    moduleInfo2.moduleName = TEST_NAME;
    moduleInfo2.boolSet = 1;

    innerModuleInfos[TEST_PACK_AGE] = moduleInfo1;
    innerModuleInfos[TEST_NAME] = moduleInfo2;
    info.AddInnerModuleInfo(innerModuleInfos);
    auto iter1 = info.FindHapModuleInfo(TEST_PACK_AGE, 100);
    EXPECT_EQ(iter1->hasIntent, false);

    auto iter2 = info.FindHapModuleInfo(TEST_NAME, 100);
    EXPECT_EQ(iter2->hasIntent, true);
}

/**
 * @tc.number: InnerBundleInfo_13700
 * @tc.name: Test ConvertPluginBundleInfo
 * @tc.desc: Test the ConvertPluginBundleInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    EXPECT_EQ(info.FromJson(innerBundleInfoJson_), OHOS::ERR_OK);
    info.innerModuleInfos_.emplace("test", moduleInfo);
    PluginBundleInfo pluginBundleInfo;
    info.ConvertPluginBundleInfo(BUNDLE_NAME, pluginBundleInfo);
    EXPECT_EQ(pluginBundleInfo.pluginBundleName, info.GetBundleName());
    EXPECT_EQ(pluginBundleInfo.pluginModuleInfos.size(), info.innerModuleInfos_.size());
}

/**
 * @tc.number: InnerBundleInfo_13800
 * @tc.name: Test SetModuleRemovableSet
 * @tc.desc: Test the SetModuleRemovableSet of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    EXPECT_TRUE(info.innerModuleInfos_.empty());
    info.SetModuleRemovableSet(MODULE_NAME, false, Constants::START_USERID, NORMAL_BUNDLE_NAME);
    EXPECT_TRUE(info.innerModuleInfos_.empty());
}

/**
 * @tc.number: InnerBundleInfo_13900
 * @tc.name: Test SetModuleRemovableSet
 * @tc.desc: Test the SetModuleRemovableSet of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_13900, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string moduleName = MODULE_NAME;
    info.innerModuleInfos_[moduleName] = InnerModuleInfo();
    info.SetModuleRemovableSet(moduleName, false, Constants::START_USERID, NORMAL_BUNDLE_NAME);
    std::string callingNameUid = NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR +
        std::to_string(Constants::START_USERID);
    EXPECT_EQ(info.innerModuleInfos_[moduleName].isRemovableSet.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_14000
 * @tc.name: Test SetModuleRemovableSet
 * @tc.desc: Test the SetModuleRemovableSet of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14000, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string moduleName = MODULE_NAME;
    info.innerModuleInfos_[MODULE_NAME] = InnerModuleInfo();
    std::string callingNameUid = NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR +
        std::to_string(Constants::START_USERID);
    info.innerModuleInfos_[MODULE_NAME].isRemovableSet.insert(callingNameUid);
    info.SetModuleRemovableSet(MODULE_NAME, false, Constants::START_USERID, NORMAL_BUNDLE_NAME);
    EXPECT_EQ(info.innerModuleInfos_[MODULE_NAME].isRemovableSet.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_14100
 * @tc.name: Test IsBundleRemovable
 * @tc.desc: Test the IsBundleRemovable of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    int32_t currentUserId = AccountHelper::GetCurrentActiveUserId();
    info.SetIsPreInstallApp(false);
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME;
    moduleInfo.installationFree = true;
    std::string callingNameUid = NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR +
        std::to_string(currentUserId);
    moduleInfo.isRemovableSet.insert(callingNameUid);
    info.innerModuleInfos_.try_emplace(MODULE_NAME, moduleInfo);
    bool ret = info.IsBundleRemovable();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InnerBundleInfo_14200
 * @tc.name: Test DeleteModuleRemovableInfo
 * @tc.desc: Test the DeleteModuleRemovableInfo of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14200, Function | SmallTest | Level1)
{
    const std::string targetUser = "100";
    const std::string otherUser  = "200";
    InnerModuleInfo module;
    module.isRemovableSet.insert(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + targetUser);
    module.isRemovableSet.insert(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + otherUser);
    module.isRemovable[targetUser] = false;
    module.isRemovable[otherUser]  = true;
    InnerBundleInfo info;
    info.DeleteModuleRemovableInfo(module, targetUser);
    EXPECT_EQ(module.isRemovableSet.count(NORMAL_BUNDLE_NAME +
        Constants::UID_SEPARATOR + targetUser), 0);
    EXPECT_EQ(module.isRemovableSet.count(NORMAL_BUNDLE_NAME +
        Constants::UID_SEPARATOR + otherUser), 1);
    EXPECT_EQ(module.isRemovable.count(targetUser), 0);
    EXPECT_EQ(module.isRemovable.count(otherUser), 1);
}

/**
 * @tc.number: InnerBundleInfo_14300
 * @tc.name: Test DeleteModuleRemovableInfo with bundle name without UID_SEPARATOR
 * @tc.desc: Test deleting removable info when isRemovableSet contains entries
 *           without UID_SEPARATOR along with matching user entry
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14300, Function | SmallTest | Level1)
{
    const std::string targetUser = "100";
    InnerModuleInfo module;
    module.isRemovableSet.insert("bundleWithoutSeparator");
    module.isRemovableSet.insert(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + targetUser);
    module.isRemovable[targetUser] = false;

    InnerBundleInfo info;
    info.DeleteModuleRemovableInfo(module, targetUser);

    EXPECT_EQ(module.isRemovableSet.count(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + targetUser), 0);
    EXPECT_EQ(module.isRemovableSet.count("bundleWithoutSeparator"), 1);
    EXPECT_EQ(module.isRemovable.count(targetUser), 0);
}

/**
 * @tc.number: InnerBundleInfo_14400
 * @tc.name: Test DeleteModuleRemovableInfo with only entries without UID_SEPARATOR
 * @tc.desc: Test that entries in isRemovableSet without UID_SEPARATOR are preserved after deletion
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14400, Function | SmallTest | Level1)
{
    const std::string targetUser = "100";
    InnerModuleInfo module;
    module.isRemovableSet.insert("bundleWithoutSeparator1");
    module.isRemovableSet.insert("bundleWithoutSeparator2");
    module.isRemovable[targetUser] = false;

    InnerBundleInfo info;
    info.DeleteModuleRemovableInfo(module, targetUser);

    EXPECT_EQ(module.isRemovableSet.count("bundleWithoutSeparator1"), 1);
    EXPECT_EQ(module.isRemovableSet.count("bundleWithoutSeparator2"), 1);
    EXPECT_EQ(module.isRemovable.count(targetUser), 0);
}

/**
 * @tc.number: InnerBundleInfo_14500
 * @tc.name: Test DeleteModuleRemovableInfo with empty isRemovableSet
 * @tc.desc: Test safety of DeleteModuleRemovableInfo when isRemovableSet is empty
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14500, Function | SmallTest | Level1)
{
    const std::string targetUser = "100";
    InnerModuleInfo module;
    module.isRemovable[targetUser] = false;

    InnerBundleInfo info;
    info.DeleteModuleRemovableInfo(module, targetUser);

    EXPECT_EQ(module.isRemovableSet.size(), 0);
    EXPECT_EQ(module.isRemovable.count(targetUser), 0);
}

/**
 * @tc.number: InnerBundleInfo_14600
 * @tc.name: Test DeleteModuleRemovableInfo with mixed removable set entries
 * @tc.desc: Test deletion when isRemovableSet includes matching, non-matching and no UID_SEPARATOR entries
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14600, Function | SmallTest | Level1)
{
    const std::string targetUser = "100";
    const std::string otherUser = "200";
    InnerModuleInfo module;
    module.isRemovableSet.insert("bundleWithoutSeparator");
    module.isRemovableSet.insert(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + otherUser);
    module.isRemovableSet.insert(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + targetUser);
    module.isRemovable[targetUser] = false;
    module.isRemovable[otherUser] = true;

    InnerBundleInfo info;
    info.DeleteModuleRemovableInfo(module, targetUser);

    EXPECT_EQ(module.isRemovableSet.count(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + targetUser), 0);
    EXPECT_EQ(module.isRemovableSet.count("bundleWithoutSeparator"), 1);
    EXPECT_EQ(module.isRemovableSet.count(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + otherUser), 1);
    EXPECT_EQ(module.isRemovable.count(targetUser), 0);
    EXPECT_EQ(module.isRemovable.count(otherUser), 1);
}

/**
 * @tc.number: InnerBundleInfo_14700
 * @tc.name: Test DeleteModuleRemovableInfo with empty userId string
 * @tc.desc: Test DeleteModuleRemovableInfo behavior when the userId string is empty
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14700, Function | SmallTest | Level1)
{
    const std::string targetUser = "";
    InnerModuleInfo module;
    module.isRemovableSet.insert(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + "100");
    module.isRemovableSet.insert("bundleWithoutSeparator");
    module.isRemovable[targetUser] = false;

    InnerBundleInfo info;
    info.DeleteModuleRemovableInfo(module, targetUser);

    EXPECT_EQ(module.isRemovableSet.count(NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + "100"), 1);
    EXPECT_EQ(module.isRemovableSet.count("bundleWithoutSeparator"), 1);
    EXPECT_EQ(module.isRemovable.count(targetUser), 0);
}

/**
 * @tc.number: InnerBundleInfo_14800
 * @tc.name: Test UpdateModuleRemovable with empty old innerModuleInfos_
 * @tc.desc: Verify function handles empty oldInfo.innerModuleInfos_ without error (loop not entered)
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14800, Function | SmallTest | Level1)
{
    InnerBundleInfo oldInfo;
    // oldInfo.innerModuleInfos_ is empty

    InnerBundleInfo newInfo;
    InnerModuleInfo newModule;
    newModule.moduleName = "moduleX";
    newInfo.innerModuleInfos_["moduleX"] = newModule;

    // should run smoothly, nothing updated, no crash
    oldInfo.UpdateModuleRemovable(newInfo);

    // newInfo keeps original state (no updates happened)
    auto it = newInfo.innerModuleInfos_.find("moduleX");
    ASSERT_NE(it, newInfo.innerModuleInfos_.end());
    EXPECT_TRUE(it->second.isRemovable.empty());
    EXPECT_TRUE(it->second.isRemovableSet.empty());
}

/**
 * @tc.number: InnerBundleInfo_14900
 * @tc.name: Test UpdateModuleRemovable with no matching keys in newInfo
 * @tc.desc: Verify that if keys in oldInfo are not present in newInfo,
 *           no update is done and function completes gracefully
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_14900, Function | SmallTest | Level1)
{
    InnerBundleInfo oldInfo;
    InnerModuleInfo oldModule;
    oldModule.moduleName = "moduleY";
    oldModule.isRemovable["uidY"] = true;
    oldModule.isRemovableSet.insert("bundleY:999");
    oldInfo.innerModuleInfos_["moduleY"] = oldModule;

    InnerBundleInfo newInfo;
    InnerModuleInfo newModule;
    newModule.moduleName = "moduleZ";
    newInfo.innerModuleInfos_["moduleZ"] = newModule;

    oldInfo.UpdateModuleRemovable(newInfo);

    auto it = newInfo.innerModuleInfos_.find("moduleZ");
    ASSERT_NE(it, newInfo.innerModuleInfos_.end());
    EXPECT_TRUE(it->second.isRemovable.empty());
    EXPECT_TRUE(it->second.isRemovableSet.empty());
    EXPECT_EQ(newInfo.innerModuleInfos_.count("moduleY"), 0);
}

/**
 * @tc.number: InnerBundleInfo_15000
 * @tc.name: IsRemovableSet returns false on empty set
 * @tc.desc: Test IsRemovableSet returns false when isRemovableSet is empty
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15000, Function | SmallTest | Level1)
{
    InnerModuleInfo module;
    module.moduleName = "testModule";
    module.isRemovableSet.clear();

    InnerBundleInfo info;
    bool result = info.IsRemovableSet(module, 123);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: InnerBundleInfo_15100
 * @tc.name: IsRemovableSet returns true when matching userId present
 * @tc.desc: Test IsRemovableSet returns true when isRemovableSet contains entry with matching userId suffix
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15100, Function | SmallTest | Level1)
{
    InnerModuleInfo module;
    module.moduleName = "testModule";
    module.isRemovableSet.insert(std::string("somebundle") + std::string(Constants::UID_SEPARATOR) + "123");
    module.isRemovableSet.insert(std::string("otherbundle") + std::string(Constants::UID_SEPARATOR) + "456");

    InnerBundleInfo info;
    bool result = info.IsRemovableSet(module, 123);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: InnerBundleInfo_15200
 * @tc.name: IsRemovableSet returns false when no matching userId found
 * @tc.desc: Test IsRemovableSet returns false when isRemovableSet contains entries but none match userId
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15200, Function | SmallTest | Level1)
{
    InnerModuleInfo module;
    module.moduleName = "testModule";
    module.isRemovableSet.insert(std::string("somebundle") + std::string(Constants::UID_SEPARATOR) + "999");
    module.isRemovableSet.insert(std::string("otherbundle") + std::string(Constants::UID_SEPARATOR) + "456");

    InnerBundleInfo info;
    bool result = info.IsRemovableSet(module, 123);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: InnerBundleInfo_15300
 * @tc.name: IsRemovableSet skips entries without separator
 * @tc.desc: Test IsRemovableSet correctly skips entries that do not contain the UID_SEPARATOR
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15300, Function | SmallTest | Level1)
{
    InnerModuleInfo module;
    module.moduleName = "testModule";
    module.isRemovableSet.insert("bundleWithoutSeparator");
    module.isRemovableSet.insert(std::string("anotherBundle") + std::string(Constants::UID_SEPARATOR) + "456");

    InnerBundleInfo info;
    bool result = info.IsRemovableSet(module, 123);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: InnerBundleInfo_15400
 * @tc.name: Test IsBundleRemovable with IsRemovableSet
 * @tc.desc: Test IsBundleRemovable returns false when IsRemovableSet returns true
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15400, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    info.SetIsPreInstallApp(false);

    int32_t userId = AccountHelper::GetUserIdByCallerType();
    std::string stringUserId = std::to_string(userId);

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME;
    moduleInfo.installationFree = true;

    moduleInfo.isRemovable.try_emplace(stringUserId, true);

    std::string callingNameUid = NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + std::to_string(userId);
    moduleInfo.isRemovableSet.insert(callingNameUid);

    info.innerModuleInfos_.try_emplace(MODULE_NAME, moduleInfo);
    bool ret = info.IsBundleRemovable();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerBundleInfo_15500
 * @tc.name: Test IsUserExistModule with IsRemovableSet true
 * @tc.desc: Test IsUserExistModule returns true when IsRemovableSet returns true
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    info.SetBaseBundleInfo(bundleInfo);
    int32_t userId = Constants::START_USERID;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;

    std::string callingNameUid = NORMAL_BUNDLE_NAME + Constants::UID_SEPARATOR + std::to_string(userId);
    innerModuleInfo.isRemovableSet.insert(callingNameUid);
    info.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);

    bool ret = info.IsUserExistModule(MODULE_NAME, userId);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InnerBundleInfo_15600
 * @tc.name: Test GetEventModuleName
 * @tc.desc: Test GetEventModuleName of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    std::string eventModuleName = info.GetEventModuleName();
    EXPECT_TRUE(eventModuleName.empty());
}

/**
 * @tc.number: InnerBundleInfo_15700
 * @tc.name: Test GetEventModuleName
 * @tc.desc: Test GetEventModuleName of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15700, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    info.InsertInnerModuleInfo(TEST_KEY, innerModuleInfo);
    std::string eventModuleName = info.GetEventModuleName();
    EXPECT_EQ(eventModuleName, MODULE_NAME);
}

/**
 * @tc.number: InnerBundleInfo_15800
 * @tc.name: Test GetEventModuleName
 * @tc.desc: Test GetEventModuleName of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15800, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.moduleName = MODULE_NAME_TEST;
    info.InsertInnerModuleInfo(TEST_KEY, innerModuleInfo);
    info.InsertInnerModuleInfo(TEST_KEY1, innerModuleInfo1);
    std::string eventModuleName = info.GetEventModuleName();
    std::string expectModuleName = MODULE_NAME + ServiceConstants::MODULE_NAME_SEPARATOR + MODULE_NAME_TEST;
    EXPECT_EQ(eventModuleName, expectModuleName);
}

/**
 * @tc.number: InnerBundleInfo_15900
 * @tc.name: Test GetBundleInfoV9
 * @tc.desc: Test GetBundleInfoV9 only fills hap module info requested by flags
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_15900, Function | SmallTest | Level1)
{
    const std::string bundleName = "com.example.bundleinfo";
    const std::string modulePackage = "entry";
    const std::string moduleName = "entry";
    const int32_t userId = 100;

    InnerBundleInfo info = CreateBundleInfoForBundleInfoV9Test(bundleName, modulePackage, moduleName, userId,
        20010001);
    auto &innerModuleInfo = info.innerModuleInfos_[modulePackage];
    innerModuleInfo.metadata.emplace_back("moduleMeta", "moduleValue", "moduleResource");
    innerModuleInfo.preloads.emplace_back("warmup");
    ProxyData proxyData;
    proxyData.uri = "datashareproxy://bundleinfo";
    innerModuleInfo.proxyDatas.emplace_back(proxyData);
    AddAbilityAndExtensionForBundleInfoV9Test(info, bundleName, moduleName, ".MainAbility", "MainExtension");

    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE);
    ErrCode ret = info.GetBundleInfoV9(flags, bundleInfo, userId);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfo.hapModuleInfos.size(), 1);
    EXPECT_TRUE(bundleInfo.hapModuleInfos[0].abilityInfos.empty());
    EXPECT_TRUE(bundleInfo.hapModuleInfos[0].extensionInfos.empty());
    EXPECT_TRUE(bundleInfo.hapModuleInfos[0].metadata.empty());
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].preloads.size(), 1);
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].proxyDatas.size(), 1);

    BundleInfo bundleInfoWithMetadata;
    flags |= static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA);
    ret = info.GetBundleInfoV9(flags, bundleInfoWithMetadata, userId);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfoWithMetadata.hapModuleInfos.size(), 1);
    EXPECT_TRUE(bundleInfoWithMetadata.hapModuleInfos[0].abilityInfos.empty());
    EXPECT_TRUE(bundleInfoWithMetadata.hapModuleInfos[0].extensionInfos.empty());
    EXPECT_EQ(bundleInfoWithMetadata.hapModuleInfos[0].metadata.size(), 1);
}

/**
 * @tc.number: InnerBundleInfo_16000
 * @tc.name: Test GetBundleInfoV9
 * @tc.desc: Test GetBundleInfoV9 only returns entry module and its abilities with entry module flag
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfo_16000, Function | SmallTest | Level1)
{
    const int32_t userId = 100;
    InnerBundleInfo info = CreateInnerBundleInfoForBundleInfoV9Test(userId);

    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ENTRY_MODULE) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY);
    ErrCode ret = info.GetBundleInfoV9(flags, bundleInfo, userId);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfo.hapModuleInfos.size(), 1);
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].moduleName, "entry");
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].moduleType, ModuleType::ENTRY);
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos.size(), 1);
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].name, ".EntryAbility");
}

/**
 * @tc.number: GetApplicationArkTSMode_0001
 * @tc.name: test GetApplicationArkTSMode
 * @tc.desc: 1. test GetApplicationArkTSMode of InnerBundleInfo on empty innerModuleInfos_
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetApplicationArkTSMode_0001, Function | SmallTest | Level1)

{
    InnerBundleInfo innerBundleInfo;
    EXPECT_EQ(innerBundleInfo.GetApplicationArkTSMode(), Constants::ARKTS_MODE_DYNAMIC);
}

/**
 * @tc.number: GetApplicationArkTSMode_0002
 * @tc.name: test GetApplicationArkTSMode
 * @tc.desc: 1. test GetApplicationArkTSMode of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetApplicationArkTSMode_0002, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;

    for (int32_t i = 0; i < INFO_COUNT; ++i) {
        InnerModuleInfo innerModuleInfo;
        innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
        innerBundleInfo.innerModuleInfos_.insert(std::make_pair(std::to_string(i), innerModuleInfo));
    }

    EXPECT_EQ(innerBundleInfo.GetApplicationArkTSMode(), Constants::ARKTS_MODE_DYNAMIC);
}

/**
 * @tc.number: GetApplicationArkTSMode_0003
 * @tc.name: test GetApplicationArkTSMode
 * @tc.desc: 1. test GetApplicationArkTSMode of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetApplicationArkTSMode_0003, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;

    for (int32_t i = 0; i < INFO_COUNT; ++i) {
        InnerModuleInfo innerModuleInfo;
        innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_STATIC;
        innerBundleInfo.innerModuleInfos_.insert(std::make_pair(std::to_string(i), innerModuleInfo));
    }

    EXPECT_EQ(innerBundleInfo.GetApplicationArkTSMode(), Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: GetApplicationArkTSMode_0004
 * @tc.name: test GetApplicationArkTSMode
 * @tc.desc: 1. test GetApplicationArkTSMode of InnerBundleInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, GetApplicationArkTSMode_0004, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;

    for (int32_t i = 0; i < INFO_COUNT; ++i) {
        InnerModuleInfo innerModuleInfo;
        innerModuleInfo.moduleArkTSMode = i % 3 == 0 ? Constants::ARKTS_MODE_STATIC : Constants::ARKTS_MODE_DYNAMIC;
        innerBundleInfo.innerModuleInfos_.insert(std::make_pair(std::to_string(i), innerModuleInfo));
    }

    EXPECT_EQ(innerBundleInfo.GetApplicationArkTSMode(), Constants::ARKTS_MODE_HYBRID);
}

/**
 * @tc.number: AbilityInfo_0001
 * @tc.name: test AbilityInfo
 * @tc.desc: 1. test AbilityInfo fromJson/toJson
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityInfo_0001, Function | SmallTest | Level1)
{
    AbilityInfo sourceInfo;
    nlohmann::json jsonObject = sourceInfo;
    AbilityInfo fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: AbilityInfo_0002
 * @tc.name: test AbilityInfo
 * @tc.desc: 1. test AbilityInfo Marshalling/ReadFromParcel
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityInfo_0002, Function | SmallTest | Level1)
{
    AbilityInfo sourceInfo;
    Parcel parcel;
    bool ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    AbilityInfo targetInfo;
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);
    
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: ExtensionAbilityInfo_0001
 * @tc.name: test ExtensionAbilityInfo
 * @tc.desc: 1. test ExtensionAbilityInfo fromJson/toJson
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ExtensionAbilityInfo_0001, Function | SmallTest | Level1)
{
    ExtensionAbilityInfo sourceInfo;
    nlohmann::json jsonObject = sourceInfo;
    ExtensionAbilityInfo fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: ExtensionAbilityInfo_0002
 * @tc.name: test ExtensionAbilityInfo
 * @tc.desc: 1. test ExtensionAbilityInfo Marshalling/ReadFromParcel
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ExtensionAbilityInfo_0002, Function | SmallTest | Level1)
{
    ExtensionAbilityInfo sourceInfo;
    Parcel parcel;
    bool ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ExtensionAbilityInfo targetInfo;
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);
    
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: HapModuleInfo_0001
 * @tc.name: test HapModuleInfo
 * @tc.desc: 1. test HapModuleInfo fromJson/toJson
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, HapModuleInfo_0001, Function | SmallTest | Level1)
{
    HapModuleInfo sourceInfo;
    nlohmann::json jsonObject = sourceInfo;
    HapModuleInfo fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.moduleArkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.moduleArkTSMode, Constants::ARKTS_MODE_DYNAMIC);
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.moduleArkTSMode = Constants::ARKTS_MODE_STATIC;
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.moduleArkTSMode, Constants::ARKTS_MODE_STATIC);
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: HapModuleInfo_0002
 * @tc.name: test HapModuleInfo
 * @tc.desc: 1. test HapModuleInfo Marshalling/ReadFromParcel
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, HapModuleInfo_0002, Function | SmallTest | Level1)
{
    HapModuleInfo sourceInfo;
    Parcel parcel;
    bool ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    HapModuleInfo targetInfo;
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.moduleArkTSMode, Constants::ARKTS_MODE_DYNAMIC);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);
    
    sourceInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.moduleArkTSMode, Constants::ARKTS_MODE_DYNAMIC);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);

    sourceInfo.moduleArkTSMode = Constants::ARKTS_MODE_STATIC;
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.moduleArkTSMode, Constants::ARKTS_MODE_STATIC);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);
}

/**
 * @tc.number: ApplicationInfo_0001
 * @tc.name: test ApplicationInfo
 * @tc.desc: 1. test ApplicationInfo fromJson/toJson
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfo_0001, Function | SmallTest | Level1)
{
    ApplicationInfo sourceInfo;
    nlohmann::json jsonObject = sourceInfo;
    ApplicationInfo fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::EMPTY_STRING);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    jsonObject = sourceInfo;
    fromJsonInfo = jsonObject;
    EXPECT_EQ(fromJsonInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: ApplicationInfo_0002
 * @tc.name: test ApplicationInfo
 * @tc.desc: 1. test ApplicationInfo Marshalling/ReadFromParcel
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ApplicationInfo_0002, Function | SmallTest | Level1)
{
    ApplicationInfo sourceInfo;
    Parcel parcel;
    bool ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ApplicationInfo targetInfo;
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::EMPTY_STRING);
    
    sourceInfo.arkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_DYNAMIC);

    sourceInfo.arkTSMode = Constants::ARKTS_MODE_STATIC;
    ret = sourceInfo.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    ret = targetInfo.ReadFromParcel(parcel);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(targetInfo.arkTSMode, Constants::ARKTS_MODE_STATIC);
}

/**
 * @tc.number: ExtensionFromJson_0001
 * @tc.name: test ExtensionFromJson
 * @tc.desc: 1. test ExtensionFromJson with param ExtensionAbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ExtensionFromJson_0001, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = MakeExtensionJson();
    ExtensionAbilityInfo info;
    ExtensionFromJson(jsonObject, info);
    CheckExtensionInfo(info);
}

/**
 * @tc.number: ExtensionFromJson_0002
 * @tc.name: test ExtensionFromJson
 * @tc.desc: 1. test ExtensionFromJson with param InnerExtensionInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ExtensionFromJson_0002, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = MakeExtensionJson();
    InnerExtensionInfo info;
    ExtensionFromJson(jsonObject, info);
    CheckExtensionInfo(info);
}

/**
 * @tc.number: ExtensionToJson_0001
 * @tc.name: test ExtensionToJson
 * @tc.desc: 1. test test ExtensionToJson with param ExtensionAbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ExtensionToJson_0001, Function | SmallTest | Level1)
{
    ExtensionAbilityInfo info = MakeExtensionInfo<ExtensionAbilityInfo>();
    nlohmann::json jsonObject;
    ExtensionToJson(jsonObject, info);
    CheckExtensionJson(jsonObject);
}

/**
 * @tc.number: ExtensionToJson_0002
 * @tc.name: test ExtensionToJson
 * @tc.desc: 1. test test ExtensionToJson with param InnerExtensionInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ExtensionToJson_0002, Function | SmallTest | Level1)
{
    InnerExtensionInfo info = MakeExtensionInfo<InnerExtensionInfo>();
    nlohmann::json jsonObject;
    ExtensionToJson(jsonObject, info);
    CheckExtensionJson(jsonObject);
}

/**
 * @tc.number: ConvertToExtensionInfo_0001
 * @tc.name: test ConvertToExtensionInfo
 * @tc.desc: 1. test ConvertToExtensionInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ConvertToExtensionInfo_0001, Function | SmallTest | Level1)
{
    InnerExtensionInfo innerExtensionInfo = MakeExtensionInfo<InnerExtensionInfo>();
    ExtensionAbilityInfo extensionAbilityInfo = InnerExtensionInfo::ConvertToExtensionInfo(innerExtensionInfo);
    CheckExtensionInfo(extensionAbilityInfo);
}

/**
 * @tc.number: AbilityFromJson_0001
 * @tc.name: test AbilityFromJson
 * @tc.desc: 1. test AbilityFromJson with param AbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityFromJson_0001, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = MakeAbilityJson();
    AbilityInfo info;
    AbilityFromJson(jsonObject, info);
    CheckAbilityInfo(info);
}

/**
 * @tc.number: AbilityFromJson_0002
 * @tc.name: test AbilityFromJson
 * @tc.desc: 1. test AbilityFromJson with param InnerAbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityFromJson_0002, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = MakeAbilityJson();
    InnerAbilityInfo info;
    AbilityFromJson(jsonObject, info);
    CheckAbilityInfo(info);
}

/**
 * @tc.number: AbilityToJson_0001
 * @tc.name: test AbilityToJson
 * @tc.desc: 1. test AbilityToJson with param AbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityToJson_0001, Function | SmallTest | Level1)
{
    AbilityInfo info = MakeAbilityInfo<AbilityInfo>();
    nlohmann::json jsonObject;
    AbilityToJson(jsonObject, info);
    CheckAbilityJson(jsonObject);
}

/**
 * @tc.number: AbilityToJson_0002
 * @tc.name: test AbilityToJson
 * @tc.desc: 1. test AbilityToJson with param InnerAbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AbilityToJson_0002, Function | SmallTest | Level1)
{
    InnerAbilityInfo info = MakeAbilityInfo<InnerAbilityInfo>();
    nlohmann::json jsonObject;
    AbilityToJson(jsonObject, info);
    CheckAbilityJson(jsonObject);
}

/**
 * @tc.number: ConvertToAbilityInfo_0001
 * @tc.name: test ConvertToAbilityInfo
 * @tc.desc: 1. test ConvertToAbilityInfo
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, ConvertToAbilityInfo_0001, Function | SmallTest | Level1)
{
    InnerAbilityInfo innerAbilityInfo = MakeAbilityInfo<InnerAbilityInfo>();
    AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
    CheckAbilityInfo(abilityInfo);
}

/**
 * @tc.number: InnerBundleInfoToString_0001
 * @tc.name: test InnerBundleInfoToString_0001
 * @tc.desc: 1. test InnerBundleInfo::ToString()
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, InnerBundleInfoToString_0001, Function | SmallTest | Level1)
{
    InnerBundleInfo innerBundleInfo;
    std::string data = innerBundleInfo.ToString();
    EXPECT_FALSE(data.empty());
    innerBundleInfo.baseBundleInfo_->description = "\xC4\xE3\xBA\xCA";
    std::string dataEmpty =  innerBundleInfo.ToString();
    EXPECT_TRUE(dataEmpty.empty());
}

/**
 * @tc.number: SkillProfile_0001
 * @tc.name: Test SkillProfile from_json
 * @tc.desc: 1. Test from_json with SkillProfile
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0001, Function | SmallTest | Level1)
{
    SkillProfile skillProfile;
    from_json(SKILL_PROFILE_JSON, skillProfile);
    EXPECT_EQ(skillProfile.name, "testSkill");
    EXPECT_EQ(skillProfile.abilityName, "TestAbility");
    EXPECT_EQ(skillProfile.version, "1.0.0");
    EXPECT_EQ(skillProfile.srcEntries.size(), 1);
    EXPECT_EQ(skillProfile.srcEntries[0], "entry/src/main/ets/TestAbility.ts");
    EXPECT_EQ(skillProfile.permissions.size(), 1);
    EXPECT_EQ(skillProfile.permissions[0], "ohos.permission.PERMISSION1");
    EXPECT_EQ(skillProfile.visibility, Profile::SKILL_PROFILE_VISIBILITY_PUBLIC);
}

/**
 * @tc.number: SkillProfile_0002
 * @tc.name: Test SkillProfile to_json
 * @tc.desc: 1. Test to_json with SkillProfile
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0002, Function | SmallTest | Level1)
{
    SkillProfile skillProfile;
    skillProfile.name = "testSkill";
    skillProfile.abilityName = "TestAbility";
    skillProfile.version = "1.0.0";
    skillProfile.srcEntries = {"entry/src/main/ets/TestAbility.ts"};
    skillProfile.permissions = {"ohos.permission.PERMISSION1"};
    skillProfile.visibility = Profile::SKILL_PROFILE_VISIBILITY_PUBLIC;

    nlohmann::json jsonObject;
    to_json(jsonObject, skillProfile);

    EXPECT_EQ(jsonObject["name"], "testSkill");
    EXPECT_EQ(jsonObject["abilityName"], "TestAbility");
    EXPECT_EQ(jsonObject["version"], "1.0.0");
    EXPECT_EQ(jsonObject["srcEntries"].is_array(), true);
    EXPECT_EQ(jsonObject["srcEntries"].size(), 1);
    EXPECT_EQ(jsonObject["srcEntries"][0], "entry/src/main/ets/TestAbility.ts");
    EXPECT_EQ(jsonObject["permissions"].is_array(), true);
    EXPECT_EQ(jsonObject["permissions"].size(), 1);
    EXPECT_EQ(jsonObject["permissions"][0], "ohos.permission.PERMISSION1");
    EXPECT_EQ(jsonObject["visibility"], Profile::SKILL_PROFILE_VISIBILITY_PUBLIC);
}

/**
 * @tc.number: SkillProfile_0003
 * @tc.name: Test SkillProfile serialization and deserialization
 * @tc.desc: 1. Test round-trip serialization with SkillProfile
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0003, Function | SmallTest | Level1)
{
    SkillProfile originalSkillProfile;
    originalSkillProfile.name = "skill1";
    originalSkillProfile.abilityName = "Ability1";
    originalSkillProfile.version = "1.0.0";
    originalSkillProfile.srcEntries = {"entry/src/main/ets/Ability1.ts"};
    originalSkillProfile.permissions = {"ohos.permission.PERMISSION1"};
    originalSkillProfile.visibility = Profile::SKILL_PROFILE_VISIBILITY_SYSTEM;

    // Serialize to JSON
    nlohmann::json jsonObject;
    to_json(jsonObject, originalSkillProfile);

    // Deserialize from JSON
    SkillProfile deserializedSkillProfile;
    from_json(jsonObject, deserializedSkillProfile);

    // Verify the data matches
    EXPECT_EQ(deserializedSkillProfile.name, originalSkillProfile.name);
    EXPECT_EQ(deserializedSkillProfile.abilityName, originalSkillProfile.abilityName);
    EXPECT_EQ(deserializedSkillProfile.version, originalSkillProfile.version);
    EXPECT_EQ(deserializedSkillProfile.srcEntries.size(), originalSkillProfile.srcEntries.size());
    EXPECT_EQ(deserializedSkillProfile.srcEntries[0], originalSkillProfile.srcEntries[0]);
    EXPECT_EQ(deserializedSkillProfile.permissions.size(), originalSkillProfile.permissions.size());
    EXPECT_EQ(deserializedSkillProfile.permissions[0], originalSkillProfile.permissions[0]);
    EXPECT_EQ(deserializedSkillProfile.visibility, originalSkillProfile.visibility);
}

/**
 * @tc.number: SkillProfile_0004
 * @tc.name: Test SkillProfile array parsing
 * @tc.desc: 1. Test parsing array of SkillProfile from JSON
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0004, Function | SmallTest | Level1)
{
    auto jsonArray = SKILL_PROFILES_ARRAY_JSON["skillProfiles"];
    EXPECT_EQ(jsonArray.is_array(), true);
    EXPECT_EQ(jsonArray.size(), 2);

    std::vector<SkillProfile> skillProfiles;
    for (const auto& jsonSkill : jsonArray) {
        SkillProfile skillProfile;
        from_json(jsonSkill, skillProfile);
        skillProfiles.emplace_back(skillProfile);
    }

    EXPECT_EQ(skillProfiles.size(), 2);
    EXPECT_EQ(skillProfiles[0].name, "skill1");
    EXPECT_EQ(skillProfiles[0].abilityName, "Ability1");
    EXPECT_EQ(skillProfiles[0].version, "1.0.0");
    EXPECT_EQ(skillProfiles[0].srcEntries.size(), 1);
    EXPECT_EQ(skillProfiles[0].permissions.size(), 1);
    EXPECT_EQ(skillProfiles[0].visibility, Profile::SKILL_PROFILE_VISIBILITY_SYSTEM);

    EXPECT_EQ(skillProfiles[1].name, "skill2");
    EXPECT_EQ(skillProfiles[1].abilityName, "Ability2");
    EXPECT_EQ(skillProfiles[1].version, "2.0.0");
    EXPECT_EQ(skillProfiles[1].srcEntries.size(), 1);
    EXPECT_EQ(skillProfiles[1].permissions.size(), 2);
    EXPECT_EQ(skillProfiles[1].visibility, Profile::SKILL_PROFILE_VISIBILITY_PUBLIC);
}

/**
 * @tc.number: SkillProfile_0005
 * @tc.name: Test InnerModuleInfo with SkillProfile
 * @tc.desc: 1. Test InnerModuleInfo serialization with skillProfiles field
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0005, Function | SmallTest | Level1)
{
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "testModule";
    moduleInfo.modulePackage = "com.example.test";

    // Add skill profiles
    SkillProfile skillProfile1;
    skillProfile1.name = "skill1";
    skillProfile1.abilityName = "Ability1";
    skillProfile1.version = "1.0.0";
    skillProfile1.srcEntries = {"entry/src/main/ets/Ability1.ts"};
    skillProfile1.permissions = {"ohos.permission.PERMISSION1"};
    skillProfile1.visibility = Profile::SKILL_PROFILE_VISIBILITY_SYSTEM;

    SkillProfile skillProfile2;
    skillProfile2.name = "skill2";
    skillProfile2.abilityName = "Ability2";
    skillProfile2.version = "2.0.0";
    skillProfile2.srcEntries = {"entry/src/main/ets/Ability2.ts"};
    skillProfile2.permissions = {"ohos.permission.PERMISSION1", "ohos.permission.PERMISSION2"};
    skillProfile2.visibility = Profile::SKILL_PROFILE_VISIBILITY_PUBLIC;

    moduleInfo.skillProfiles = {skillProfile1, skillProfile2};

    // Serialize to JSON
    nlohmann::json jsonObject;
    to_json(jsonObject, moduleInfo);

    // Verify skillProfiles field exists
    EXPECT_EQ(jsonObject.contains("skillProfiles"), true);
    EXPECT_EQ(jsonObject["skillProfiles"].is_array(), true);
    EXPECT_EQ(jsonObject["skillProfiles"].size(), 2);
    EXPECT_EQ(jsonObject["skillProfiles"][0]["name"], "skill1");
    EXPECT_EQ(jsonObject["skillProfiles"][1]["name"], "skill2");
    EXPECT_EQ(jsonObject["skillProfiles"][0]["version"], "1.0.0");
    EXPECT_EQ(jsonObject["skillProfiles"][1]["version"], "2.0.0");
    EXPECT_EQ(jsonObject["skillProfiles"][0]["visibility"], Profile::SKILL_PROFILE_VISIBILITY_SYSTEM);
    EXPECT_EQ(jsonObject["skillProfiles"][1]["visibility"], Profile::SKILL_PROFILE_VISIBILITY_PUBLIC);
}

/**
 * @tc.number: SkillProfile_0006
 * @tc.name: Test InnerModuleInfo SkillProfile deserialization
 * @tc.desc: 1. Test InnerModuleInfo deserialization with skillProfiles field
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0006, Function | SmallTest | Level1)
{
    nlohmann::json moduleJson = R"(
    {
        "moduleName": "testModule",
        "modulePackage": "com.example.test",
        "skillProfiles": [
            {
                "name": "skill1",
                "abilityName": "Ability1",
                "version": "1.0.0",
                "srcEntries": ["entry/src/main/ets/Ability1.ts"],
                "permissions": ["ohos.permission.PERMISSION1"],
                "visibility": "system"
            },
            {
                "name": "skill2",
                "abilityName": "Ability2",
                "version": "2.0.0",
                "srcEntries": ["entry/src/main/ets/Ability2.ts"],
                "permissions": ["ohos.permission.PERMISSION1", "ohos.permission.PERMISSION2"],
                "visibility": "public"
            }
        ]
    })"_json;

    InnerModuleInfo moduleInfo;
    from_json(moduleJson, moduleInfo);

    EXPECT_EQ(moduleInfo.moduleName, "testModule");
    EXPECT_EQ(moduleInfo.modulePackage, "com.example.test");
    EXPECT_EQ(moduleInfo.skillProfiles.size(), 2);
    EXPECT_EQ(moduleInfo.skillProfiles[0].name, "skill1");
    EXPECT_EQ(moduleInfo.skillProfiles[0].abilityName, "Ability1");
    EXPECT_EQ(moduleInfo.skillProfiles[0].version, "1.0.0");
    EXPECT_EQ(moduleInfo.skillProfiles[1].name, "skill2");
    EXPECT_EQ(moduleInfo.skillProfiles[1].abilityName, "Ability2");
    EXPECT_EQ(moduleInfo.skillProfiles[1].version, "2.0.0");
    EXPECT_EQ(moduleInfo.skillProfiles[1].permissions.size(), 2);
    EXPECT_EQ(moduleInfo.skillProfiles[0].visibility, Profile::SKILL_PROFILE_VISIBILITY_SYSTEM);
    EXPECT_EQ(moduleInfo.skillProfiles[1].visibility, Profile::SKILL_PROFILE_VISIBILITY_PUBLIC);
}

/**
 * @tc.number: SkillProfile_0007
 * @tc.name: Test SkillProfile default visibility
 * @tc.desc: 1. Test SkillProfile visibility defaults to system when persisted JSON has no visibility field
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillProfile_0007, Function | SmallTest | Level1)
{
    nlohmann::json skillProfileJson = R"(
    {
        "name": "legacySkill",
        "abilityName": "LegacyAbility",
        "srcEntries": ["entry/src/main/ets/LegacyAbility.ts"],
        "permissions": ["ohos.permission.PERMISSION1"]
    })"_json;

    SkillProfile skillProfile;
    from_json(skillProfileJson, skillProfile);

    EXPECT_EQ(skillProfile.name, "legacySkill");
    EXPECT_EQ(skillProfile.abilityName, "LegacyAbility");
    EXPECT_EQ(skillProfile.srcEntries.size(), 1);
    EXPECT_EQ(skillProfile.permissions.size(), 1);
    EXPECT_EQ(skillProfile.version, "");
    EXPECT_EQ(skillProfile.visibility, Profile::SKILL_PROFILE_VISIBILITY_SYSTEM);
}

/**
 * @tc.number: SkillsDedup_FromJson_0100
 * @tc.name: FromJson_LegacySkillInfos_MergedIntoAbility
 * @tc.desc: 1. Old persisted JSON contains top-level "skillInfos" key (FA model legacy format)
 *              and the corresponding baseAbilityInfos[key].skills is empty.
 *           2. FromJson should merge legacy skillInfos into baseAbilityInfos_[key].skills.
 *           3. Covers FA-model OTA upgrade self-heal path.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_FromJson_0100, Function | SmallTest | Level1)
{
    nlohmann::json testJson = innerBundleInfoJson_;
    const std::string abilityKey =
        "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility";

    // Simulate FA-model legacy data: ability.skills is empty array, skills live in top-level map.
    testJson["baseAbilityInfos"][abilityKey]["skills"] = nlohmann::json::array();
    testJson["skillInfos"][abilityKey] = R"([
        {
            "actions": ["test.action.legacy"],
            "entities": ["test.entity.legacy"],
            "uris": [],
            "permissions": [],
            "domainVerify": false
        }
    ])"_json;

    InnerBundleInfo info;
    EXPECT_EQ(info.FromJson(testJson), OHOS::ERR_OK);

    auto it = info.baseAbilityInfos_.find(abilityKey);
    ASSERT_NE(it, info.baseAbilityInfos_.end());
    ASSERT_EQ(it->second.skills.size(), 1U);
    ASSERT_FALSE(it->second.skills[0].actions.empty());
    EXPECT_EQ(it->second.skills[0].actions[0], "test.action.legacy");
    ASSERT_FALSE(it->second.skills[0].entities.empty());
    EXPECT_EQ(it->second.skills[0].entities[0], "test.entity.legacy");
}

/**
 * @tc.number: SkillsDedup_FromJson_0200
 * @tc.name: FromJson_LegacyExtensionSkillInfos_MergedIntoExtension
 * @tc.desc: 1. Old persisted JSON contains top-level "extensionSkillInfos" key with data and
 *              the corresponding baseExtensionInfos[key].skills is empty.
 *           2. FromJson should merge legacy data into baseExtensionInfos_[key].skills.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_FromJson_0200, Function | SmallTest | Level1)
{
    nlohmann::json testJson = innerBundleInfoJson_;
    const std::string extKey = "com.ohos.test.entry.ext1";

    // Inject a minimal extension into baseExtensionInfos with empty skills.
    testJson["baseExtensionInfos"][extKey] = nlohmann::json::parse(R"({
        "bundleName": "com.ohos.test",
        "moduleName": "entry",
        "name": "ext1",
        "type": 0,
        "extensionTypeName": "form",
        "srcEntrance": "",
        "icon": "",
        "iconId": 0,
        "label": "",
        "labelId": 0,
        "description": "",
        "descriptionId": 0,
        "priority": 0,
        "permissions": [],
        "appIdentifierAllowList": [],
        "appIdAllowList": [],
        "metadata": [],
        "resourcePath": "",
        "hapPath": "",
        "enabled": true,
        "readPermission": "",
        "writePermission": "",
        "process": "",
        "compileMode": 0,
        "uid": -1,
        "appIndex": 0,
        "uri": "",
        "needCreateSandbox": false,
        "dataGroupIds": [],
        "validDataGroupIds": [],
        "customProcess": "",
        "isolationProcess": false,
        "extensionProcessMode": 0,
        "skills": [],
        "skillUri": []
    })");
    testJson["extensionSkillInfos"][extKey] = EXTENSION_SKILL_JSON;

    InnerBundleInfo info;
    EXPECT_EQ(info.FromJson(testJson), OHOS::ERR_OK);

    auto it = info.baseExtensionInfos_.find(extKey);
    ASSERT_NE(it, info.baseExtensionInfos_.end());
    ASSERT_EQ(it->second.skills.size(), 1U);
    ASSERT_FALSE(it->second.skills[0].actions.empty());
    EXPECT_EQ(it->second.skills[0].actions[0], "ext.action.legacy");
}

/**
 * @tc.number: SkillsDedup_FromJson_0300
 * @tc.name: FromJson_BothFormats_AbilitySkillsWins
 * @tc.desc: 1. Stage-model legacy data has skills BOTH inside ability and in top-level map
 *              (possibly with different content if data was ever corrupted).
 *           2. FromJson must NOT overwrite already-populated ability.skills with legacy data.
 *           3. Guards against Stage-model OTA paths producing duplicate / wrong skills.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_FromJson_0300, Function | SmallTest | Level1)
{
    nlohmann::json testJson = innerBundleInfoJson_;
    const std::string abilityKey =
        "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility";

    testJson["baseAbilityInfos"][abilityKey]["skills"] = R"([
        {
            "actions": ["stage.action"],
            "entities": [],
            "uris": [],
            "permissions": [],
            "domainVerify": false
        }
    ])"_json;
    // Different content in legacy map; must be discarded.
    testJson["skillInfos"][abilityKey] = R"([
        {
            "actions": ["legacy.action.should.be.discarded"],
            "entities": [],
            "uris": [],
            "permissions": [],
            "domainVerify": false
        }
    ])"_json;

    InnerBundleInfo info;
    EXPECT_EQ(info.FromJson(testJson), OHOS::ERR_OK);

    auto it = info.baseAbilityInfos_.find(abilityKey);
    ASSERT_NE(it, info.baseAbilityInfos_.end());
    ASSERT_EQ(it->second.skills.size(), 1U);
    ASSERT_FALSE(it->second.skills[0].actions.empty());
    EXPECT_EQ(it->second.skills[0].actions[0], "stage.action");
}

/**
 * @tc.number: SkillsDedup_FromJson_0400
 * @tc.name: FromJson_OrphanedLegacyKey_NoCrash
 * @tc.desc: 1. Legacy "skillInfos" contains a key that does NOT exist in baseAbilityInfos_
 *              (dirty data scenario).
 *           2. FromJson must skip silently without crash and without inserting orphan abilities.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_FromJson_0400, Function | SmallTest | Level1)
{
    nlohmann::json testJson = innerBundleInfoJson_;

    testJson["skillInfos"]["nonexistent.bundle.module.ability"] = R"([
        {"actions": ["orphan.action"], "entities": [], "uris": [], "permissions": [], "domainVerify": false}
    ])"_json;

    InnerBundleInfo info;
    EXPECT_EQ(info.FromJson(testJson), OHOS::ERR_OK);
    EXPECT_EQ(info.baseAbilityInfos_.count("nonexistent.bundle.module.ability"), 0U);
}

/**
 * @tc.number: SkillsDedup_FromJson_0500
 * @tc.name: Test FromJson handles missing innerBundleUserInfos for old versions
 * @tc.desc: Test BuildDefaultUserInfo is called when innerBundleUserInfos is missing (old database compatibility)
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_FromJson_0500, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    nlohmann::json testJson = innerBundleInfoJson_;
    testJson.erase("innerBundleUserInfos");
    int32_t originalParseResult = OHOS::ERR_OK;
    EXPECT_EQ(info.FromJson(testJson), originalParseResult);
    const auto& userInfos = info.GetInnerBundleUserInfos();
    EXPECT_FALSE(userInfos.empty());
}

/**
 * @tc.number: SkillsDedup_FromJson_0600
 * @tc.name: Test FromJson handles completely malformed JSON
 * @tc.desc: Test error handling with invalid JSON structure
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_FromJson_0600, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    nlohmann::json invalidJson = nlohmann::json::object();
    invalidJson["appType"] = "should_be_number";
    invalidJson["userId_"] = "should_be_number";
    invalidJson["baseBundleInfo"] = "should_be_object";
    invalidJson["baseApplicationInfo"] = "should_be_object";
    int32_t result = info.FromJson(invalidJson);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: SkillsDedup_ToJson_0100
 * @tc.name: ToJson_NoLegacyTopLevelSkillKeys
 * @tc.desc: 1. ToJson must NOT emit the legacy top-level "skillInfos" / "extensionSkillInfos" keys.
 *           2. Guarantees disk format converges to new schema after any write.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_ToJson_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerAbilityInfo abilityInfo;
    abilityInfo.bundleName = BUNDLE_NAME;
    abilityInfo.moduleName = MODULE_NAME;
    abilityInfo.name = ABILITY_NAME;
    Skill skill;
    skill.actions = {"test.action"};
    abilityInfo.skills.push_back(skill);
    info.InsertAbilitiesInfo("k1", abilityInfo);

    nlohmann::json jsonObject;
    info.ToJson(jsonObject);

    EXPECT_FALSE(jsonObject.contains("skillInfos"));
    EXPECT_FALSE(jsonObject.contains("extensionSkillInfos"));
}

/**
 * @tc.number: IsExistLauncherAbility_0100
 * @tc.name: Test IsExistLauncherAbility returns false when no abilities exist
 *           Test IsExistLauncherAbility returns false when only non-PAGE abilities exist
 * @tc.desc: Test when baseAbilityInfos_ is empty
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, IsExistLauncherAbility_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    EXPECT_FALSE(info.IsExistLauncherAbility());

    InnerAbilityInfo abilityInfo;
    abilityInfo.type = AbilityType::SERVICE;
    abilityInfo.name = "ServiceAbility";
    abilityInfo.moduleName = "entry";

    Skill skill;
    skill.actions.push_back("action.system.home");
    skill.entities.push_back("entity.system.home");
    abilityInfo.skills.push_back(skill);

    std::string abilityKey = "com.example.test.entry.ServiceAbility";
    info.baseAbilityInfos_.emplace(abilityKey, abilityInfo);
    EXPECT_FALSE(info.IsExistLauncherAbility());
}

/**
 * @tc.number: IsExistLauncherAbility_0200
 * @tc.name: Test IsExistLauncherAbility returns false when skills don't match launcher
 * @tc.desc: Test when PAGE type abilities exist but their skills don't match launcher
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, IsExistLauncherAbility_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerAbilityInfo abilityInfo;
    abilityInfo.type = AbilityType::PAGE;
    abilityInfo.name = "MainAbility";
    abilityInfo.moduleName = "entry";

    Skill skill;
    skill.actions.push_back("some.other.action");
    skill.entities.push_back("some.entity");
    abilityInfo.skills.push_back(skill);

    std::string abilityKey = "com.example.test.entry.MainAbility";
    info.baseAbilityInfos_.emplace(abilityKey, abilityInfo);
    EXPECT_FALSE(info.IsExistLauncherAbility());
}

/**
 * @tc.number: IsExistLauncherAbility_0300
 * @tc.name: IsExistLauncherAbility_FAModel_AfterMerge
 * @tc.desc: 1. FA-model legacy bundle: ability.skills empty + launcher skills in top-level map.
 *           2. After FromJson self-heal, IsExistLauncherAbility must return true.
 *           3. CRITICAL regression guard against losing launcher recognition for FA apps.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, IsExistLauncherAbility_0300, Function | SmallTest | Level1)
{
    nlohmann::json testJson = innerBundleInfoJson_;
    const std::string abilityKey =
        "com.ohos.launcher.com.ohos.launcher.com.ohos.launcher.MainAbility";

    // Ability is PAGE type (AbilityType::PAGE = 1 typically; the template already sets it).
    // Clear ability.skills to simulate FA-model legacy state.
    testJson["baseAbilityInfos"][abilityKey]["skills"] = nlohmann::json::array();
    testJson["baseAbilityInfos"][abilityKey]["type"] = static_cast<int>(AbilityType::PAGE);
    testJson["skillInfos"][abilityKey] = R"([
        {
            "actions": ["ohos.want.action.home"],
            "entities": ["entity.system.home"],
            "uris": [],
            "permissions": [],
            "domainVerify": false
        }
    ])"_json;

    InnerBundleInfo info;
    EXPECT_EQ(info.FromJson(testJson), OHOS::ERR_OK);
    EXPECT_TRUE(info.IsExistLauncherAbility());
}

/**
 * @tc.number: SkillsDedup_RemoveModule_0100
 * @tc.name: RemoveModuleInfo_AbilitySkillsClearedWithModule
 * @tc.desc: 1. After RemoveModuleInfo, the module's abilities are erased from baseAbilityInfos_,
 *              and their embedded skills die with them.
 *           2. Replaces deleted RemoveModuleInfo_0400 which tested the obsolete skillInfos_ map.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_RemoveModule_0100, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = TEST_PACK_AGE;
    info.innerModuleInfos_.try_emplace(TEST_PACK_AGE, moduleInfo);

    InnerAbilityInfo abilityInfo;
    abilityInfo.package = TEST_PACK_AGE;
    Skill skill;
    skill.actions = {"test.action"};
    abilityInfo.skills.push_back(skill);
    info.baseAbilityInfos_.try_emplace(TEST_KEY, abilityInfo);

    info.RemoveModuleInfo(TEST_PACK_AGE);

    EXPECT_EQ(info.baseAbilityInfos_.count(TEST_KEY), 0U);
}

/**
 * @tc.number: SkillsDedup_RemoveModule_0200
 * @tc.name: RemoveModuleInfo_ExtensionSkillsClearedWithModule
 * @tc.desc: 1. After RemoveModuleInfo, the module's extensions are erased and embedded
 *              extension skills die with them.
 *           2. Replaces deleted RemoveModuleInfo_0600.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SkillsDedup_RemoveModule_0200, Function | SmallTest | Level1)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = TEST_PACK_AGE;
    moduleInfo.moduleName = TEST_PACK_AGE;
    info.innerModuleInfos_.try_emplace(TEST_PACK_AGE, moduleInfo);

    InnerExtensionInfo extInfo;
    extInfo.moduleName = TEST_PACK_AGE;
    Skill skill;
    skill.actions = {"ext.action"};
    extInfo.skills.push_back(skill);
    info.baseExtensionInfos_.try_emplace(TEST_KEY, extInfo);

    info.RemoveModuleInfo(TEST_PACK_AGE);

    EXPECT_EQ(info.baseExtensionInfos_.count(TEST_KEY), 0U);
}

/**
 * @tc.name: AllowAutoControlIntent_Persistence
 * @tc.desc: Preserve declarations in stored JSON and read legacy records as false.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AllowAutoControlIntent_Persistence, Function | SmallTest | Level1)
{
    const std::string bundleName = "com.example.automation";
    InnerBundleInfo source = CreateBundleInfoForBundleInfoV9Test(
        bundleName, "entry", "entry", Constants::START_USERID, 20010001);
    source.baseApplicationInfo_->allowAutoControlIntent = true;
    nlohmann::json stored;
    source.ToJson(stored);
    ASSERT_TRUE(stored["baseApplicationInfo"]["allowAutoControlIntent"].get<bool>());
    InnerBundleInfo restored;
    ASSERT_EQ(restored.FromJson(stored), ERR_OK);
    EXPECT_TRUE(restored.GetBaseApplicationInfo().allowAutoControlIntent);

    stored["baseApplicationInfo"].erase("allowAutoControlIntent");
    ASSERT_EQ(restored.FromJson(stored), ERR_OK);
    EXPECT_FALSE(restored.GetBaseApplicationInfo().allowAutoControlIntent);
    EXPECT_EQ(restored.GetBundleName(), bundleName);
}

/**
 * @tc.name: AllowAutoControlIntent_Update
 * @tc.desc: Updating to false or an absent declaration replaces the old true value.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AllowAutoControlIntent_Update, Function | SmallTest | Level1)
{
    InnerBundleInfo installed;
    InnerBundleInfo incoming;
    incoming.baseApplicationInfo_->allowAutoControlIntent = true;
    installed.UpdateBaseApplicationInfo(incoming);
    ASSERT_TRUE(installed.GetBaseApplicationInfo().allowAutoControlIntent);
    incoming.baseApplicationInfo_->allowAutoControlIntent = false;
    installed.UpdateBaseApplicationInfo(incoming);
    EXPECT_FALSE(installed.GetBaseApplicationInfo().allowAutoControlIntent);
    installed.baseApplicationInfo_->allowAutoControlIntent = true;
    installed.UpdateBaseApplicationInfo(InnerBundleInfo());
    EXPECT_FALSE(installed.GetBaseApplicationInfo().allowAutoControlIntent);
}

/**
 * @tc.name: CompileSdkVersion_Update
 * @tc.desc: Updating an app replaces the stored compileSdkVersion and compileSdkType
 *           with the incoming ones.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, CompileSdkVersion_Update, Function | SmallTest | Level1)
{
    InnerBundleInfo installed;
    installed.baseApplicationInfo_->compileSdkVersion = "5.0.5.300";
    InnerBundleInfo incoming;
    incoming.baseApplicationInfo_->compileSdkVersion = "5.1.0.46";
    incoming.baseApplicationInfo_->compileSdkType = "OpenHarmony1";
    installed.UpdateBaseApplicationInfo(incoming);
    EXPECT_EQ(installed.GetBaseApplicationInfo().compileSdkVersion, "5.1.0.46");
    EXPECT_EQ(installed.GetBaseApplicationInfo().compileSdkType, "OpenHarmony1");
    incoming.baseApplicationInfo_->compileSdkVersion = "";
    incoming.baseApplicationInfo_->compileSdkType = DEFAULT_COMPILE_SDK_TYPE;
    installed.UpdateBaseApplicationInfo(incoming);
    EXPECT_TRUE(installed.GetBaseApplicationInfo().compileSdkVersion.empty());
    EXPECT_EQ(installed.GetBaseApplicationInfo().compileSdkType, "OpenHarmony");
}

/**
 * @tc.name: AllowAutoControlIntent_PartialUpdate
 * @tc.desc: Partial refresh copies the selected application declaration, including the default false.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AllowAutoControlIntent_PartialUpdate, Function | SmallTest | Level1)
{
    InnerBundleInfo installed;
    InnerModuleInfo entry;
    entry.isEntry = true;
    installed.InsertInnerModuleInfo("entry", entry);

    InnerBundleInfo refreshed;
    refreshed.baseApplicationInfo_->allowAutoControlIntent = true;
    installed.UpdatePartialInnerBundleInfo(refreshed);
    ASSERT_TRUE(installed.GetBaseApplicationInfo().allowAutoControlIntent);

    refreshed.baseApplicationInfo_->allowAutoControlIntent = false;
    installed.UpdatePartialInnerBundleInfo(refreshed);
    EXPECT_FALSE(installed.GetBaseApplicationInfo().allowAutoControlIntent);

    installed.baseApplicationInfo_->allowAutoControlIntent = true;
    installed.UpdatePartialInnerBundleInfo(InnerBundleInfo());
    EXPECT_FALSE(installed.GetBaseApplicationInfo().allowAutoControlIntent);
}

/**
 * @tc.name: AppUid_UserInfo_Persistence
 * @tc.desc: InnerBundleUserInfo persists appUid in stored JSON and restores it on readback.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AppUid_UserInfo_Persistence, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = TEST_BUNDLE_NAME;
    userInfo.uid = 12400;
    userInfo.appUid = 12400;
    userInfo.accessTokenId = 0;
    userInfo.gids.push_back(0);
    userInfo.bundleUserInfo.userId = 100;
    to_json(jsonObject, userInfo);
    EXPECT_EQ(jsonObject["appUid"], 12400);

    InnerBundleUserInfo restored;
    from_json(jsonObject, restored);
    EXPECT_EQ(restored.appUid, 12400);
}

/**
 * @tc.name: AppUid_UserInfo_OtaBackfill
 * @tc.desc: OTA records without an appUid key mirror uid; an invalid uid keeps the default sentinel.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AppUid_UserInfo_OtaBackfill, Function | SmallTest | Level1)
{
    nlohmann::json legacyRecord;
    legacyRecord[TEST_UID] = 12400;
    InnerBundleUserInfo restored;
    from_json(legacyRecord, restored);
    EXPECT_EQ(restored.uid, 12400);
    EXPECT_EQ(restored.appUid, 12400);

    nlohmann::json invalidUidRecord;
    invalidUidRecord[TEST_UID] = Constants::INVALID_UID;
    InnerBundleUserInfo untouched;
    from_json(invalidUidRecord, untouched);
    EXPECT_EQ(untouched.uid, Constants::INVALID_UID);
    EXPECT_EQ(untouched.appUid, Constants::INVALID_UID);
}

/**
 * @tc.name: AppUid_InnerBundleInfo_Persistence
 * @tc.desc: The production storage chain keeps the appUid of innerBundleUserInfos across ToJson/FromJson.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AppUid_InnerBundleInfo_Persistence, Function | SmallTest | Level1)
{
    const std::string bundleName = "com.example.appuid";
    InnerBundleInfo source = CreateBundleInfoForBundleInfoV9Test(
        bundleName, "entry", "entry", Constants::START_USERID, 20010001);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = bundleName;
    userInfo.bundleUserInfo.userId = Constants::START_USERID;
    userInfo.uid = 20010001;
    userInfo.appUid = 12400;
    source.AddInnerBundleUserInfo(userInfo);

    nlohmann::json stored;
    source.ToJson(stored);
    InnerBundleInfo restored;
    ASSERT_EQ(restored.FromJson(stored), ERR_OK);
    const auto &userInfos = restored.GetInnerBundleUserInfos();
    ASSERT_EQ(userInfos.size(), 1U);
    EXPECT_EQ(userInfos.begin()->second.appUid, 12400);
    EXPECT_EQ(userInfos.begin()->second.uid, 20010001);
}

/**
 * @tc.name: SharedUID_Persistence
 * @tc.desc: Preserve the sharedUID declaration in stored JSON and read legacy records as false.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SharedUID_Persistence, Function | SmallTest | Level1)
{
    const std::string bundleName = "com.example.shareduid";
    InnerBundleInfo source = CreateBundleInfoForBundleInfoV9Test(
        bundleName, "entry", "entry", Constants::START_USERID, 20010001);
    source.baseApplicationInfo_->sharedUID = true;
    nlohmann::json stored;
    source.ToJson(stored);
    ASSERT_TRUE(stored["baseApplicationInfo"]["sharedUID"].get<bool>());
    InnerBundleInfo restored;
    ASSERT_EQ(restored.FromJson(stored), ERR_OK);
    EXPECT_TRUE(restored.GetBaseApplicationInfo().sharedUID);

    stored["baseApplicationInfo"].erase("sharedUID");
    ASSERT_EQ(restored.FromJson(stored), ERR_OK);
    EXPECT_FALSE(restored.GetBaseApplicationInfo().sharedUID);
    EXPECT_EQ(restored.GetBundleName(), bundleName);
}

/**
 * @tc.name: SharedUID_Update
 * @tc.desc: Updating to false or an absent declaration replaces the old true value.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SharedUID_Update, Function | SmallTest | Level1)
{
    InnerBundleInfo installed;
    InnerBundleInfo incoming;
    incoming.baseApplicationInfo_->sharedUID = true;
    installed.UpdateBaseApplicationInfo(incoming);
    ASSERT_TRUE(installed.GetBaseApplicationInfo().sharedUID);
    incoming.baseApplicationInfo_->sharedUID = false;
    installed.UpdateBaseApplicationInfo(incoming);
    EXPECT_FALSE(installed.GetBaseApplicationInfo().sharedUID);
    installed.baseApplicationInfo_->sharedUID = true;
    installed.UpdateBaseApplicationInfo(InnerBundleInfo());
    EXPECT_FALSE(installed.GetBaseApplicationInfo().sharedUID);
}

/**
 * @tc.name: SharedUID_PartialUpdate
 * @tc.desc: Partial refresh copies the sharedUID declaration, including the default false.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, SharedUID_PartialUpdate, Function | SmallTest | Level1)
{
    InnerBundleInfo installed;
    InnerModuleInfo entry;
    entry.isEntry = true;
    installed.InsertInnerModuleInfo("entry", entry);

    InnerBundleInfo refreshed;
    refreshed.baseApplicationInfo_->sharedUID = true;
    installed.UpdatePartialInnerBundleInfo(refreshed);
    ASSERT_TRUE(installed.GetBaseApplicationInfo().sharedUID);

    refreshed.baseApplicationInfo_->sharedUID = false;
    installed.UpdatePartialInnerBundleInfo(refreshed);
    EXPECT_FALSE(installed.GetBaseApplicationInfo().sharedUID);

    installed.baseApplicationInfo_->sharedUID = true;
    installed.UpdatePartialInnerBundleInfo(InnerBundleInfo());
    EXPECT_FALSE(installed.GetBaseApplicationInfo().sharedUID);
}

/**
 * @tc.name: AppUid_CloneInfo_RoundTrip
 * @tc.desc: InnerBundleCloneInfo round-trips appUid with the 0 sentinel and mirrors uid only for legacy records.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AppUid_CloneInfo_RoundTrip, Function | SmallTest | Level1)
{
    nlohmann::json cloneJson;
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.uid = 13500;
    cloneInfo.appUid = 13500;
    to_json(cloneJson, cloneInfo);
    EXPECT_EQ(cloneJson["appUid"], 13500);
    InnerBundleCloneInfo restored;
    from_json(cloneJson, restored);
    EXPECT_EQ(restored.appUid, 13500);

    nlohmann::json legacyCloneJson;
    legacyCloneJson[TEST_UID] = 13600;
    InnerBundleCloneInfo backfilled;
    from_json(legacyCloneJson, backfilled);
    EXPECT_EQ(backfilled.uid, 13600);
    EXPECT_EQ(backfilled.appUid, 13600);

    nlohmann::json invalidUidCloneJson;
    invalidUidCloneJson[TEST_UID] = 0;
    InnerBundleCloneInfo untouched;
    from_json(invalidUidCloneJson, untouched);
    EXPECT_EQ(untouched.uid, 0);
    EXPECT_EQ(untouched.appUid, 0);
}

/**
 * @tc.name: AppUid_CliSandboxInfo_RoundTrip
 * @tc.desc: InnerCliSandboxInfo round-trips appUid with the 0 sentinel and mirrors uid only for legacy records.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, AppUid_CliSandboxInfo_RoundTrip, Function | SmallTest | Level1)
{
    nlohmann::json sandboxJson;
    InnerCliSandboxInfo sandboxInfo;
    sandboxInfo.uid = 14500;
    sandboxInfo.appUid = 14500;
    to_json(sandboxJson, sandboxInfo);
    EXPECT_EQ(sandboxJson["appUid"], 14500);
    InnerCliSandboxInfo restored;
    from_json(sandboxJson, restored);
    EXPECT_EQ(restored.appUid, 14500);

    nlohmann::json legacySandboxJson;
    legacySandboxJson[TEST_UID] = 14600;
    InnerCliSandboxInfo backfilled;
    from_json(legacySandboxJson, backfilled);
    EXPECT_EQ(backfilled.uid, 14600);
    EXPECT_EQ(backfilled.appUid, 14600);

    nlohmann::json invalidUidSandboxJson;
    invalidUidSandboxJson[TEST_UID] = 0;
    InnerCliSandboxInfo untouched;
    from_json(invalidUidSandboxJson, untouched);
    EXPECT_EQ(untouched.uid, 0);
    EXPECT_EQ(untouched.appUid, 0);
}

/**
 * @tc.name: RecordUserId_Persistence
 * @tc.desc: Preserve recordUserId in stored JSON; legacy records without the field read back
 *           as INVALID_USERID (shared record), so old data keeps its shared-layer semantics.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, RecordUserId_Persistence, Function | SmallTest | Level1)
{
    const std::string bundleName = "com.example.userisolate";
    InnerBundleInfo source = CreateBundleInfoForBundleInfoV9Test(
        bundleName, "entry", "entry", Constants::START_USERID, 20010001);
    EXPECT_EQ(source.GetRecordUserId(), Constants::INVALID_USERID);  // default means shared record
    source.SetRecordUserId(100);
    nlohmann::json stored;
    source.ToJson(stored);
    EXPECT_EQ(stored["recordUserId"].get<int32_t>(), 100);
    InnerBundleInfo restored;
    ASSERT_EQ(restored.FromJson(stored), ERR_OK);
    EXPECT_EQ(restored.GetRecordUserId(), 100);
    EXPECT_EQ(restored.GetBundleName(), bundleName);

    stored.erase("recordUserId");  // legacy JSON layout without the field
    InnerBundleInfo legacy;
    ASSERT_EQ(legacy.FromJson(stored), ERR_OK);
    EXPECT_EQ(legacy.GetRecordUserId(), Constants::INVALID_USERID);
}

/**
 * @tc.name: RecordUserId_NonRequiredAndCopySemantics
 * @tc.desc: recordUserId is a non-required field: a wrong-typed value fails the parse while the
 *           member keeps its previous value; the hand-written operator= must propagate the field.
 */
HWTEST_F(BmsBundleDataStorageDatabaseTest, RecordUserId_NonRequiredAndCopySemantics,
    Function | SmallTest | Level1)
{
    InnerBundleInfo source = CreateBundleInfoForBundleInfoV9Test(
        "com.example.userisolate.b", "entry", "entry", Constants::START_USERID, 20010002);
    source.SetRecordUserId(101);
    nlohmann::json stored;
    source.ToJson(stored);

    stored["recordUserId"] = "notANumber";
    InnerBundleInfo restored;
    EXPECT_NE(restored.FromJson(stored), ERR_OK);  // type error fails the parse
    EXPECT_EQ(restored.GetRecordUserId(), Constants::INVALID_USERID);  // member untouched

    InnerBundleInfo assigned;
    assigned = source;  // hand-written operator= must propagate the field
    EXPECT_EQ(assigned.GetRecordUserId(), 101);
}
} // OHOS
