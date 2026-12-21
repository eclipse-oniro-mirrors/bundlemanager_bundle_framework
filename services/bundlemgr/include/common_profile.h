/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_COMMON_PROFILE_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_COMMON_PROFILE_H

#include <string>

#include "nlohmann/json_fwd.hpp"

namespace OHOS {
namespace AppExecFwk {
namespace ProfileReader {
// common tag
constexpr const char* PROFILE_KEY_NAME = "name";
constexpr const char* PROFILE_KEY_ORIGINAL_NAME = "originalName";
constexpr const char* PROFILE_KEY_LABEL = "label";
constexpr const char* PROFILE_KEY_ICON_ID = "iconId";
constexpr const char* PROFILE_KEY_LABEL_ID = "labelId";
constexpr const char* PROFILE_KEY_DESCRIPTION = "description";
constexpr const char* PROFILE_KEY_DESCRIPTION_ID = "descriptionId";
constexpr const char* PROFILE_KEY_TYPE = "type";
constexpr const char* PROFILE_KEY_SRCPATH = "srcPath";
constexpr const char* PROFILE_KEY_SRCLANGUAGE = "srcLanguage";
constexpr const char* PRIORITY = "priority";

// bundle profile tag
constexpr const char* BUNDLE_PROFILE_KEY_APP = "app";
constexpr const char* BUNDLE_PROFILE_KEY_DEVICE_CONFIG = "deviceConfig";
constexpr const char* BUNDLE_PROFILE_KEY_MODULE = "module";
// sub  BUNDLE_PROFILE_KEY_APP
constexpr const char* BUNDLE_APP_PROFILE_KEY_BUNDLE_NAME = "bundleName";
constexpr const char* BUNDLE_APP_PROFILE_KEY_VENDOR = "vendor";
constexpr const char* BUNDLE_APP_PROFILE_KEY_VERSION = "version";
constexpr const char* BUNDLE_APP_PROFILE_KEY_API_VERSION = "apiVersion";
constexpr const char* BUNDLE_APP_PROFILE_KEY_SINGLETON = "singleton";
constexpr const char* BUNDLE_APP_PROFILE_KEY_REMOVABLE = "removable";
constexpr const char* BUNDLE_APP_PROFILE_KEY_USER_DATA_CLEARABLE = "userDataClearable";
constexpr const char* BUNDLE_APP_PROFILE_KEY_TARGETET_BUNDLE_LIST = "targetBundleList";
constexpr const char* BUNDLE_APP_PROFILE_KEY_ASAN_ENABLED = "asanEnabled";
constexpr const char* BUNDLE_APP_PROFILE_KEY_GWP_ASAN_ENABLED = "GWPAsanEnabled";
constexpr const char* BUNDLE_APP_PROFILE_KEY_TSAN_ENABLED = "tsanEnabled";
constexpr const char* BUNDLE_APP_PROFILE_KEY_HWASAN_ENABLED = "hwasanEnabled";
constexpr const char* BUNDLE_APP_PROFILE_KEY_UBSAN_ENABLED = "ubsanEnabled";

// sub BUNDLE_APP_PROFILE_KEY_VERSION
constexpr const char* BUNDLE_APP_PROFILE_KEY_CODE = "code";
constexpr const char* BUNDLE_APP_PROFILE_KEY_MIN_COMPATIBLE_VERSION_CODE = "minCompatibleVersionCode";
// sub BUNDLE_APP_PROFILE_KEY_API_VERSION
constexpr const char* BUNDLE_APP_PROFILE_KEY_COMPATIBLE = "compatible";
constexpr const char* BUNDLE_APP_PROFILE_KEY_COMPATIBLE_MINOR_API_VERSION = "compatibleMinorAPIVersion";
constexpr const char* BUNDLE_APP_PROFILE_KEY_COMPATIBLE_PATCH_API_VERSION = "compatiblePatchAPIVersion";
constexpr const char* BUNDLE_APP_PROFILE_KEY_TARGET = "target";
constexpr const char* BUNDLE_APP_PROFILE_KEY_TARGET_MINOR_API_VERSION = "targetMinorAPIVersion";
constexpr const char* BUNDLE_APP_PROFILE_KEY_TARGET_PATCH_API_VERSION = "targetPatchAPIVersion";
constexpr const char* BUNDLE_APP_PROFILE_KEY_RELEASE_TYPE = "releaseType";
constexpr const char* APP_RELEASE_TYPE_VALUE_RELEASE = "Release";
constexpr const char* BUNDLE_APP_PROFILE_KEY_COMPILE_SDK_VERSION = "compileSdkVersion";
constexpr const char* BUNDLE_APP_PROFILE_KEY_COMPILE_SDK_TYPE = "compileSdkType";
// sub  BUNDLE_PROFILE_KEY_DEVICE_CONFIG
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DEFAULT = "default";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_PHONE = "phone";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_TABLET = "tablet";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_TV = "tv";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_CAR = "car";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_WEARABLE = "wearable";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_LITE_WEARABLE = "liteWearable";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_SMART_VISION = "smartVision";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_TWO_IN_ONE = "2in1";
// sub BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DEFAULT
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_JOINT_USER_ID = "jointUserId";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_PROCESS = "process";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_KEEP_ALIVE = "keepAlive";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_ARK = "ark";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DIRECT_LAUNCH = "directLaunch";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_SUPPORT_BACKUP = "supportBackup";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DEBUG = "debug";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_COMPRESS_NATIVE_LIBS = "compressNativeLibs";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_NETWORK = "network";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_REQ_VERSION = "reqVersion";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_FLAG = "flag";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_COMPATIBLE = "compatible";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_TARGET = "target";
// sub BUNDLE_DEVICE_CONFIG_PROFILE_KEY_NETWORK
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_USES_CLEAR_TEXT = "usesCleartext";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_SECURITY_CONFIG = "securityConfig";
// sub BUNDLE_DEVICE_CONFIG_PROFILE_KEY_SECURITY_CONFIG
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DOMAIN_SETTINGS = "domainSettings";
// sub BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DOMAIN_SETTINGS
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_CLEAR_TEXT_PERMITTED = "cleartextPermitted";
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DOMAINS = "domains";
// sub BUNDLE_DEVICE_CONFIG_PROFILE_KEY_DOMAINS
constexpr const char* BUNDLE_DEVICE_CONFIG_PROFILE_KEY_SUB_DOMAINS = "subDomains";
// sub BUNDLE_PROFILE_KEY_MODULE
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PACKAGE = "package";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SUPPORTED_MODES = "supportedModes";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_CAPABILITIES = "reqCapabilities";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SUPPORTED_REQ_CAPABILITIES = "reqCapabilities";
constexpr const char* BUNDLE_MODULE_DEPENDENCIES = "dependencies";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_IS_LIB_ISOLATED = "libIsolation";
constexpr const char* MODULE_SUPPORTED_MODES_VALUE_DRIVE = "drive";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DEVICE_TYPE = "deviceType";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_COLOR_MODE = "colorMode";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DISTRO = "distro";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_META_DATA = "metaData";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_ABILITIES = "abilities";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_JS = "js";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_COMMON_EVENTS = "commonEvents";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SHORTCUTS = "shortcuts";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DEFINE_PERMISSIONS = "definePermissions";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS = "reqPermissions";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQUEST_PERMISSIONS = "requestPermissions";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_NAME = "name";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_REASON = "reason";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_USEDSCENE = "usedScene";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_ABILITY = "ability";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_WHEN = "when";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_WHEN_INUSE = "inuse";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REQ_PERMISSIONS_WHEN_ALWAYS = "always";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_CUSTOMIZE_DATA = "customizeData";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MAIN_ABILITY = "mainAbility";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SRC_PATH = "srcPath";
constexpr const char* BUNDLE_MODULE_PROFILE_BUILD_HASH = "buildHash";
// sub BUNDLE_MODULE_PROFILE_KEY_DISTRO
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DELIVERY_WITH_INSTALL = "deliveryWithInstall";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MODULE_NAME = "moduleName";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MODULE_TYPE = "moduleType";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MODULE_INSTALLATION_FREE = "installationFree";
// sub BUNDLE_MODULE_PROFILE_KEY_SKILLS
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_ACTIONS = "actions";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_ENTITIES = "entities";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_URIS = "uris";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DOMAIN_VERIFY = "domainVerify";
// sub BUNDLE_MODULE_PROFILE_KEY_URIS
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SCHEME = "scheme";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_HOST = "host";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PORT = "port";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PATH = "path";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PATHSTARTWITH = "pathStartWith";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PATHREGX = "pathRegx";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PATHREGEX = "pathRegex";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_TYPE = "type";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_UTD = "utd";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MAX_FILE_SUPPORTED = "maxFileSupported";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_LINK_FEATURE = "linkFeature";
// sub BUNDLE_MODULE_PROFILE_KEY_META_DATA
constexpr const char* BUNDLE_MODULE_META_KEY_CUSTOMIZE_DATA = "customizeData";
constexpr const char* BUNDLE_MODULE_META_KEY_NAME = "name";
constexpr const char* BUNDLE_MODULE_META_KEY_VALUE = "value";
constexpr const char* BUNDLE_MODULE_META_KEY_EXTRA = "extra";
// sub BUNDLE_MODULE_PROFILE_KEY_DISTRO_TYPE
constexpr const char* MODULE_DISTRO_MODULE_TYPE_VALUE_ENTRY = "entry";
constexpr const char* MODULE_DISTRO_MODULE_TYPE_VALUE_FEATURE = "feature";
// sub BUNDLE_MODULE_PROFILE_KEY_ABILITIES
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_ICON = "icon";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_ICON_ID = "iconId";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_URI = "uri";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_LAUNCH_TYPE = "launchType";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_LAUNCH_THEME = "theme";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_VISIBLE = "visible";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_CONTINUABLE = "continuable";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PERMISSIONS = "permissions";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SKILLS = "skills";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PROCESS = "process";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DEVICE_CAP_ABILITY = "deviceCapability";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_FORM_ENABLED = "formEnabled";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_FORM = "form";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_ORIENTATION = "orientation";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_BACKGROUND_MODES = "backgroundModes";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_GRANT_PERMISSION = "grantPermission";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_URI_PERMISSION = "uriPermission";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_READ_PERMISSION = "readPermission";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_WRITE_PERMISSION = "writePermission";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DIRECT_LAUNCH = "directLaunch";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_CONFIG_CHANGES = "configChanges";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MISSION = "mission";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_TARGET_ABILITY = "targetAbility";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MULTIUSER_SHARED = "multiUserShared";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SUPPORT_PIP_MODE = "supportPipMode";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_FORMS_ENABLED = "formsEnabled";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_FORMS = "forms";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_START_WINDOW_ICON = "startWindowIcon";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_START_WINDOW_ICON_ID = "startWindowIconId";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_START_WINDOW_BACKGROUND = "startWindowBackground";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_START_WINDOW_BACKGROUND_ID = "startWindowBackgroundId";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_REMOVE_MISSION_AFTER_TERMINATE = "removeMissionAfterTerminate";
// sub BUNDLE_MODULE_PROFILE_KEY_FORM
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_MODE = "mode";
// sub BUNDLE_MODULE_PROFILE_KEY_FORM
constexpr const char* BUNDLE_MODULE_PROFILE_FORM_ENTITY = "formEntity";
constexpr const char* BUNDLE_MODULE_PROFILE_FORM_MIN_HEIGHT = "minHeight";
constexpr const char* BUNDLE_MODULE_PROFILE_FORM_DEFAULT_HEIGHT = "defaultHeight";
constexpr const char* BUNDLE_MODULE_PROFILE_FORM_MIN_WIDTH = "minWidth";
constexpr const char* BUNDLE_MODULE_PROFILE_FORM_DEFAULT_WIDTH = "defaultWidth";
// sub BUNDLE_MODULE_PROFILE_KEY_FORMS
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_IS_DEFAULT = "isDefault";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_COLOR_MODE = "colorMode";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_SUPPORT_DIMENSIONS = "supportDimensions";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_DEFAULT_DIMENSION = "defaultDimension";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_LANDSCAPE_LAYOUTS = "landscapeLayouts";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_PORTRAIT_LAYOUTS = "portraitLayouts";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_UPDATEENABLED = "updateEnabled";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_SCHEDULED_UPDATE_TIME = "scheduledUpdateTime";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_UPDATE_DURATION = "updateDuration";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_DEEP_LINK = "deepLink";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_JS_COMPONENT_NAME = "jsComponentName";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_VALUE = "value";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_FORM_CONFIG_ABILITY = "formConfigAbility";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_FORM_VISIBLE_NOTIFY = "formVisibleNotify";
constexpr const char* BUNDLE_MODULE_PROFILE_FORMS_SRC = "src";
// sub BUNDLE_MODULE_PROFILE_KEY_JS
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PAGES = "pages";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_WINDOW = "window";
// sub BUNDLE_MODULE_PROFILE_KEY_COMMON_EVENTS
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_PERMISSION = "permission";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DATA = "data";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_EVENTS = "events";
constexpr const char* MODULE_ABILITY_JS_TYPE_VALUE_NORMAL = "normal";
constexpr const char* MODULE_ABILITY_JS_TYPE_VALUE_FORM = "form";
// sub BUNDLE_MODULE_PROFILE_KEY_WINDOW
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_DESIGN_WIDTH = "designWidth";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_AUTO_DESIGN_WIDTH = "autoDesignWidth";
// sub BUNDLE_MODULE_PROFILE_KEY_SHORTCUTS
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SHORTCUT_ID = "shortcutId";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_SHORTCUT_WANTS = "intents";
// sub BUNDLE_MODULE_PROFILE_KEY_SHORTCUT_WANTS
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_TARGET_CLASS = "targetClass";
constexpr const char* BUNDLE_MODULE_PROFILE_KEY_TARGET_BUNDLE = "targetBundle";
// sub BUNDLE_INSTALL_MARK
constexpr const char* BUNDLE_INSTALL_MARK_BUNDLE = "installMarkBundle";
constexpr const char* BUNDLE_INSTALL_MARK_PACKAGE = "installMarkPackage";
constexpr const char* BUNDLE_INSTALL_MARK_STATUS = "installMarkStatus";
// sub BUNDLE_SANDBOX_PERSISTENT_INFO
constexpr const char* BUNDLE_SANDBOX_PERSISTENT_ACCESS_TOKEN_ID = "accessTokenId";
constexpr const char* BUNDLE_SANDBOX_PERSISTENT_APP_INDEX = "appIndex";
constexpr const char* BUNDLE_SANDBOX_PERSISTENT_USER_ID = "userId";
// sub BUNDLE_MULTI_APP

const uint32_t VALUE_HOME_SCREEN = 1 << 0;
// 000010 represents supporting search box
const uint32_t VALUE_SEARCHBOX = 1 << 1;

constexpr const char* KEY_HOME_SCREEN = "homeScreen";
constexpr const char* KEY_SEARCHBOX = "searchbox";

constexpr const char* BUNDLE_MODULE_PROFILE_KEY_JS_TYPE_ETS = "ets";

// background modes
// different bits in the binary represent different services
// 0000001 represents data transmission services
constexpr uint32_t VALUE_DATA_TRANSFER = 1 << 0;

// 0000 0010 represents audio output service
constexpr uint32_t VALUE_AUDIO_PLAYBACK = 1 << 1;

// 0000 0100 represents audio input service
constexpr uint32_t VALUE_AUDIO_RECORDING = 1 << 2;

// 0000 1000 represents positioning navigation service
constexpr uint32_t VALUE_LOCATION = 1 << 3;

// 0001 0000 represents bluetooth scanning, connection, transmission service (wearing)
constexpr uint32_t VALUE_BLUETOOTH_INTERACTION = 1 << 4;

// 0010 0000 represents multi device connection services
constexpr uint32_t VALUE_MULTI_DEVICE_CONNECTION = 1 << 5;

// 0100 0000 represents WiFi scanning, connection, transmission services (multi-screen)
constexpr uint32_t VALUE_WIFI_INTERACTION = 1 << 6;

// 1000 0000 represents audio call,VOIP service
constexpr uint32_t VALUE_VOIP = 1 << 7;

// 1 0000 0000 represents task Keeping service
constexpr uint32_t VALUE_TASK_KEEPING = 1 << 8;

// 10 0000 0000 represents picture in picture service
constexpr uint32_t VALUE_PICTURE_IN_PICTURE = 1 << 9;

// 100 0000 0000 represents screen fetch service
constexpr uint32_t VALUE_SCREEN_FETCH = 1 << 10;

// 1000 0000 0000 represents av playback and record service
constexpr uint32_t VALUE_AV_PLAYBACK_AND_RECORD = 1 << 11;

// 1 0000 0000 0000 represents special scenario processing service
constexpr uint32_t VALUE_SPECIAL_SCENARIO_PROCESSING = 1 << 12;

// 10 0000 0000 0000 represents nearlink service
constexpr uint32_t VALUE_NEARLINK = 1 << 13;

// 100 0000 0000 0000 represents usb connection service
constexpr uint32_t VALUE_USB_CONNECTION = 1 << 14;

constexpr const char* KEY_DATA_TRANSFER = "dataTransfer";
constexpr const char* KEY_AUDIO_PLAYBACK = "audioPlayback";
constexpr const char* KEY_AUDIO_RECORDING = "audioRecording";
constexpr const char* KEY_LOCATION = "location";
constexpr const char* KEY_BLUETOOTH_INTERACTION = "bluetoothInteraction";
constexpr const char* KEY_MULTI_DEVICE_CONNECTION = "multiDeviceConnection";
constexpr const char* KEY_WIFI_INTERACTION = "wifiInteraction";
constexpr const char* KEY_VOIP = "voip";
constexpr const char* KEY_TASK_KEEPING = "taskKeeping";
constexpr const char* KEY_PICTURE_IN_PICTURE = "pictureInPicture";
constexpr const char* KEY_SCREEN_FETCH = "screenFetch";
constexpr const char* KEY_AV_PLAYBACK_AND_RECORD = "avPlaybackAndRecord";
constexpr const char* KEY_SPECIAL_SCENARIO_PROCESSING = "specialScenarioProcessing";
constexpr const char* KEY_NEARLINK = "nearlink";
constexpr const char* KEY_USB_CONNECTION = "usbConnection";
}  // namespace ProfileReader

namespace Profile {
// common
constexpr const char* ICON = "icon";
constexpr const char* ICON_ID = "iconId";
constexpr const char* LABEL = "label";
constexpr const char* LABEL_ID = "labelId";
constexpr const char* DESCRIPTION = "description";
constexpr const char* DESCRIPTION_ID = "descriptionId";
constexpr const char* META_DATA = "metadata";
constexpr const char* SKILLS = "skills";
constexpr const char* SRC_ENTRANCE = "srcEntrance";
constexpr const char* SRC_ENTRY = "srcEntry";
constexpr const char* PERMISSIONS = "permissions";
constexpr const char* APPIDENTIFIER_ALLOW_LIST = "appIdentifierAllowList";
constexpr const char* VISIBLE = "visible";
constexpr const char* EXPORTED = "exported";
constexpr const char* SRC_LANGUAGE = "srcLanguage";
constexpr const char* PRIORITY = "priority";
constexpr const char* ATOMIC_SERVICE = "atomicService";
// module.json
constexpr const char* APP = "app";
constexpr const char* MODULE = "module";
// app
constexpr const char* APP_BUNDLE_NAME = "bundleName";
constexpr const char* APP_DEBUG = "debug";
constexpr const char* APP_VENDOR = "vendor";
constexpr const char* APP_VERSION_CODE = "versionCode";
constexpr const char* APP_VERSION_NAME = "versionName";
constexpr const char* APP_MIN_COMPATIBLE_VERSION_CODE = "minCompatibleVersionCode";
constexpr const char* APP_MIN_API_VERSION = "minAPIVersion";
constexpr const char* APP_MIN_MINOR_API_VERSION = "minMinorAPIVersion";
constexpr const char* APP_MIN_PATCH_API_VERSION = "minPatchAPIVersion";
constexpr const char* APP_TARGET_API_VERSION = "targetAPIVersion";
constexpr const char* APP_TARGET_MINOR_API_VERSION = "targetMinorAPIVersion";
constexpr const char* APP_TARGET_PATCH_API_VERSION = "targetPatchAPIVersion";
constexpr const char* APP_API_RELEASETYPE = "apiReleaseType";
constexpr const char* APP_API_RELEASETYPE_DEFAULT_VALUE = "Release";
constexpr const char* APP_ENTITY_TYPE_DEFAULT_VALUE = "unspecified";
constexpr const char* APP_KEEP_ALIVE = "keepAlive";
constexpr const char* APP_REMOVABLE = "removable";
constexpr const char* APP_SINGLETON = "singleton";
constexpr const char* APP_USER_DATA_CLEARABLE = "userDataClearable";
constexpr const char* APP_PHONE = "phone";
constexpr const char* APP_TABLET = "tablet";
constexpr const char* APP_TV = "tv";
constexpr const char* APP_WEARABLE = "wearable";
constexpr const char* APP_LITE_WEARABLE = "liteWearable";
constexpr const char* APP_CAR = "car";
constexpr const char* APP_SMART_VISION = "smartVision";
constexpr const char* APP_ROUTER = "router";
constexpr const char* APP_TWO_IN_ONE = "2in1";
constexpr const char* APP_ACCESSIBLE = "accessible";
constexpr const char* APP_TARGETBUNDLELIST = "targetBundleList";
constexpr const char* APP_MULTI_PROJECTS = "multiProjects";
constexpr const char* APP_ASAN_ENABLED = "asanEnabled";
constexpr const char* BUNDLE_TYPE = "bundleType";
constexpr const char* APP_GWP_ASAN_ENABLED = "GWPAsanEnabled";
constexpr const char* APP_TSAN_ENABLED = "tsanEnabled";
constexpr const char* APP_UBSAN_ENABLED = "ubsanEnabled";
constexpr const char* APP_CONFIGURATION = "configuration";
constexpr const char* APP_CLOUD_FILE_SYNC_ENABLED = "cloudFileSyncEnabled";
constexpr const char* APP_CLOUD_STRUCTURED_DATA_SYNC_ENABLED = "cloudStructuredDataSyncEnabled";
constexpr const char* APP_KEEP_DATA_ON_UNINSTALL = "keepDataOnUninstall";
constexpr const char* APP_ASSET_ACCESS_GROUPS = "assetAccessGroups";
constexpr const char* APP_ALLOW_LISTEN_BUNDLE_CHANGED_EVENT = "allowListenBundleChangedEvent";
constexpr const char* APP_NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST = "nativeChildProcessPreloadSoList";
constexpr uint16_t MAX_NATIVE_CHILD_PROCESS_PRELOAD_SO_COUNT = 128;
constexpr uint16_t MAX_NATIVE_CHILD_PROCESS_PRELOAD_SO_NAME_LENGTH = 128;
constexpr const char* APP_ALTERNATE_ICONS = "alternateIcons";
constexpr const char* APP_PRELOAD_PHASE = "appPreloadPhase";
constexpr const char* APP_PROFILEABLE = "profileable";
constexpr const char* APP_ALLOW_AUTO_CONTROL_INTENT = "allowAutoControlIntent";
constexpr const char* APP_SHARED_UID = "sharedUID";
// multiappmode
constexpr const char* APP_MULTI_APP_MODE = "multiAppMode";
constexpr const char* APP_HWASAN_ENABLED = "hwasanEnabled";
constexpr const char* MULTI_APP_MODE_TYPE = "multiAppModeType";
constexpr const char* MULTI_APP_MODE_MAX_ADDITIONAL_NUMBER = "maxCount";
constexpr const char* APP_MAX_CHILD_PROCESS = "maxChildProcess";
constexpr const char* MAX_CHILD_PROCESS = "const.bms.maxChildProcess";
// module
constexpr const char* MODULE_NAME = "name";
constexpr const char* MODULE_TYPE = "type";
constexpr const char* MODULE_PROCESS = "process";
constexpr const char* MODULE_MAIN_ELEMENT = "mainElement";
constexpr const char* MODULE_DEVICE_TYPES = "deviceTypes";
constexpr const char* MODULE_REQUIRED_DEVICE_FEATURES = "requiredDeviceFeatures";
constexpr const char* MODULE_LIBRARY_SUPPORT_DIRECTORY = "librarySupportDirectory";
constexpr const char* MODULE_CROS_APP_SHARED_CONFIG = "crossAppSharedConfig";
constexpr const char* MODULE_ABILITY_SRC_ENTRY_DELEGATOR = "abilitySrcEntryDelegator";
constexpr const char* MODULE_ABILITY_STAGE_SRC_ENTRY_DELEGATOR = "abilityStageSrcEntryDelegator";
constexpr const char* MODULE_HNP_PACKAGE = "hnpPackages";
constexpr const char* MODULE_DELIVERY_WITH_INSTALL = "deliveryWithInstall";
constexpr const char* MODULE_INSTALLATION_FREE = "installationFree";
constexpr const char* MODULE_VIRTUAL_MACHINE = "virtualMachine";
constexpr const char* MODULE_VIRTUAL_MACHINE_DEFAULT_VALUE = "default";
constexpr const char* MODULE_UI_SYNTAX = "uiSyntax";
constexpr const char* MODULE_UI_SYNTAX_DEFAULT_VALUE = "hml";
constexpr const char* MODULE_PAGES = "pages";
constexpr const char* MODULE_APP_SYSTEM_THEME = "systemTheme";
constexpr const char* MODULE_ABILITIES = "abilities";
constexpr const char* MODULE_SKILL_PROFILES = "skillProfiles";
constexpr const char* MODULE_EXTENSION_ABILITIES = "extensionAbilities";
// skill profile fields
constexpr const char* SKILL_PROFILE_NAME = "name";
constexpr const char* SKILL_PROFILE_ABILITY_NAME = "abilityName";
constexpr const char* SKILL_PROFILE_SRC_ENTRIES = "srcEntries";
constexpr const char* SKILL_PROFILE_PERMISSIONS = "permissions";
constexpr const char* SKILL_PROFILE_VERSION = "version";
constexpr const char* SKILL_PROFILE_VISIBILITY = "visibility";
constexpr const char* SKILL_PROFILE_VISIBILITY_PUBLIC = "public";
constexpr const char* SKILL_PROFILE_VISIBILITY_SYSTEM = "system";
constexpr const char* MODULE_REQUEST_PERMISSIONS = "requestPermissions";
constexpr const char* MODULE_DEFINE_PERMISSIONS = "definePermissions";
constexpr const char* MODULE_DEPENDENCIES = "dependencies";
constexpr const char* MODULE_COMPILE_MODE = "compileMode";
constexpr const char* MODULE_IS_LIB_ISOLATED = "libIsolation";
constexpr const char* MODULE_ALTERNATE_MODULE = "alternateModule";
constexpr const char* MODULE_PROXY_DATAS = "proxyDatas";
constexpr const char* MODULE_PROXY_DATA = "proxyData";
constexpr const char* MODULE_BUILD_HASH = "buildHash";
constexpr const char* MODULE_ISOLATION_MODE = "isolationMode";
constexpr const char* MODULE_COMPRESS_NATIVE_LIBS = "compressNativeLibs";
constexpr const char* MODULE_EXTRACT_NATIVE_LIBS = "extractNativeLibs";
constexpr const char* MODULE_QUERY_SCHEMES = "querySchemes";
constexpr const char* MODULE_APP_STARTUP = "appStartup";
constexpr const char* MODULE_FORM_EXTENSION_MODULE = "formExtensionModule";
constexpr const char* MODULE_FORM_WIDGET_MODULE = "formWidgetModule";
constexpr const char* MODULE_HAS_INTENT = "hasInsightIntent";
constexpr const char* MODULE_DEDUPLICATE_HAR = "deduplicateHar";
// module type
constexpr const char* MODULE_TYPE_ENTRY = "entry";
constexpr const char* MODULE_TYPE_FEATURE = "feature";
constexpr const char* MODULE_TYPE_SHARED = "shared";
constexpr const char* MODULE_TYPE_SKILLS = "skill";
// deviceConfig
constexpr const char* MIN_API_VERSION = "minAPIVersion";
constexpr const char* MIN_MINOR_API_VERSION = "minMinorAPIVersion";
constexpr const char* MIN_PATCH_API_VERSION = "minPatchAPIVersion";
constexpr const char* DEVICE_CONFIG_KEEP_ALIVE = "keepAlive";
constexpr const char* DEVICE_CONFIG_REMOVABLE = "removable";
constexpr const char* DEVICE_CONFIG_SINGLETON = "singleton";
constexpr const char* DEVICE_CONFIG_USER_DATA_CLEARABLE = "userDataClearable";
constexpr const char* DEVICE_CONFIG_ACCESSIBLE = "accessible";
// metadata
constexpr const char* META_DATA_NAME = "name";
constexpr const char* META_DATA_VALUE = "value";
constexpr const char* META_DATA_VALUEID = "valueId";
constexpr const char* META_DATA_RESOURCE = "resource";
// hnppackge
constexpr const char* HNP_PACKAGE = "package";
constexpr const char* HNP_TYPE = "type";
constexpr const char* HNP_INDEPENDENT_SIGN = "independentSign";
// executableBinaryPath
constexpr const char* EXECUTABLE_BINARY_PATH = "path";
constexpr const char* EXECUTABLE_BINARY_PERMISSION_CONTROL_MODE = "permissionControlMode";
// launchService
constexpr const char* LAUNCH_SERVICE_NAME = "name";
constexpr const char* LAUNCH_SERVICE_BINARY_PATH = "binaryPath";
constexpr const char* LAUNCH_SERVICE_RUN_AT_LOAD = "runAtLoad";
constexpr const char* LAUNCH_SERVICE_KEEP_ALIVE = "keepAlive";
constexpr const char* LAUNCH_SERVICE_PROVIDE_IPC_SERVICE = "provideIpcService";
constexpr const char* LAUNCH_SERVICE_ACTIVE_ON_INSTALL = "activeOnInstall";
constexpr const char* LAUNCH_SERVICE_TYPE = "type";
// metadata reserved
constexpr const char* META_DATA_FORM = "ohos.extension.form";
constexpr const char* META_DATA_SHORTCUTS = "ohos.ability.shortcuts";
constexpr const char* META_DATA_COMMON_EVENTS = "ohos.extension.staticSubscriber";
// ability
constexpr const char* ABILITY_NAME = "name";
constexpr const char* ABILITY_LAUNCH_TYPE = "launchType";
constexpr const char* ABILITY_LAUNCH_TYPE_DEFAULT_VALUE = "singleton";
constexpr const char* ABILITY_BACKGROUNDMODES = "backgroundModes";
constexpr const char* ABILITY_CONTINUABLE = "continuable";
constexpr const char* ABILITY_START_WINDOW = "startWindow";
constexpr const char* ABILITY_START_WINDOW_ID = "startWindowId";
constexpr const char* ABILITY_START_WINDOW_ICON = "startWindowIcon";
constexpr const char* ABILITY_START_WINDOW_ICON_ID = "startWindowIconId";
constexpr const char* ABILITY_START_WINDOW_BACKGROUND = "startWindowBackground";
constexpr const char* ABILITY_START_WINDOW_BACKGROUND_ID = "startWindowBackgroundId";
constexpr const char* ABILITY_REMOVE_MISSION_AFTER_TERMINATE = "removeMissionAfterTerminate";
constexpr const char* ABILITY_ALLOW_SELF_REDIRECT = "allowSelfRedirect";
constexpr const char* ABILITY_ORIENTATION = "orientation";
constexpr const char* ABILITY_SUPPORT_WINDOW_MODE = "supportWindowMode";
constexpr const char* ABILITY_MAX_WINDOW_RATIO = "maxWindowRatio";
constexpr const char* ABILITY_MIN_WINDOW_RATIO = "minWindowRatio";
constexpr const char* ABILITY_MAX_WINDOW_WIDTH = "maxWindowWidth";
constexpr const char* ABILITY_MIN_WINDOW_WIDTH = "minWindowWidth";
constexpr const char* ABILITY_MAX_WINDOW_HEIGHT = "maxWindowHeight";
constexpr const char* ABILITY_MIN_WINDOW_HEIGHT = "minWindowHeight";
constexpr const char* ABILITY_EXCLUDE_FROM_MISSIONS = "excludeFromMissions";
constexpr const char* ABILITY_UNCLEARABLE_MISSION = "unclearableMission";
constexpr const char* ABILITY_EXCLUDEFROMDOCK_MISSION = "excludeFromDock";
constexpr const char* ABILITY_PREFER_MULTI_WINDOW_ORIENTATION_MISSION = "preferMultiWindowOrientation";
constexpr const char* ABILITY_RECOVERABLE = "recoverable";
constexpr const char* ABILITY_ISOLATION_PROCESS = "isolationProcess";
constexpr const char* ABILITY_CONTINUE_TYPE = "continueType";
constexpr const char* ABILITY_ORIENTATION_ID = "orientationId";
constexpr const char* ABILITY_CONTINUE_BUNDLE_NAME = "continueBundleName";
// extension ability
constexpr const char* EXTENSION_ABILITY_NAME = "name";
constexpr const char* EXTENSION_ABILITY_TYPE = "type";
constexpr const char* EXTENSION_URI = "uri";
constexpr const char* EXTENSION_ABILITY_READ_PERMISSION = "readPermission";
constexpr const char* EXTENSION_ABILITY_WRITE_PERMISSION = "writePermission";
constexpr const char* EXTENSION_PROCESS_MODE = "extensionProcessMode";
constexpr const char* DATA_GROUP_IDS = "dataGroupIds";
constexpr const char* SKIP_ABILITY_STAGE_LIFECYCLE = "skipAbilityStageLifecycle";
// requestPermission
constexpr const char* REQUESTPERMISSION_NAME = "name";
constexpr const char* REQUESTPERMISSION_REASON = "reason";
constexpr const char* REQUESTPERMISSION_REASON_ID = "reasonId";
constexpr const char* REQUESTPERMISSION_USEDSCENE = "usedScene";
constexpr const char* REQUESTPERMISSION_ABILITIES = "abilities";
constexpr const char* REQUESTPERMISSION_WHEN = "when";
// definePermission
constexpr const char* DEFINEPERMISSION_NAME = "name";
constexpr const char* DEFINEPERMISSION_GRANT_MODE = "grantMode";
constexpr const char* DEFINEPERMISSION_AVAILABLE_LEVEL = "availableLevel";
constexpr const char* DEFINEPERMISSION_PROVISION_ENABLE = "provisionEnable";
constexpr const char* DEFINEPERMISSION_DISTRIBUTED_SCENE_ENABLE = "distributedSceneEnable";
constexpr const char* DEFINEPERMISSION_IS_KERNEL_EFFECT = "isKernelEffect";
constexpr const char* DEFINEPERMISSION_HAS_VALUE = "hasValue";
constexpr const char* DEFINEPERMISSION_GRANT_MODE_SYSTEM_GRANT = "system_grant";
constexpr const char* DEFINEPERMISSION_GRANT_MODE_MANUAL_SETTINGS = "manual_settings";
constexpr const char* DEFINEPERMISSION_AVAILABLE_LEVEL_DEFAULT_VALUE = "normal";
constexpr const char* DEFINEPERMISSION_AVAILABLE_TYPE = "availableType";
constexpr const char* DEFINEPERMISSION_AVAILABLE_TYPE_DEFAULT_VALUE = "normal";
constexpr const char* DEFINEPERMISSION_AVAILABLE_TYPE_MDM = "MDM";
// apl
constexpr const char* AVAILABLELEVEL_NORMAL = "normal";
constexpr const char* AVAILABLELEVEL_SYSTEM_BASIC = "system_basic";
constexpr const char* AVAILABLELEVEL_SYSTEM_CORE = "system_core";
// compile mode
constexpr const char* COMPILE_MODE_JS_BUNDLE = "jsbundle";
constexpr const char* COMPILE_MODE_ES_MODULE = "esmodule";
// dependencies
constexpr const char* DEPENDENCIES_MODULE_NAME = "moduleName";
constexpr const char* DEPENDENCIES_BUNDLE_NAME = "bundleName";

// app detail ability library path
constexpr const char* APP_DETAIL_ABILITY_LIBRARY_PATH = "/system/lib/appdetailability";
constexpr const char* APP_DETAIL_ABILITY_LIBRARY_PATH_64 = "/system/lib64/appdetailability";

// overlay installation
constexpr const char* APP_TARGET_BUNDLE_NAME = "targetBundleName";
constexpr const char* APP_TARGET_PRIORITY = "targetPriority";

constexpr const char* MODULE_TARGET_MODULE_NAME = "targetModuleName";
constexpr const char* MODULE_TARGET_PRIORITY = "targetPriority";

constexpr const char* SYSTEM_RESOURCES_APP = "ohos.global.systemres";

// app atomicService
constexpr const char* APP_ATOMIC_SERVICE_SPLIT = "split";
constexpr const char* APP_ATOMIC_SERVICE_MAIN = "main";
// module atomicService
constexpr const char* MODULE_ATOMIC_SERVICE_PRELOADS = "preloads";
// module atomicService preloads
constexpr const char* PRELOADS_MODULE_NAME = "moduleName";
// module atomicService resizeable
constexpr const char* MODULE_ATOMIC_SERVICE_RESIZEABLE = "resizeable";

// bundleType
constexpr const char* BUNDLE_TYPE_APP = "app";
constexpr const char* BUNDLE_TYPE_ATOMIC_SERVICE = "atomicService";
constexpr const char* BUNDLE_TYPE_SHARED = "shared";
constexpr const char* BUNDLE_TYPE_APP_SERVICE_FWK = "appService";
constexpr const char* BUNDLE_TYPE_PLUGIN = "appPlugin";
constexpr const char* BUNDLE_TYPE_SKILL = "skill";

// compileSdkType
constexpr const char* COMPILE_SDK_VERSION = "compileSdkVersion";
constexpr const char* COMPILE_SDK_TYPE = "compileSdkType";
constexpr const char* COMPILE_SDK_TYPE_OPEN_HARMONY = "OpenHarmony";

// moduleMenu
constexpr const char* MODULE_FILE_CONTEXT_MENU = "fileContextMenu";

constexpr const char* MODULE_EASY_GO = "easyGo";
constexpr const char* MODULE_SHARE_FILES = "shareFiles";

// module router
constexpr const char* MODULE_ROUTER_MAP = "routerMap";

// module executableBinaryPaths
constexpr const char* MODULE_EXECUTABLE_BINARY_PATHS = "executableBinaryPaths";

// module launchServices
constexpr const char* MODULE_LAUNCH_SERVICES = "launchServices";

//module appEnvironment
constexpr const char* MODULE_APP_ENVIRONMENTS = "appEnvironments";
//module packageName
constexpr const char* MODULE_PACKAGE_NAME = "packageName";

//ability start window
constexpr const char* START_WINDOW_APP_ICON = "startWindowAppIcon";
constexpr const char* START_WINDOW_ILLUSTRATION = "startWindowIllustration";
constexpr const char* START_WINDOW_BRANDING_IMAGE = "startWindowBrandingImage";
constexpr const char* START_WINDOW_BACKGROUND_COLOR = "startWindowBackgroundColor";
constexpr const char* START_WINDOW_BACKGROUND_IMAGE = "startWindowBackgroundImage";
constexpr const char* START_WINDOW_BACKGROUND_IMAGE_FIT = "startWindowBackgroundImageFit";

// startMode in app
constexpr const char* START_MODE = "startMode";
constexpr const char* START_MODE_MAIN_TASK = "mainTask";
constexpr const char* START_MODE_RECENT_TASK = "recentTask";

// test runner
constexpr const char* TEST_RUNNER = "testRunner";
constexpr const char* TEST_RUNNER_NAME = "name";
constexpr const char* TEST_RUNNER_SRC_PATH = "srcPath";
constexpr const char* TEST_RUNNER_ARKTS_MODE = "arkTSMode";
}  // namespace Profile
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_COMMON_PROFILE_H
