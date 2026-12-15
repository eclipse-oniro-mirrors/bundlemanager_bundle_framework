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

#include "inner_bundle_info.h"
#include "dual_mode_helper.h"

#include <limits>
#include <regex>
#include <type_traits>

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
#include "app_control_constants.h"
#include "app_control_manager.h"
#endif
#include "app_log_tag_wrapper.h"
#include "bms_extension_data_mgr.h"
#include "bundle_constants.h"
#include "bundle_extractor.h"
#include "bundle_file_util.h"
#include "bundle_mgr_client.h"
#include "bundle_permission_mgr.h"
#include "bundle_spm_manager.h"
#include "bundle_util.h"
#include "common_json_converter.h"
#include "exception_util.h"
#include "free_install_params.h"
#include "installd_client.h"
#include "parameters.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* APP_TYPE = "appType";
constexpr const char* BUNDLE_STATUS = "bundleStatus";
constexpr const char* BASE_APPLICATION_INFO = "baseApplicationInfo";
constexpr const char* BASE_BUNDLE_INFO = "baseBundleInfo";
constexpr const char* BASE_ABILITY_INFO = "baseAbilityInfos";
constexpr const char* INNER_MODULE_INFO = "innerModuleInfos";
constexpr const char* SKILL_INFOS = "skillInfos";
constexpr const char* DYNAMIC_SKILLS = "dynamicSkills";
constexpr const char* USER_ID = "userId_";
constexpr const char* APP_FEATURE = "appFeature";
constexpr const char* NAME = "name";
constexpr const char* MODULE_PACKAGE = "modulePackage";
constexpr const char* MODULE_PATH = "modulePath";
constexpr const char* MODULE_NAME = "moduleName";
constexpr const char* MODULE_DESCRIPTION = "description";
constexpr const char* MODULE_DESCRIPTION_ID = "descriptionId";
constexpr const char* MODULE_ICON = "icon";
constexpr const char* MODULE_ICON_ID = "iconId";
constexpr const char* MODULE_LABEL = "label";
constexpr const char* MODULE_LABEL_ID = "labelId";
constexpr const char* MODULE_DESCRIPTION_INSTALLATION_FREE = "installationFree";
constexpr const char* MODULE_IS_REMOVABLE = "isRemovable";
constexpr const char* MODULE_IS_REMOVABLESET = "isRemovableSet";
constexpr const char* MODULE_UPGRADE_FLAG = "upgradeFlag";
constexpr const char* MODULE_IS_ENTRY = "isEntry";
constexpr const char* MODULE_METADATA = "metaData";
constexpr const char* MODULE_HNP_PACKAGE = "hnpPackage";
constexpr const char* MODULE_EXECUTABLE_BINARY_PATHS = "executableBinaryPaths";
constexpr const char* MODULE_LAUNCH_SERVICES = "launchServices";
constexpr const char* MODULE_SKILL_PROFILES = "skillProfiles";
constexpr const char* MODULE_COLOR_MODE = "colorMode";
constexpr const char* MODULE_DISTRO = "distro";
constexpr const char* MODULE_REQ_CAPABILITIES = "reqCapabilities";
constexpr const char* MODULE_DATA_DIR = "moduleDataDir";
constexpr const char* MODULE_RES_PATH = "moduleResPath";
constexpr const char* MODULE_HAP_PATH = "hapPath";
constexpr const char* MODULE_ABILITY_KEYS = "abilityKeys";
constexpr const char* MODULE_SKILL_KEYS = "skillKeys";
constexpr const char* MODULE_FORMS = "formInfos";
constexpr const char* MODULE_SHORTCUT = "shortcutInfos";
constexpr const char* MODULE_COMMON_EVENT = "commonEvents";
constexpr const char* MODULE_MAIN_ABILITY = "mainAbility";
constexpr const char* MODULE_ENTRY_ABILITY_KEY = "entryAbilityKey";
constexpr const char* MODULE_DEPENDENCIES = "dependencies";
constexpr const char* MODULE_IS_LIB_ISOLATED = "isLibIsolated";
constexpr const char* MODULE_ALTERNATE_MODULE = "alternateModule";
constexpr const char* ALTERNATE_MODULE_STATE = "alternateModuleState";
constexpr const char* MODULE_NATIVE_LIBRARY_PATH = "nativeLibraryPath";
constexpr const char* MODULE_CPU_ABI = "cpuAbi";
constexpr const char* MODULE_SRC_PATH = "srcPath";
constexpr const char* MODULE_HASH_VALUE = "hashValue";
constexpr const char* PORT_SEPARATOR = ":";
constexpr const char* INSTALL_MARK = "installMark";
constexpr const char* INNER_BUNDLE_USER_INFOS = "innerBundleUserInfos";
constexpr const char* MODULE_PROCESS = "process";
constexpr const char* MODULE_SRC_ENTRANCE = "srcEntrance";
constexpr const char* MODULE_DEVICE_TYPES = "deviceTypes";
constexpr const char* MODULE_REQUIRED_DEVICE_FEATURES = "requiredDeviceFeatures";
constexpr const char* MODULE_LIBRARY_SUPPORT_DIRECTORY = "librarySupportDirectory";
constexpr const char* MODULE_VIRTUAL_MACHINE = "virtualMachine";
constexpr const char* MODULE_UI_SYNTAX = "uiSyntax";
constexpr const char* MODULE_PAGES = "pages";
constexpr const char* MODULE_SYSTEM_THEME = "systemTheme";
constexpr const char* MODULE_META_DATA = "metadata";
constexpr const char* MODULE_REQUEST_PERMISSIONS = "requestPermissions";
constexpr const char* MODULE_DEFINE_PERMISSIONS = "definePermissions";
constexpr const char* MODULE_EXTENSION_KEYS = "extensionKeys";
constexpr const char* MODULE_EXTENSION_SKILL_KEYS = "extensionSkillKeys";
constexpr const char* MODULE_IS_MODULE_JSON = "isModuleJson";
constexpr const char* MODULE_IS_STAGE_BASED_MODEL = "isStageBasedModel";
constexpr const char* BUNDLE_IS_NEW_VERSION = "isNewVersion";
constexpr const char* BUNDLE_BASE_EXTENSION_INFOS = "baseExtensionInfos";
constexpr const char* BUNDLE_EXTENSION_SKILL_INFOS = "extensionSkillInfos";
constexpr const char* BUNDLE_EXTEND_RESOURCES = "extendResources";
constexpr const char* CUR_DYNAMIC_ICON_MODULE = "curDynamicIconModule";
constexpr const char* BUNDLE_PACK_INFO = "bundlePackInfo";
constexpr const char* ALLOWED_ACLS = "allowedAcls";
constexpr const char* APP_INDEX = "appIndex";
constexpr const char* BUNDLE_IS_SANDBOX_APP = "isSandboxApp";
constexpr const char* MODULE_COMPILE_MODE = "compileMode";
constexpr const char* BUNDLE_HQF_INFOS = "hqfInfos";
constexpr const char* MODULE_TARGET_MODULE_NAME = "targetModuleName";
constexpr const char* MODULE_TARGET_PRIORITY = "targetPriority";
constexpr const char* MODULE_OVERLAY_MODULE_INFO = "overlayModuleInfo";
constexpr const char* OVERLAY_BUNDLE_INFO = "overlayBundleInfo";
constexpr const char* OVERLAY_TYPE = "overlayType";
constexpr const char* APPLY_QUICK_FIX_FREQUENCY = "applyQuickFixFrequency";
constexpr const char* MODULE_PRELOADS = "preloads";
constexpr const char* INNER_SHARED_MODULE_INFO = "innerSharedModuleInfos";
constexpr const char* MODULE_BUNDLE_TYPE = "bundleType";
constexpr const char* MODULE_VERSION_CODE = "versionCode";
constexpr const char* MODULE_VERSION_NAME = "versionName";
constexpr const char* MODULE_PROXY_DATAS = "proxyDatas";
constexpr const char* MODULE_BUILD_HASH = "buildHash";
constexpr const char* MODULE_ISOLATION_MODE = "isolationMode";
constexpr const char* MODULE_COMPRESS_NATIVE_LIBS = "compressNativeLibs";
constexpr const char* MODULE_NATIVE_LIBRARY_FILE_NAMES = "nativeLibraryFileNames";
constexpr const char* DATA_GROUP_INFOS = "dataGroupInfos";
constexpr const char* MODULE_FILE_CONTEXT_MENU = "fileContextMenu";
constexpr const char* MODULE_EASY_GO = "easyGo";
constexpr const char* MODULE_SHARE_FILES = "shareFiles";
constexpr const char* MODULE_IS_ENCRYPTED = "isEncrypted";
constexpr const char* MODULE_RESIZEABLE = "resizeable";
constexpr const char* MODULE_ROUTER_MAP = "routerMap";
constexpr const char* EXT_RESOURCE_MODULE_NAME = "moduleName";
constexpr const char* EXT_RESOURCE_ICON_ID = "iconId";
constexpr const char* EXT_RESOURCE_FILE_PATH = "filePath";
constexpr const char* DEVELOPER_ID = "developerId";
constexpr const char* ODID = "odid";
constexpr const char* UNINSTALL_STATE = "uninstallState";
constexpr const char* PLUGIN_BUNDLE_INFOS = "pluginBundleInfos";
constexpr const char* IS_DELAY_AGING = "isDelayAging";
constexpr const char* IS_DUAL_MODE_CLONE_APP = "isDualModeCloneApp";
constexpr const char* CHECK_BY_SPM = "checkBySpm_";
constexpr const char* IS_COMPRESSED_PRELOAD = "isCompressedPreload";
constexpr const char* RECORD_USER_ID = "recordUserId";
const std::map<std::string, IsolationMode> ISOLATION_MODE_MAP = {
    {"isolationOnly", IsolationMode::ISOLATION_ONLY},
    {"nonisolationOnly", IsolationMode::NONISOLATION_ONLY},
    {"isolationFirst", IsolationMode::ISOLATION_FIRST},
};
constexpr const char* NATIVE_LIBRARY_PATH_SYMBOL = "!/";

constexpr const char* MODULE_QUERY_SCHEMES = "querySchemes";
constexpr const char* MODULE_APP_ENVIRONMENTS = "appEnvironments";
constexpr const char* MODULE_ASAN_ENABLED = "asanEnabled";
constexpr const char* MODULE_GWP_ASAN_ENABLED = "gwpAsanEnabled";
constexpr const char* MODULE_TSAN_ENABLED = "tsanEnabled";
constexpr const char* MODULE_PACKAGE_NAME = "packageName";
constexpr const char* MODULE_APP_STARTUP = "appStartup";
constexpr const char* MODULE_FORM_EXTENSION_MODULE = "formExtensionModule";
constexpr const char* MODULE_FORM_WIDGET_MODULE = "formWidgetModule";
constexpr const char* MODULE_HWASAN_ENABLED = "hwasanEnabled";
constexpr const char* MODULE_UBSAN_ENABLED = "ubsanEnabled";
constexpr const char* MODULE_DEBUG = "debug";
constexpr const char* MODULE_CROS_APP_SHARED_CONFIG = "crossAppSharedConfig";
constexpr const char* MODULE_ABILITY_SRC_ENTRY_DELEGATOR = "abilitySrcEntryDelegator";
constexpr const char* EXECUTABLE_BINARY_PATH = "path";
constexpr const char* EXECUTABLE_BINARY_PERMISSION_CONTROL_MODE = "permissionControlMode";
constexpr const char* LAUNCH_SERVICE_NAME = "name";
constexpr const char* LAUNCH_SERVICE_BINARY_PATH = "binaryPath";
constexpr const char* LAUNCH_SERVICE_RUN_AT_LOAD = "runAtLoad";
constexpr const char* LAUNCH_SERVICE_KEEP_ALIVE = "keepAlive";
constexpr const char* LAUNCH_SERVICE_PROVIDE_IPC_SERVICE = "provideIpcService";
constexpr const char* LAUNCH_SERVICE_TYPE = "type";
// SkillsAgent field constants
constexpr const char* SKILL_PROFILE_NAME = "name";
constexpr const char* SKILL_PROFILE_ABILITY_NAME = "abilityName";
constexpr const char* SKILL_PROFILE_SRC_ENTRIES = "srcEntries";
constexpr const char* SKILL_PROFILE_PERMISSIONS = "permissions";
constexpr const char* SKILL_PROFILE_VERSION = "version";
constexpr const char* SKILL_PROFILE_VISIBILITY = "visibility";
constexpr const char* MODULE_ABILITY_STAGE_SRC_ENTRY_DELEGATOR = "abilityStageSrcEntryDelegator";
constexpr const char* MODULE_BOOL_SET = "boolSet";
constexpr uint32_t PREINSTALL_SOURCE_CLEAN_MASK = ~0B1110;
constexpr int32_t CPM_KEY_NOT_EXIST = 0x7A000005;

bool IsValidAlternateModuleVersions(const nlohmann::json &moduleVersions)
{
    for (const auto &versions : moduleVersions) {
        for (const auto &version : versions) {
            if (!version.is_number_integer() || version < 0 ||
                version > std::numeric_limits<uint32_t>::max()) {
                return false;
            }
        }
    }
    return true;
}

inline CompileMode ConvertCompileMode(const std::string& compileMode)
{
    if (compileMode == Profile::COMPILE_MODE_ES_MODULE) {
        return CompileMode::ES_MODULE;
    } else {
        return CompileMode::JS_BUNDLE;
    }
}

const std::string NameAndUserIdToKey(const std::string &bundleName, int32_t userId)
{
    return bundleName + Constants::FILE_UNDERLINE + std::to_string(userId);
}
}  // namespace

bool InnerBundleInfo::ReplacePersistedIdentity(nlohmann::json &record, const InnerBundleUserInfo &expected,
    const InnerBundleUserInfo &replacement)
{
    auto users = record.find(INNER_BUNDLE_USER_INFOS);
    if (users == record.end() || !users->is_object()) {
        return false;
    }
    auto userId = expected.bundleUserInfo.userId;
    auto entry = users->find(NameAndUserIdToKey(expected.bundleName, userId));
    if (entry == users->end() || !entry->is_object()) {
        return false;
    }
    auto current = entry->get<InnerBundleUserInfo>();
    if (current.bundleName != expected.bundleName || current.bundleUserInfo.userId != userId ||
        !current.HasSameInstalledIdentity(expected)) {
        return false;
    }
    current.ReplaceIdentity(replacement);
    current.WriteIdentityFields(*entry);
    return true;
}

void from_json(const nlohmann::json &jsonObject, InnerAbilityInfo &innerAbilityInfo)
{
    AbilityFromJson(jsonObject, innerAbilityInfo);
}

void to_json(nlohmann::json &jsonObject, const InnerAbilityInfo &innerAbilityInfo)
{
    AbilityToJson(jsonObject, innerAbilityInfo);
}

void from_json(const nlohmann::json &jsonObject, InnerExtensionInfo &innerExtensionInfo)
{
    ExtensionFromJson(jsonObject, innerExtensionInfo);
}

void to_json(nlohmann::json &jsonObject, const InnerExtensionInfo &innerExtensionInfo)
{
    ExtensionToJson(jsonObject, innerExtensionInfo);
}

void from_json(const nlohmann::json &jsonObject, ExtendResourceInfo &extendResourceInfo)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        EXT_RESOURCE_MODULE_NAME,
        extendResourceInfo.moduleName,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        EXT_RESOURCE_ICON_ID,
        extendResourceInfo.iconId,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        EXT_RESOURCE_FILE_PATH,
        extendResourceInfo.filePath,
        false,
        parseResult);
    if (parseResult != ERR_OK) {
        APP_LOGE("read ExtendResourceInfo from json error, error code : %{public}d", parseResult);
    }
}

void to_json(nlohmann::json &jsonObject, const ExtendResourceInfo &extendResourceInfo)
{
    jsonObject = nlohmann::json {
        {EXT_RESOURCE_MODULE_NAME, extendResourceInfo.moduleName},
        {EXT_RESOURCE_ICON_ID, extendResourceInfo.iconId},
        {EXT_RESOURCE_FILE_PATH, extendResourceInfo.filePath}
    };
}

void from_json(const nlohmann::json &jsonObject, ExecutableBinaryPath &executableBinaryPath)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        EXECUTABLE_BINARY_PATH,
        executableBinaryPath.path,
        false,
        parseResult);
    GetValueIfFindKey<PermissionControlMode>(jsonObject,
        jsonObjectEnd,
        EXECUTABLE_BINARY_PERMISSION_CONTROL_MODE,
        executableBinaryPath.permissionControlMode,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    if (parseResult != ERR_OK) {
        APP_LOGE("read ExecutableBinaryPath from json error, error code : %{public}d", parseResult);
    }
}

void to_json(nlohmann::json &jsonObject, const ExecutableBinaryPath &executableBinaryPath)
{
    jsonObject = nlohmann::json {
        {EXECUTABLE_BINARY_PATH, executableBinaryPath.path},
        {EXECUTABLE_BINARY_PERMISSION_CONTROL_MODE, executableBinaryPath.permissionControlMode}
    };
}

void from_json(const nlohmann::json &jsonObject, LaunchService &launchService)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        LAUNCH_SERVICE_NAME,
        launchService.name,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        LAUNCH_SERVICE_BINARY_PATH,
        launchService.binaryPath,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        LAUNCH_SERVICE_RUN_AT_LOAD,
        launchService.runAtLoad,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        LAUNCH_SERVICE_KEEP_ALIVE,
        launchService.keepAlive,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        LAUNCH_SERVICE_PROVIDE_IPC_SERVICE,
        launchService.provideIpcService,
        false,
        parseResult);
    std::string typeStr;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        LAUNCH_SERVICE_TYPE,
        typeStr,
        false,
        parseResult);
    if (!typeStr.empty() && !LaunchServiceTypeFromString(typeStr, launchService.type)) {
        parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
    }
    if (parseResult != ERR_OK) {
        APP_LOGE("read LaunchService from json error, error code : %{public}d", parseResult);
    }
}

void to_json(nlohmann::json &jsonObject, const LaunchService &launchService)
{
    jsonObject = nlohmann::json {
        {LAUNCH_SERVICE_NAME, launchService.name},
        {LAUNCH_SERVICE_BINARY_PATH, launchService.binaryPath},
        {LAUNCH_SERVICE_RUN_AT_LOAD, launchService.runAtLoad},
        {LAUNCH_SERVICE_KEEP_ALIVE, launchService.keepAlive},
        {LAUNCH_SERVICE_PROVIDE_IPC_SERVICE, launchService.provideIpcService},
        {LAUNCH_SERVICE_TYPE, LaunchServiceTypeToString(launchService.type)}
    };
}

void from_json(const nlohmann::json &jsonObject, SkillProfile &skillProfile)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        SKILL_PROFILE_NAME,
        skillProfile.name,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        SKILL_PROFILE_ABILITY_NAME,
        skillProfile.abilityName,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        SKILL_PROFILE_VERSION,
        skillProfile.version,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        SKILL_PROFILE_SRC_ENTRIES,
        skillProfile.srcEntries,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        SKILL_PROFILE_PERMISSIONS,
        skillProfile.permissions,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        SKILL_PROFILE_VISIBILITY,
        skillProfile.visibility,
        false,
        parseResult);
    if (parseResult != ERR_OK) {
        APP_LOGE("read SkillProfile from json error, error code : %{public}d", parseResult);
    }
}

void to_json(nlohmann::json &jsonObject, const SkillProfile &skillProfile)
{
    jsonObject = nlohmann::json {
        {SKILL_PROFILE_NAME, skillProfile.name},
        {SKILL_PROFILE_ABILITY_NAME, skillProfile.abilityName},
        {SKILL_PROFILE_VERSION, skillProfile.version},
        {SKILL_PROFILE_SRC_ENTRIES, skillProfile.srcEntries},
        {SKILL_PROFILE_PERMISSIONS, skillProfile.permissions},
        {SKILL_PROFILE_VISIBILITY, skillProfile.visibility}
    };
}

void InnerBundleInfo::SetAOTCompileStatus(const std::string &moduleName, AOTCompileStatus aotCompileStatus)
{
    auto item = innerModuleInfos_.find(moduleName);
    if (item == innerModuleInfos_.end()) {
        APP_LOGE("moduleName %{public}s not exist", moduleName.c_str());
        return;
    }
    item->second.aotCompileStatus = aotCompileStatus;
}

AOTCompileStatus InnerBundleInfo::GetAOTCompileStatus(const std::string &moduleName) const
{
    auto item = innerModuleInfos_.find(moduleName);
    if (item == innerModuleInfos_.end()) {
        APP_LOGE("moduleName %{public}s not exist", moduleName.c_str());
        return AOTCompileStatus::NOT_COMPILED;
    }
    return item->second.aotCompileStatus;
}

bool InnerBundleInfo::IsAOTFlagsInitial() const
{
    if (!baseApplicationInfo_->arkNativeFilePath.empty()) {
        return false;
    }
    if (!baseApplicationInfo_->arkNativeFileAbi.empty()) {
        return false;
    }
    for (const auto &item : innerModuleInfos_) {
        if (item.second.aotCompileStatus != AOTCompileStatus::NOT_COMPILED) {
            return false;
        }
    }
    return true;
}

void InnerBundleInfo::ResetAOTFlags()
{
    baseApplicationInfo_->arkNativeFilePath.clear();
    baseApplicationInfo_->arkNativeFileAbi.clear();
    std::for_each(innerModuleInfos_.begin(), innerModuleInfos_.end(), [](auto &item) {
        item.second.aotCompileStatus = AOTCompileStatus::NOT_COMPILED;
    });
}

ErrCode InnerBundleInfo::ResetAOTCompileStatus(const std::string &moduleName)
{
    auto item = innerModuleInfos_.find(moduleName);
    if (item == innerModuleInfos_.end()) {
        APP_LOGE("moduleName %{public}s not exist", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    item->second.aotCompileStatus = AOTCompileStatus::NOT_COMPILED;
    return ERR_OK;
}

void InnerBundleInfo::GetInternalDependentHspInfo(
    const std::string &moduleName, std::vector<HspInfo> &hspInfoVector) const
{
    std::vector<std::string> dependentModuleNames;
    if (!GetAllDependentModuleNames(moduleName, dependentModuleNames)) {
        return;
    }
    for (const auto &name : dependentModuleNames) {
        auto item = innerModuleInfos_.find(name);
        if (item == innerModuleInfos_.end()) {
            continue;
        }
        HspInfo hspInfo;
        hspInfo.bundleName = baseApplicationInfo_->bundleName;
        hspInfo.moduleName = item->second.moduleName;
        hspInfo.hapPath = item->second.hapPath;
        hspInfo.moduleArkTSMode = item->second.moduleArkTSMode;
        hspInfoVector.emplace_back(hspInfo);
    }
}

InnerBundleInfo::InnerBundleInfo()
{
    baseApplicationInfo_ = std::make_shared<ApplicationInfo>();
    baseBundleInfo_ = std::make_shared<BundleInfo>();
    bundlePackInfo_ = std::make_shared<BundlePackInfo>();
    APP_LOGD("inner bundle info instance is created");
}

InnerBundleInfo &InnerBundleInfo::operator=(const InnerBundleInfo &info)
{
    if (this == &info) {
        return *this;
    }
    this->appType_ = info.appType_;
    this->userId_ = info.userId_;
    this->bundleStatus_ = info.bundleStatus_;
    this->appFeature_ = info.appFeature_;
    this->allowedAcls_ = info.allowedAcls_;
    this->mark_ = info.mark_;
    this->appIndex_ = info.appIndex_;
    this->isSandboxApp_ = info.isSandboxApp_;
    this->isDualModeCloneApp_ = info.isDualModeCloneApp_;
    this->isCompressedPreload_ = info.isCompressedPreload_;
    this->recordUserId_ = info.recordUserId_;
    this->currentPackage_ = info.currentPackage_;
    this->onlyCreateBundleUser_ = info.onlyCreateBundleUser_;
    this->innerModuleInfos_ = info.innerModuleInfos_;
    this->innerSharedModuleInfos_ = info.innerSharedModuleInfos_;
    this->alternateModuleState_ = info.alternateModuleState_;
    this->formInfos_ = info.formInfos_;
    this->commonEvents_ = info.commonEvents_;
    this->shortcutInfos_ = info.shortcutInfos_;
    this->baseAbilityInfos_ = info.baseAbilityInfos_;
    this->dynamicSkills_ = info.dynamicSkills_;
    this->innerBundleUserInfos_ = info.innerBundleUserInfos_;
    this->bundlePackInfo_ = std::make_shared<BundlePackInfo>();
    if (info.bundlePackInfo_ != nullptr) {
        *(this->bundlePackInfo_) = *(info.bundlePackInfo_);
    }
    this->isNewVersion_ = info.isNewVersion_;
    this->baseExtensionInfos_= info.baseExtensionInfos_;
    this->extendResourceInfos_ = info.extendResourceInfos_;
    this->curDynamicIconModule_ = info.curDynamicIconModule_;
    this->baseApplicationInfo_ = std::make_shared<ApplicationInfo>();
    if (info.baseApplicationInfo_ != nullptr) {
        *(this->baseApplicationInfo_) = *(info.baseApplicationInfo_);
    }
    this->baseBundleInfo_ = std::make_shared<BundleInfo>();
    if (info.baseBundleInfo_ != nullptr) {
        *(this->baseBundleInfo_) = *(info.baseBundleInfo_);
    }
    this->hqfInfos_ = info.hqfInfos_;
    this->overlayBundleInfo_ = info.overlayBundleInfo_;
    this->overlayType_ = info.overlayType_;
    this->applyQuickFixFrequency_ = info.applyQuickFixFrequency_;
    this->provisionMetadatas_ = info.provisionMetadatas_;
    this->dataGroupInfos_ = info.dataGroupInfos_;
    this->ipcGroupsPrepared_ = info.ipcGroupsPrepared_;
    this->developerId_ = info.developerId_;
    this->odid_ = info.odid_;
    this->uninstallState_ = info.uninstallState_;
    this->pluginBundleInfos_ = info.pluginBundleInfos_;
    this->isDelayAging_ = info.isDelayAging_;
    this->checkBySpm_ = info.checkBySpm_;
    return *this;
}

InnerBundleInfo::~InnerBundleInfo()
{
    APP_LOGD("inner bundle info instance is destroyed");
}

void to_json(nlohmann::json &jsonObject, const Distro &distro)
{
    jsonObject = nlohmann::json {
            {ProfileReader::BUNDLE_MODULE_PROFILE_KEY_DELIVERY_WITH_INSTALL, distro.deliveryWithInstall},
            {ProfileReader::BUNDLE_MODULE_PROFILE_KEY_MODULE_NAME, distro.moduleName},
            {ProfileReader::BUNDLE_MODULE_PROFILE_KEY_MODULE_TYPE, distro.moduleType},
            {ProfileReader::BUNDLE_MODULE_PROFILE_KEY_MODULE_INSTALLATION_FREE, distro.installationFree}
    };
}

void to_json(nlohmann::json &jsonObject, const DefinePermission &definePermission)
{
    jsonObject = nlohmann::json {
        {Profile::DEFINEPERMISSION_NAME, definePermission.name},
        {Profile::DEFINEPERMISSION_GRANT_MODE, definePermission.grantMode},
        {Profile::DEFINEPERMISSION_AVAILABLE_LEVEL, definePermission.availableLevel},
        {Profile::DEFINEPERMISSION_PROVISION_ENABLE, definePermission.provisionEnable},
        {Profile::DEFINEPERMISSION_DISTRIBUTED_SCENE_ENABLE, definePermission.distributedSceneEnable},
        {Profile::DEFINEPERMISSION_IS_KERNEL_EFFECT, definePermission.isKernelEffect},
        {Profile::DEFINEPERMISSION_HAS_VALUE, definePermission.hasValue},
        {Profile::LABEL, definePermission.label},
        {Profile::LABEL_ID, definePermission.labelId},
        {Profile::DESCRIPTION, definePermission.description},
        {Profile::DESCRIPTION_ID, definePermission.descriptionId},
        {Profile::DEFINEPERMISSION_AVAILABLE_TYPE, definePermission.availableType}
    };
}

void to_json(nlohmann::json &jsonObject, const Dependency &dependency)
{
    jsonObject = nlohmann::json {
        {Profile::DEPENDENCIES_MODULE_NAME, dependency.moduleName},
        {Profile::DEPENDENCIES_BUNDLE_NAME, dependency.bundleName},
        {Profile::APP_VERSION_CODE, dependency.versionCode}
    };
}

void to_json(nlohmann::json &jsonObject, const InnerModuleInfo &info)
{
    jsonObject = nlohmann::json {
        {NAME, info.name},
        {MODULE_PACKAGE, info.modulePackage},
        {MODULE_NAME, info.moduleName},
        {MODULE_PATH, info.modulePath},
        {MODULE_DATA_DIR, info.moduleDataDir},
        {MODULE_RES_PATH, info.moduleResPath},
        {MODULE_IS_ENTRY, info.isEntry},
        {MODULE_METADATA, info.metaData},
        {MODULE_COLOR_MODE, info.colorMode},
        {MODULE_DISTRO, info.distro},
        {Constants::MODULE_ARKTS_MODE, info.moduleArkTSMode},
        {Constants::ARKTS_MODE, info.arkTSMode},
        {MODULE_DESCRIPTION, info.description},
        {MODULE_DESCRIPTION_ID, info.descriptionId},
        {MODULE_ICON, info.icon},
        {MODULE_ICON_ID, info.iconId},
        {MODULE_LABEL, info.label},
        {MODULE_LABEL_ID, info.labelId},
        {MODULE_DESCRIPTION_INSTALLATION_FREE, info.installationFree},
        {MODULE_IS_REMOVABLE, info.isRemovable},
        {MODULE_IS_REMOVABLESET, info.isRemovableSet},
        {MODULE_UPGRADE_FLAG, info.upgradeFlag},
        {MODULE_REQ_CAPABILITIES, info.reqCapabilities},
        {MODULE_ABILITY_KEYS, info.abilityKeys},
        {MODULE_SKILL_KEYS, info.skillKeys},
        {MODULE_MAIN_ABILITY, info.mainAbility},
        {MODULE_ENTRY_ABILITY_KEY, info.entryAbilityKey},
        {MODULE_SRC_PATH, info.srcPath},
        {MODULE_HASH_VALUE, info.hashValue},
        {MODULE_PROCESS, info.process},
        {MODULE_SRC_ENTRANCE, info.srcEntrance},
        {MODULE_DEVICE_TYPES, info.deviceTypes},
        {MODULE_REQUIRED_DEVICE_FEATURES, info.requiredDeviceFeatures},
        {MODULE_LIBRARY_SUPPORT_DIRECTORY, info.librarySupportDirectory},
        {MODULE_VIRTUAL_MACHINE, info.virtualMachine},
        {MODULE_UI_SYNTAX, info.uiSyntax},
        {MODULE_PAGES, info.pages},
        {MODULE_SYSTEM_THEME, info.systemTheme},
        {MODULE_META_DATA, info.metadata},
        {MODULE_SKILL_PROFILES, info.skillProfiles},
        {MODULE_HNP_PACKAGE, info.hnpPackages},
        {MODULE_EXECUTABLE_BINARY_PATHS, info.executableBinaryPaths},
        {MODULE_LAUNCH_SERVICES, info.launchServices},
        // moduleName left empty to match the legacy on-disk format
        {MODULE_REQUEST_PERMISSIONS, ToRequestPermissions(info.bundlePermissions)},
        {MODULE_DEFINE_PERMISSIONS, info.definePermissions},
        {MODULE_EXTENSION_KEYS, info.extensionKeys},
        {MODULE_EXTENSION_SKILL_KEYS, info.extensionSkillKeys},
        {MODULE_IS_MODULE_JSON, info.isModuleJson},
        {MODULE_IS_STAGE_BASED_MODEL, info.isStageBasedModel},
        {MODULE_DEPENDENCIES, info.dependencies},
        {MODULE_IS_LIB_ISOLATED, info.isLibIsolated},
        {MODULE_ALTERNATE_MODULE, info.alternateModule},
        {MODULE_NATIVE_LIBRARY_PATH, info.nativeLibraryPath},
        {MODULE_CPU_ABI, info.cpuAbi},
        {MODULE_HAP_PATH, info.hapPath},
        {MODULE_COMPILE_MODE, info.compileMode},
        {MODULE_TARGET_MODULE_NAME, info.targetModuleName},
        {MODULE_TARGET_PRIORITY, info.targetPriority},
        {MODULE_OVERLAY_MODULE_INFO, info.overlayModuleInfo},
        {MODULE_PRELOADS, info.preloads},
        {MODULE_RESIZEABLE, info.resizeable},
        {MODULE_BUNDLE_TYPE, info.bundleType},
        {MODULE_VERSION_CODE, info.versionCode},
        {MODULE_VERSION_NAME, info.versionName},
        {MODULE_PROXY_DATAS, info.proxyDatas},
        {MODULE_BUILD_HASH, info.buildHash},
        {MODULE_ISOLATION_MODE, info.isolationMode},
        {MODULE_COMPRESS_NATIVE_LIBS, info.compressNativeLibs},
        {MODULE_NATIVE_LIBRARY_FILE_NAMES, info.nativeLibraryFileNames},
        {Constants::AOT_COMPILE_STATUS, info.aotCompileStatus},
        {MODULE_FILE_CONTEXT_MENU, info.fileContextMenu},
        {MODULE_EASY_GO, info.easyGo},
        {MODULE_SHARE_FILES, info.shareFiles},
        {MODULE_IS_ENCRYPTED, info.isEncrypted},
        {MODULE_QUERY_SCHEMES, info.querySchemes},
        {MODULE_ROUTER_MAP, info.routerMap},
        {MODULE_APP_ENVIRONMENTS, info.appEnvironments},
        {MODULE_ASAN_ENABLED, info.asanEnabled},
        {MODULE_GWP_ASAN_ENABLED, info.gwpAsanEnabled},
        {MODULE_TSAN_ENABLED, info.tsanEnabled},
        {MODULE_PACKAGE_NAME, info.packageName},
        {MODULE_APP_STARTUP, info.appStartup},
        {MODULE_FORM_EXTENSION_MODULE, info.formExtensionModule},
        {MODULE_FORM_WIDGET_MODULE, info.formWidgetModule},
        {MODULE_CROS_APP_SHARED_CONFIG, info.crossAppSharedConfig},
        {MODULE_ABILITY_SRC_ENTRY_DELEGATOR, info.abilitySrcEntryDelegator},
        {MODULE_ABILITY_STAGE_SRC_ENTRY_DELEGATOR, info.abilityStageSrcEntryDelegator},
        {MODULE_HWASAN_ENABLED, static_cast<bool>(info.innerModuleInfoFlag &
            InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_HWASANENABLED))},
        {MODULE_UBSAN_ENABLED, static_cast<bool>(info.innerModuleInfoFlag &
            InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_UBSANENABLED))},
        {MODULE_DEBUG, info.debug},
        {MODULE_BOOL_SET, info.boolSet}
    };
}

void to_json(nlohmann::json &jsonObject, const InstallMark &installMark)
{
    jsonObject = nlohmann::json {
        {ProfileReader::BUNDLE_INSTALL_MARK_BUNDLE, installMark.bundleName},
        {ProfileReader::BUNDLE_INSTALL_MARK_PACKAGE, installMark.packageName},
        {ProfileReader::BUNDLE_INSTALL_MARK_STATUS, installMark.status}
    };
}

void InnerBundleInfo::ToJson(nlohmann::json &jsonObject) const
{
    jsonObject[APP_TYPE] = appType_;
    jsonObject[BUNDLE_STATUS] = InnerBundleInfo::BundleStatus::ENABLED;
    jsonObject[ALLOWED_ACLS] = allowedAcls_;
    jsonObject[BASE_APPLICATION_INFO] = *baseApplicationInfo_;
    jsonObject[BASE_BUNDLE_INFO] = *baseBundleInfo_;
    jsonObject[BASE_ABILITY_INFO] = baseAbilityInfos_;
    jsonObject[INNER_MODULE_INFO] = innerModuleInfos_;
    jsonObject[INNER_SHARED_MODULE_INFO] = innerSharedModuleInfos_;
    jsonObject[ALTERNATE_MODULE_STATE] = alternateModuleState_;
    jsonObject[DYNAMIC_SKILLS] = dynamicSkills_;
    jsonObject[USER_ID] = userId_;
    jsonObject[APP_FEATURE] = appFeature_;
    jsonObject[MODULE_FORMS] = formInfos_;
    jsonObject[MODULE_SHORTCUT] = shortcutInfos_;
    jsonObject[MODULE_COMMON_EVENT] = commonEvents_;
    jsonObject[INSTALL_MARK] = mark_;
    jsonObject[INNER_BUNDLE_USER_INFOS] = innerBundleUserInfos_;
    jsonObject[BUNDLE_IS_NEW_VERSION] = isNewVersion_;
    jsonObject[BUNDLE_BASE_EXTENSION_INFOS] = baseExtensionInfos_;
    jsonObject[BUNDLE_EXTEND_RESOURCES] = extendResourceInfos_;
    jsonObject[CUR_DYNAMIC_ICON_MODULE] = curDynamicIconModule_;
    jsonObject[BUNDLE_PACK_INFO] = *bundlePackInfo_;
    jsonObject[APP_INDEX] = appIndex_;
    jsonObject[BUNDLE_IS_SANDBOX_APP] = isSandboxApp_;
    jsonObject[BUNDLE_HQF_INFOS] = hqfInfos_;
    jsonObject[OVERLAY_BUNDLE_INFO] = overlayBundleInfo_;
    jsonObject[OVERLAY_TYPE] = overlayType_;
    jsonObject[APPLY_QUICK_FIX_FREQUENCY] = applyQuickFixFrequency_;
    jsonObject[DATA_GROUP_INFOS] = dataGroupInfos_;
    jsonObject[PLUGIN_BUNDLE_INFOS] = pluginBundleInfos_;
    jsonObject[DEVELOPER_ID] = developerId_;
    jsonObject[ODID] = odid_;
    jsonObject[UNINSTALL_STATE] = uninstallState_;
    jsonObject[IS_DELAY_AGING] = isDelayAging_;
    jsonObject[IS_DUAL_MODE_CLONE_APP] = isDualModeCloneApp_;
    jsonObject[CHECK_BY_SPM] = checkBySpm_;
    jsonObject[IS_COMPRESSED_PRELOAD] = isCompressedPreload_;
    jsonObject[RECORD_USER_ID] = recordUserId_;
}

void from_json(const nlohmann::json &jsonObject, InnerModuleInfo &info)
{
    // these are not required fields.
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    bool hwasanEnabled = static_cast<bool>(info.innerModuleInfoFlag &
        InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_HWASANENABLED));
    bool ubsanEnabled = static_cast<bool>(info.innerModuleInfoFlag &
        InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_UBSANENABLED));
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        NAME,
        info.name,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_PACKAGE,
        info.modulePackage,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_NAME,
        info.moduleName,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_PATH,
        info.modulePath,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_DATA_DIR,
        info.moduleDataDir,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_HAP_PATH,
        info.hapPath,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_RES_PATH,
        info.moduleResPath,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_IS_ENTRY,
        info.isEntry,
        false,
        parseResult);
    GetValueIfFindKey<MetaData>(jsonObject,
        jsonObjectEnd,
        MODULE_METADATA,
        info.metaData,
        JsonType::OBJECT,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    GetValueIfFindKey<ModuleColorMode>(jsonObject,
        jsonObjectEnd,
        MODULE_COLOR_MODE,
        info.colorMode,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    GetValueIfFindKey<Distro>(jsonObject,
        jsonObjectEnd,
        MODULE_DISTRO,
        info.distro,
        JsonType::OBJECT,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Constants::MODULE_ARKTS_MODE,
        info.moduleArkTSMode,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Constants::ARKTS_MODE,
        info.arkTSMode,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_DESCRIPTION,
        info.description,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        MODULE_DESCRIPTION_ID,
        info.descriptionId,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ICON,
        info.icon,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        MODULE_ICON_ID,
        info.iconId,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_LABEL,
        info.label,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        MODULE_LABEL_ID,
        info.labelId,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_MAIN_ABILITY,
        info.mainAbility,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ENTRY_ABILITY_KEY,
        info.entryAbilityKey,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_SRC_PATH,
        info.srcPath,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_HASH_VALUE,
        info.hashValue,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_DESCRIPTION_INSTALLATION_FREE,
        info.installationFree,
        false,
        parseResult);
    GetMapValueIfFindKey<std::map<std::string, bool>>(jsonObject,
        jsonObjectEnd,
        MODULE_IS_REMOVABLE,
        info.isRemovable,
        false,
        parseResult,
        JsonType::BOOLEAN,
        ArrayType::NOT_ARRAY);
    GetValueIfFindKey<std::set<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_IS_REMOVABLESET,
        info.isRemovableSet,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        MODULE_UPGRADE_FLAG,
        info.upgradeFlag,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_REQ_CAPABILITIES,
        info.reqCapabilities,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_ABILITY_KEYS,
        info.abilityKeys,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_SKILL_KEYS,
        info.skillKeys,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_PROCESS,
        info.process,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_SRC_ENTRANCE,
        info.srcEntrance,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_DEVICE_TYPES,
        info.deviceTypes,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetMapValueIfFindKey<std::map<std::string, std::vector<std::string>>>(jsonObject,
        jsonObjectEnd,
        MODULE_REQUIRED_DEVICE_FEATURES,
        info.requiredDeviceFeatures,
        false,
        parseResult,
        JsonType::ARRAY,
        ArrayType::STRING);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_LIBRARY_SUPPORT_DIRECTORY,
        info.librarySupportDirectory,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_VIRTUAL_MACHINE,
        info.virtualMachine,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_UI_SYNTAX,
        info.uiSyntax,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_PAGES,
        info.pages,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_SYSTEM_THEME,
        info.systemTheme,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<Metadata>>(jsonObject,
        jsonObjectEnd,
        MODULE_META_DATA,
        info.metadata,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    GetValueIfFindKey<std::vector<SkillProfile>>(jsonObject,
        jsonObjectEnd,
        MODULE_SKILL_PROFILES,
        info.skillProfiles,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    GetValueIfFindKey<std::vector<HnpPackage>>(jsonObject,
        jsonObjectEnd,
        MODULE_HNP_PACKAGE,
        info.hnpPackages,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    GetValueIfFindKey<std::vector<ExecutableBinaryPath>>(jsonObject,
        jsonObjectEnd,
        MODULE_EXECUTABLE_BINARY_PATHS,
        info.executableBinaryPaths,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    GetValueIfFindKey<std::vector<LaunchService>>(jsonObject,
        jsonObjectEnd,
        MODULE_LAUNCH_SERVICES,
        info.launchServices,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    // read the standard format, then store it compactly
    {
        std::vector<RequestPermission> tempRequestPermissions;
        GetValueIfFindKey<std::vector<RequestPermission>>(jsonObject,
            jsonObjectEnd,
            MODULE_REQUEST_PERMISSIONS,
            tempRequestPermissions,
            JsonType::ARRAY,
            false,
            parseResult,
            ArrayType::OBJECT);
        info.bundlePermissions = ToBundlePermissions(tempRequestPermissions);
    }
    GetValueIfFindKey<std::vector<DefinePermission>>(jsonObject,
        jsonObjectEnd,
        MODULE_DEFINE_PERMISSIONS,
        info.definePermissions,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_EXTENSION_KEYS,
        info.extensionKeys,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_EXTENSION_SKILL_KEYS,
        info.extensionSkillKeys,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_IS_MODULE_JSON,
        info.isModuleJson,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_IS_STAGE_BASED_MODEL,
        info.isStageBasedModel,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<Dependency>>(jsonObject,
        jsonObjectEnd,
        MODULE_DEPENDENCIES,
        info.dependencies,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_COMPILE_MODE,
        info.compileMode,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject, jsonObjectEnd,
        MODULE_ALTERNATE_MODULE, info.alternateModule, false, parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_IS_LIB_ISOLATED,
        info.isLibIsolated,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_NATIVE_LIBRARY_PATH,
        info.nativeLibraryPath,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_CPU_ABI,
        info.cpuAbi,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_TARGET_MODULE_NAME,
        info.targetModuleName,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        MODULE_TARGET_PRIORITY,
        info.targetPriority,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    GetValueIfFindKey<std::vector<OverlayModuleInfo>>(jsonObject,
        jsonObjectEnd,
        MODULE_OVERLAY_MODULE_INFO,
        info.overlayModuleInfo,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_PRELOADS,
        info.preloads,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_RESIZEABLE,
        info.resizeable,
        false,
        parseResult);
    GetValueIfFindKey<BundleType>(jsonObject,
        jsonObjectEnd,
        MODULE_BUNDLE_TYPE,
        info.bundleType,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    GetValueIfFindKey<uint32_t>(jsonObject,
        jsonObjectEnd,
        MODULE_VERSION_CODE,
        info.versionCode,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_VERSION_NAME,
        info.versionName,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<ProxyData>>(jsonObject,
        jsonObjectEnd,
        MODULE_PROXY_DATAS,
        info.proxyDatas,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_BUILD_HASH,
        info.buildHash,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ISOLATION_MODE,
        info.isolationMode,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_COMPRESS_NATIVE_LIBS,
        info.compressNativeLibs,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_NATIVE_LIBRARY_FILE_NAMES,
        info.nativeLibraryFileNames,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    GetValueIfFindKey<AOTCompileStatus>(jsonObject,
        jsonObjectEnd,
        Constants::AOT_COMPILE_STATUS,
        info.aotCompileStatus,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_FILE_CONTEXT_MENU,
        info.fileContextMenu,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_EASY_GO,
        info.easyGo,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_SHARE_FILES,
        info.shareFiles,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_IS_ENCRYPTED,
        info.isEncrypted,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<std::string>>(jsonObject,
        jsonObjectEnd,
        MODULE_QUERY_SCHEMES,
        info.querySchemes,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::STRING);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ROUTER_MAP,
        info.routerMap,
        false,
        parseResult);
    GetValueIfFindKey<std::vector<AppEnvironment>>(jsonObject,
        jsonObjectEnd,
        MODULE_APP_ENVIRONMENTS,
        info.appEnvironments,
        JsonType::ARRAY,
        false,
        parseResult,
        ArrayType::OBJECT);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ASAN_ENABLED,
        info.asanEnabled,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_GWP_ASAN_ENABLED,
        info.gwpAsanEnabled,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_TSAN_ENABLED,
        info.tsanEnabled,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_PACKAGE_NAME,
        info.packageName,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_APP_STARTUP,
        info.appStartup,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_FORM_EXTENSION_MODULE,
        info.formExtensionModule,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_FORM_WIDGET_MODULE,
        info.formWidgetModule,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_CROS_APP_SHARED_CONFIG,
        info.crossAppSharedConfig,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ABILITY_SRC_ENTRY_DELEGATOR,
        info.abilitySrcEntryDelegator,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_ABILITY_STAGE_SRC_ENTRY_DELEGATOR,
        info.abilityStageSrcEntryDelegator,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_HWASAN_ENABLED,
        hwasanEnabled,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_UBSAN_ENABLED,
        ubsanEnabled,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        MODULE_DEBUG,
        info.debug,
        false,
        parseResult);
    GetValueIfFindKey<uint8_t>(jsonObject,
        jsonObjectEnd,
        MODULE_BOOL_SET,
        info.boolSet,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    if (parseResult != ERR_OK) {
        APP_LOGE("read InnerModuleInfo from database error code : %{public}d", parseResult);
    } else {
        info.innerModuleInfoFlag = hwasanEnabled ? info.innerModuleInfoFlag | InnerBundleInfo::GetSanitizerFlag(
            GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_HWASANENABLED) : info.innerModuleInfoFlag &
            (~InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_HWASANENABLED));
        info.innerModuleInfoFlag = ubsanEnabled ? info.innerModuleInfoFlag | InnerBundleInfo::GetSanitizerFlag(
            GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_UBSANENABLED) : info.innerModuleInfoFlag &
            (~InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_UBSANENABLED));
    }
}

void from_json(const nlohmann::json &jsonObject, Distro &distro)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_MODULE_PROFILE_KEY_DELIVERY_WITH_INSTALL,
        distro.deliveryWithInstall,
        true,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_MODULE_PROFILE_KEY_MODULE_NAME,
        distro.moduleName,
        true,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_MODULE_PROFILE_KEY_MODULE_TYPE,
        distro.moduleType,
        true,
        parseResult);
    // mustFlag decide by distro.moduleType
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_MODULE_PROFILE_KEY_MODULE_INSTALLATION_FREE,
        distro.installationFree,
        false,
        parseResult);
    if (parseResult != ERR_OK) {
        APP_LOGE("Distro from_json error, error code : %{public}d", parseResult);
    }
}

void from_json(const nlohmann::json &jsonObject, InstallMark &installMark)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_INSTALL_MARK_BUNDLE,
        installMark.bundleName,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_INSTALL_MARK_PACKAGE,
        installMark.packageName,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        ProfileReader::BUNDLE_INSTALL_MARK_STATUS,
        installMark.status,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    if (parseResult != ERR_OK) {
        APP_LOGE("InstallMark from_json error, error code : %{public}d", parseResult);
    }
}

void from_json(const nlohmann::json &jsonObject, DefinePermission &definePermission)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_NAME,
        definePermission.name,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_GRANT_MODE,
        definePermission.grantMode,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_AVAILABLE_LEVEL,
        definePermission.availableLevel,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_PROVISION_ENABLE,
        definePermission.provisionEnable,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_DISTRIBUTED_SCENE_ENABLE,
        definePermission.distributedSceneEnable,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_IS_KERNEL_EFFECT,
        definePermission.isKernelEffect,
        false,
        parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_HAS_VALUE,
        definePermission.hasValue,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::LABEL,
        definePermission.label,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        Profile::LABEL_ID,
        definePermission.labelId,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DESCRIPTION,
        definePermission.description,
        false,
        parseResult);
    GetValueIfFindKey<int32_t>(jsonObject,
        jsonObjectEnd,
        Profile::DESCRIPTION_ID,
        definePermission.descriptionId,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEFINEPERMISSION_AVAILABLE_TYPE,
        definePermission.availableType,
        false,
        parseResult);
    if (parseResult != ERR_OK) {
        APP_LOGE("DefinePermission from_json error, error code : %{public}d", parseResult);
    }
}

void from_json(const nlohmann::json &jsonObject, Dependency &dependency)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEPENDENCIES_MODULE_NAME,
        dependency.moduleName,
        false,
        parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
        jsonObjectEnd,
        Profile::DEPENDENCIES_BUNDLE_NAME,
        dependency.bundleName,
        false,
        parseResult);
    GetValueIfFindKey<int>(jsonObject,
        jsonObjectEnd,
        Profile::APP_VERSION_CODE,
        dependency.versionCode,
        JsonType::NUMBER,
        false,
        parseResult,
        ArrayType::NOT_ARRAY);
    if (parseResult != ERR_OK) {
        APP_LOGE("Dependency from_json error, error code : %{public}d", parseResult);
    }
}

int32_t InnerBundleInfo::FromJson(const nlohmann::json &jsonObject)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    GetValueIfFindKey<Constants::AppType>(jsonObject,
            jsonObjectEnd,
            APP_TYPE,
            appType_,
            JsonType::NUMBER,
            true,
            parseResult,
            ArrayType::NOT_ARRAY);
        GetValueIfFindKey<BundleStatus>(jsonObject,
            jsonObjectEnd,
            BUNDLE_STATUS,
            bundleStatus_,
            JsonType::NUMBER,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
        GetValueIfFindKey<std::vector<std::string>>(jsonObject,
            jsonObjectEnd,
            ALLOWED_ACLS,
            allowedAcls_,
            JsonType::ARRAY,
            false,
            parseResult,
            ArrayType::STRING);
        GetValueIfFindKey<BundleInfo>(jsonObject,
            jsonObjectEnd,
            BASE_BUNDLE_INFO,
            *baseBundleInfo_,
            JsonType::OBJECT,
            true,
            parseResult,
            ArrayType::NOT_ARRAY);
        GetValueIfFindKey<ApplicationInfo>(jsonObject,
            jsonObjectEnd,
            BASE_APPLICATION_INFO,
            *baseApplicationInfo_,
            JsonType::OBJECT,
            true,
            parseResult,
            ArrayType::NOT_ARRAY);
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, BASE_ABILITY_INFO, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, true, parseResult);
            if (mapPtr != nullptr) {
                baseAbilityInfos_ = mapPtr->get<std::map<std::string, InnerAbilityInfo>>();
            }
        }
        std::map<std::string, std::vector<Skill>> oldSkillInfos;
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, SKILL_INFOS, mapPtr,
                JsonType::ARRAY, ArrayType::OBJECT, false, parseResult);
            if (mapPtr != nullptr) {
                oldSkillInfos = mapPtr->get<std::map<std::string, std::vector<Skill>>>();
            }
        }
        for (auto &[key, skills] : oldSkillInfos) {
            auto it = baseAbilityInfos_.find(key);
            if (it != baseAbilityInfos_.end() && it->second.skills.empty()) {
                it->second.skills = std::move(skills);
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, INNER_MODULE_INFO, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, true, parseResult);
            if (mapPtr != nullptr) {
                innerModuleInfos_ = mapPtr->get<std::map<std::string, InnerModuleInfo>>();
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, INNER_SHARED_MODULE_INFO, mapPtr,
                JsonType::ARRAY, ArrayType::OBJECT, false, parseResult);
            if (mapPtr != nullptr) {
                innerSharedModuleInfos_ = mapPtr->get<std::map<std::string, std::vector<InnerModuleInfo>>>();
            }
        }
        {
            alternateModuleState_.clear();
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, ALTERNATE_MODULE_STATE, mapPtr,
                JsonType::ARRAY, ArrayType::NUMBER, false, parseResult);
            if (mapPtr != nullptr) {
                if (!IsValidAlternateModuleVersions(*mapPtr)) {
                    APP_LOGE("invalid alternate module versionCode");
                    parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
                }
                if (parseResult == ERR_OK) {
                    alternateModuleState_ = mapPtr->get<std::map<std::string, std::set<uint32_t>>>();
                }
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, DYNAMIC_SKILLS, mapPtr,
                JsonType::ARRAY, ArrayType::OBJECT, false, parseResult);
            if (mapPtr != nullptr) {
                dynamicSkills_ = mapPtr->get<std::map<std::string, std::vector<Skill>>>();
            }
        }
        GetValueIfFindKey<int>(jsonObject,
            jsonObjectEnd,
            USER_ID,
            userId_,
            JsonType::NUMBER,
            true,
            parseResult,
            ArrayType::NOT_ARRAY);
        BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
            jsonObjectEnd,
            APP_FEATURE,
            appFeature_,
            true,
            parseResult);
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, MODULE_FORMS, mapPtr,
                JsonType::ARRAY, ArrayType::OBJECT, true, parseResult);
            if (mapPtr != nullptr) {
                formInfos_ = mapPtr->get<std::map<std::string, std::vector<FormInfo>>>();
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, MODULE_SHORTCUT, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, true, parseResult);
            if (mapPtr != nullptr) {
                shortcutInfos_ = mapPtr->get<std::map<std::string, ShortcutInfo>>();
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, MODULE_COMMON_EVENT, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, true, parseResult);
            if (mapPtr != nullptr) {
                commonEvents_ = mapPtr->get<std::map<std::string, CommonEventInfo>>();
            }
        }
        GetValueIfFindKey<InstallMark>(jsonObject,
            jsonObjectEnd,
            INSTALL_MARK,
            mark_,
            JsonType::OBJECT,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
        int32_t isOldVersion = ERR_OK;
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFOS, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, true, isOldVersion);
            if (mapPtr != nullptr) {
                innerBundleUserInfos_ = mapPtr->get<std::map<std::string, InnerBundleUserInfo>>();
            }
        }
        if (parseResult == ERR_OK && isOldVersion == ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP) {
            // To be compatible with the old database,
            // if the old data does not have bundleUserInfos,
            // the default user information needs to be constructed.
            BuildDefaultUserInfo();
        }
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            BUNDLE_IS_NEW_VERSION,
            isNewVersion_,
            false,
            parseResult);
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, BUNDLE_BASE_EXTENSION_INFOS, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
            if (mapPtr != nullptr) {
                baseExtensionInfos_ = mapPtr->get<std::map<std::string, InnerExtensionInfo>>();
            }
        }
        std::map<std::string, std::vector<Skill>> oldExtensionSkillInfos;
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, BUNDLE_EXTENSION_SKILL_INFOS, mapPtr,
                JsonType::ARRAY, ArrayType::OBJECT, false, parseResult);
            if (mapPtr != nullptr) {
                oldExtensionSkillInfos = mapPtr->get<std::map<std::string, std::vector<Skill>>>();
            }
        }
        for (auto &[key, skills] : oldExtensionSkillInfos) {
            auto it = baseExtensionInfos_.find(key);
            if (it != baseExtensionInfos_.end() && it->second.skills.empty()) {
                it->second.skills = std::move(skills);
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, BUNDLE_EXTEND_RESOURCES, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
            if (mapPtr != nullptr) {
                extendResourceInfos_ = mapPtr->get<std::map<std::string, ExtendResourceInfo>>();
            }
        }
        BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
            jsonObjectEnd,
            CUR_DYNAMIC_ICON_MODULE,
            curDynamicIconModule_,
            false,
            parseResult);
        GetValueIfFindKey<BundlePackInfo>(jsonObject,
            jsonObjectEnd,
            BUNDLE_PACK_INFO,
            *bundlePackInfo_,
            JsonType::OBJECT,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
        GetValueIfFindKey<int>(jsonObject,
            jsonObjectEnd,
            APP_INDEX,
            appIndex_,
            JsonType::NUMBER,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            BUNDLE_IS_SANDBOX_APP,
            isSandboxApp_,
            false,
            parseResult);
        GetValueIfFindKey<std::vector<HqfInfo>>(jsonObject,
            jsonObjectEnd,
            BUNDLE_HQF_INFOS,
            hqfInfos_,
            JsonType::ARRAY,
            false,
            parseResult,
            ArrayType::OBJECT);
        GetValueIfFindKey<std::vector<OverlayBundleInfo>>(jsonObject,
            jsonObjectEnd,
            OVERLAY_BUNDLE_INFO,
            overlayBundleInfo_,
            JsonType::ARRAY,
            false,
            parseResult,
            ArrayType::OBJECT);
        GetValueIfFindKey<int32_t>(jsonObject,
            jsonObjectEnd,
            OVERLAY_TYPE,
            overlayType_,
            JsonType::NUMBER,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
        GetValueIfFindKey<int32_t>(jsonObject,
            jsonObjectEnd,
            APPLY_QUICK_FIX_FREQUENCY,
            applyQuickFixFrequency_,
            JsonType::NUMBER,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, DATA_GROUP_INFOS, mapPtr,
                JsonType::ARRAY, ArrayType::OBJECT, false, parseResult);
            if (mapPtr != nullptr) {
                dataGroupInfos_ = mapPtr->get<std::unordered_map<std::string, std::vector<DataGroupInfo>>>();
            }
        }
        {
            const nlohmann::json *mapPtr = nullptr;
            BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd, PLUGIN_BUNDLE_INFOS, mapPtr,
                JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
            if (mapPtr != nullptr) {
                pluginBundleInfos_ = mapPtr->get<std::unordered_map<std::string, PluginBundleInfo>>();
            }
        }
        BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
            jsonObjectEnd,
            DEVELOPER_ID,
            developerId_,
            false,
            parseResult);
        BMSJsonUtil::GetStrValueIfFindKey(jsonObject,
            jsonObjectEnd,
            ODID,
            odid_,
            false,
            parseResult);
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            UNINSTALL_STATE,
            uninstallState_,
            false,
            parseResult);
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            IS_DELAY_AGING,
            isDelayAging_,
            false,
            parseResult);
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            IS_DUAL_MODE_CLONE_APP,
            isDualModeCloneApp_,
            false,
            parseResult);
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            CHECK_BY_SPM,
            checkBySpm_,
            false,
            parseResult);
        BMSJsonUtil::GetBoolValueIfFindKey(jsonObject,
            jsonObjectEnd,
            IS_COMPRESSED_PRELOAD,
            isCompressedPreload_,
            false,
            parseResult);
        // Non-required field: legacy records without the key keep INVALID_USERID (shared).
        GetValueIfFindKey<int32_t>(jsonObject,
            jsonObjectEnd,
            RECORD_USER_ID,
            recordUserId_,
            JsonType::NUMBER,
            false,
            parseResult,
            ArrayType::NOT_ARRAY);
    if (parseResult != ERR_OK) {
        APP_LOGE_NOFUNC("read InnerBundleInfo from database error code : %{public}d", parseResult);
    }
    return parseResult;
}

void InnerBundleInfo::BuildDefaultUserInfo()
{
    APP_LOGD("BuildDefaultUserInfo: bundleName: %{public}s",
        baseApplicationInfo_->bundleName.c_str());
    InnerBundleUserInfo defaultInnerBundleUserInfo;
    defaultInnerBundleUserInfo.bundleUserInfo.userId = GetUserId();
    defaultInnerBundleUserInfo.uid = Constants::INVALID_UID;
    defaultInnerBundleUserInfo.gids.emplace_back(ServiceConstants::INVALID_GID);
    defaultInnerBundleUserInfo.installTime = baseBundleInfo_->installTime;
    defaultInnerBundleUserInfo.updateTime = baseBundleInfo_->updateTime;
    defaultInnerBundleUserInfo.firstInstallTime = baseBundleInfo_->firstInstallTime;
    defaultInnerBundleUserInfo.bundleName = baseApplicationInfo_->bundleName;
    defaultInnerBundleUserInfo.bundleUserInfo.enabled = baseApplicationInfo_->enabled;
    AddInnerBundleUserInfo(defaultInnerBundleUserInfo);
}

std::optional<HapModuleInfo> InnerBundleInfo::FindHapModuleInfo(
    const std::string &modulePackage, int32_t userId, int32_t appIndex, bool withAbilityAndExtension) const
{
    auto it = innerModuleInfos_.find(modulePackage);
    if (it == innerModuleInfos_.end()) {
        APP_LOGE("not find module %{public}s", modulePackage.c_str());
        return std::nullopt;
    }
    const auto &module = *SelectSharedModule(it->second);
    HapModuleInfo hapInfo;
    hapInfo.name = it->second.name;
    hapInfo.package = it->second.modulePackage;
    hapInfo.moduleName = it->second.moduleName;
    hapInfo.description = module.description;
    hapInfo.descriptionId = module.descriptionId;
    hapInfo.label = module.label;
    hapInfo.labelId = module.labelId;
    hapInfo.iconPath = module.icon;
    hapInfo.iconId = module.iconId;
    hapInfo.mainAbility = module.mainAbility;
    hapInfo.srcPath = module.srcPath;
    hapInfo.hapPath = module.hapPath;
    hapInfo.supportedModes = baseApplicationInfo_->supportedModes;
    hapInfo.reqCapabilities = module.reqCapabilities;
    hapInfo.colorMode = module.colorMode;
    hapInfo.isRemovable = module.isRemovable;
    hapInfo.isRemovableSet = module.isRemovableSet;
    hapInfo.upgradeFlag = module.upgradeFlag;
    hapInfo.isLibIsolated = module.isLibIsolated;
    hapInfo.nativeLibraryPath = module.nativeLibraryPath;
    hapInfo.cpuAbi = module.cpuAbi;
    hapInfo.versionCode = it->second.versionCode == 0 ? baseBundleInfo_->versionCode : it->second.versionCode;

    hapInfo.bundleName = baseApplicationInfo_->bundleName;
    hapInfo.mainElementName = module.mainAbility;
    hapInfo.pages = module.pages;
    hapInfo.systemTheme = module.systemTheme;
    hapInfo.process = module.process;
    hapInfo.resourcePath = module.moduleResPath;
    hapInfo.srcEntrance = module.srcEntrance;
    hapInfo.uiSyntax = module.uiSyntax;
    hapInfo.virtualMachine = module.virtualMachine;
    hapInfo.deliveryWithInstall = module.distro.deliveryWithInstall;
    hapInfo.installationFree = module.distro.installationFree;
    hapInfo.isModuleJson = module.isModuleJson;
    hapInfo.isStageBasedModel = module.isStageBasedModel;
    hapInfo.deviceTypes = module.deviceTypes;
    hapInfo.requiredDeviceFeatures = module.requiredDeviceFeatures;
    hapInfo.librarySupportDirectory = module.librarySupportDirectory;
    hapInfo.appStartup = module.appStartup;
    hapInfo.formExtensionModule = module.formExtensionModule;
    hapInfo.formWidgetModule = module.formWidgetModule;
    hapInfo.hasIntent = BundleUtil::GetBitValue(module.boolSet, InnerModuleInfoBoolFlag::HAS_INTENT);
    hapInfo.deduplicateHar = BundleUtil::GetBitValue(module.boolSet, InnerModuleInfoBoolFlag::HAS_DEDUPLICATE_HAR);
    std::string moduleType = module.distro.moduleType;
    if (moduleType == Profile::MODULE_TYPE_ENTRY) {
        hapInfo.moduleType = ModuleType::ENTRY;
    } else if (moduleType == Profile::MODULE_TYPE_FEATURE) {
        hapInfo.moduleType = ModuleType::FEATURE;
    } else if (moduleType == Profile::MODULE_TYPE_SHARED) {
        hapInfo.moduleType = ModuleType::SHARED;
    } else if (moduleType == Profile::MODULE_TYPE_SKILLS) {
        hapInfo.moduleType = ModuleType::SKILL;
    } else {
        hapInfo.moduleType = ModuleType::UNKNOWN;
    }

    if (withAbilityAndExtension) {
        std::string key;
        key.append(".").append(modulePackage).append(".");
        hapInfo.extensionInfos.reserve(baseExtensionInfos_.size());
        for (const auto &extension : baseExtensionInfos_) {
            if ((extension.second.moduleName == hapInfo.moduleName) &&
                (extension.first.find(key) != std::string::npos)) {
                ExtensionAbilityInfo extensionInfo = InnerExtensionInfo::ConvertToExtensionInfo(extension.second);
                // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
                extensionInfo.appIndex = ResolveDualModeResponseAppIndex(extensionInfo.appIndex);
                hapInfo.extensionInfos.emplace_back(std::move(extensionInfo));
            }
        }

        ApplicationInfo appInfo;
        GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION |
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT,
            userId, appInfo, appIndex);
        hapInfo.abilityInfos.reserve(baseAbilityInfos_.size());
        for (auto &ability : baseAbilityInfos_) {
            if (ability.second.name == ServiceConstants::APP_DETAIL_ABILITY) {
                continue;
            }
            if ((ability.first.find(key) != std::string::npos) && (ability.second.moduleName == hapInfo.moduleName)) {
                AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(ability.second);
                AppendDynamicSkillsToAbilityIfExist(abilityInfo);
                abilityInfo.applicationInfo = appInfo;
                // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
                abilityInfo.appIndex = ResolveDualModeResponseAppIndex(abilityInfo.appIndex);
                hapInfo.abilityInfos.emplace_back(std::move(abilityInfo));
            }
        }
    }
    hapInfo.metadata = module.metadata;
    hapInfo.dependencies = module.dependencies;
    hapInfo.compileMode = ConvertCompileMode(module.compileMode);
    for (const auto &hqf : hqfInfos_) {
        if (hqf.moduleName == it->second.moduleName) {
            hapInfo.hqfInfo = hqf;
            break;
        }
    }
    hapInfo.preloads.reserve(module.preloads.size());
    for (const auto &item : module.preloads) {
        PreloadItem preload(item);
        hapInfo.preloads.emplace_back(std::move(preload));
    }
    hapInfo.resizeable = module.resizeable;
    hapInfo.proxyDatas.reserve(module.proxyDatas.size());
    for (const auto &item : module.proxyDatas) {
        ProxyData proxyData(item);
        hapInfo.proxyDatas.emplace_back(std::move(proxyData));
    }
    hapInfo.executableBinaryPaths = module.executableBinaryPaths;
    hapInfo.launchServices = module.launchServices;
    hapInfo.buildHash = module.buildHash;
    hapInfo.isolationMode = GetIsolationMode(module.isolationMode);
    hapInfo.compressNativeLibs = module.compressNativeLibs;
    hapInfo.nativeLibraryFileNames = module.nativeLibraryFileNames;
    hapInfo.aotCompileStatus = module.aotCompileStatus;
    hapInfo.fileContextMenu = module.fileContextMenu;
    hapInfo.easyGo = module.easyGo;
    hapInfo.shareFiles = module.shareFiles;
    hapInfo.routerMap = module.routerMap;
    hapInfo.appEnvironments = module.appEnvironments;
    hapInfo.packageName = module.packageName;
    hapInfo.crossAppSharedConfig = module.crossAppSharedConfig;
    hapInfo.abilitySrcEntryDelegator = module.abilitySrcEntryDelegator;
    hapInfo.abilityStageSrcEntryDelegator = module.abilityStageSrcEntryDelegator;
    hapInfo.moduleArkTSMode = module.moduleArkTSMode;
    hapInfo.arkTSMode = module.arkTSMode;
    return std::move(hapInfo);
}

std::optional<AbilityInfo> InnerBundleInfo::FindAbilityInfo(
    const std::string &moduleName,
    const std::string &abilityName,
    int32_t userId) const
{
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        if ((innerAbilityInfo.name == abilityName) &&
            (moduleName.empty() || (innerAbilityInfo.moduleName == moduleName))) {
            AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
            GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION |
                ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, userId,
                abilityInfo.applicationInfo);
            return abilityInfo;
        }
    }

    return std::nullopt;
}

std::optional<AbilityInfo> InnerBundleInfo::FindAbilityInfoV9(
    const std::string &moduleName, const std::string &abilityName) const
{
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        if ((innerAbilityInfo.name == abilityName) &&
            (moduleName.empty() || (innerAbilityInfo.moduleName == moduleName))) {
            return InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
        }
    }
    APP_LOGE("bundleName: %{public}s not find moduleName:%{public}s, abilityName:%{public}s",
        GetBundleName().c_str(), moduleName.c_str(), abilityName.c_str());
    return std::nullopt;
}

ErrCode InnerBundleInfo::FindAbilityInfo(
    const std::string &moduleName, const std::string &abilityName, AbilityInfo &info) const
{
    bool isModuleFind = false;
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        if ((innerAbilityInfo.moduleName == moduleName)) {
            isModuleFind = true;
            if (innerAbilityInfo.name == abilityName) {
                info = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
                return ERR_OK;
            }
        }
    }
    APP_LOGE("bundleName: %{public}s not find moduleName:%{public}s, abilityName:%{public}s, isModuleFind:%{public}d",
        GetBundleName().c_str(), moduleName.c_str(), abilityName.c_str(), isModuleFind);
    if (isModuleFind) {
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    } else {
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
}

std::optional<std::vector<AbilityInfo>> InnerBundleInfo::FindAbilityInfos(int32_t userId) const
{
    if (!HasInnerBundleUserInfo(userId)) {
        return std::nullopt;
    }

    std::vector<AbilityInfo> abilitys;
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        if (innerAbilityInfo.name == ServiceConstants::APP_DETAIL_ABILITY) {
            continue;
        }
        auto abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
        GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION |
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, userId,
            abilityInfo.applicationInfo);
        abilitys.emplace_back(abilityInfo);
    }

    if (abilitys.empty()) {
        return std::nullopt;
    }
    return abilitys;
}

std::optional<AbilityInfo> InnerBundleInfo::FindAbilityInfo(const std::string continueType, int32_t userId) const
{
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        std::vector<std::string> continueTypes = innerAbilityInfo.continueType;
        auto item = std::find(continueTypes.begin(), continueTypes.end(), continueType);
        if (item != continueTypes.end()) {
            AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
            GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION |
                ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, userId,
                abilityInfo.applicationInfo);
            return abilityInfo;
        }
    }
    return std::nullopt;
}

std::optional<ExtensionAbilityInfo> InnerBundleInfo::FindExtensionInfo(
    const std::string &moduleName, const std::string &extensionName) const
{
    for (const auto &extension : baseExtensionInfos_) {
        if ((extension.second.name == extensionName) &&
            (moduleName.empty() || (extension.second.moduleName == moduleName))) {
            return InnerExtensionInfo::ConvertToExtensionInfo(extension.second);
        }
    }

    return std::nullopt;
}

const std::vector<Skill>& InnerBundleInfo::GetMergedSkills(const std::string &key,
    const std::vector<Skill> &baseSkills, std::vector<Skill> &mergedBuffer) const
{
    if (dynamicSkills_.empty()) {
        return baseSkills;
    }
    auto item = dynamicSkills_.find(key);
    if (item == dynamicSkills_.end() || item->second.empty()) {
        return baseSkills;
    }

    mergedBuffer.reserve(baseSkills.size() + item->second.size());
    mergedBuffer.insert(mergedBuffer.end(), baseSkills.begin(), baseSkills.end());
    mergedBuffer.insert(mergedBuffer.end(), item->second.begin(), item->second.end());
    return mergedBuffer;
}

void InnerBundleInfo::UpdateDynamicSkills()
{
    for (auto item = dynamicSkills_.begin(); item != dynamicSkills_.end();) {
        if (baseAbilityInfos_.find(item->first) == baseAbilityInfos_.end()) {
            item = dynamicSkills_.erase(item);
        } else {
            ++item;
        }
    }
}

void InnerBundleInfo::AppendDynamicSkillsToAbilityIfExist(AbilityInfo &abilityInfo) const
{
    if (dynamicSkills_.empty()) {
        return;
    }
    std::string abilityKey = BundleUtil::GetAbilityKey(
        abilityInfo.bundleName, abilityInfo.moduleName, abilityInfo.name);
    auto item = dynamicSkills_.find(abilityKey);
    if (item != dynamicSkills_.end()) {
        abilityInfo.skills.reserve(abilityInfo.skills.size() + item->second.size());
        abilityInfo.skills.insert(abilityInfo.skills.end(), item->second.begin(), item->second.end());
    }
}

bool InnerBundleInfo::ValidateDynamicSkills(const std::map<std::string, std::vector<Skill>> &dynamicSkills) const
{
    // validate to json
    nlohmann::json jsonObject;
    jsonObject[DYNAMIC_SKILLS] = dynamicSkills;
    std::string dumpResult;
    if (!ExceptionUtil::GetInstance().SafeDump(jsonObject, dumpResult)) {
        APP_LOGE_NOFUNC("ValidateDynamicSkills dump failed");
        return false;
    }
    // validate from json
    int32_t ret = ERR_OK;
    std::map<std::string, std::vector<Skill>> tmpDynamicSkills;
    {
        const nlohmann::json *mapPtr = nullptr;
        BMSJsonUtil::GetMapObject(jsonObject, jsonObject.end(), DYNAMIC_SKILLS, mapPtr,
            JsonType::ARRAY, ArrayType::OBJECT, false, ret);
        if (mapPtr != nullptr) {
            tmpDynamicSkills = mapPtr->get<std::map<std::string, std::vector<Skill>>>();
        }
    }
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("ValidateDynamicSkills error:%{public}d", ret);
        return false;
    }
    return true;
}

ErrCode InnerBundleInfo::SetAbilityFileTypes(const std::string &moduleName, const std::string &abilityName,
    const std::vector<std::string> &fileTypes)
{
    if (innerModuleInfos_.find(moduleName) == innerModuleInfos_.end()) {
        APP_LOGE("-m %{public}s not exist", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    std::string abilityKey = BundleUtil::GetAbilityKey(GetBundleName(), moduleName, abilityName);
    auto item = baseAbilityInfos_.find(abilityKey);
    if (item == baseAbilityInfos_.end()) {
        APP_LOGE("-a %{public}s not exist", abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (moduleName != item->second.moduleName || abilityName != item->second.name) {
        APP_LOGE("-a %{public}s not exist", abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    if (fileTypes.empty()) {
        APP_LOGI("clean dynamic skills:%{public}s", abilityKey.c_str());
        auto dynamicItem = dynamicSkills_.find(abilityKey);
        if (dynamicItem != dynamicSkills_.end()) {
            dynamicSkills_.erase(dynamicItem);
        }
        return ERR_OK;
    }

    std::vector<Skill> skills;
    Skill skill;
    skill.actions = {ServiceConstants::ACTION_VIEW_DATA};
    skill.uris.reserve(fileTypes.size());
    for (const std::string &fileType : fileTypes) {
        SkillUri skillUri;
        skillUri.scheme = ServiceConstants::FILE;
        skillUri.type = fileType;
        skillUri.linkFeature = ServiceConstants::FILE_OPEN;
        skill.uris.emplace_back(skillUri);
    }
    skills.emplace_back(skill);

    std::map<std::string, std::vector<Skill>> tmpDynamicSkills;
    tmpDynamicSkills[abilityKey] = skills;
    if (!ValidateDynamicSkills(tmpDynamicSkills)) {
        APP_LOGE("ValidateDynamicSkills failed");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    APP_LOGI("set dynamic skills:%{public}s", abilityKey.c_str());
    dynamicSkills_[abilityKey] = skills;
    return ERR_OK;
}

bool InnerBundleInfo::AddModuleInfo(const InnerBundleInfo &newInfo)
{
    if (newInfo.currentPackage_.empty()) {
        APP_LOGE("current package is empty");
        return false;
    }
    if (FindModule(newInfo.currentPackage_)) {
        APP_LOGE("current package %{public}s exist", currentPackage_.c_str());
        return false;
    }
    AddInnerModuleInfo(newInfo.innerModuleInfos_);
    AddModuleAbilityInfo(newInfo.baseAbilityInfos_);
    AddModuleExtensionInfos(newInfo.baseExtensionInfos_);
    AddModuleFormInfo(newInfo.formInfos_);
    AddModuleShortcutInfo(newInfo.shortcutInfos_);
    AddModuleCommonEvent(newInfo.commonEvents_);
    UpdateIsCompressNativeLibs();
    return true;
}

void InnerBundleInfo::UpdateBaseBundleInfo(const BundleInfo &bundleInfo, bool isEntry)
{
    baseBundleInfo_->name = bundleInfo.name;

    baseBundleInfo_->versionCode = bundleInfo.versionCode;
    baseBundleInfo_->versionName = bundleInfo.versionName;
    baseBundleInfo_->buildVersion = bundleInfo.buildVersion;
    baseBundleInfo_->minCompatibleVersionCode = bundleInfo.minCompatibleVersionCode;
    baseBundleInfo_->compatibleVersion = bundleInfo.compatibleVersion;
    baseBundleInfo_->compatibleMinorVersion = bundleInfo.compatibleMinorVersion;
    baseBundleInfo_->compatiblePatchVersion = bundleInfo.compatiblePatchVersion;
    baseBundleInfo_->targetVersion = bundleInfo.targetVersion;
    baseBundleInfo_->targetMinorApiVersion = bundleInfo.targetMinorApiVersion;
    baseBundleInfo_->targetPatchApiVersion = bundleInfo.targetPatchApiVersion;

    baseBundleInfo_->isKeepAlive = bundleInfo.isKeepAlive;
    baseBundleInfo_->singleton = bundleInfo.singleton;
    if (!baseBundleInfo_->isPreInstallApp) {
        baseBundleInfo_->isPreInstallApp = bundleInfo.isPreInstallApp;
    }

    baseBundleInfo_->vendor = bundleInfo.vendor;
    if (!baseBundleInfo_->isNativeApp) {
        baseBundleInfo_->isNativeApp = bundleInfo.isNativeApp;
    }

    if (isEntry) {
        baseBundleInfo_->mainEntry = bundleInfo.mainEntry;
        baseBundleInfo_->entryModuleName = bundleInfo.entryModuleName;
    }
    baseBundleInfo_->deviceModeDistributionPolicy = bundleInfo.deviceModeDistributionPolicy;
    baseBundleInfo_->appSandboxPolicy = bundleInfo.appSandboxPolicy;
}

void InnerBundleInfo::UpdateBaseApplicationInfo(const InnerBundleInfo &newInfo)
{
    const ApplicationInfo &applicationInfo = newInfo.GetBaseApplicationInfo();
    baseApplicationInfo_->name = applicationInfo.name;
    baseApplicationInfo_->bundleName = applicationInfo.bundleName;

    baseApplicationInfo_->versionCode = applicationInfo.versionCode;
    baseApplicationInfo_->versionName = applicationInfo.versionName;
    baseApplicationInfo_->minCompatibleVersionCode = applicationInfo.minCompatibleVersionCode;
    baseApplicationInfo_->apiCompatibleVersion = applicationInfo.apiCompatibleVersion;
    baseApplicationInfo_->compatibleMinorVersion = applicationInfo.compatibleMinorVersion;
    baseApplicationInfo_->compatiblePatchVersion = applicationInfo.compatiblePatchVersion;
    baseApplicationInfo_->apiTargetVersion = applicationInfo.apiTargetVersion;
    baseApplicationInfo_->targetMinorApiVersion = applicationInfo.targetMinorApiVersion;
    baseApplicationInfo_->targetPatchApiVersion = applicationInfo.targetPatchApiVersion;
    baseApplicationInfo_->compileSdkVersion = applicationInfo.compileSdkVersion;
    baseApplicationInfo_->compileSdkType = applicationInfo.compileSdkType;

    baseApplicationInfo_->iconPath = applicationInfo.iconPath;
    baseApplicationInfo_->iconId = applicationInfo.iconId;
    baseApplicationInfo_->label = applicationInfo.label;
    baseApplicationInfo_->labelId = applicationInfo.labelId;
    baseApplicationInfo_->description = applicationInfo.description;
    baseApplicationInfo_->descriptionId = applicationInfo.descriptionId;
    baseApplicationInfo_->iconResource = applicationInfo.iconResource;
    baseApplicationInfo_->labelResource = applicationInfo.labelResource;
    baseApplicationInfo_->descriptionResource = applicationInfo.descriptionResource;
    baseApplicationInfo_->singleton = applicationInfo.singleton;
    baseApplicationInfo_->userDataClearable = applicationInfo.userDataClearable;
    baseApplicationInfo_->accessible = applicationInfo.accessible;
    baseApplicationInfo_->cloudFileSyncEnabled = applicationInfo.cloudFileSyncEnabled;
    baseApplicationInfo_->cloudStructuredDataSyncEnabled = applicationInfo.cloudStructuredDataSyncEnabled;
    baseApplicationInfo_->keepDataOnUninstall = applicationInfo.keepDataOnUninstall;

    if (!baseApplicationInfo_->isSystemApp) {
        baseApplicationInfo_->isSystemApp = applicationInfo.isSystemApp;
    }
    if (!baseApplicationInfo_->isLauncherApp) {
        baseApplicationInfo_->isLauncherApp = applicationInfo.isLauncherApp;
    }

    baseApplicationInfo_->deviceId = applicationInfo.deviceId;
    baseApplicationInfo_->distributedNotificationEnabled = applicationInfo.distributedNotificationEnabled;
    baseApplicationInfo_->entityType = applicationInfo.entityType;
    baseApplicationInfo_->process = applicationInfo.process;
    baseApplicationInfo_->supportedModes = applicationInfo.supportedModes;
    baseApplicationInfo_->vendor = applicationInfo.vendor;
    baseApplicationInfo_->appDistributionType = applicationInfo.appDistributionType;
    baseApplicationInfo_->appProvisionType = applicationInfo.appProvisionType;
    baseApplicationInfo_->notarizationCredentialStatus = applicationInfo.notarizationCredentialStatus;
    baseApplicationInfo_->formVisibleNotify = applicationInfo.formVisibleNotify;
    baseApplicationInfo_->needAppDetail = applicationInfo.needAppDetail;
    baseApplicationInfo_->appDetailAbilityLibraryPath = applicationInfo.appDetailAbilityLibraryPath;
    baseApplicationInfo_->bundleType = applicationInfo.bundleType;
    baseApplicationInfo_->allowMultiProcess = applicationInfo.allowMultiProcess;
    baseApplicationInfo_->allowArkTsLargeHeap = applicationInfo.allowArkTsLargeHeap;
    UpdatePrivilegeCapability(applicationInfo);
    SetHideDesktopIcon(applicationInfo.hideDesktopIcon);
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    baseApplicationInfo_->targetBundleName = applicationInfo.targetBundleName;
    baseApplicationInfo_->targetPriority = applicationInfo.targetPriority;
#endif
    UpdateDebug(newInfo);
    baseApplicationInfo_->organization = applicationInfo.organization;
    baseApplicationInfo_->multiProjects = applicationInfo.multiProjects;
    baseApplicationInfo_->appEnvironments = applicationInfo.appEnvironments;
    baseApplicationInfo_->alternateIcons = applicationInfo.alternateIcons;
    baseApplicationInfo_->curAlternateIconModuleName = newInfo.GetCurrentModulePackage();
    baseApplicationInfo_->maxChildProcess = applicationInfo.maxChildProcess;
    baseApplicationInfo_->multiAppMode = applicationInfo.multiAppMode;
    baseApplicationInfo_->configuration = applicationInfo.configuration;
    baseApplicationInfo_->startMode = applicationInfo.startMode;
    if (newInfo.HasEntry()) {
        baseApplicationInfo_->assetAccessGroups = applicationInfo.assetAccessGroups;
        baseApplicationInfo_->appPreloadPhase = applicationInfo.appPreloadPhase;
    }
    baseApplicationInfo_->appSignType = applicationInfo.appSignType;
    baseApplicationInfo_->profileable = applicationInfo.profileable;
    baseApplicationInfo_->allowAutoControlIntent = applicationInfo.allowAutoControlIntent;
    baseApplicationInfo_->sharedUID = applicationInfo.sharedUID;
    baseApplicationInfo_->allowListenBundleChangedEvent =
        applicationInfo.allowListenBundleChangedEvent;
    baseApplicationInfo_->nativeChildProcessPreloadSoList = applicationInfo.nativeChildProcessPreloadSoList;
}

namespace {
// Only select fields owned by the package parser. Installation and per-user state stay in DB.
template<typename T, typename... Fields>
bool SyncHapFields(T &target, const T &source, Fields... fields)
{
    bool changed = false;
    auto sync = [&](auto field) {
        using Value = std::decay_t<decltype(source.*field)>;
        if constexpr (std::is_same_v<Value, std::string> || std::is_same_v<Value, std::vector<std::string>>) {
            if ((source.*field).empty()) {
                return;
            }
        }
        if (target.*field != source.*field) {
            target.*field = source.*field;
            changed = true;
        }
    };
    (sync(fields), ...);
    return changed;
}

template<typename T>
bool SyncHapComponents(std::map<std::string, T> &installed, const std::map<std::string, T> &scanned)
{
    bool changed = false;
    for (const auto &[key, source] : scanned) {
        auto [it, inserted] = installed.try_emplace(key, source);
        if (inserted || SyncHapFields(it->second, source, &T::name, &T::moduleName, &T::visible, &T::type,
            &T::srcEntrance, &T::process, &T::labelId, &T::iconId, &T::descriptionId, &T::label, &T::description)) {
            changed = true;
        }
    }
    return changed;
}
}

bool InnerBundleInfo::ReconcileHapProfile(const InnerBundleInfo &profile)
{
    bool changed = SyncHapFields(*baseBundleInfo_, *profile.baseBundleInfo_, &BundleInfo::versionCode,
        &BundleInfo::versionName, &BundleInfo::buildVersion, &BundleInfo::minCompatibleVersionCode,
        &BundleInfo::compatibleVersion, &BundleInfo::compatibleMinorVersion, &BundleInfo::compatiblePatchVersion,
        &BundleInfo::targetVersion, &BundleInfo::targetMinorApiVersion, &BundleInfo::targetPatchApiVersion,
        &BundleInfo::vendor);
    if (profile.HasEntry()) {
        changed |= SyncHapFields(*baseBundleInfo_, *profile.baseBundleInfo_, &BundleInfo::mainEntry,
            &BundleInfo::entryModuleName);
    }
    changed |= SyncHapFields(*baseApplicationInfo_, *profile.baseApplicationInfo_, &ApplicationInfo::versionCode,
        &ApplicationInfo::versionName, &ApplicationInfo::bundleType, &ApplicationInfo::isSystemApp,
        &ApplicationInfo::apiCompatibleVersion, &ApplicationInfo::apiTargetVersion,
        &ApplicationInfo::compatibleMinorVersion, &ApplicationInfo::compatiblePatchVersion,
        &ApplicationInfo::targetMinorApiVersion, &ApplicationInfo::targetPatchApiVersion,
        &ApplicationInfo::minCompatibleVersionCode, &ApplicationInfo::vendor, &ApplicationInfo::labelId,
        &ApplicationInfo::iconId, &ApplicationInfo::descriptionId, &ApplicationInfo::label,
        &ApplicationInfo::description, &ApplicationInfo::icon);
    if (appType_ != profile.appType_) {
        appType_ = profile.appType_;
        changed = true;
    }

    // Iterate the scan so a module or component absent from it is never deleted.
    for (const auto &[key, source] : profile.innerModuleInfos_) {
        auto [it, inserted] = innerModuleInfos_.try_emplace(key, source);
        if (inserted || SyncHapFields(it->second, source, &InnerModuleInfo::hapPath, &InnerModuleInfo::moduleName,
            &InnerModuleInfo::modulePackage, &InnerModuleInfo::mainAbility, &InnerModuleInfo::entryAbilityKey,
            &InnerModuleInfo::isEntry, &InnerModuleInfo::versionCode, &InnerModuleInfo::versionName,
            &InnerModuleInfo::labelId, &InnerModuleInfo::iconId, &InnerModuleInfo::descriptionId,
            &InnerModuleInfo::label, &InnerModuleInfo::icon, &InnerModuleInfo::description,
            &InnerModuleInfo::srcEntrance, &InnerModuleInfo::deviceTypes)) {
            changed = true;
        }
    }
    changed |= SyncHapComponents(baseAbilityInfos_, profile.baseAbilityInfos_);
    changed |= SyncHapComponents(baseExtensionInfos_, profile.baseExtensionInfos_);
    return changed;
}

void InnerBundleInfo::UpdatePartialInnerBundleInfo(const InnerBundleInfo &info)
{
    // update ApplicationInfo
    if (baseApplicationInfo_ != nullptr && info.baseApplicationInfo_ != nullptr) {
        baseApplicationInfo_->targetMinorApiVersion = info.baseApplicationInfo_->targetMinorApiVersion;
        baseApplicationInfo_->targetPatchApiVersion = info.baseApplicationInfo_->targetPatchApiVersion;
        baseApplicationInfo_->startMode = info.baseApplicationInfo_->startMode;
        if (info.HasEntry()) {
            baseApplicationInfo_->assetAccessGroups = info.baseApplicationInfo_->assetAccessGroups;
            baseApplicationInfo_->appPreloadPhase = info.baseApplicationInfo_->appPreloadPhase;
            baseApplicationInfo_->allowListenBundleChangedEvent =
                info.baseApplicationInfo_->allowListenBundleChangedEvent;
            baseApplicationInfo_->nativeChildProcessPreloadSoList =
                info.baseApplicationInfo_->nativeChildProcessPreloadSoList;
        }
        baseApplicationInfo_->cloudStructuredDataSyncEnabled =
            info.baseApplicationInfo_->cloudStructuredDataSyncEnabled;
        baseApplicationInfo_->keepDataOnUninstall = info.baseApplicationInfo_->keepDataOnUninstall;
        baseApplicationInfo_->alternateIcons = info.baseApplicationInfo_->alternateIcons;
        baseApplicationInfo_->curAlternateIconModuleName = info.baseApplicationInfo_->iconResource.moduleName;
        baseApplicationInfo_->profileable = info.baseApplicationInfo_->profileable;
        baseApplicationInfo_->allowAutoControlIntent = info.baseApplicationInfo_->allowAutoControlIntent;
        baseApplicationInfo_->sharedUID = info.baseApplicationInfo_->sharedUID;
        baseApplicationInfo_->compatibleMinorVersion = info.baseApplicationInfo_->compatibleMinorVersion;
        baseApplicationInfo_->compatiblePatchVersion = info.baseApplicationInfo_->compatiblePatchVersion;
    }
    // update BundleInfo
    if (baseBundleInfo_ != nullptr && info.baseApplicationInfo_ != nullptr) {
        baseBundleInfo_->targetMinorApiVersion = info.baseApplicationInfo_->targetMinorApiVersion;
        baseBundleInfo_->targetPatchApiVersion = info.baseApplicationInfo_->targetPatchApiVersion;
        baseBundleInfo_->compatibleMinorVersion = info.baseApplicationInfo_->compatibleMinorVersion;
        baseBundleInfo_->compatiblePatchVersion = info.baseApplicationInfo_->compatiblePatchVersion;
    }
    if (baseBundleInfo_ != nullptr && info.baseBundleInfo_ != nullptr) {
        baseBundleInfo_->buildVersion = info.baseBundleInfo_->buildVersion;
    }
    // update ModuleInfo
    for (auto &[moduleName, innerModuleInfo] : innerModuleInfos_) {
        auto item = info.innerModuleInfos_.find(moduleName);
        if (item == info.innerModuleInfos_.end()) {
            APP_LOGW("moduleName:%{public}s not found", moduleName.c_str());
            continue;
        }
        innerModuleInfo.requiredDeviceFeatures = item->second.requiredDeviceFeatures;
        innerModuleInfo.librarySupportDirectory = item->second.librarySupportDirectory;
        innerModuleInfo.systemTheme = item->second.systemTheme;
        innerModuleInfo.crossAppSharedConfig = item->second.crossAppSharedConfig;
        innerModuleInfo.formExtensionModule = item->second.formExtensionModule;
        innerModuleInfo.formWidgetModule = item->second.formWidgetModule;
        innerModuleInfo.moduleArkTSMode = item->second.moduleArkTSMode;
        innerModuleInfo.arkTSMode = item->second.arkTSMode;
        innerModuleInfo.resizeable = item->second.resizeable;
        innerModuleInfo.metadata = item->second.metadata;
        innerModuleInfo.easyGo = item->second.easyGo;
    }
    for (auto &[moduleName, innerModuleInfoVector] : innerSharedModuleInfos_) {
        auto item = info.innerModuleInfos_.find(moduleName);
        if (item == info.innerModuleInfos_.end()) {
            APP_LOGW("shared moduleName:%{public}s not found", moduleName.c_str());
            continue;
        }
        for (auto &innerModuleInfo : innerModuleInfoVector) {
            if (innerModuleInfo.versionCode != item->second.versionCode ||
                innerModuleInfo.alternateModule != item->second.alternateModule) {
                continue;
            }
            innerModuleInfo.requiredDeviceFeatures = item->second.requiredDeviceFeatures;
            innerModuleInfo.librarySupportDirectory = item->second.librarySupportDirectory;
            innerModuleInfo.systemTheme = item->second.systemTheme;
            innerModuleInfo.crossAppSharedConfig = item->second.crossAppSharedConfig;
            innerModuleInfo.formExtensionModule = item->second.formExtensionModule;
            innerModuleInfo.formWidgetModule = item->second.formWidgetModule;
            innerModuleInfo.moduleArkTSMode = item->second.moduleArkTSMode;
            innerModuleInfo.arkTSMode = item->second.arkTSMode;
            innerModuleInfo.resizeable = item->second.resizeable;
            innerModuleInfo.metadata = item->second.metadata;
            innerModuleInfo.easyGo = item->second.easyGo;
        }
    }
    // update AbilityInfo
    for (auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        auto item = info.baseAbilityInfos_.find(key);
        if (item == info.baseAbilityInfos_.end() ||
            innerAbilityInfo.moduleName != item->second.moduleName ||
            innerAbilityInfo.name != item->second.name) {
            APP_LOGW("abilityKey:%{public}s not found", key.c_str());
            continue;
        }
        innerAbilityInfo.continueBundleNames = item->second.continueBundleNames;
        innerAbilityInfo.startWindow = item->second.startWindow;
        innerAbilityInfo.startWindowId = item->second.startWindowId;
        innerAbilityInfo.startWindowResource = item->second.startWindowResource;
        innerAbilityInfo.arkTSMode = item->second.arkTSMode;
        innerAbilityInfo.metadata = item->second.metadata;
        innerAbilityInfo.allowSelfRedirect = item->second.allowSelfRedirect;
    }
    // update ExtensionInfo
    for (auto &[key, innerExtensionInfo] : baseExtensionInfos_) {
        auto item = info.baseExtensionInfos_.find(key);
        if (item == info.baseExtensionInfos_.end() ||
            innerExtensionInfo.moduleName != item->second.moduleName ||
            innerExtensionInfo.name != item->second.name) {
            APP_LOGW("extensionKey:%{public}s not found", key.c_str());
            continue;
        }
        if (innerExtensionInfo.type == ExtensionAbilityType::UNSPECIFIED) {
            innerExtensionInfo.type = item->second.type;
        }
        innerExtensionInfo.appIdentifierAllowList = item->second.appIdentifierAllowList;
        innerExtensionInfo.isolationProcess = item->second.isolationProcess;
        innerExtensionInfo.skipAbilityStageLifecycle = item->second.skipAbilityStageLifecycle;
        innerExtensionInfo.arkTSMode = item->second.arkTSMode;
        innerExtensionInfo.metadata = item->second.metadata;
    }
}

ErrCode InnerBundleInfo::GetApplicationEnabledV9(int32_t userId, bool &isEnabled, int32_t appIndex) const
{
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        APP_LOGD("can not find bundleUserInfo in userId: %{public}d when GetApplicationEnabled", userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetApplicationEnabledV9 is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    if (appIndex == 0) {
        isEnabled = innerBundleUserInfoPtr->bundleUserInfo.enabled;
        PrintSetEnabledInfo(isEnabled, userId, appIndex, innerBundleUserInfoPtr->bundleName,
            innerBundleUserInfoPtr->bundleUserInfo.setEnabledCaller);
        return ERR_OK;
    } else if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        if (isDualModeCloneApp_) {
            isEnabled = innerBundleUserInfoPtr->bundleUserInfo.enabled;
            PrintSetEnabledInfo(isEnabled, userId, appIndex, innerBundleUserInfoPtr->bundleName,
                innerBundleUserInfoPtr->bundleUserInfo.setEnabledCaller);
            return ERR_OK;
        } else {
            APP_LOGE("appIndex %{public}d is only for dual-mode clone app", appIndex);
            return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        const std::map<std::string, InnerBundleCloneInfo>& mpCloneInfos = innerBundleUserInfoPtr->cloneInfos;
        std::string key = InnerBundleUserInfo::AppIndexToKey(appIndex);
        auto iter = mpCloneInfos.find(key);
        if (iter == mpCloneInfos.end()) {
            return ERR_APPEXECFWK_CLONE_QUERY_NO_CLONE_APP;
        }
        isEnabled = iter->second.enabled;
        PrintSetEnabledInfo(isEnabled, userId, appIndex, innerBundleUserInfoPtr->bundleName,
            iter->second.setEnabledCaller);
        return ERR_OK;
    } else if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        const std::map<std::string, InnerCliSandboxInfo>& sandboxInfos = innerBundleUserInfoPtr->sandboxInfos;
        std::string key = InnerBundleUserInfo::AppIndexToKey(appIndex);
        auto iter = sandboxInfos.find(key);
        if (iter == sandboxInfos.end()) {
            return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
        }
        isEnabled = true;
        return ERR_OK;
    } else {
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
}

void InnerBundleInfo::UpdateAppDetailAbilityAttrs()
{
    if (IsExistLauncherAbility()) {
        baseApplicationInfo_->needAppDetail = false;
        baseApplicationInfo_->appDetailAbilityLibraryPath = Constants::EMPTY_STRING;
    }
    for (auto iter = baseAbilityInfos_.begin(); iter != baseAbilityInfos_.end(); ++iter) {
        if (iter->second.name == ServiceConstants::APP_DETAIL_ABILITY) {
            baseAbilityInfos_.erase(iter);
            return;
        }
    }
}

bool InnerBundleInfo::IsHideDesktopIcon() const
{
    return baseApplicationInfo_->hideDesktopIcon ? true : !IsExistLauncherAbility();
}

bool InnerBundleInfo::IsHideDesktopIconForEvent() const
{
    return baseApplicationInfo_->hideDesktopIcon;
}

bool InnerBundleInfo::IsExistLauncherAbility() const
{
    OHOS::AAFwk::Want want;
    want.SetAction(OHOS::AAFwk::Want::ACTION_HOME);
    want.AddEntity(OHOS::AAFwk::Want::ENTITY_HOME);
    for (const auto& abilityInfoPair : baseAbilityInfos_) {
        if (abilityInfoPair.second.type != AbilityType::PAGE) {
            continue;
        }
        for (const Skill& skill : abilityInfoPair.second.skills) {
            if (skill.MatchLauncher(want)) {
                return true;
            }
        }
    }
    return false;
}

void InnerBundleInfo::UpdateNativeLibAttrs(const ApplicationInfo &applicationInfo)
{
    LOG_NOFUNC_I(BMS_TAG_COMMON, "libPath:%{public}s", applicationInfo.nativeLibraryPath.c_str());
    baseApplicationInfo_->cpuAbi = applicationInfo.cpuAbi;
    baseApplicationInfo_->nativeLibraryPath = applicationInfo.nativeLibraryPath;
}

void InnerBundleInfo::UpdateArkNativeAttrs(const ApplicationInfo &applicationInfo)
{
    baseApplicationInfo_->arkNativeFileAbi = applicationInfo.arkNativeFileAbi;
    baseApplicationInfo_->arkNativeFilePath = applicationInfo.arkNativeFilePath;
}

void InnerBundleInfo::UpdatePrivilegeCapability(const ApplicationInfo &applicationInfo)
{
    // only json can be configured with the following privileges
    SetKeepAlive(applicationInfo.keepAlive);
    baseApplicationInfo_->runningResourcesApply = applicationInfo.runningResourcesApply;
    baseApplicationInfo_->associatedWakeUp = applicationInfo.associatedWakeUp;
    SetAllowCommonEvent(applicationInfo.allowCommonEvent);
    SetAllowAppRunWhenDeviceFirstLocked(applicationInfo.allowAppRunWhenDeviceFirstLocked);
    baseApplicationInfo_->resourcesApply = applicationInfo.resourcesApply;
    baseApplicationInfo_->allowEnableNotification = applicationInfo.allowEnableNotification;

    // both json and signature can be configured with the following privileges
    // this function is also used to update json privileges during reboot.
    if (applicationInfo.allowMultiProcess) {
        baseApplicationInfo_->allowMultiProcess = true;
    }
    if (applicationInfo.hideDesktopIcon) {
        SetHideDesktopIcon(true);
    }
    if (!applicationInfo.userDataClearable) {
        baseApplicationInfo_->userDataClearable = false; // not allow to clear data
    }
    if (applicationInfo.formVisibleNotify) {
        baseApplicationInfo_->formVisibleNotify = true;
    }
}

void InnerBundleInfo::ResetPrivilegeCapability()
{
    // Reset all privilege-related fields to default values (false)
    // This is used when loading bundle info from database during system startup
    SetKeepAlive(false);
    baseApplicationInfo_->runningResourcesApply = false;
    baseApplicationInfo_->associatedWakeUp = false;
    std::vector<std::string> allowCommonEvent;
    SetAllowCommonEvent(allowCommonEvent);
    SetAllowAppRunWhenDeviceFirstLocked(false);
    if (baseApplicationInfo_->isSystemApp) {
        SetAllowAppRunWhenDeviceFirstLocked(true);
    }
    std::vector<int32_t> resourcesApply;
    baseApplicationInfo_->resourcesApply = resourcesApply;
    baseApplicationInfo_->allowEnableNotification = false;
    // Note: allowMultiProcess is not reset here as it can be configured by signature
    // Note: hideDesktopIcon is not reset here as it has its own reset logic
    // Note: userDataClearable is not reset here as it has its own default value
    // Note: formVisibleNotify is not reset here as it has its own default value
}

void InnerBundleInfo::UpdateRemovable(bool isPreInstall, bool removable)
{
#ifdef USE_PRE_BUNDLE_PROFILE
    if (!isPreInstall) {
        return;
    }
#endif

    baseApplicationInfo_->removable = removable;
}

void InnerBundleInfo::UpdateModuleRemovable(const InnerBundleInfo &innerBundleInfo)
{
    for (auto &[infoKey, infoValue] : innerBundleInfo.innerModuleInfos_) {
        auto it = innerModuleInfos_.find(infoKey);
        if (it != innerModuleInfos_.end()) {
            it->second.isRemovable = infoValue.isRemovable;
            it->second.isRemovableSet = infoValue.isRemovableSet;
        }
    }
}

void InnerBundleInfo::UpdateModuleInfo(const InnerBundleInfo &newInfo)
{
    if (newInfo.currentPackage_.empty()) {
        APP_LOGE("no package in new info");
        return;
    }

    RemoveModuleInfo(newInfo.currentPackage_);
    AddInnerModuleInfo(newInfo.innerModuleInfos_);
    AddModuleAbilityInfo(newInfo.baseAbilityInfos_);
    AddModuleExtensionInfos(newInfo.baseExtensionInfos_);
    AddModuleFormInfo(newInfo.formInfos_);
    AddModuleShortcutInfo(newInfo.shortcutInfos_);
    AddModuleCommonEvent(newInfo.commonEvents_);
    UpdateIsCompressNativeLibs();
}

const InnerModuleInfo *InnerBundleInfo::FindSharedModule(const std::string &moduleName,
    int64_t versionCode, bool alternateModule) const
{
    auto modules = innerSharedModuleInfos_.find(moduleName);
    if (modules == innerSharedModuleInfos_.end()) {
        return nullptr;
    }
    for (const auto &module : modules->second) {
        if (module.versionCode == versionCode && module.alternateModule == alternateModule) {
            return &module;
        }
    }
    return nullptr;
}

const InnerModuleInfo *InnerBundleInfo::SelectSharedModule(const InnerModuleInfo &businessModule) const
{
    if (GetApplicationBundleType() != BundleType::SHARED) {
        return &businessModule;
    }
    bool enabled = false;
    if (GetAlternateModuleState(businessModule.moduleName, businessModule.versionCode, enabled) == ERR_OK &&
        enabled) {
        auto escape = FindSharedModule(businessModule.moduleName, businessModule.versionCode, true);
        if (escape != nullptr) {
            return escape;
        }
    }
    return &businessModule;
}

ErrCode InnerBundleInfo::SetAlternateModuleState(const std::string &moduleName,
    int64_t versionCode, bool enabled)
{
    auto modules = innerSharedModuleInfos_.find(moduleName);
    if (modules == innerSharedModuleInfos_.end() || modules->second.empty()) {
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    if (FindSharedModule(moduleName, versionCode, false) == nullptr) {
        return ERR_BUNDLE_MANAGER_MODULE_VERSION_NOT_EXIST;
    }
    if (enabled && FindSharedModule(moduleName, versionCode, true) == nullptr) {
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    if (enabled) {
        alternateModuleState_[moduleName].insert(versionCode);
    } else {
        ResetAlternateModuleState(moduleName, versionCode);
    }
    return ERR_OK;
}

ErrCode InnerBundleInfo::GetAlternateModuleState(const std::string &moduleName,
    int64_t versionCode, bool &enabled) const
{
    enabled = false;
    auto modules = innerSharedModuleInfos_.find(moduleName);
    if (modules == innerSharedModuleInfos_.end() || modules->second.empty()) {
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    if (FindSharedModule(moduleName, versionCode, false) == nullptr) {
        return ERR_BUNDLE_MANAGER_MODULE_VERSION_NOT_EXIST;
    }
    auto state = alternateModuleState_.find(moduleName);
    enabled = state != alternateModuleState_.end() && state->second.count(versionCode) != 0 &&
        FindSharedModule(moduleName, versionCode, true) != nullptr;
    return ERR_OK;
}

void InnerBundleInfo::ResetAlternateModuleState(const std::string &moduleName, uint32_t versionCode)
{
    auto state = alternateModuleState_.find(moduleName);
    if (state == alternateModuleState_.end()) {
        return;
    }
    state->second.erase(versionCode);
    if (state->second.empty()) {
        alternateModuleState_.erase(state);
    }
}

bool InnerBundleInfo::GetMaxVerBaseSharedBundleInfo(const std::string &moduleName,
    BaseSharedBundleInfo &baseSharedBundleInfo) const
{
    auto it = innerSharedModuleInfos_.find(moduleName);
    if (it == innerSharedModuleInfos_.end()) {
        APP_LOGE("The shared module(%{public}s) infomation not exist", moduleName.c_str());
        return false;
    }
    auto sharedModuleInfoVector = it->second;
    if (sharedModuleInfoVector.empty()) {
        APP_LOGE("No version exists for the shared module(%{public}s)", moduleName.c_str());
        return false;
    }
    auto business = std::find_if(sharedModuleInfoVector.begin(), sharedModuleInfoVector.end(),
        [](const InnerModuleInfo &module) { return !module.alternateModule; });
    if (business == sharedModuleInfoVector.end()) {
        APP_LOGE("No business version exists for the shared module(%{private}s)", moduleName.c_str());
        return false;
    }
    const auto &innerModuleInfo = *SelectSharedModule(*business);
    if (innerModuleInfo.bundleType != BundleType::SHARED) {
        APP_LOGE("GetMaxVerBaseSharedBundleInfo failed, bundleType is invalid");
        return false;
    }
    baseSharedBundleInfo.bundleName = baseBundleInfo_->name;
    baseSharedBundleInfo.moduleName = innerModuleInfo.moduleName;
    baseSharedBundleInfo.versionCode = innerModuleInfo.versionCode;
    baseSharedBundleInfo.nativeLibraryPath = innerModuleInfo.nativeLibraryPath;
    baseSharedBundleInfo.hapPath = innerModuleInfo.hapPath;
    baseSharedBundleInfo.moduleArkTSMode = innerModuleInfo.moduleArkTSMode;
    baseSharedBundleInfo.compressNativeLibs = innerModuleInfo.compressNativeLibs;
    baseSharedBundleInfo.nativeLibraryFileNames = innerModuleInfo.nativeLibraryFileNames;
    baseSharedBundleInfo.librarySupportDirectory = innerModuleInfo.librarySupportDirectory;
    return true;
}

bool InnerBundleInfo::GetBaseSharedBundleInfo(const std::string &moduleName, uint32_t versionCode,
    BaseSharedBundleInfo &baseSharedBundleInfo) const
{
    auto it = innerSharedModuleInfos_.find(moduleName);
    if (it == innerSharedModuleInfos_.end()) {
        APP_LOGE("The shared module(%{public}s) infomation not exist", moduleName.c_str());
        return false;
    }
    auto sharedModuleInfoVector = it->second;
    if (sharedModuleInfoVector.empty()) {
        APP_LOGE("No version exists for the shared module(%{public}s)", moduleName.c_str());
        return false;
    }
    for (const auto &item : sharedModuleInfoVector) {
        if (item.bundleType != BundleType::SHARED) {
            APP_LOGE("GetBaseSharedBundleInfo failed, bundleType is invalid");
            return false;
        }
        if (item.versionCode == versionCode && !item.alternateModule) {
            const auto &selected = *SelectSharedModule(item);
            baseSharedBundleInfo.bundleName = baseBundleInfo_->name;
            baseSharedBundleInfo.moduleName = item.moduleName;
            baseSharedBundleInfo.versionCode = item.versionCode;
            baseSharedBundleInfo.nativeLibraryPath = selected.nativeLibraryPath;
            baseSharedBundleInfo.hapPath = selected.hapPath;
            baseSharedBundleInfo.moduleArkTSMode = selected.moduleArkTSMode;
            baseSharedBundleInfo.compressNativeLibs = selected.compressNativeLibs;
            baseSharedBundleInfo.nativeLibraryFileNames = selected.nativeLibraryFileNames;
            baseSharedBundleInfo.librarySupportDirectory = selected.librarySupportDirectory;
            return true;
        }
    }
    APP_LOGE("GetBaseSharedBundleInfo failed, the version(%{public}d) not exists for this module(%{public}s)",
        versionCode, moduleName.c_str());
    return false;
}

void InnerBundleInfo::InsertInnerSharedModuleInfo(const std::string &moduleName,
    const InnerModuleInfo &innerModuleInfo)
{
    auto iterator = innerSharedModuleInfos_.find(moduleName);
    if (iterator != innerSharedModuleInfos_.end()) {
        auto innerModuleInfoVector = iterator->second;
        bool insertFlag = false;
        for (unsigned long i = 0; i < innerModuleInfoVector.size(); i++) {
            if (innerModuleInfo.versionCode == innerModuleInfoVector.at(i).versionCode &&
                innerModuleInfo.alternateModule == innerModuleInfoVector.at(i).alternateModule) {
                // if the inserted versionCode same as the existing one, replace old innerModuleInfo.
                innerModuleInfoVector.at(i) = innerModuleInfo;
                insertFlag = true;
                break;
            } else if (innerModuleInfo.versionCode > innerModuleInfoVector.at(i).versionCode ||
                (innerModuleInfo.versionCode == innerModuleInfoVector.at(i).versionCode &&
                !innerModuleInfo.alternateModule && innerModuleInfoVector.at(i).alternateModule)) {
                // if the inserted versionCode bigger then the existing one, insert the specified location.
                innerModuleInfoVector.emplace(innerModuleInfoVector.begin() + i, innerModuleInfo);
                insertFlag = true;
                break;
            } else {
                continue;
            }
        }
        if (!insertFlag) {
            // insert innerModuleInfo in last location.
            innerModuleInfoVector.emplace(innerModuleInfoVector.end(), innerModuleInfo);
        }
        innerSharedModuleInfos_[moduleName] = innerModuleInfoVector;
    } else {
        std::vector<InnerModuleInfo> newInnerModuleInfoVector;
        newInnerModuleInfoVector.emplace_back(innerModuleInfo);
        innerSharedModuleInfos_.try_emplace(moduleName, newInnerModuleInfoVector);
    }
}

void InnerBundleInfo::SetSharedModuleNativeLibraryPath(const std::string &nativeLibraryPath)
{
    auto sharedModuleInfoIterator = innerSharedModuleInfos_.find(currentPackage_);
    auto moduleInfoIterator = innerModuleInfos_.find(currentPackage_);
    if ((sharedModuleInfoIterator == innerSharedModuleInfos_.end()) ||
        (moduleInfoIterator == innerModuleInfos_.end())) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "The shared module(%{public}s) infomation not exist", currentPackage_.c_str());
        return;
    }
    auto &innerModuleInfoVector = sharedModuleInfoIterator->second;
    for (auto iter = innerModuleInfoVector.begin(); iter != innerModuleInfoVector.end(); ++iter) {
        if (iter->versionCode == moduleInfoIterator->second.versionCode &&
            iter->alternateModule == moduleInfoIterator->second.alternateModule) {
            iter->nativeLibraryPath = nativeLibraryPath;
            return;
        }
    }
}

bool InnerBundleInfo::GetSharedBundleInfo(SharedBundleInfo &sharedBundleInfo) const
{
    sharedBundleInfo.name = GetBundleName();
    sharedBundleInfo.compatiblePolicy = CompatiblePolicy::BACKWARD_COMPATIBILITY;
    std::vector<SharedModuleInfo> sharedModuleInfos;
    for (const auto &infoVector : innerSharedModuleInfos_) {
        for (const auto &business : infoVector.second) {
            if (business.alternateModule) {
                continue;
            }
            const auto &info = *SelectSharedModule(business);
            SharedModuleInfo sharedModuleInfo;
            sharedModuleInfo.name = info.name;
            sharedModuleInfo.versionCode = info.versionCode;
            sharedModuleInfo.versionName = info.versionName;
            sharedModuleInfo.description = info.description;
            sharedModuleInfo.descriptionId = info.descriptionId;
            sharedModuleInfo.compressNativeLibs = info.compressNativeLibs;
            sharedModuleInfo.hapPath = info.hapPath;
            sharedModuleInfo.cpuAbi = info.cpuAbi;
            sharedModuleInfo.nativeLibraryPath = info.nativeLibraryPath;
            sharedModuleInfo.moduleArkTSMode = info.moduleArkTSMode;
            sharedModuleInfo.nativeLibraryFileNames = info.nativeLibraryFileNames;
            sharedModuleInfo.librarySupportDirectory = info.librarySupportDirectory;
            sharedModuleInfos.emplace_back(sharedModuleInfo);
        }
    }
    sharedBundleInfo.sharedModuleInfos = sharedModuleInfos;
    return true;
}

bool InnerBundleInfo::GetSharedDependencies(const std::string &moduleName,
    std::vector<Dependency> &dependencies) const
{
    if (innerModuleInfos_.find(moduleName) != innerModuleInfos_.end()) {
        dependencies = innerModuleInfos_.at(moduleName).dependencies;
        return true;
    }
    APP_LOGE("GetSharedDependencies not find module %{public}s", moduleName.c_str());
    return false;
}

bool InnerBundleInfo::GetAllSharedDependencies(const std::string &moduleName,
    std::vector<Dependency> &dependencies) const
{
    if (!GetSharedDependencies(moduleName, dependencies)) {
        return false;
    }
    std::deque<Dependency> dependenciesDeque;
    std::copy(dependencies.begin(), dependencies.end(), std::back_inserter(dependenciesDeque));
    dependencies.clear();
    while (!dependenciesDeque.empty()) {
        bool isAdd = true;
        Dependency itemDependency = dependenciesDeque.front();
        dependenciesDeque.pop_front();
        for (const auto &item : dependencies) {
            if (item.bundleName == itemDependency.bundleName && item.moduleName == itemDependency.moduleName &&
                item.versionCode == itemDependency.versionCode) {
                isAdd = false;
                break;
            }
        }
        if (isAdd) {
            dependencies.push_back(itemDependency);
            std::vector<Dependency> tempDependencies;
            if (GetSharedDependencies(itemDependency.moduleName, tempDependencies)) {
                std::copy(tempDependencies.begin(), tempDependencies.end(), std::back_inserter(dependenciesDeque));
            }
        }
    }
    return true;
}

void InnerBundleInfo::RemoveModuleInfo(const std::string &modulePackage)
{
    auto it = innerModuleInfos_.find(modulePackage);
    if (it == innerModuleInfos_.end()) {
        APP_LOGE("The module(%{public}s) infomation not exist", modulePackage.c_str());
        return;
    }

    auto oldModuleInfo = it->second;
    if (oldModuleInfo.isEntry) {
        baseBundleInfo_->mainEntry.clear();
        baseBundleInfo_->entryModuleName.clear();
    }
    innerModuleInfos_.erase(it);
    std::string key;
    key.append(".").append(modulePackage).append(".");
    for (auto iter = shortcutInfos_.begin(); iter != shortcutInfos_.end();) {
        if (iter->first.find(key) != std::string::npos) {
            shortcutInfos_.erase(iter++);
        } else {
            ++iter;
        }
    }

    for (auto iter = commonEvents_.begin(); iter != commonEvents_.end();) {
        if (iter->first.find(key) != std::string::npos) {
            commonEvents_.erase(iter++);
        } else {
            ++iter;
        }
    }

    // delete old abilityInfos
    for (auto abilityKey : oldModuleInfo.abilityKeys) {
        auto abilityItem = baseAbilityInfos_.find(abilityKey);
        if (abilityItem == baseAbilityInfos_.end()) {
            continue;
        }

        baseAbilityInfos_.erase(abilityItem);
        formInfos_.erase(abilityKey);
    }

    // delete old extensionInfos
    for (auto extensionKey : oldModuleInfo.extensionKeys) {
        auto extensionItem = baseExtensionInfos_.find(extensionKey);
        if (extensionItem == baseExtensionInfos_.end()) {
            continue;
        }

        baseExtensionInfos_.erase(extensionItem);
    }

    // update application debug
    baseApplicationInfo_->debug = GetDebugFromModules(innerModuleInfos_);
}

std::string InnerBundleInfo::ToString() const
{
    nlohmann::json j;
    ToJson(j);
    std::string result;
    if (!ExceptionUtil::GetInstance().SafeDump(j, result)) {
        APP_LOGE_NOFUNC("ToString SafeDump failed");
        return Constants::EMPTY_STRING;
    }
    return result;
}

void InnerBundleInfo::GetApplicationInfo(int32_t flags, int32_t userId, ApplicationInfo &appInfo,
    int32_t appIndex) const
{
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        LOG_D(BMS_TAG_QUERY, "can not find userId %{public}d when get applicationInfo", userId);
        return;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetApplicationInfo is null");
        return;
    }

    if (baseApplicationInfo_ == nullptr) {
        LOG_E(BMS_TAG_QUERY, "baseApplicationInfo_ is nullptr");
        return;
    }
    appInfo = *baseApplicationInfo_;
    appInfo.arkTSMode = GetApplicationArkTSMode();
    if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        if (!GetApplicationInfoAdaptCliSandbox(*innerBundleUserInfoPtr, appIndex, appInfo)) {
            return;
        }
    } else {
        if (!GetApplicationInfoAdaptBundleClone(*innerBundleUserInfoPtr, appIndex, appInfo)) {
            return;
        }
    }

    auto moduleSize = innerModuleInfos_.size();
    appInfo.moduleInfos.reserve(appInfo.moduleInfos.size() + moduleSize);
    appInfo.moduleSourceDirs.reserve(appInfo.moduleSourceDirs.size() + moduleSize);
    bool withPermission = ((static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_PERMISSION) ==
        GET_APPLICATION_INFO_WITH_PERMISSION);
    bool withMetadata = ((static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_METADATA) ==
        GET_APPLICATION_INFO_WITH_METADATA);
    for (const auto &info : innerModuleInfos_) {
        bool deCompress = info.second.hapPath.empty();
        ModuleInfo moduleInfo;
        moduleInfo.moduleName = info.second.moduleName;
        if (deCompress) {
            moduleInfo.moduleSourceDir = info.second.modulePath;
            appInfo.moduleSourceDirs.emplace_back(info.second.modulePath);
        }
        if (info.second.hnpPackages.size() > 0) {
            appInfo.hnpPackages[info.second.moduleName] = info.second.hnpPackages;
        }
        moduleInfo.preloads = info.second.preloads;
        appInfo.moduleInfos.emplace_back(std::move(moduleInfo));
        if (deCompress && info.second.isEntry) {
            appInfo.entryDir = info.second.modulePath;
        }
        if (withPermission) {
            info.second.bundlePermissions.AppendPermissionNames(appInfo.permissions);
        }
        if (withMetadata) {
            bool isModuleJson = info.second.isModuleJson;
            if (!isModuleJson && info.second.metaData.customizeData.size() > 0) {
                appInfo.metaData[info.second.moduleName] = info.second.metaData.customizeData;
            }
            if (isModuleJson && info.second.metadata.size() > 0) {
                appInfo.metadata[info.second.moduleName] = info.second.metadata;
            }
        }
        if ((static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT) !=
            GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT) {
            appInfo.fingerprint.clear();
        }
    }
    if (!appInfo.permissions.empty()) {
        RemoveDuplicateName(appInfo.permissions);
    }
    appInfo.appIndex = appIndex;
    if (isDualModeCloneApp_) {
        appInfo.appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    }
    appInfo.hasPlugin = innerBundleUserInfoPtr->installedPluginSet.empty() ? false : true;
    // set skillEnabled based on skillProfiles
    appInfo.skillEnabled = false;
    for (const auto &modulePair : innerModuleInfos_) {
        if (!modulePair.second.skillProfiles.empty()) {
            appInfo.skillEnabled = true;
            break;
        }
    }
    // The label and icon are first used under main ability
    AdaptMainLauncherResourceInfo(appInfo);

    GetPreInstallApplicationFlags(appInfo);
    AdaptInstallSource(appInfo);
}

ErrCode InnerBundleInfo::GetApplicationInfoV9(int32_t flags, int32_t userId, ApplicationInfo &appInfo,
    int32_t appIndex) const
{
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        LOG_W(BMS_TAG_QUERY, "can not find userId %{public}d when get applicationInfo", userId);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetApplicationInfoV9 is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    appInfo = *baseApplicationInfo_;
    appInfo.arkTSMode = GetApplicationArkTSMode();
    if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        if (!GetApplicationInfoAdaptCliSandbox(*innerBundleUserInfoPtr, appIndex, appInfo)) {
            return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX;
        }
    } else {
        if (!GetApplicationInfoAdaptBundleClone(*innerBundleUserInfoPtr, appIndex, appInfo)) {
            return ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX;
        }
    }

    auto moduleSize = innerModuleInfos_.size();
    appInfo.moduleInfos.reserve(appInfo.moduleInfos.size() + moduleSize);
    appInfo.moduleSourceDirs.reserve(appInfo.moduleSourceDirs.size() + moduleSize);
    bool withPermission = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION)) ==
        static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_PERMISSION));
    bool withMetadata = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_METADATA)) ==
        static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_METADATA));
    for (const auto &info : innerModuleInfos_) {
        bool deCompress = info.second.hapPath.empty();
        ModuleInfo moduleInfo;
        moduleInfo.moduleName = info.second.moduleName;
        if (deCompress) {
            moduleInfo.moduleSourceDir = info.second.modulePath;
            appInfo.moduleSourceDirs.emplace_back(info.second.modulePath);
        }
        if (info.second.hnpPackages.size() > 0) {
            appInfo.hnpPackages[info.second.moduleName] = info.second.hnpPackages;
        }
        moduleInfo.preloads = info.second.preloads;
        appInfo.moduleInfos.emplace_back(std::move(moduleInfo));
        if (deCompress && info.second.isEntry) {
            appInfo.entryDir = info.second.modulePath;
        }
        if (withPermission) {
            info.second.bundlePermissions.AppendPermissionNames(appInfo.permissions);
        }
        if (withMetadata) {
            bool isModuleJson = info.second.isModuleJson;
            if (!isModuleJson && info.second.metaData.customizeData.size() > 0) {
                appInfo.metaData[info.second.moduleName] = info.second.metaData.customizeData;
            }
            if (isModuleJson && info.second.metadata.size() > 0) {
                appInfo.metadata[info.second.moduleName] = info.second.metadata;
            }
        }
    }
    if (!appInfo.permissions.empty()) {
        RemoveDuplicateName(appInfo.permissions);
    }
    appInfo.hasPlugin = innerBundleUserInfoPtr->installedPluginSet.empty() ? false : true;
    // set skillEnabled based on skillProfiles
    appInfo.skillEnabled = false;
    for (const auto &modulePair : innerModuleInfos_) {
        if (!modulePair.second.skillProfiles.empty()) {
            appInfo.skillEnabled = true;
            break;
        }
    }
    // The label and icon are first used under main ability
    AdaptMainLauncherResourceInfo(appInfo);

    GetPreInstallApplicationFlags(appInfo);
    AdaptInstallSource(appInfo);
    return ERR_OK;
}

void InnerBundleInfo::GetPreInstallApplicationFlags(ApplicationInfo &appInfo) const
{
    if (IsPreInstallApp()) {
        uint32_t applicationFlags = static_cast<uint32_t>(appInfo.applicationFlags);
        applicationFlags |= static_cast<uint32_t>(ApplicationInfoFlag::FLAG_PREINSTALLED_APP);
        if (GetBundleName() == OHOS::system::GetParameter(ServiceConstants::CLOUD_SHADER_OWNER, "")) {
            applicationFlags |= static_cast<uint32_t>(ApplicationInfoFlag::FLAG_PREINSTALLED_APP_UPDATE);
            appInfo.applicationFlags = static_cast<int32_t>(applicationFlags);
            return;
        }
        appInfo.applicationFlags = static_cast<int32_t>(applicationFlags);
        for (const auto &moduleEnt: innerModuleInfos_) {
            const auto &hapPath = moduleEnt.second.hapPath;
            if (hapPath.find(Constants::BUNDLE_CODE_DIR) != 0) {
                return;
            }
        }
        if (isCompressedPreload_) {
            return;
        }
        applicationFlags |= static_cast<uint32_t>(ApplicationInfoFlag::FLAG_PREINSTALLED_APP_UPDATE);
        appInfo.applicationFlags = static_cast<int32_t>(applicationFlags);
    }
}

std::string InnerBundleInfo::AdaptInstallSourceValue(const ApplicationInfo &appInfo) const
{
    if (appInfo.installSource.empty()) {
        return appInfo.installSource;
    }

    if (appInfo.installSource.find(ServiceConstants::INSTALL_SOURCE_PREFIX) == 0) {
        // Format: +installSource:callingBundleName+originalInstallSource/pre-installed/ota/recovery/unknown
        size_t lastPlusPos = appInfo.installSource.rfind('+');
        if (lastPlusPos != std::string::npos &&
            lastPlusPos > strlen(ServiceConstants::INSTALL_SOURCE_PREFIX)) {
            APP_LOGD("installSource converted from %{public}s for bundleName: %{public}s",
                appInfo.installSource.c_str(), appInfo.bundleName.c_str());
            return appInfo.installSource.substr(lastPlusPos + 1);
        }
    }
    return appInfo.installSource;
}

void InnerBundleInfo::AdaptInstallSource(ApplicationInfo &appInfo) const
{
    appInfo.installSource = AdaptInstallSourceValue(appInfo);
}

bool InnerBundleInfo::GetBundleInfo(int32_t flags, BundleInfo &bundleInfo, int32_t userId, int32_t appIndex) const
{
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        LOG_W(BMS_TAG_QUERY, "can not find userId %{public}d when GetBundleInfo bundleName:%{public}s",
            userId, GetBundleName().c_str());
        return false;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleInfo is null");
        return false;
    }

    bundleInfo = *baseBundleInfo_;
    if (userId != ServiceConstants::NOT_EXIST_USERID) {
        if (!GetBundleInfoAdaptBundleClone(*innerBundleUserInfoPtr, appIndex, bundleInfo)) {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "userId %{public}d index %{public}d not exist", userId, appIndex);
            return false;
        }
    }

    bundleInfo.overlayType = overlayType_;
    bundleInfo.isNewVersion = isNewVersion_;

    GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, userId,
        bundleInfo.applicationInfo, appIndex);
    auto moduleSize = innerModuleInfos_.size();
    bundleInfo.reqPermissions.reserve(bundleInfo.reqPermissions.size() + moduleSize);
    bundleInfo.defPermissions.reserve(bundleInfo.defPermissions.size() + moduleSize);
    bundleInfo.hapModuleNames.reserve(bundleInfo.hapModuleNames.size() + moduleSize);
    bundleInfo.hapModuleInfos.reserve(bundleInfo.hapModuleInfos.size() + moduleSize);
    bundleInfo.moduleNames.reserve(bundleInfo.moduleNames.size() + moduleSize);
    bundleInfo.moduleDirs.reserve(bundleInfo.moduleDirs.size() + moduleSize);
    bundleInfo.modulePublicDirs.reserve(bundleInfo.modulePublicDirs.size() + moduleSize);
    bundleInfo.moduleResPaths.reserve(bundleInfo.moduleResPaths.size() + moduleSize);
    for (const auto &info : innerModuleInfos_) {
        if ((static_cast<uint32_t>(flags) &
            (GET_BUNDLE_WITH_REQUESTED_PERMISSION | GET_BUNDLE_WITH_REQUESTED_PERMISSION_NO_DETAILED)) != 0) {
            info.second.bundlePermissions.AppendPermissionNames(bundleInfo.reqPermissions);
            for (const auto &item : info.second.definePermissions) {
                bundleInfo.defPermissions.push_back(item.name);
            }
        }
        bundleInfo.hapModuleNames.emplace_back(info.second.modulePackage);
        auto hapmoduleinfo = FindHapModuleInfo(info.second.modulePackage, userId);
        if (hapmoduleinfo) {
            GetModuleWithHashValue(flags, info.second.modulePackage, *hapmoduleinfo);
            bundleInfo.hapModuleInfos.emplace_back(std::move(*hapmoduleinfo));
            bundleInfo.moduleNames.emplace_back(info.second.moduleName);
            bundleInfo.moduleDirs.emplace_back(info.second.modulePath);
            bundleInfo.modulePublicDirs.emplace_back(info.second.moduleDataDir);
            bundleInfo.moduleResPaths.emplace_back(info.second.moduleResPath);
        } else {
            LOG_E(BMS_TAG_QUERY, "can not find hapmoduleinfo %{public}s", info.second.moduleName.c_str());
        }
    }
    if ((static_cast<uint32_t>(flags) & GET_BUNDLE_WITH_REQUESTED_PERMISSION)
        == GET_BUNDLE_WITH_REQUESTED_PERMISSION) {
        if (!bundleInfo.reqPermissions.empty()) {
            RemoveDuplicateName(bundleInfo.reqPermissions);
        }
        if (!bundleInfo.defPermissions.empty()) {
            RemoveDuplicateName(bundleInfo.defPermissions);
        }
        if (!BundlePermissionMgr::GetRequestPermissionStates(bundleInfo,
            bundleInfo.applicationInfo.accessTokenId, bundleInfo.applicationInfo.deviceId)) {
            LOG_E(BMS_TAG_QUERY, "get request permission state failed");
        }
        bundleInfo.reqPermissionDetails = GetAllRequestPermissions();
    }
    GetBundleWithAbilities(flags, bundleInfo, appIndex, userId);
    GetBundleWithExtension(flags, bundleInfo, appIndex, userId);
    return true;
}

ErrCode InnerBundleInfo::GetBundleInfoV9(int32_t flags, BundleInfo &bundleInfo, int32_t userId,
    int32_t appIndex) const
{
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        LOG_W(BMS_TAG_QUERY, "can not find userId %{public}d when GetBundleInfo", userId);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleInfo is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    bundleInfo = *baseBundleInfo_;
    if (!GetBundleInfoAdaptBundleClone(*innerBundleUserInfoPtr, appIndex, bundleInfo)) {
        LOG_E(BMS_TAG_QUERY, "userId %{public}d index %{public}d not exist", userId, appIndex);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    bundleInfo.overlayType = overlayType_;
    bundleInfo.isNewVersion = isNewVersion_;

    auto moduleSize = innerModuleInfos_.size();
    bundleInfo.hapModuleNames.reserve(bundleInfo.hapModuleNames.size() + moduleSize);
    bundleInfo.moduleNames.reserve(bundleInfo.moduleNames.size() + moduleSize);
    bundleInfo.moduleDirs.reserve(bundleInfo.moduleDirs.size() + moduleSize);
    bundleInfo.modulePublicDirs.reserve(bundleInfo.modulePublicDirs.size() + moduleSize);
    bundleInfo.moduleResPaths.reserve(bundleInfo.moduleResPaths.size() + moduleSize);
    for (const auto &info : innerModuleInfos_) {
        bundleInfo.hapModuleNames.emplace_back(info.second.modulePackage);
        bundleInfo.moduleNames.emplace_back(info.second.moduleName);
        bundleInfo.moduleDirs.emplace_back(info.second.modulePath);
        bundleInfo.modulePublicDirs.emplace_back(info.second.moduleDataDir);
        bundleInfo.moduleResPaths.emplace_back(info.second.moduleResPath);
    }
    ProcessBundleFlags(flags, userId, bundleInfo, appIndex);
    return ERR_OK;
}

ErrCode InnerBundleInfo::GetBundleInfoForCliSandbox(int32_t flags, BundleInfo &bundleInfo,
    int32_t userId, int32_t appIndex) const
{
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "can not find userId %{public}d when GetBundleInfoForCliSandbox", userId);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleUserInfo obtained by GetBundleInfoForCliSandbox is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    bundleInfo = *baseBundleInfo_;
    if (!GetBundleInfoAdaptCliSandbox(*innerBundleUserInfoPtr, appIndex, bundleInfo)) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "userId %{public}d index %{public}d not exist", userId, appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_NOT_EXISTED;
    }

    bundleInfo.overlayType = overlayType_;
    bundleInfo.isNewVersion = isNewVersion_;

    auto moduleSize = innerModuleInfos_.size();
    bundleInfo.hapModuleNames.reserve(bundleInfo.hapModuleNames.size() + moduleSize);
    bundleInfo.moduleNames.reserve(bundleInfo.moduleNames.size() + moduleSize);
    bundleInfo.moduleDirs.reserve(bundleInfo.moduleDirs.size() + moduleSize);
    bundleInfo.modulePublicDirs.reserve(bundleInfo.modulePublicDirs.size() + moduleSize);
    bundleInfo.moduleResPaths.reserve(bundleInfo.moduleResPaths.size() + moduleSize);
    for (const auto &info : innerModuleInfos_) {
        bundleInfo.hapModuleNames.emplace_back(info.second.modulePackage);
        bundleInfo.moduleNames.emplace_back(info.second.moduleName);
        bundleInfo.moduleDirs.emplace_back(info.second.modulePath);
        bundleInfo.modulePublicDirs.emplace_back(info.second.moduleDataDir);
        bundleInfo.moduleResPaths.emplace_back(info.second.moduleResPath);
    }
    ProcessBundleFlags(flags, userId, bundleInfo, appIndex);
    return ERR_OK;
}

bool InnerBundleInfo::GetSharedBundleInfo(int32_t flags, BundleInfo &bundleInfo) const
{
    bundleInfo = *baseBundleInfo_;
    ProcessBundleWithHapModuleInfoFlag(flags, bundleInfo, Constants::ALL_USERID);
    bundleInfo.applicationInfo = *baseApplicationInfo_;
    bundleInfo.applicationInfo.arkTSMode = GetApplicationArkTSMode();
    return true;
}

bool InnerBundleInfo::GetMetadataByBundleName(std::vector<ModuleMetadata> &metadataInfos) const
{
    metadataInfos.clear();
    for (const auto &info : innerModuleInfos_) {
        if (info.second.isModuleJson && info.second.metadata.size() > 0) {
            ModuleMetadata metadataInfo;
            metadataInfo.moduleName = info.second.moduleName;
            metadataInfo.metadata = info.second.metadata;
            metadataInfos.push_back(metadataInfo);
        }
    }
    return true;
}

void InnerBundleInfo::ProcessBundleFlags(
    int32_t flags, int32_t userId, BundleInfo &bundleInfo, int32_t appIndex) const
{
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION)) {
        if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA))
            == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA)) {
            GetApplicationInfoV9(static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_METADATA), userId,
                bundleInfo.applicationInfo, appIndex);
        } else {
            GetApplicationInfoV9(static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT), userId,
                bundleInfo.applicationInfo, appIndex);
        }
        BmsExtensionDataMgr bmsExtensionDataMgr;
        if (bundleInfo.applicationInfo.removable &&
            !bmsExtensionDataMgr.IsTargetApp(GetBundleName(), GetAppIdentifier())) {
            const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
            if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
                APP_LOGE("not find userId %{public}d when get applicationInfo", userId);
                return;
            }
            if (!innerBundleUserInfoPtr) {
                LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleUserInfo obtained by ProcessBundleFlags is null.");
                return;
            }
            bundleInfo.applicationInfo.removable = GetUninstallState() && innerBundleUserInfoPtr->canUninstall;
        }
    }
    bundleInfo.applicationInfo.appIndex = appIndex;
    if (isDualModeCloneApp_) {
        bundleInfo.applicationInfo.appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    }
    GetBundleWithReqPermissionsV9(flags, userId, bundleInfo, appIndex);
    ProcessBundleWithHapModuleInfoFlag(flags, bundleInfo, userId, appIndex);
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO)) {
        bundleInfo.signatureInfo.appId = baseBundleInfo_->appId;
        bundleInfo.signatureInfo.fingerprint = baseApplicationInfo_->fingerprint;
    }
}

void InnerBundleInfo::GetBundleWithReqPermissionsV9(
    int32_t flags, int32_t userId, BundleInfo &bundleInfo, int32_t appIndex) const
{
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION))
        != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION)) {
        return;
    }
    for (const auto &info : innerModuleInfos_) {
        info.second.bundlePermissions.AppendPermissionNames(bundleInfo.reqPermissions);
        for (const auto &item : info.second.definePermissions) {
            bundleInfo.defPermissions.push_back(item.name);
        }
    }
    if (!bundleInfo.reqPermissions.empty()) {
        RemoveDuplicateName(bundleInfo.reqPermissions);
    }
    if (!bundleInfo.defPermissions.empty()) {
        RemoveDuplicateName(bundleInfo.defPermissions);
    }
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        APP_LOGE("not find userId %{public}d when get applicationInfo", userId);
        return;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleWithReqPermissionsV9 is null");
        return;
    }

    uint32_t tokenId = innerBundleUserInfoPtr->accessTokenId;
    std::string deviceId = baseApplicationInfo_->deviceId;
    // dual-mode: the clone identity is stored on the bundleInfo itself, not in cloneInfos
    bool isDualModeClone = isDualModeCloneApp_ &&
        appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    if (appIndex != 0 && !isDualModeClone) {
        std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
        if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
            // cli sandbox app
            const std::map<std::string, InnerCliSandboxInfo> &mpSandboxInfos = innerBundleUserInfoPtr->sandboxInfos;
            auto iter = mpSandboxInfos.find(appIndexKey);
            if (iter == mpSandboxInfos.end()) {
                LOG_W(BMS_TAG_QUERY,
                    "can not find userId %{public}d, appIndex %{public}d when get applicationInfo", userId, appIndex);
                return;
            }
            tokenId = iter->second.accessTokenId;
        } else {
            // clone app
            const std::map<std::string, InnerBundleCloneInfo> &mpCloneInfos = innerBundleUserInfoPtr->cloneInfos;
            if (mpCloneInfos.find(appIndexKey) == mpCloneInfos.end()) {
                LOG_W(BMS_TAG_QUERY,
                    "can not find userId %{public}d, appIndex %{public}d when get applicationInfo", userId, appIndex);
                return;
            }
            const InnerBundleCloneInfo &cloneInfo = mpCloneInfos.at(appIndexKey);
            tokenId = cloneInfo.accessTokenId;
        }
    }
    if (!BundlePermissionMgr::GetRequestPermissionStates(bundleInfo, tokenId, deviceId)) {
        APP_LOGE("get request permission state failed");
    }
    bundleInfo.reqPermissionDetails = GetAllRequestPermissions();
}

void InnerBundleInfo::GetModuleWithHashValue(
    int32_t flags, const std::string &modulePackage, HapModuleInfo &hapModuleInfo) const
{
    if (!(static_cast<uint32_t>(flags) & GET_BUNDLE_WITH_HASH_VALUE)) {
        return;
    }

    auto it = innerModuleInfos_.find(modulePackage);
    if (it == innerModuleInfos_.end()) {
        APP_LOGE("not find module %{public}s", modulePackage.c_str());
        return;
    }

    hapModuleInfo.hashValue = SelectSharedModule(it->second)->hashValue;
}

void InnerBundleInfo::ProcessBundleWithHapModuleInfoFlag(
    int32_t flags, BundleInfo &bundleInfo, int32_t userId, int32_t appIndex) const
{
    bool hasEntryModuleFlag = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ENTRY_MODULE)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ENTRY_MODULE));
    bool hasHapModuleFlag = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE));
    if (!hasHapModuleFlag && !hasEntryModuleFlag) {
        bundleInfo.hapModuleInfos.clear();
        return;
    }
    bool hasMetadataFlag = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA));
    bundleInfo.hapModuleInfos.reserve(bundleInfo.hapModuleInfos.size() + innerModuleInfos_.size());
    for (const auto &info : innerModuleInfos_) {
        auto hapmoduleinfo = FindHapModuleInfo(info.second.modulePackage, userId, appIndex, false);
        if (hapmoduleinfo) {
            auto it = innerModuleInfos_.find(info.second.modulePackage);
            if (it == innerModuleInfos_.end()) {
                APP_LOGE("not find module %{public}s", info.second.modulePackage.c_str());
            } else {
                hapmoduleinfo->hashValue = SelectSharedModule(it->second)->hashValue;
            }
            if (!hasHapModuleFlag && hasEntryModuleFlag && hapmoduleinfo->moduleType != ModuleType::ENTRY) {
                continue;
            }
            if (hapmoduleinfo->hapPath.empty()) {
                hapmoduleinfo->moduleSourceDir = info.second.modulePath;
            }
            if (!hasMetadataFlag) {
                hapmoduleinfo->metadata.clear();
            }

            GetBundleWithAbilitiesV9(flags, *hapmoduleinfo, userId, appIndex);
            GetBundleWithExtensionAbilitiesV9(flags, *hapmoduleinfo, appIndex);
            bundleInfo.hapModuleInfos.emplace_back(std::move(*hapmoduleinfo));
        }
    }
}

void InnerBundleInfo::GetBundleWithAbilitiesV9(
    int32_t flags, HapModuleInfo &hapModuleInfo, int32_t userId, int32_t appIndex) const
{
    hapModuleInfo.abilityInfos.clear();
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY))
        != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY)) {
        return;
    }
    bool withDisable = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE));
    bool withMetadata = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA));
    bool withSkill = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SKILL)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SKILL));
    APP_LOGD("Get bundleInfo with abilities");
    hapModuleInfo.abilityInfos.reserve(baseAbilityInfos_.size());
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        if ((innerAbilityInfo.moduleName != hapModuleInfo.moduleName) ||
            (innerAbilityInfo.name == ServiceConstants::APP_DETAIL_ABILITY)) {
            continue;
        }
        AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
        if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
            abilityInfo.enabled = true;
        } else {
            bool isEnabled = IsAbilityEnabled(abilityInfo, userId, appIndex);
            if (!withDisable && !isEnabled) {
                continue;
            }
            abilityInfo.enabled = isEnabled;
        }
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        abilityInfo.appIndex = ResolveDualModeResponseAppIndex(appIndex);

        if (!withMetadata) {
            abilityInfo.metaData.customizeData.clear();
            abilityInfo.metadata.clear();
        }
        if (!withSkill) {
            abilityInfo.skills.clear();
        } else {
            AppendDynamicSkillsToAbilityIfExist(abilityInfo);
        }

        hapModuleInfo.abilityInfos.emplace_back(std::move(abilityInfo));
    }
}

void InnerBundleInfo::GetBundleWithExtensionAbilitiesV9(
    int32_t flags, HapModuleInfo &hapModuleInfo, int32_t appIndex) const
{
    hapModuleInfo.extensionInfos.clear();
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY))
        != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY)) {
        return;
    }
    bool withMetadata = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA));
    bool withSkill = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SKILL)) ==
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SKILL));
    APP_LOGD("Get bundleInfo with extensionAbilities");
    hapModuleInfo.extensionInfos.reserve(baseExtensionInfos_.size());
    for (const auto &extensionInfo : baseExtensionInfos_) {
        if (extensionInfo.second.moduleName != hapModuleInfo.moduleName || !extensionInfo.second.enabled) {
            continue;
        }
        ExtensionAbilityInfo info = InnerExtensionInfo::ConvertToExtensionInfo(extensionInfo.second);
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        info.appIndex = ResolveDualModeResponseAppIndex(info.appIndex);

        if (!withMetadata) {
            info.metadata.clear();
        }
        if (!withSkill) {
            info.skills.clear();
        }
        hapModuleInfo.extensionInfos.emplace_back(std::move(info));
    }
}

void InnerBundleInfo::GetBundleWithAbilities(
    int32_t flags, BundleInfo &bundleInfo, int32_t appIndex, int32_t userId) const
{
    APP_LOGD("bundleName:%{public}s userid:%{public}d", bundleInfo.name.c_str(), userId);
    if (static_cast<uint32_t>(flags) & GET_BUNDLE_WITH_ABILITIES) {
        bundleInfo.abilityInfos.reserve(baseAbilityInfos_.size());
        for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
            if (innerAbilityInfo.name == ServiceConstants::APP_DETAIL_ABILITY) {
                continue;
            }
            AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(innerAbilityInfo);
            bool isEnabled = IsAbilityEnabled(abilityInfo, userId);
            if (!(static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
                && !isEnabled) {
                continue;
            }
            abilityInfo.enabled = isEnabled;
            if ((static_cast<uint32_t>(flags) & GET_BUNDLE_WITH_SKILL) != GET_BUNDLE_WITH_SKILL) {
                abilityInfo.skills.clear();
            } else {
                AppendDynamicSkillsToAbilityIfExist(abilityInfo);
            }
            // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
            abilityInfo.appIndex = ResolveDualModeResponseAppIndex(appIndex);
            bundleInfo.abilityInfos.emplace_back(std::move(abilityInfo));
        }
    }
}

void InnerBundleInfo::GetBundleWithExtension(
    int32_t flags, BundleInfo &bundleInfo, int32_t appIndex, int32_t userId) const
{
    APP_LOGD("get bundleInfo with extensionInfo begin");
    if ((static_cast<uint32_t>(flags) & GET_BUNDLE_WITH_EXTENSION_INFO) == GET_BUNDLE_WITH_EXTENSION_INFO) {
        bundleInfo.extensionInfos.reserve(baseExtensionInfos_.size());
        for (const auto &extensionInfo : baseExtensionInfos_) {
            if (!extensionInfo.second.enabled) {
                continue;
            }
            ExtensionAbilityInfo info = InnerExtensionInfo::ConvertToExtensionInfo(extensionInfo.second);
            if ((static_cast<uint32_t>(flags) & GET_BUNDLE_WITH_SKILL) != GET_BUNDLE_WITH_SKILL) {
                info.skills.clear();
            }
            // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
            info.appIndex = ResolveDualModeResponseAppIndex(appIndex);
            bundleInfo.extensionInfos.emplace_back(std::move(info));
        }
    }
    APP_LOGD("get bundleInfo with extensionInfo end");
}

bool InnerBundleInfo::CheckSpecialMetaData(const std::string &metaData) const
{
    if (isNewVersion_) {
        for (const auto &moduleInfo : innerModuleInfos_) {
            for (const auto &data : moduleInfo.second.metadata) {
                if (metaData == data.name) {
                    return true;
                }
            }
        }
        return false;
    }
    // old version
    for (const auto &moduleInfo : innerModuleInfos_) {
        for (const auto &data : moduleInfo.second.metaData.customizeData) {
            if (metaData == data.name) {
                return true;
            }
        }
    }
    return false;
}

void InnerBundleInfo::GetFormsInfoByModule(const std::string &moduleName, std::vector<FormInfo> &formInfos) const
{
    for (const auto &data : formInfos_) {
        for (auto &form : data.second) {
            if (form.moduleName == moduleName) {
                formInfos.emplace_back(form);
            }
        }
    }
}

void InnerBundleInfo::GetFormsInfoByApp(std::vector<FormInfo> &formInfos) const
{
    for (const auto &data : formInfos_) {
        std::copy(data.second.begin(), data.second.end(), std::back_inserter(formInfos));
    }
}

void InnerBundleInfo::GetShortcutInfos(std::vector<ShortcutInfo> &shortcutInfos) const
{
    for (const auto &shortcut : shortcutInfos_) {
        shortcutInfos.emplace_back(shortcut.second);
    }
}

void InnerBundleInfo::GetCommonEvents(const std::string &eventKey, std::vector<CommonEventInfo> &commonEvents) const
{
    CommonEventInfo item;
    for (const auto &commonEvent : commonEvents_) {
        for (const auto &event : commonEvent.second.events) {
            if (event == eventKey) {
                item = commonEvent.second;
                item.uid = GetUid(GetUserId());
                commonEvents.emplace_back(item);
                break;
            }
        }
    }
}

std::optional<InnerModuleInfo> InnerBundleInfo::GetInnerModuleInfoByModuleName(const std::string &moduleName) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        APP_LOGD("info.moduleName = %{public}s, moduleName= %{public}s",
            innerModuleInfo.second.moduleName.c_str(), moduleName.c_str());
        if (innerModuleInfo.second.moduleName == moduleName) {
            return innerModuleInfo.second;
        }
    }
    return std::nullopt;
}

std::optional<std::vector<HnpPackage>> InnerBundleInfo::GetInnerModuleInfoHnpInfo(const std::string &moduleName) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        if (!(innerModuleInfo.second.hnpPackages.empty())) {
            if (innerModuleInfo.second.moduleName == moduleName || moduleName == Constants::EMPTY_STRING) {
                return innerModuleInfo.second.hnpPackages;
            }
        }
    }
    return std::nullopt;
}

std::string InnerBundleInfo::GetInnerModuleInfoHnpPath(const std::string &moduleName) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        if (!(innerModuleInfo.second.hnpPackages.empty())) {
            if (innerModuleInfo.second.moduleName == moduleName) {
                return innerModuleInfo.second.moduleHnpsPath;
            }
        }
    }
    return "";
}

void InnerBundleInfo::GetModuleNames(std::vector<std::string> &moduleNames) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        moduleNames.emplace_back(innerModuleInfo.second.moduleName);
    }
}

std::string InnerBundleInfo::GetEventModuleName() const
{
    std::string moduleName;
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        moduleName.append(innerModuleInfo.second.moduleName).append(ServiceConstants::MODULE_NAME_SEPARATOR);
    }
    if (!moduleName.empty()) {
        moduleName.pop_back();
    }
    LOG_D(BMS_TAG_INSTALLER, "eventModuleNames : %{public}s", moduleName.c_str());
    return moduleName;
}

int32_t InnerBundleInfo::GetModuleSize() const
{
    return innerModuleInfos_.size();
}

void InnerBundleInfo::ResetBundleState(int32_t userId)
{
    if (userId == Constants::ALL_USERID) {
        for (auto& innerBundleUserInfo : innerBundleUserInfos_) {
            innerBundleUserInfo.second.bundleUserInfo.Reset();
        }

        return;
    }

    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        APP_LOGD("no this user %{public}s", key.c_str());
        return;
    }

    innerBundleUserInfos_.at(key).bundleUserInfo.Reset();
}

void InnerBundleInfo::RemoveInnerBundleUserInfo(int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    auto result = innerBundleUserInfos_.erase(key);
    if (result == 0) {
        APP_LOGE("remove userId:%{public}d key:%{public}s info failed", userId, key.c_str());
    }
    for (auto &innerModuleInfo : innerModuleInfos_) {
        DeleteModuleRemovable(innerModuleInfo.second.moduleName, userId);
    }
}

void InnerBundleInfo::AddInnerBundleUserInfo(
    const InnerBundleUserInfo& innerBundleUserInfo)
{
    auto& key = NameAndUserIdToKey(
        GetBundleName(), innerBundleUserInfo.bundleUserInfo.userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        innerBundleUserInfos_.emplace(key, innerBundleUserInfo);
        return;
    }

    innerBundleUserInfos_[key] = innerBundleUserInfo;
}

bool InnerBundleInfo::GetInnerBundleUserInfo(
    int32_t userId, InnerBundleUserInfo& innerBundleUserInfo) const
{
    if (userId == ServiceConstants::NOT_EXIST_USERID) {
        return true;
    }

    if (userId == Constants::ALL_USERID) {
        if (innerBundleUserInfos_.empty()) {
            return false;
        }

        innerBundleUserInfo = innerBundleUserInfos_.begin()->second;
        return true;
    }

    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return false;
    }

    innerBundleUserInfo = infoItem->second;
    if (innerBundleUserInfo.firstInstallTime == ServiceConstants::DEFAULT_FIRST_INSTALL_TIME) {
        innerBundleUserInfo.firstInstallTime = IsPreInstallApp() ?
            ServiceConstants::PREINSTALL_FIRST_INSTALL_TIME : innerBundleUserInfo.installTime;
    }
    return true;
}

bool InnerBundleInfo::GetInnerBundleUserInfo(
    int32_t userId, const InnerBundleUserInfo *&innerBundleUserInfoPtr) const
{
    if (userId == ServiceConstants::NOT_EXIST_USERID) {
        static const InnerBundleUserInfo defaultUserInfo;
        innerBundleUserInfoPtr = &defaultUserInfo;
        return true;
    }

    if (userId == Constants::ALL_USERID) {
        if (innerBundleUserInfos_.empty()) {
            return false;
        }

        innerBundleUserInfoPtr = &(innerBundleUserInfos_.begin()->second);
        return true;
    }

    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return false;
    }

    innerBundleUserInfoPtr = &(infoItem->second);

    return true;
}

bool InnerBundleInfo::HasInnerBundleUserInfo(int32_t userId) const
{
    if (userId == Constants::ALL_USERID || userId == Constants::ANY_USERID) {
        return !innerBundleUserInfos_.empty();
    }

    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    return infoItem != innerBundleUserInfos_.end();
}

void InnerBundleInfo::SetBundleInstallTime(const int64_t time, int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    infoItem->second.installTime = time;
    infoItem->second.updateTime = time;
}

void InnerBundleInfo::SetFirstInstallTime(const int64_t time, int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    infoItem->second.firstInstallTime = IsPreInstallApp() ? ServiceConstants::PREINSTALL_FIRST_INSTALL_TIME : time;
}

void InnerBundleInfo::SetAccessTokenId(uint32_t accessToken, const int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    infoItem->second.accessTokenId = accessToken;
}

void InnerBundleInfo::SetAccessTokenIdEx(
    const Security::AccessToken::AccessTokenIDEx accessTokenIdEx,
    const int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    infoItem->second.accessTokenId = accessTokenIdEx.tokenIdExStruct.tokenID;
    infoItem->second.accessTokenIdEx = accessTokenIdEx.tokenIDEx;
}

void InnerBundleInfo::SetAccessTokenIdExWithAppIndex(
    const Security::AccessToken::AccessTokenIDEx accessTokenIdEx,
    const int32_t userId, const int32_t appIndex)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    auto& userInfo = infoItem->second;
    std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;

    auto cloneKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    auto cloneItem = cloneInfos.find(cloneKey);
    if (cloneItem == cloneInfos.end()) {
        return;
    }
    cloneItem->second.accessTokenId = accessTokenIdEx.tokenIdExStruct.tokenID;
    cloneItem->second.accessTokenIdEx = accessTokenIdEx.tokenIDEx;
}

void InnerBundleInfo::UpdateCloneUid(const int32_t userId, const int32_t appIndex, const int32_t uid)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    auto& userInfo = infoItem->second;
    std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;
    auto cloneKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    auto cloneItem = cloneInfos.find(cloneKey);
    if (cloneItem == cloneInfos.end()) {
        return;
    }
    cloneItem->second.uid = uid;
    // appUid always mirrors uid (uid-to-userId migration owns any future split).
    cloneItem->second.appUid = uid;
}

void InnerBundleInfo::SetBundleUpdateTime(const int64_t time, int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        return;
    }

    infoItem->second.updateTime = time;
}

void InnerBundleInfo::SetBundleUpdateTimeForAllUser(const int64_t time)
{
    for (auto &userInfo : innerBundleUserInfos_) {
        userInfo.second.updateTime = time;
    }
}

bool InnerBundleInfo::IsAbilityEnabled(const AbilityInfo &abilityInfo, int32_t userId, int32_t appIndex) const
{
    return IsAbilityEnabled(abilityInfo.bundleName, abilityInfo.name, userId, appIndex);
}

bool InnerBundleInfo::IsAbilityEnabled(const std::string &bundleName, const std::string &abilityName,
    int32_t userId, int32_t appIndex) const
{
    APP_LOGD("IsAbilityEnabled bundleName:%{public}s, abilityName:%{public}s, userId:%{public}d",
        bundleName.c_str(), abilityName.c_str(), userId);
    if (userId == ServiceConstants::NOT_EXIST_USERID) {
        return true;
    }
    auto& key = NameAndUserIdToKey(bundleName, userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGW_NOFUNC("key:%{public}s not found", key.c_str());
        return false;
    }

    if (appIndex == 0 ||
        (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX && isDualModeCloneApp_)) {
        auto disabledAbilities = infoItem->second.bundleUserInfo.disabledAbilities;
        if (std::find(disabledAbilities.begin(), disabledAbilities.end(), abilityName)
            != disabledAbilities.end()) {
            APP_LOGW_NOFUNC("-n %{public}s -a %{public}s disabled",
                bundleName.c_str(), abilityName.c_str());
            return false;
        } else {
            return true;
        }
    }

    const std::map<std::string, InnerBundleCloneInfo> &mpCloneInfos = infoItem->second.cloneInfos;
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    if (mpCloneInfos.find(appIndexKey) == mpCloneInfos.end()) {
        APP_LOGW_NOFUNC("key:%{public}s not found", key.c_str());
        return false;
    }
    auto disabledAbilities = mpCloneInfos.at(appIndexKey).disabledAbilities;
    if (std::find(disabledAbilities.begin(), disabledAbilities.end(), abilityName)
        != disabledAbilities.end()) {
        APP_LOGW_NOFUNC("-n %{public}s -a %{public}s disabled",
            bundleName.c_str(), abilityName.c_str());
        return false;
    } else {
        return true;
    }
}

void InnerBundleInfo::SetOverlayModuleState(const std::string &moduleName, int32_t state, int32_t userId)
{
    APP_LOGD("start to set overlay moduleInfo state of module %{public}s", moduleName.c_str());
    if (overlayType_ == NON_OVERLAY_TYPE) {
        APP_LOGW("no overlay module");
        return;
    }
    for (auto &innerUserInfo : innerBundleUserInfos_) {
        if (innerUserInfo.second.bundleUserInfo.userId != userId) {
            continue;
        }

        auto &overlayStates = innerUserInfo.second.bundleUserInfo.overlayModulesState;
        bool isSetSucc = std::any_of(overlayStates.begin(), overlayStates.end(), [&moduleName, &state](auto &item) {
            if (item.find(moduleName + Constants::FILE_UNDERLINE) != std::string::npos) {
                item = moduleName + Constants::FILE_UNDERLINE + std::to_string(state);
                return true;
            }
            return false;
        });
        if (!isSetSucc) {
            APP_LOGD("no overlay module state info under user %{public}d", userId);
            overlayStates.emplace_back(moduleName + Constants::FILE_UNDERLINE + std::to_string(state));
        }
    }
}

void InnerBundleInfo::SetOverlayModuleState(const std::string &moduleName, int32_t state)
{
    APP_LOGD("start to set overlay moduleInfo state of module %{public}s", moduleName.c_str());
    if (overlayType_ == NON_OVERLAY_TYPE) {
        APP_LOGW("no overlay module");
        return;
    }
    for (auto &innerUserInfo : innerBundleUserInfos_) {
        auto &overlayStates = innerUserInfo.second.bundleUserInfo.overlayModulesState;
        bool isSetSucc = std::any_of(overlayStates.begin(), overlayStates.end(), [&moduleName, &state](auto &item) {
            if (item.find(moduleName + Constants::FILE_UNDERLINE) != std::string::npos) {
                item = moduleName + Constants::FILE_UNDERLINE + std::to_string(state);
                return true;
            }
            return false;
        });
        if (!isSetSucc) {
            overlayStates.emplace_back(moduleName + Constants::FILE_UNDERLINE + std::to_string(state));
        }
    }
}

bool InnerBundleInfo::GetOverlayModuleState(const std::string &moduleName, int32_t userId, int32_t &state) const
{
    APP_LOGD("start to get overlay state of moduleName:%{public}s, userId:%{public}d", moduleName.c_str(), userId);
    if (userId == ServiceConstants::NOT_EXIST_USERID) {
        APP_LOGE("invalid userId %{public}d", userId);
        return false;
    }
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("no userInfo under userId %{public}d", userId);
        return false;
    }

    auto overlayModulesState = infoItem->second.bundleUserInfo.overlayModulesState;
    if (overlayModulesState.empty()) {
        APP_LOGE("no overlay module installed under userId %{public}d", userId);
        return false;
    }
    for (const auto &item : overlayModulesState) {
        auto pos = item.find(moduleName + Constants::FILE_UNDERLINE);
        if (pos == std::string::npos) {
            continue;
        }
        return OHOS::StrToInt(item.substr(moduleName.length() + 1), state);
    }
    APP_LOGE("no overlay module installed under userId %{public}d", userId);
    return false;
}

void InnerBundleInfo::ClearOverlayModuleStates(const std::string &moduleName)
{
    // delete overlay module state
    for (auto &innerUserInfo : innerBundleUserInfos_) {
        auto &overlayStates = innerUserInfo.second.bundleUserInfo.overlayModulesState;
        auto iter = std::find_if(overlayStates.begin(), overlayStates.end(), [&moduleName](const auto &item) {
            if (item.find(moduleName + Constants::FILE_UNDERLINE) != std::string::npos) {
                return true;
            }
            return false;
        });
        if (iter != overlayStates.end()) {
            overlayStates.erase(iter);
        }
    }
}

ErrCode InnerBundleInfo::IsAbilityEnabledV9(const AbilityInfo &abilityInfo,
    int32_t userId, bool &isEnable, int32_t appIndex) const
{
    APP_LOGD("IsAbilityEnabled bundleName:%{public}s, userId:%{public}d", abilityInfo.bundleName.c_str(), userId);
    if (userId == ServiceConstants::NOT_EXIST_USERID) {
        isEnable = true;
        return ERR_OK;
    }
    auto& key = NameAndUserIdToKey(abilityInfo.bundleName, userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGW_NOFUNC("key:%{public}s not found", key.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (appIndex == 0) {
        auto disabledAbilities = infoItem->second.bundleUserInfo.disabledAbilities;
        if (std::find(disabledAbilities.begin(), disabledAbilities.end(), abilityInfo.name)
            != disabledAbilities.end()) {
            APP_LOGW_NOFUNC("-n %{public}s -a %{public}s disabled",
                abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
            isEnable = false;
        } else {
            isEnable = true;
        }
        return ERR_OK;
    } else if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        if (isDualModeCloneApp_) {
            auto disabledAbilities = infoItem->second.bundleUserInfo.disabledAbilities;
            if (std::find(disabledAbilities.begin(), disabledAbilities.end(), abilityInfo.name)
                != disabledAbilities.end()) {
                APP_LOGW_NOFUNC("-n %{public}s -a %{public}s disabled",
                    abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
                isEnable = false;
            } else {
                isEnable = true;
            }
            return ERR_OK;
        } else {
            APP_LOGE("appIndex %{public}d is only for dual-mode clone app", appIndex);
            return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
        }
    }
    const std::map<std::string, InnerBundleCloneInfo> &mpCloneInfos = infoItem->second.cloneInfos;
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    if (mpCloneInfos.find(appIndexKey) == mpCloneInfos.end()) {
        APP_LOGW_NOFUNC("key:%{public}s not found", key.c_str());
        return ERR_APPEXECFWK_CLONE_QUERY_NO_CLONE_APP;
    }
    auto disabledAbilities = mpCloneInfos.at(appIndexKey).disabledAbilities;
    if (std::find(disabledAbilities.begin(), disabledAbilities.end(), abilityInfo.name)
        != disabledAbilities.end()) {
        APP_LOGW_NOFUNC("-n %{public}s -a %{public}s disabled",
            abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
        isEnable = false;
    } else {
        isEnable = true;
    }
    return ERR_OK;
}

ErrCode InnerBundleInfo::SetAbilityEnabled(
    const std::string &moduleName, const std::string &abilityName, bool isEnabled, int32_t userId)
{
    APP_LOGD("SetAbilityEnabled : %{public}s, %{public}s, %{public}d",
        moduleName.c_str(), abilityName.c_str(), userId);
    for (const auto &ability : baseAbilityInfos_) {
        if ((ability.second.name == abilityName) &&
            (moduleName.empty() || (ability.second.moduleName == moduleName))) {
            auto &key = NameAndUserIdToKey(GetBundleName(), userId);
            auto infoItem = innerBundleUserInfos_.find(key);
            if (infoItem == innerBundleUserInfos_.end()) {
                APP_LOGE("SetAbilityEnabled find innerBundleUserInfo failed");
                return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
            }

            auto iter = std::find(infoItem->second.bundleUserInfo.disabledAbilities.begin(),
                                  infoItem->second.bundleUserInfo.disabledAbilities.end(),
                                  abilityName);
            if (iter != infoItem->second.bundleUserInfo.disabledAbilities.end()) {
                if (isEnabled) {
                    infoItem->second.bundleUserInfo.disabledAbilities.erase(iter);
                }
            } else {
                if (!isEnabled) {
                    infoItem->second.bundleUserInfo.disabledAbilities.push_back(abilityName);
                }
            }
            return ERR_OK;
        }
    }
    APP_LOGE("SetAbilityEnabled find abilityInfo failed");
    return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
}

ErrCode InnerBundleInfo::SetCloneAbilityEnabled(const std::string &moduleName, const std::string &abilityName,
    bool isEnabled, int32_t userId, int32_t appIndex)
{
    APP_LOGD("SetAbilityEnabled : %{public}s, %{public}s, %{public}d for appIndex %{public}d",
        moduleName.c_str(), abilityName.c_str(), userId, appIndex);
    for (const auto &ability : baseAbilityInfos_) {
        if ((ability.second.name == abilityName) &&
            (moduleName.empty() || (ability.second.moduleName == moduleName))) {
            auto &key = NameAndUserIdToKey(GetBundleName(), userId);
            auto infoItem = innerBundleUserInfos_.find(key);
            if (infoItem == innerBundleUserInfos_.end()) {
                APP_LOGE("SetAbilityEnabled find innerBundleUserInfo failed");
                return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
            }

            auto cloneIter = infoItem->second.cloneInfos.find(std::to_string(appIndex));
            if (cloneIter == infoItem->second.cloneInfos.end()) {
                APP_LOGW("appIndex %{public}d invalid", appIndex);
                return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX;
            }

            auto iter = std::find(cloneIter->second.disabledAbilities.begin(),
                                  cloneIter->second.disabledAbilities.end(),
                                  abilityName);
            if (iter != cloneIter->second.disabledAbilities.end() && isEnabled) {
                cloneIter->second.disabledAbilities.erase(iter);
            }
            if (iter == cloneIter->second.disabledAbilities.end() && !isEnabled) {
                cloneIter->second.disabledAbilities.push_back(abilityName);
            }
            return ERR_OK;
        }
    }
    APP_LOGW("SetCloneAbilityEnabled find abilityInfo failed");
    return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
}

void InnerBundleInfo::RemoveDuplicateName(std::vector<std::string> &name) const
{
    std::sort(name.begin(), name.end());
    auto iter = std::unique(name.begin(), name.end());
    name.erase(iter, name.end());
}

void InnerBundleInfo::SetInnerModuleNeedDelete(const std::string &moduleName, const bool needDelete)
{
    if (innerModuleInfos_.find(moduleName) == innerModuleInfos_.end()) {
        APP_LOGE("innerBundleInfo does not contain the module module %{public}s", moduleName.c_str());
        return;
    }
    innerModuleInfos_.at(moduleName).needDelete = needDelete;
}

bool InnerBundleInfo::GetInnerModuleNeedDelete(const std::string &moduleName)
{
    if (innerModuleInfos_.find(moduleName) == innerModuleInfos_.end()) {
        APP_LOGE("innerBundleInfo does not contain the module %{public}s", moduleName.c_str());
        return true;
    }
    return innerModuleInfos_.at(moduleName).needDelete;
}

std::vector<DefinePermission> InnerBundleInfo::GetAllDefinePermissions() const
{
    std::vector<DefinePermission> definePermissions;
    for (const auto &info : innerModuleInfos_) {
        if (info.second.needDelete) {
            continue;
        }
        std::transform(info.second.definePermissions.begin(),
            info.second.definePermissions.end(),
            std::back_inserter(definePermissions),
            [](const auto &p) { return p; });
    }
    if (!definePermissions.empty()) {
        std::sort(definePermissions.begin(), definePermissions.end(),
            [](DefinePermission defPermA, DefinePermission defPermB) {
                return defPermA.name < defPermB.name;
            });
        auto iter = std::unique(definePermissions.begin(), definePermissions.end(),
            [](DefinePermission defPermA, DefinePermission defPermB) {
                return defPermA.name == defPermB.name;
            });
        definePermissions.erase(iter, definePermissions.end());
    }
    return definePermissions;
}

std::vector<RequestPermission> InnerBundleInfo::GetAllRequestPermissions() const
{
    std::unordered_map<std::string, std::string> moduleNameMap;
    std::vector<RequestPermission> requestPermissions;
    for (const auto &info : innerModuleInfos_) {
        if (info.second.needDelete) {
            continue;
        }
        auto modulePermissions = ToRequestPermissions(info.second.bundlePermissions, info.second.moduleName);
        for (auto &item : modulePermissions) {
            if (moduleNameMap.find(item.moduleName) == moduleNameMap.end()) {
                moduleNameMap[item.moduleName] = info.second.distro.moduleType;
            }
            requestPermissions.push_back(std::move(item));
        }
    }
    if (!requestPermissions.empty()) {
        InnerProcessRequestPermissions(moduleNameMap, requestPermissions);
    }
    return requestPermissions;
}

void InnerBundleInfo::InnerProcessRequestPermissions(
    const std::unordered_map<std::string, std::string> &moduleNameMap,
    std::vector<RequestPermission> &requestPermissions) const
{
    std::map<std::string, RequestPermission> permissionMap;
    for (const auto &item : requestPermissions) {
        auto iter = permissionMap.find(item.name);
        if (iter == permissionMap.end()) {
            permissionMap[item.name] = item;
        } else {
            if (ShouldReplacePermission(iter->second, item, moduleNameMap)) {
                permissionMap[item.name] = item;
            }
        }
    }
    requestPermissions.clear();
    for (const auto &item : permissionMap) {
        requestPermissions.emplace_back(item.second);
    }
}

bool InnerBundleInfo::ShouldReplacePermission(
    const RequestPermission &oldPermission, const RequestPermission &newPermission,
    const std::unordered_map<std::string, std::string> &moduleNameTypeMap) const
{
    if (oldPermission.name != newPermission.name) {
        return false;
    }
    std::string oldType;
    std::string newType;
    auto iter = moduleNameTypeMap.find(oldPermission.moduleName);
    if (iter != moduleNameTypeMap.end()) {
        oldType = iter->second;
    }
    iter = moduleNameTypeMap.find(newPermission.moduleName);
    if (iter != moduleNameTypeMap.end()) {
        newType = iter->second;
    }
    if (oldPermission.reasonId == 0) {
        if (newPermission.reasonId != 0) {
            return true;
        }
        if (newType == Profile::MODULE_TYPE_ENTRY) {
            return true;
        }
        return false;
    }
    if (newPermission.reasonId != 0) {
        if (oldType != Profile::MODULE_TYPE_ENTRY) {
            if (newType == Profile::MODULE_TYPE_ENTRY || newPermission.reasonId > oldPermission.reasonId) {
                return true;
            }
        } else {
            if (newType == Profile::MODULE_TYPE_ENTRY && newPermission.reasonId > oldPermission.reasonId) {
                return true;
            }
        }
    }
    return false;
}

ErrCode InnerBundleInfo::SetApplicationEnabled(bool enabled, const std::string &caller, int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("SetApplicationEnabled not find:%{public}s bundleUserInfo in userId: %{public}d",
            GetBundleName().c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    infoItem->second.bundleUserInfo.enabled = enabled;
    if (!caller.empty()) {
        infoItem->second.bundleUserInfo.setEnabledCaller = caller;
    }
    return ERR_OK;
}

ErrCode InnerBundleInfo::SetCloneApplicationEnabled(bool enabled, int32_t appIndex, const std::string &caller,
    int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE_NOFUNC("SetCloneApplicationEnabled not find:%{public}s bundleUserInfo in userId:%{public}d",
            GetBundleName().c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    auto iter = infoItem->second.cloneInfos.find(std::to_string(appIndex));
    if (iter == infoItem->second.cloneInfos.end()) {
        APP_LOGE_NOFUNC("SetCloneApplicationEnabled not find:%{public}d appIndex in userId:%{public}d",
            appIndex, userId);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    iter->second.enabled = enabled;
    iter->second.setEnabledCaller = caller;
    return ERR_OK;
}

ErrCode InnerBundleInfo::SetBundleFirstLaunch(bool isBundleFirstLaunched, int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE_NOFUNC("SetBundleFirstLaunch not find:%{public}s bundleUserInfo in userId:%{public}d",
            GetBundleName().c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    infoItem->second.isBundleFirstLaunched = isBundleFirstLaunched;
    return ERR_OK;
}

ErrCode InnerBundleInfo::SetCloneBundleFirstLaunch(bool isBundleFirstLaunched, int32_t appIndex, int32_t userId)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE_NOFUNC("SetCloneBundleFirstLaunch not find:%{public}s bundleUserInfo in userId:%{public}d",
            GetBundleName().c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    auto iter = infoItem->second.cloneInfos.find(std::to_string(appIndex));
    if (iter == infoItem->second.cloneInfos.end()) {
        APP_LOGE_NOFUNC("SetCloneBundleFirstLaunch not find:%{public}d appIndex in userId:%{public}d",
            appIndex, userId);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    iter->second.isBundleFirstLaunched = isBundleFirstLaunched;
    return ERR_OK;
}

const std::string InnerBundleInfo::GetCurModuleName() const
{
    if (innerModuleInfos_.find(currentPackage_) != innerModuleInfos_.end()) {
        return innerModuleInfos_.at(currentPackage_).moduleName;
    }

    return Constants::EMPTY_STRING;
}

bool InnerBundleInfo::IsBundleCrossAppSharedConfig() const
{
    for (const auto &info : innerModuleInfos_) {
        if (!info.second.crossAppSharedConfig.empty()) {
            return true;
        }
    }
    return false;
}

bool InnerBundleInfo::IsBundleRemovable() const
{
    if (IsPreInstallApp()) {
        APP_LOGE("PreInstallApp should not be cleaned");
        return false;
    }

    for (const auto &innerModuleInfo : innerModuleInfos_) {
        if (!innerModuleInfo.second.installationFree) {
            return false;
        }

        for (const auto &stateIter : innerModuleInfo.second.isRemovable) {
            if (!stateIter.second) {
                return false;
            }
        }

        for (const auto &stateIter : innerModuleInfo.second.isRemovableSet) {
            if (!stateIter.empty()) {
                return false;
            }
        }
    }
    return true;
}

int64_t InnerBundleInfo::GetLastInstallationTime() const
{
    int64_t installTime = 0;
    for (const auto &innerBundleUserInfo : innerBundleUserInfos_) {
        installTime = innerBundleUserInfo.second.updateTime > installTime ?
            innerBundleUserInfo.second.updateTime : installTime;
    }

    return installTime;
}

bool InnerBundleInfo::GetRemovableModules(std::vector<std::string> &moduleToDelete) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        if (!innerModuleInfo.second.installationFree) {
            continue;
        }

        bool canDelete = true;
        for (const auto &stateIter : innerModuleInfo.second.isRemovable) {
            if (!stateIter.second) {
                canDelete = false;
                break;
            }
        }

        if (canDelete) {
            moduleToDelete.emplace_back(innerModuleInfo.second.moduleName);
        }
    }

    return !moduleToDelete.empty();
}

bool InnerBundleInfo::GetFreeInstallModules(std::vector<std::string> &freeInstallModule) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        if (!innerModuleInfo.second.installationFree) {
            continue;
        }

        freeInstallModule.emplace_back(innerModuleInfo.second.moduleName);
    }

    return !freeInstallModule.empty();
}

bool InnerBundleInfo::IsRemovableSet(const InnerModuleInfo &innerInfo, int32_t userId) const
{
    std::string userIdStr = std::to_string(userId);
    APP_LOGD("isRemovableSet size:%{public}zu", innerInfo.isRemovableSet.size());

    for (const auto &item : innerInfo.isRemovableSet) {
        size_t pos = item.rfind(Constants::UID_SEPARATOR);
        if (pos != std::string::npos) {
            std::string suffix = item.substr(pos + 1);
            if (suffix == userIdStr) {
                APP_LOGD("userId:%{public}d exist moduleName:%{public}s item:%{public}s", userId,
                    innerInfo.moduleName.c_str(), item.c_str());
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::IsUserExistModule(const std::string &moduleName, int32_t userId) const
{
    APP_LOGD("userId:%{public}d moduleName:%{public}s", userId, moduleName.c_str());
    auto modInfoItem = GetInnerModuleInfoByModuleName(moduleName);
    if (!modInfoItem) {
        APP_LOGE("get InnerModuleInfo by moduleName(%{public}s) failed", moduleName.c_str());
        return false;
    }

    if (IsRemovableSet(modInfoItem.value(), userId)) {
        return true;
    }

    auto item = modInfoItem->isRemovable.find(std::to_string(userId));
    if (item == modInfoItem->isRemovable.end()) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "-u %{public}d has not -m %{public}s", userId, moduleName.c_str());
        return false;
    }

    APP_LOGD("userId:%{public}d exist moduleName:%{public}s", userId, moduleName.c_str());
    return true;
}

ErrCode InnerBundleInfo::IsModuleRemovable(
    const std::string &moduleName, int32_t userId, bool &isRemovable) const
{
    APP_LOGD("userId:%{public}d moduleName:%{public}s", userId, moduleName.c_str());
    auto modInfoItem = GetInnerModuleInfoByModuleName(moduleName);
    if (!modInfoItem) {
        APP_LOGE("get InnerModuleInfo by moduleName(%{public}s) failed", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }

    const BundleType bundleType = GetApplicationBundleType();
    if (bundleType != BundleType::ATOMIC_SERVICE) {
        isRemovable = false;
        APP_LOGD("bundle type %{public}d is not ATOMIC_SERVICE", static_cast<int>(bundleType));
        return ERR_OK;
    }

    if (IsRemovableSet(modInfoItem.value(), userId)) {
        isRemovable = false;
        return ERR_OK;
    }

    auto item = modInfoItem->isRemovable.find(std::to_string(userId));
    if (item == modInfoItem->isRemovable.end()) {
        APP_LOGW("userId:%{public}d not moduleName:%{public}s", userId, moduleName.c_str());
        isRemovable = true;
        return ERR_OK;
    }

    isRemovable = item->second;
    APP_LOGD("userId:%{public}d, moduleName:%{public}s, isRemovable:%{public}d,",
        userId, moduleName.c_str(), isRemovable);
    return ERR_OK;
}

bool InnerBundleInfo::AddModuleRemovableInfo(
    InnerModuleInfo &info, const std::string &stringUserId, bool isEnable) const
{
    auto item = info.isRemovable.find(stringUserId);
    if (item == info.isRemovable.end()) {
        auto result = info.isRemovable.try_emplace(stringUserId, isEnable);
        if (!result.second) {
            APP_LOGE("add userId:%{public}s isRemovable:%{public}d failed", stringUserId.c_str(), isEnable);
            return false;
        }

        APP_LOGD("add userId:%{public}s isRemovable:%{public}d into map", stringUserId.c_str(), isEnable);
        return true;
    }

    item->second = isEnable;
    APP_LOGD("set userId:%{public}s isEnable:%{public}d ok", stringUserId.c_str(), isEnable);
    return true;
}

bool InnerBundleInfo::SetModuleRemovable(const std::string &moduleName, bool isEnable, int32_t userId)
{
    std::string stringUserId = std::to_string(userId);
    APP_LOGD("userId:%{public}d moduleName:%{public}s isEnable:%{public}d", userId, moduleName.c_str(), isEnable);
    for (auto &innerModuleInfo : innerModuleInfos_) {
        if (innerModuleInfo.second.moduleName == moduleName) {
            return AddModuleRemovableInfo(innerModuleInfo.second, stringUserId, isEnable);
        }
    }

    return false;
}

void InnerBundleInfo::SetModuleRemovableSet(
    const std::string &moduleName, bool isEnable, const int32_t userId, const std::string &callingBundleName)
{
    auto moduleIter = innerModuleInfos_.find(moduleName);
    if (moduleIter == innerModuleInfos_.end()) {
        return;
    }
    std::string stringUserId = std::to_string(userId);
    std::string callingNameUid = callingBundleName + Constants::UID_SEPARATOR + stringUserId;
    InnerModuleInfo &innerModuleInfo = moduleIter->second;
    if (!isEnable) {
        APP_LOGD("userId:%{public}d callingNameUid:%{public}s", userId, callingNameUid.c_str());
        innerModuleInfo.isRemovableSet.insert(callingNameUid);
    } else {
        APP_LOGD("Delete isRemovableSet item: %{public}s", callingNameUid.c_str());
        innerModuleInfo.isRemovableSet.erase(callingNameUid);
    }
}
ErrCode InnerBundleInfo::UpdateAppEncryptedStatus(const std::string &bundleName, bool isExisted, int32_t appIndex)
{
    APP_LOGI_NOFUNC("update encrypted key %{public}s %{public}d %{public}d", bundleName.c_str(), isExisted, appIndex);
    if (isExisted) {
        // Set the second bit to 1
        SetApplicationReservedFlag(static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_KEY_EXISTED));
    } else {
        // Set the second bit to 0
        ClearApplicationReservedFlag(static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_KEY_EXISTED));
    }
    return ERR_OK;
}

void InnerBundleInfo::DeleteModuleRemovableInfo(InnerModuleInfo &info, const std::string &stringUserId)
{
    for (auto it = info.isRemovableSet.begin(); it != info.isRemovableSet.end();) {
        const std::string &item = *it;
        size_t pos = item.rfind(Constants::UID_SEPARATOR);
        if (pos != std::string::npos && item.substr(pos + 1) == stringUserId) {
            APP_LOGD("Delete isRemovableSet item: %s", item.c_str());
            it = info.isRemovableSet.erase(it);
        } else {
            ++it;
        }
    }
    auto item = info.isRemovable.find(stringUserId);
    if (item == info.isRemovable.end()) {
        return;
    }
    APP_LOGD("bundleName:%{public}s moduleName:%{public}s isRemovableSet number:%{public}zu",
        info.name.c_str(), info.moduleName.c_str(), info.isRemovableSet.size());
    info.isRemovable.erase(stringUserId);
}

void InnerBundleInfo::DeleteModuleRemovable(const std::string &moduleName, int32_t userId)
{
    std::string stringUserId = std::to_string(userId);
    APP_LOGD("userId:%{public}d moduleName:%{public}s", userId, moduleName.c_str());
    for (auto &innerModuleInfo : innerModuleInfos_) {
        if (innerModuleInfo.second.moduleName == moduleName) {
            DeleteModuleRemovableInfo(innerModuleInfo.second, stringUserId);
            return;
        }
    }
}

ErrCode InnerBundleInfo::SetModuleUpgradeFlag(std::string moduleName, int32_t upgradeFlag)
{
    APP_LOGD("moduleName= %{public}s, upgradeFlag = %{public}d", moduleName.c_str(), upgradeFlag);
    for (auto &innerModuleInfo : innerModuleInfos_) {
        if (innerModuleInfo.second.moduleName == moduleName) {
            innerModuleInfo.second.upgradeFlag = upgradeFlag;
            return ERR_OK;
        }
    }
    return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
}

int32_t InnerBundleInfo::GetModuleUpgradeFlag(std::string moduleName) const
{
    auto moduleInfo = GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo) {
        APP_LOGE("get InnerModuleInfo by moduleName(%{public}s) failed", moduleName.c_str());
        return UpgradeFlag::NOT_UPGRADE;
    }
    APP_LOGD("innerModuleInfo.upgradeFlag : %{public}d", moduleInfo->upgradeFlag);
    return moduleInfo->upgradeFlag;
}

int32_t InnerBundleInfo::GetResponseUserId(int32_t requestUserId) const
{
    if (innerBundleUserInfos_.empty()) {
        APP_LOGD("user map is empty");
        return Constants::INVALID_USERID;
    }

    if (requestUserId == Constants::ANY_USERID) {
        return innerBundleUserInfos_.begin()->second.bundleUserInfo.userId;
    }

    if (HasInnerBundleUserInfo(requestUserId)) {
        return requestUserId;
    }

    if (requestUserId < Constants::START_USERID) {
        APP_LOGD("requestUserId(%{public}d) less than start userId", requestUserId);
        return Constants::INVALID_USERID;
    }

    int32_t responseUserId = Constants::INVALID_USERID;
    for (const auto &innerBundleUserInfo : innerBundleUserInfos_) {
        if (innerBundleUserInfo.second.bundleUserInfo.userId < Constants::START_USERID) {
            responseUserId = innerBundleUserInfo.second.bundleUserInfo.userId;
            break;
        }
    }

    APP_LOGD("requestUserId(%{public}d) and responseUserId(%{public}d)", requestUserId, responseUserId);
    return responseUserId;
}

bool InnerBundleInfo::GetDependentModuleNames(const std::string &moduleName,
    std::vector<std::string> &dependentModuleNames) const
{
    for (auto iter = innerModuleInfos_.begin(); iter != innerModuleInfos_.end(); ++iter) {
        if (iter->second.moduleName == moduleName) {
            for (const auto &dependency : iter->second.dependencies) {
                dependentModuleNames.push_back(dependency.moduleName);
            }
            return true;
        }
    }
    APP_LOGE("GetDependentModuleNames not find module %{public}s", moduleName.c_str());
    return false;
}

bool InnerBundleInfo::GetAllDependentModuleNames(const std::string &moduleName,
    std::vector<std::string> &dependentModuleNames) const
{
    if (!GetDependentModuleNames(moduleName, dependentModuleNames)) {
        return false;
    }
    std::deque<std::string> moduleDeque;
    std::copy(dependentModuleNames.begin(), dependentModuleNames.end(), std::back_inserter(moduleDeque));
    dependentModuleNames.clear();
    while (!moduleDeque.empty()) {
        std::string name = moduleDeque.front();
        moduleDeque.pop_front();
        if (std::find(dependentModuleNames.begin(), dependentModuleNames.end(), name) == dependentModuleNames.end()) {
            dependentModuleNames.push_back(name);
            std::vector<std::string> tempModuleNames;
            if (GetDependentModuleNames(name, tempModuleNames)) {
                std::copy(tempModuleNames.begin(), tempModuleNames.end(), std::back_inserter(moduleDeque));
            }
        }
    }
    return true;
}

std::string InnerBundleInfo::GetMainAbility() const
{
    AbilityInfo abilityInfo;
    GetMainAbilityInfo(abilityInfo);
    return abilityInfo.name;
}

std::string InnerBundleInfo::GetEntryAbilityKey() const
{
    std::string key;
    for (const auto& item : innerModuleInfos_) {
        key = item.second.entryAbilityKey;
        if (!key.empty() && (baseAbilityInfos_.count(key) != 0)) {
            if (item.second.isEntry) {
                return key;
            }
        }
    }
    return key;
}

void InnerBundleInfo::GetMainAbilityInfo(AbilityInfo &abilityInfo) const
{
    for (const auto& item : innerModuleInfos_) {
        const std::string& key = item.second.entryAbilityKey;
        if (!key.empty() && (baseAbilityInfos_.count(key) != 0)) {
            abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(baseAbilityInfos_.at(key));
            // dual-mode: ability infos of a dual-mode clone record carry appIndex 10000
            if (isDualModeCloneApp_) {
                abilityInfo.appIndex = appIndex_;
            }
            if (item.second.isEntry) {
                return;
            }
        }
    }
}

bool InnerBundleInfo::HasEntry() const
{
    return std::any_of(innerModuleInfos_.begin(), innerModuleInfos_.end(), [](const auto &item) {
            return item.second.isEntry;
        });
}

bool InnerBundleInfo::HasAppSkill() const
{
    return std::any_of(innerModuleInfos_.begin(), innerModuleInfos_.end(), [](const auto &item) {
            return !item.second.skillProfiles.empty();
        });
}

bool InnerBundleInfo::IsHsp() const
{
    if (!innerModuleInfos_.empty()) {
        return std::all_of(innerModuleInfos_.begin(), innerModuleInfos_.end(), [](const auto &item) {
            return item.second.distro.moduleType == Profile::MODULE_TYPE_SHARED;
        });
    }
    return false;
}

void InnerBundleInfo::SetAppDistributionType(const std::string &appDistributionType)
{
    baseApplicationInfo_->appDistributionType = appDistributionType;
}

std::string InnerBundleInfo::GetAppDistributionType() const
{
    return baseApplicationInfo_->appDistributionType;
}

void InnerBundleInfo::SetNotarizationCredentialStatus(int32_t notarizationCredentialStatus)
{
    baseApplicationInfo_->notarizationCredentialStatus = notarizationCredentialStatus;
}

int32_t InnerBundleInfo::GetNotarizationCredentialStatus() const
{
    return baseApplicationInfo_->notarizationCredentialStatus;
}

void InnerBundleInfo::SetAppProvisionType(const std::string &appProvisionType)
{
    baseApplicationInfo_->appProvisionType = appProvisionType;
}

std::string InnerBundleInfo::GetAppProvisionType() const
{
    return baseApplicationInfo_->appProvisionType;
}

void InnerBundleInfo::SetAppCrowdtestDeadline(int64_t crowdtestDeadline)
{
    baseApplicationInfo_->crowdtestDeadline = crowdtestDeadline;
}

int64_t InnerBundleInfo::GetAppCrowdtestDeadline() const
{
    return baseApplicationInfo_->crowdtestDeadline;
}

std::vector<std::string> InnerBundleInfo::GetDistroModuleName() const
{
    std::vector<std::string> moduleVec;
    for (const auto &item : innerModuleInfos_) {
        moduleVec.push_back(item.second.moduleName);
    }
    return moduleVec;
}

std::string InnerBundleInfo::GetModuleNameByPackage(const std::string &packageName) const
{
    auto it = innerModuleInfos_.find(packageName);
    if (it == innerModuleInfos_.end()) {
        return Constants::EMPTY_STRING;
    }
    return it->second.moduleName;
}

std::string InnerBundleInfo::GetModuleTypeByPackage(const std::string &packageName) const
{
    auto it = innerModuleInfos_.find(packageName);
    if (it == innerModuleInfos_.end()) {
        return Constants::EMPTY_STRING;
    }
    return it->second.distro.moduleType;
}

AppQuickFix InnerBundleInfo::GetAppQuickFix() const
{
    return baseApplicationInfo_->appQuickFix;
}

void InnerBundleInfo::SetAppQuickFix(const AppQuickFix &appQuickFix)
{
    baseApplicationInfo_->appQuickFix = appQuickFix;
    if (appQuickFix.deployedAppqfInfo.hqfInfos.empty() && appQuickFix.deployingAppqfInfo.hqfInfos.empty()) {
        baseApplicationInfo_->appQuickFix.bundleName = Constants::EMPTY_STRING;
        baseApplicationInfo_->appQuickFix.versionCode = 0;
        baseApplicationInfo_->appQuickFix.versionName = Constants::EMPTY_STRING;
    }
    SetQuickFixHqfInfos(appQuickFix.deployedAppqfInfo.hqfInfos);
}

std::vector<HqfInfo> InnerBundleInfo::GetQuickFixHqfInfos() const
{
    return hqfInfos_;
}

void InnerBundleInfo::SetQuickFixHqfInfos(const std::vector<HqfInfo> &hqfInfos)
{
    hqfInfos_ = hqfInfos;
}

bool InnerBundleInfo::FetchNativeSoAttrs(
    const std::string &requestPackage, std::string &cpuAbi, std::string &nativeLibraryPath) const
{
    auto moduleIter = innerModuleInfos_.find(requestPackage);
    if (moduleIter == innerModuleInfos_.end()) {
        APP_LOGE("requestPackage(%{public}s) not exist", requestPackage.c_str());
        return false;
    }

    auto &moduleInfo = moduleIter->second;
    if (!moduleInfo.compressNativeLibs) {
        cpuAbi = moduleInfo.cpuAbi;
        nativeLibraryPath = moduleInfo.nativeLibraryPath;
        return !nativeLibraryPath.empty();
    }

    if (moduleInfo.isLibIsolated) {
        cpuAbi = moduleInfo.cpuAbi;
        nativeLibraryPath = moduleInfo.nativeLibraryPath;
    } else {
        cpuAbi = baseApplicationInfo_->cpuAbi;
        nativeLibraryPath = baseApplicationInfo_->nativeLibraryPath;
    }

    return !nativeLibraryPath.empty();
}

bool InnerBundleInfo::IsLibIsolated(const std::string &moduleName) const
{
    auto moduleInfo = GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo) {
        APP_LOGE("Get moduleInfo(%{public}s) failed", moduleName.c_str());
        return false;
    }

    return moduleInfo->isLibIsolated;
}

std::vector<std::string> InnerBundleInfo::GetDeviceType(const std::string &packageName) const
{
    auto it = innerModuleInfos_.find(packageName);
    if (it == innerModuleInfos_.end()) {
        APP_LOGW("%{public}s not existed", packageName.c_str());
        return std::vector<std::string>();
    }
    return innerModuleInfos_.at(packageName).deviceTypes;
}

std::map<std::string, std::vector<std::string>> InnerBundleInfo::GetRequiredDeviceFeatures(
    const std::string &packageName) const
{
    auto it = innerModuleInfos_.find(packageName);
    if (it == innerModuleInfos_.end()) {
        APP_LOGW("%{public}s not existed", packageName.c_str());
        return {};
    }
    return innerModuleInfos_.at(packageName).requiredDeviceFeatures;
}

void InnerBundleInfo::AddApplyQuickFixFrequency()
{
    ++applyQuickFixFrequency_;
}

int32_t InnerBundleInfo::GetApplyQuickFixFrequency() const
{
    return applyQuickFixFrequency_;
}

void InnerBundleInfo::ResetApplyQuickFixFrequency()
{
    applyQuickFixFrequency_ = 0;
}

std::vector<uint32_t> InnerBundleInfo::GetAllHspVersion() const
{
    std::vector<uint32_t> versionCodes;
    for (const auto &[moduleName, modules] : innerSharedModuleInfos_) {
        for (const auto &module : modules) {
            if (std::find(versionCodes.begin(), versionCodes.end(), module.versionCode) == versionCodes.end()) {
                versionCodes.emplace_back(module.versionCode);
            }
        }
    }
    return versionCodes;
}

void InnerBundleInfo::DeleteHspModuleByVersion(int32_t versionCode)
{
    for (auto modulesIt = innerSharedModuleInfos_.begin(); modulesIt != innerSharedModuleInfos_.end();) {
        auto &modules = modulesIt->second;
        auto removed = std::remove_if(modules.begin(), modules.end(), [versionCode](const InnerModuleInfo &module) {
            return module.versionCode == static_cast<uint32_t>(versionCode);
        });
        modules.erase(removed, modules.end());
        ResetAlternateModuleState(modulesIt->first, static_cast<uint32_t>(versionCode));
        if (modules.empty()) {
            modulesIt = innerSharedModuleInfos_.erase(modulesIt);
        } else {
            ++modulesIt;
        }
    }
}

ErrCode InnerBundleInfo::GetProxyDataInfos(
    const std::string &moduleName, std::vector<ProxyData> &proxyDatas) const
{
    if (moduleName == Constants::EMPTY_STRING) {
        GetAllProxyDataInfos(proxyDatas);
        return ERR_OK;
    }
    auto moduleIt = std::find_if(innerModuleInfos_.begin(), innerModuleInfos_.end(), [&moduleName](const auto &info) {
        return info.second.moduleName == moduleName;
    });
    if (moduleIt != innerModuleInfos_.end()) {
        proxyDatas.insert(
            proxyDatas.end(), moduleIt->second.proxyDatas.begin(), moduleIt->second.proxyDatas.end());
    } else {
        APP_LOGE("moduleName %{public}s not found", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    if (proxyDatas.empty()) {
        APP_LOGW("proxyDatas is empty");
    }
    return ERR_OK;
}

void InnerBundleInfo::GetAllProxyDataInfos(std::vector<ProxyData> &proxyDatas) const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        proxyDatas.insert(
            proxyDatas.end(), innerModuleInfo.second.proxyDatas.begin(), innerModuleInfo.second.proxyDatas.end());
    }
}

IsolationMode InnerBundleInfo::GetIsolationMode(const std::string &isolationMode) const
{
    auto isolationModeRes = ISOLATION_MODE_MAP.find(isolationMode);
    if (isolationModeRes != ISOLATION_MODE_MAP.end()) {
        return isolationModeRes->second;
    } else {
        return IsolationMode::NONISOLATION_FIRST;
    }
}

void InnerBundleInfo::SetModuleHapPath(const std::string &hapPath)
{
    if (innerModuleInfos_.count(currentPackage_) == 1) {
        innerModuleInfos_.at(currentPackage_).hapPath = hapPath;
        for (auto &abilityInfo : baseAbilityInfos_) {
            abilityInfo.second.hapPath = hapPath;
        }
        for (auto &extensionInfo : baseExtensionInfos_) {
            extensionInfo.second.hapPath = hapPath;
        }
        if (!innerModuleInfos_.at(currentPackage_).compressNativeLibs &&
            !innerModuleInfos_.at(currentPackage_).nativeLibraryPath.empty()) {
            auto pos = hapPath.rfind(ServiceConstants::PATH_SEPARATOR);
            if (pos != std::string::npos) {
                innerModuleInfos_.at(currentPackage_).nativeLibraryPath =
                    hapPath.substr(pos + 1, hapPath.length() - pos - 1) + NATIVE_LIBRARY_PATH_SYMBOL +
                    innerModuleInfos_.at(currentPackage_).nativeLibraryPath;
                return;
            }
            innerModuleInfos_.at(currentPackage_).nativeLibraryPath =
                hapPath + NATIVE_LIBRARY_PATH_SYMBOL + innerModuleInfos_.at(currentPackage_).nativeLibraryPath;
        }
    }
}

bool InnerBundleInfo::IsCompressNativeLibs(const std::string &moduleName) const
{
    auto moduleInfo = GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo) {
        APP_LOGE("Get moduleInfo(%{public}s) failed", moduleName.c_str());
        return true; // compressNativeLibs default true
    }

    return moduleInfo->compressNativeLibs;
}

bool InnerBundleInfo::IsFakeDecompressionEnable() const
{
    auto moduleName = GetCurModuleName();
    auto moduleInfo = GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo) {
        APP_LOGE("Get moduleInfo(%{public}s) failed", moduleName.c_str());
        return false;
    }
    // only compressNativeLibs=false and extractNativeLibs=true need fake decompression
    return !moduleInfo->isSoStoredCompressed && moduleInfo->extractNativeLibs;
}

void InnerBundleInfo::SetNativeLibraryFileNames(const std::string &moduleName,
    const std::vector<std::string> &fileNames)
{
    if (innerModuleInfos_.find(moduleName) == innerModuleInfos_.end()) {
        APP_LOGE("innerBundleInfo not contain the module: %{public}s", moduleName.c_str());
        return;
    }
    innerModuleInfos_.at(moduleName).nativeLibraryFileNames = fileNames;
}

void InnerBundleInfo::UpdateSharedModuleInfo()
{
    auto sharedModuleInfoIter = innerSharedModuleInfos_.find(currentPackage_);
    auto moduleInfoIter = innerModuleInfos_.find(currentPackage_);
    if ((sharedModuleInfoIter == innerSharedModuleInfos_.end()) ||
        (moduleInfoIter == innerModuleInfos_.end())) {
        APP_LOGE("The shared module(%{public}s) infomation not exist", currentPackage_.c_str());
        return;
    }
    auto &innerModuleInfoVector = sharedModuleInfoIter->second;
    for (auto iter = innerModuleInfoVector.begin(); iter != innerModuleInfoVector.end(); ++iter) {
        if (iter->versionCode == moduleInfoIter->second.versionCode &&
            iter->alternateModule == moduleInfoIter->second.alternateModule) {
            iter->hapPath = moduleInfoIter->second.hapPath;
            iter->arkTSMode = moduleInfoIter->second.arkTSMode;
            iter->moduleArkTSMode = moduleInfoIter->second.moduleArkTSMode;
            iter->compressNativeLibs = moduleInfoIter->second.compressNativeLibs;
            iter->cpuAbi = moduleInfoIter->second.cpuAbi;
            iter->nativeLibraryPath = moduleInfoIter->second.nativeLibraryPath;
            iter->nativeLibraryFileNames = moduleInfoIter->second.nativeLibraryFileNames;
            iter->librarySupportDirectory = moduleInfoIter->second.librarySupportDirectory;
            iter->modulePath = moduleInfoIter->second.modulePath;
            iter->moduleResPath = moduleInfoIter->second.moduleResPath;
            return;
        }
    }
}

ErrCode InnerBundleInfo::SetExtName(
    const std::string &moduleName, const std::string &abilityName, const std::string extName)
{
    auto abilityInfoPair = baseAbilityInfos_.find(abilityName);
    if (abilityInfoPair == baseAbilityInfos_.end()) {
        APP_LOGE("ability %{public}s not exists", abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (moduleName != abilityInfoPair->second.moduleName) {
        APP_LOGE("module %{public}s not exists", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    auto &supportExtNames = abilityInfoPair->second.supportExtNames;
    bool duplicated = std::any_of(supportExtNames.begin(), supportExtNames.end(), [&extName](const auto &name) {
            return extName == name;
    });
    if (duplicated) {
        APP_LOGW("extName %{public}s already exist in ability %{public}s", extName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_DUPLICATED_EXT_OR_TYPE;
    }
    supportExtNames.emplace_back(extName);
    return ERR_OK;
}

ErrCode InnerBundleInfo::SetMimeType(
    const std::string &moduleName, const std::string &abilityName, const std::string mimeType)
{
    auto abilityInfoPair = baseAbilityInfos_.find(abilityName);
    if (abilityInfoPair == baseAbilityInfos_.end()) {
        APP_LOGE("ability %{public}s not exists", abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (moduleName != abilityInfoPair->second.moduleName) {
        APP_LOGE("module %{public}s not exists", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    auto &supportMimeTypes = abilityInfoPair->second.supportMimeTypes;
    bool duplicated = std::any_of(supportMimeTypes.begin(), supportMimeTypes.end(), [&mimeType](const auto &type) {
            return mimeType == type;
    });
    if (duplicated) {
        APP_LOGW("MIME type %{public}s already exist in ability %{public}s", mimeType.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_DUPLICATED_EXT_OR_TYPE;
    }
    abilityInfoPair->second.supportMimeTypes.emplace_back(mimeType);
    return ERR_OK;
}

ErrCode InnerBundleInfo::DelExtName(
    const std::string &moduleName, const std::string &abilityName, const std::string extName)
{
    auto abilityInfoPair = baseAbilityInfos_.find(abilityName);
    if (abilityInfoPair == baseAbilityInfos_.end()) {
        APP_LOGE("ability %{public}s not exists", abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (moduleName != abilityInfoPair->second.moduleName) {
        APP_LOGE("module %{public}s not exists", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    auto &supportExtNames = abilityInfoPair->second.supportExtNames;
    supportExtNames.erase(std::remove(supportExtNames.begin(), supportExtNames.end(), extName), supportExtNames.end());
    return ERR_OK;
}

ErrCode InnerBundleInfo::DelMimeType(
    const std::string &moduleName, const std::string &abilityName, const std::string mimeType)
{
    auto abilityInfoPair = baseAbilityInfos_.find(abilityName);
    if (abilityInfoPair == baseAbilityInfos_.end()) {
        APP_LOGE("ability %{public}s not exists", abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (moduleName != abilityInfoPair->second.moduleName) {
        APP_LOGE("module %{public}s not exists", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    auto &supportMimeTypes = abilityInfoPair->second.supportMimeTypes;
    supportMimeTypes.erase(
        std::remove(supportMimeTypes.begin(), supportMimeTypes.end(), mimeType), supportMimeTypes.end());
    return ERR_OK;
}

ErrCode InnerBundleInfo::GetAppServiceHspInfo(BundleInfo &bundleInfo) const
{
    if (baseApplicationInfo_->bundleType != BundleType::APP_SERVICE_FWK) {
        APP_LOGW_NOFUNC("%{public}s is not app service", GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    bundleInfo = *baseBundleInfo_;
    bundleInfo.applicationInfo = *baseApplicationInfo_;
    bundleInfo.applicationInfo.arkTSMode = GetApplicationArkTSMode();
    bundleInfo.hapModuleInfos.reserve(innerModuleInfos_.size());
    for (const auto &info : innerModuleInfos_) {
        if (info.second.distro.moduleType == Profile::MODULE_TYPE_SHARED) {
            auto hapmoduleinfo = FindHapModuleInfo(info.second.modulePackage, Constants::ALL_USERID);
            if (hapmoduleinfo) {
                hapmoduleinfo->moduleSourceDir = hapmoduleinfo->hapPath.empty() ?
                    info.second.modulePath : hapmoduleinfo->moduleSourceDir;
                bundleInfo.hapModuleInfos.emplace_back(std::move(*hapmoduleinfo));
            }
        }
    }
    if (bundleInfo.hapModuleInfos.empty()) {
        APP_LOGE("bundleName:%{public}s no hsp module info", baseApplicationInfo_->bundleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    return ERR_OK;
}

void InnerBundleInfo::HandleOTACodeEncryption(std::vector<std::string> &withoutKeyBundles,
    std::vector<std::string> &withKeyBundles) const
{
    BundleType bundleType = GetApplicationBundleType();
    if (bundleType != BundleType::APP && bundleType != BundleType::ATOMIC_SERVICE) {
        return;
    }
    if ((GetApplicationReservedFlag() & static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION))
        != static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION)) {
        return;
    }
    if (innerBundleUserInfos_.empty()) {
        APP_LOGE("user empty");
        return;
    }
    CodeProtectBundleInfo codeProtectBundleInfo;
    codeProtectBundleInfo.bundleName = GetBundleName();
    codeProtectBundleInfo.versionCode = GetVersionCode();
    codeProtectBundleInfo.applicationReservedFlag = GetApplicationReservedFlag();
    codeProtectBundleInfo.uid = innerBundleUserInfos_.begin()->second.uid;
    codeProtectBundleInfo.appIdentifier = GetAppIdentifier();
    std::vector<CodeProtectBundleInfo> codeProtectBundleInfos { codeProtectBundleInfo };
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.KeyOperation(codeProtectBundleInfos, CodeOperation::OTA_CHECK);
    if (res != ERR_OK) {
        APP_LOGE("ota check for %{public}s failed %{public}d", GetBundleName().c_str(), res);
        if (res != CPM_KEY_NOT_EXIST) {
            return;
        }
        withoutKeyBundles.emplace_back(GetBundleName());
    } else {
        withKeyBundles.emplace_back(GetBundleName());
    }
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.bundleName = GetBundleName();
    checkEncryptionParam.bundleId = innerBundleUserInfos_.begin()->second.uid -
        innerBundleUserInfos_.begin()->second.bundleUserInfo.userId * Constants::BASE_USER_RANGE;
    checkEncryptionParam.appIdentifier = GetAppIdentifier();
    checkEncryptionParam.versionCode = GetVersionCode();
    APP_LOGI("start");
    for (const auto &item : innerModuleInfos_) {
        CheckHapEncryption(checkEncryptionParam, item.second);
        CheckSoEncryption(checkEncryptionParam, item.first, item.second);
    }
    APP_LOGI("end");
}

void InnerBundleInfo::CheckHapEncryption(const CheckEncryptionParam &checkEncryptionParam,
    const InnerModuleInfo &moduleInfo) const
{
    CheckEncryptionParam param { checkEncryptionParam };
    param.modulePath = moduleInfo.hapPath;
    param.isCompressNativeLibrary = moduleInfo.compressNativeLibs;
    param.installBundleType =
        moduleInfo.distro.moduleType == Profile::MODULE_TYPE_SHARED ?
        InstallBundleType::INTER_APP_HSP : InstallBundleType::HAP;
    bool isEncrypted = false;
    ErrCode result = InstalldClient::GetInstance()->CheckEncryption(param, isEncrypted);
    if (result != ERR_OK) {
        APP_LOGE("fail, error: %{public}d", result);
    }
}

void InnerBundleInfo::CheckSoEncryption(const CheckEncryptionParam &checkEncryptionParam,
    const std::string &requestPackage, const InnerModuleInfo &moduleInfo) const
{
    bool isCompressNativeLibrary = moduleInfo.compressNativeLibs;
    if (!isCompressNativeLibrary) {
        return;
    }
    std::string cpuAbi;
    std::string nativeLibraryPath;
    if (!FetchNativeSoAttrs(requestPackage, cpuAbi, nativeLibraryPath)) {
        APP_LOGE("fetch %{public}s failed", requestPackage.c_str());
        return;
    }
    std::string targetSoPath;
    targetSoPath.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR).append(GetBundleName())
        .append(ServiceConstants::PATH_SEPARATOR).append(nativeLibraryPath).append(ServiceConstants::PATH_SEPARATOR);
    CheckEncryptionParam param { checkEncryptionParam };
    param.modulePath = moduleInfo.hapPath;
    param.targetSoPath = targetSoPath;
    param.cpuAbi = cpuAbi;
    param.isCompressNativeLibrary = isCompressNativeLibrary;
    param.installBundleType =
        moduleInfo.distro.moduleType == Profile::MODULE_TYPE_SHARED ?
        InstallBundleType::INTER_APP_HSP : InstallBundleType::HAP;
    bool isEncrypted = false;
    ErrCode result = InstalldClient::GetInstance()->CheckEncryption(param, isEncrypted);
    if (result != ERR_OK) {
        APP_LOGE("fail, error: %{public}d", result);
    }
}

void InnerBundleInfo::UpdateIsCompressNativeLibs()
{
    if (innerModuleInfos_.empty()) {
        baseApplicationInfo_->isCompressNativeLibs = true;
        return;
    }
    baseApplicationInfo_->isCompressNativeLibs = false;
    for (const auto &info : innerModuleInfos_) {
        baseApplicationInfo_->isCompressNativeLibs =
            (baseApplicationInfo_->isCompressNativeLibs || info.second.compressNativeLibs) ? true : false;
    }
}

void InnerBundleInfo::SetResourcesApply(const std::vector<int32_t> &resourcesApply)
{
    baseApplicationInfo_->resourcesApply = resourcesApply;
}

void InnerBundleInfo::InnerProcessShortcut(const Shortcut &oldShortcut, ShortcutInfo &shortcutInfo) const
{
    shortcutInfo.id = oldShortcut.shortcutId;
    shortcutInfo.icon = oldShortcut.icon;
    shortcutInfo.label = oldShortcut.label;
    shortcutInfo.visible = oldShortcut.visible;
    shortcutInfo.iconId = oldShortcut.iconId;
    if (shortcutInfo.iconId == 0) {
        auto iter = oldShortcut.icon.find(PORT_SEPARATOR);
        if (iter != std::string::npos) {
            shortcutInfo.iconId = static_cast<uint32_t>(atoi(oldShortcut.icon.substr(iter + 1).c_str()));
        }
    }
    shortcutInfo.labelId = oldShortcut.labelId;
    if (shortcutInfo.labelId == 0) {
        auto iter = oldShortcut.label.find(PORT_SEPARATOR);
        if (iter != std::string::npos) {
            shortcutInfo.labelId = static_cast<uint32_t>(atoi(oldShortcut.label.substr(iter + 1).c_str()));
        }
    }
    for (const ShortcutWant &shortcutWant : oldShortcut.wants) {
        ShortcutIntent shortcutIntent;
        shortcutIntent.targetBundle = shortcutWant.bundleName;
        shortcutIntent.targetModule = shortcutWant.moduleName;
        shortcutIntent.targetClass = shortcutWant.abilityName;
        shortcutIntent.parameters = shortcutWant.parameters;
        shortcutInfo.intents.emplace_back(shortcutIntent);
    }
}

std::string InnerBundleInfo::GetEntryModuleName() const
{
    for (const auto &item : innerModuleInfos_) {
        if (item.second.isEntry) {
            return item.second.modulePackage;
        }
    }
    return Constants::EMPTY_STRING;
}

void InnerBundleInfo::SetMoudleIsEncrpted(const std::string &packageName, bool isEncrypted)
{
    auto it = innerModuleInfos_.find(packageName);
    if (it == innerModuleInfos_.end()) {
        return;
    }
    it->second.isEncrypted = isEncrypted;
}

bool InnerBundleInfo::IsEncryptedMoudle(const std::string &packageName) const
{
    auto it = innerModuleInfos_.find(packageName);
    if (it == innerModuleInfos_.end()) {
        return false;
    }
    return it->second.isEncrypted;
}

void InnerBundleInfo::GetAllEncryptedModuleNames(std::vector<std::string> &moduleNames) const
{
    for (const auto &info : innerModuleInfos_) {
        if (info.second.isEncrypted) {
            moduleNames.emplace_back(info.second.moduleName);
        }
    }
}

bool InnerBundleInfo::IsContainEncryptedModule() const
{
    for (const auto &info : innerModuleInfos_) {
        if (info.second.isEncrypted) {
            return true;
        }
    }
    return false;
}

std::string InnerBundleInfo::GetAppIdentifier() const
{
    return baseBundleInfo_->signatureInfo.appIdentifier;
}

void InnerBundleInfo::SetAppIdentifier(const std::string &appIdentifier)
{
    baseBundleInfo_->signatureInfo.appIdentifier = appIdentifier;
}

void InnerBundleInfo::SetCertificate(const std::string &certificate)
{
    baseBundleInfo_->signatureInfo.certificate = certificate;
}

std::string InnerBundleInfo::GetCertificate() const
{
    return baseBundleInfo_->signatureInfo.certificate;
}

void InnerBundleInfo::SetSignatureValidity(const int64_t notAfter, const int64_t notBefore)
{
    baseBundleInfo_->signatureInfo.validity.notAfter = notAfter;
    baseBundleInfo_->signatureInfo.validity.notBefore = notBefore;
}

void InnerBundleInfo::UpdateDebug(const InnerBundleInfo &newInfo)
{
    std::string moduleName = newInfo.GetCurrentModulePackage();
    auto it = innerModuleInfos_.find(moduleName);
    if (it != innerModuleInfos_.end()) {
        it->second.debug = newInfo.GetBaseApplicationInfo().debug;
    }
    if (newInfo.HasEntry()) {
        baseApplicationInfo_->debug = newInfo.GetBaseApplicationInfo().debug;
    } else if (!HasEntry()) {
        baseApplicationInfo_->debug =
            newInfo.GetBaseApplicationInfo().debug || GetDebugFromModules(innerModuleInfos_);
    }
}

bool InnerBundleInfo::GetDebugFromModules(const std::map<std::string, InnerModuleInfo> &innerModuleInfos)
{
    bool debug = false;
    for (const auto &item : innerModuleInfos) {
        if (item.second.isEntry) {
            return item.second.debug;
        } else {
            debug = debug || item.second.debug;
        }
    }
    return debug;
}

void InnerBundleInfo::AddOldAppId(const std::string &appId)
{
    auto appIds = baseBundleInfo_->oldAppIds;
    if (std::find(appIds.begin(), appIds.end(), appId) == appIds.end()) {
        baseBundleInfo_->oldAppIds.emplace_back(appId);
    }
}

std::vector<std::string> InnerBundleInfo::GetOldAppIds() const
{
    return baseBundleInfo_->oldAppIds;
}

std::vector<std::string> InnerBundleInfo::GetQuerySchemes() const
{
    std::string entryModuleName = GetEntryModuleName();
    auto it = innerModuleInfos_.find(entryModuleName);
    if (it == innerModuleInfos_.end()) {
        return std::vector<std::string>();
    }
    std::vector<std::string> querySchemes = innerModuleInfos_.at(entryModuleName).querySchemes;
    for (size_t i = 0; i < querySchemes.size(); i++) {
        transform(querySchemes[i].begin(), querySchemes[i].end(), querySchemes[i].begin(), ::tolower);
    }
    return querySchemes;
}

void InnerBundleInfo::UpdateOdid(const std::string &developerId, const std::string &odid)
{
    developerId_ = developerId;
    odid_ = odid;
}

void InnerBundleInfo::UpdateDeveloperId(const std::string &developerId)
{
    developerId_ = developerId;
}

void InnerBundleInfo::UpdateOdidByBundleInfo(const InnerBundleInfo &info)
{
    std::string developerId;
    std::string odid;
    info.GetDeveloperidAndOdid(developerId, odid);
    developerId_ = developerId;
    odid_ = odid;
}

void InnerBundleInfo::GetDeveloperidAndOdid(std::string &developerId, std::string &odid) const
{
    developerId = developerId_;
    odid = odid_;
}

void InnerBundleInfo::GetOdid(std::string &odid) const
{
    odid = odid_;
}

void InnerBundleInfo::AddAllowedAcls(const std::vector<std::string> &allowedAcls)
{
    for (const auto &acl : allowedAcls) {
        if (!acl.empty() && (std::find(allowedAcls_.begin(), allowedAcls_.end(), acl) == allowedAcls_.end())) {
            allowedAcls_.emplace_back(acl);
        }
    }
}

bool InnerBundleInfo::IsAsanEnabled() const
{
    for (const auto &item : innerModuleInfos_) {
        if (item.second.asanEnabled) {
            return true;
        }
    }
    for (const auto &[moduleName, modules] : innerSharedModuleInfos_) {
        for (const auto &module : modules) {
            if (module.asanEnabled) {
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::IsGwpAsanEnabled() const
{
    for (const auto &item : innerModuleInfos_) {
        if (item.second.gwpAsanEnabled) {
            return true;
        }
    }
    for (const auto &[moduleName, modules] : innerSharedModuleInfos_) {
        for (const auto &module : modules) {
            if (module.gwpAsanEnabled) {
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::IsTsanEnabled() const
{
    for (const auto &item : innerModuleInfos_) {
        if (item.second.tsanEnabled) {
            return true;
        }
    }
    for (const auto &[moduleName, modules] : innerSharedModuleInfos_) {
        for (const auto &module : modules) {
            if (module.tsanEnabled) {
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::IsHwasanEnabled() const
{
    bool hwasanEnabled = false;
    for (const auto &item : innerModuleInfos_) {
        hwasanEnabled = static_cast<bool>(item.second.innerModuleInfoFlag &
            GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_HWASANENABLED));
        if (hwasanEnabled) {
            return true;
        }
    }
    for (const auto &[moduleName, modules] : innerSharedModuleInfos_) {
        for (const auto &module : modules) {
            hwasanEnabled = static_cast<bool>(module.innerModuleInfoFlag &
                GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_HWASANENABLED));
            if (hwasanEnabled) {
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::IsUbsanEnabled() const
{
    bool ubsanEnabled = false;
    for (const auto &item : innerModuleInfos_) {
        ubsanEnabled = static_cast<bool>(item.second.innerModuleInfoFlag &
            GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_UBSANENABLED));
        if (ubsanEnabled) {
            return true;
        }
    }
    for (const auto &[moduleName, modules] : innerSharedModuleInfos_) {
        for (const auto &module : modules) {
            ubsanEnabled = static_cast<bool>(module.innerModuleInfoFlag &
                GetSanitizerFlag(GetInnerModuleInfoFlag::GET_INNER_MODULE_INFO_WITH_UBSANENABLED));
            if (ubsanEnabled) {
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::NeedCreateEl5Dir() const
{
    std::vector<RequestPermission> reqPermissions = GetAllRequestPermissions();
    auto it = std::find_if(reqPermissions.begin(), reqPermissions.end(), [](const RequestPermission& permission) {
        return permission.name == ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    });
    return it != reqPermissions.end();
}

bool InnerBundleInfo::GetUninstallState() const
{
    return uninstallState_;
}

void InnerBundleInfo::SetUninstallState(const bool &uninstallState)
{
    uninstallState_ = uninstallState;
}

bool InnerBundleInfo::IsNeedSendNotify() const
{
    return isNeedSendNotify_;
}

void InnerBundleInfo::SetNeedSendNotify(const bool needStatus)
{
    isNeedSendNotify_ = needStatus;
}

ErrCode InnerBundleInfo::SetCanUninstall(int32_t userId, bool state, bool &stateChange)
{
    auto& key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("SetCanUninstall not find :%{public}s in userId: %{public}d", GetBundleName().c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (infoItem->second.canUninstall == state) {
        stateChange = false;
        return ERR_OK;
    }
    
    infoItem->second.canUninstall = state;
    stateChange = true;
    return ERR_OK;
}

std::vector<std::string> InnerBundleInfo::GetAllExtensionDirsInSpecifiedModule(const std::string &moduleName) const
{
    std::vector<std::string> dirVec;
    auto extensionInfoMap = GetInnerExtensionInfos();
    for (auto item : extensionInfoMap) {
        if (item.second.moduleName != moduleName || !item.second.needCreateSandbox) {
            continue;
        }
        std::string dir = ServiceConstants::EXTENSION_DIR + item.second.moduleName +
            ServiceConstants::FILE_SEPARATOR_LINE + item.second.name +
            ServiceConstants::FILE_SEPARATOR_PLUS + item.second.bundleName;
        dirVec.emplace_back(dir);
    }
    return dirVec;
}

std::vector<std::string> InnerBundleInfo::GetAllExtensionDirs() const
{
    std::vector<std::string> dirVec;
    auto extensionInfoMap = GetInnerExtensionInfos();
    for (auto item : extensionInfoMap) {
        if (!item.second.needCreateSandbox) {
            continue;
        }
        // eg: +extension-entry-inputMethodExtAbility+com.example.myapplication
        std::string dir = ServiceConstants::EXTENSION_DIR + item.second.moduleName +
            ServiceConstants::FILE_SEPARATOR_LINE + item.second.name +
            ServiceConstants::FILE_SEPARATOR_PLUS + item.second.bundleName;
        dirVec.emplace_back(dir);
    }
    return dirVec;
}

ErrCode InnerBundleInfo::GetExtensionSandboxDataDir(const std::string &extensionName,
    const std::string &dataDir, std::string &dir) const
{
    dir.clear();
    for (const auto &[key, extensionInfo] : baseExtensionInfos_) {
        if (extensionInfo.type != ExtensionAbilityType::INPUTMETHOD ||
            extensionInfo.name != extensionName || !extensionInfo.needCreateSandbox ||
            extensionInfo.moduleName.empty() || extensionInfo.bundleName.empty()) {
            continue;
        }
        dir = ServiceConstants::EXTENSION_DIR + extensionInfo.moduleName +
            ServiceConstants::FILE_SEPARATOR_LINE + extensionInfo.name +
            ServiceConstants::FILE_SEPARATOR_PLUS + dataDir;
        return ERR_OK;
    }
    return ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST;
}

void InnerBundleInfo::SetApplicationFlags(ApplicationInfoFlag flag)
{
    uint32_t applicationFlags = static_cast<uint32_t>(baseApplicationInfo_->applicationFlags);
    uint32_t installSourceFlag = static_cast<uint32_t>(flag);
    baseApplicationInfo_->applicationFlags =
        static_cast<int32_t>((applicationFlags & PREINSTALL_SOURCE_CLEAN_MASK) | installSourceFlag);
}

void InnerBundleInfo::UpdateExtensionSandboxInfo(const std::vector<std::string> &typeList)
{
    for (auto &extensionItem : baseExtensionInfos_) {
        extensionItem.second.needCreateSandbox = false;
        std::string typeName = extensionItem.second.extensionTypeName;
        auto it = std::find(typeList.begin(), typeList.end(), typeName);
        if (it != typeList.end()) {
            extensionItem.second.needCreateSandbox = true;
        }
    }
}

void InnerBundleInfo::UpdateExtensionDataGroupInfo(
    const std::string &key, const std::vector<std::string>& dataGroupIds)
{
    auto it = baseExtensionInfos_.find(key);
    if (it == baseExtensionInfos_.end()) {
        APP_LOGW("UpdateExtensionDataGroupInfo not find key: %{public}s", key.c_str());
        return;
    }
    it->second.validDataGroupIds = dataGroupIds;
}

void InnerBundleInfo::AddDataGroupInfo(const std::string &dataGroupId, const DataGroupInfo &info)
{
    APP_LOGD("AddDataGroupInfo, dataGroupId: %{public}s, dataGroupInfo: %{public}s",
        dataGroupId.c_str(), info.ToString().c_str());
    auto dataGroupInfosItem = dataGroupInfos_.find(dataGroupId);
    if (dataGroupInfosItem == dataGroupInfos_.end()) {
        APP_LOGD("AddDataGroupInfo add new dataGroupInfo for dataGroupId: %{public}s", dataGroupId.c_str());
        dataGroupInfos_[dataGroupId] = std::vector<DataGroupInfo> { info };
        return;
    }
    int32_t userId = info.userId;
    auto iter = std::find_if(std::begin(dataGroupInfos_[dataGroupId]), std::end(dataGroupInfos_[dataGroupId]),
        [userId](const DataGroupInfo &dataGroupinfo) { return dataGroupinfo.userId == userId; });
    if (iter != std::end(dataGroupInfos_[dataGroupId])) {
        if ((iter->uid == info.uid) && (iter->uuid == info.uuid)) {
            return;
        }
        APP_LOGW("uid or uuid not same, dataGroupId: %{public}s", dataGroupId.c_str());
        dataGroupInfos_[dataGroupId].erase(iter);
    }
    APP_LOGD("AddDataGroupInfo add new dataGroupInfo for user: %{public}d", info.userId);
    dataGroupInfos_[dataGroupId].emplace_back(info);
}

ErrCode InnerBundleInfo::AddCloneBundle(const InnerBundleCloneInfo &attr)
{
    int32_t userId = attr.userId;
    int32_t appIndex = attr.appIndex;
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        APP_LOGE("Add Clone Bundle Fail, userId: %{public}d not found in bundleName: %{public}s",
            userId, GetBundleName().c_str());
        return ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;

    if (appIndex < ServiceConstants::CLONE_APP_INDEX_MIN || appIndex > BundleFileUtil::GetCloneMaxCount()) {
        APP_LOGE("Add Clone Bundle Fail, appIndex: %{public}d not in valid range", appIndex);
        return ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX;
    }
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    if (cloneInfos.find(appIndexKey) != cloneInfos.end()) {
        APP_LOGE("Add Clone Bundle Fail, appIndex: %{public}d existed", appIndex);
        return ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXISTED;
    }

    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = userId;
    cloneInfo.appIndex = appIndex;
    // copy from user
    cloneInfo.enabled = userInfo.bundleUserInfo.enabled;
    cloneInfo.disabledAbilities = userInfo.bundleUserInfo.disabledAbilities;
    cloneInfo.accessTokenId = attr.accessTokenId;
    cloneInfo.accessTokenIdEx = attr.accessTokenIdEx;
    cloneInfo.uid = attr.uid;
    cloneInfo.appUid = attr.appUid;
    cloneInfo.gids = attr.gids;
    int64_t now = BundleUtil::GetCurrentTimeMs();
    cloneInfo.installTime = now;
    cloneInfos[appIndexKey] = cloneInfo;
    APP_LOGD("Add clone app userId: %{public}d appIndex: %{public}d in bundle: %{public}s",
        userId, appIndex, GetBundleName().c_str());
    return ERR_OK;
}

ErrCode InnerBundleInfo::RemoveCloneBundle(const int32_t userId, const int32_t appIndex)
{
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        APP_LOGE("Remove Clone Bundle Fail, userId: %{public}d not found in bundleName: %{public}s",
            userId, GetBundleName().c_str());
        return ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;

    if (appIndex < ServiceConstants::CLONE_APP_INDEX_MIN || appIndex > BundleFileUtil::GetCloneMaxCount()) {
        APP_LOGE("Remove Clone Bundle Fail, appIndex: %{public}d not in valid range", appIndex);
        return ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX;
    }
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    if (cloneInfos.find(appIndexKey) == cloneInfos.end()) {
        APP_LOGD("appIndex: %{public}d not found", appIndex);
        return ERR_OK;
    }
    cloneInfos.erase(appIndexKey);
    APP_LOGD("Remove clone app userId: %{public}d appIndex: %{public}d in bundle: %{public}s",
        userId, appIndex, GetBundleName().c_str());
    return ERR_OK;
}

ErrCode InnerBundleInfo::AddCliSandboxBundle(const InnerCliSandboxInfo &sandboxInfo)
{
    int32_t userId = sandboxInfo.userId;
    int32_t appIndex = sandboxInfo.appIndex;
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        APP_LOGE("AddCliSandboxBundle Fail, userId: %{public}d not found in bundleName: %{public}s",
            userId, GetBundleName().c_str());
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_USER_NOT_EXIST;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::map<std::string, InnerCliSandboxInfo> &sandboxInfos = userInfo.sandboxInfos;

    if (appIndex < ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN ||
        appIndex > ServiceConstants::CLI_SANDBOX_APP_INDEX_MAX) {
        APP_LOGE("AddCliSandboxBundle Fail, appIndex: %{public}d not in valid range", appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    if (sandboxInfos.find(appIndexKey) != sandboxInfos.end()) {
        APP_LOGE_NOFUNC("AddCliSandboxBundle Fail, appIndex: %{public}d existed", appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_APP_INDEX_EXISTED;
    }
    sandboxInfos[appIndexKey] = sandboxInfo;
    APP_LOGD("Add CLI sandbox userId: %{public}d appIndex: %{public}d in bundle: %{public}s",
        userId, appIndex, GetBundleName().c_str());
    return ERR_OK;
}

ErrCode InnerBundleInfo::RemoveCliSandboxBundle(const int32_t userId, const int32_t appIndex)
{
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        APP_LOGE("RemoveCliSandboxBundle Fail, userId: %{public}d not found in bundleName: %{public}s",
            userId, GetBundleName().c_str());
        return ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_USER_NOT_EXIST;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::map<std::string, InnerCliSandboxInfo> &sandboxInfos = userInfo.sandboxInfos;

    if (appIndex < ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN ||
        appIndex > ServiceConstants::CLI_SANDBOX_APP_INDEX_MAX) {
        APP_LOGE("RemoveCliSandboxBundle Fail, appIndex: %{public}d not in valid range", appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_INVALID_APP_INDEX;
    }
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    if (sandboxInfos.find(appIndexKey) == sandboxInfos.end()) {
        APP_LOGD("appIndex: %{public}d not found", appIndex);
        return ERR_OK;
    }
    sandboxInfos.erase(appIndexKey);
    APP_LOGD("Remove CLI sandbox userId: %{public}d appIndex: %{public}d in bundle: %{public}s",
        userId, appIndex, GetBundleName().c_str());
    return ERR_OK;
}

bool InnerBundleInfo::AddCallerToCliSandbox(const int32_t userId, const int32_t appIndex,
    const std::string &creatorBundleName)
{
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        return false;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    auto it = userInfo.sandboxInfos.find(appIndexKey);
    if (it == userInfo.sandboxInfos.end()) {
        return false;
    }
    // avoid duplicate
    auto &names = it->second.creatorBundleNames;
    if (std::find(names.begin(), names.end(), creatorBundleName) == names.end()) {
        names.push_back(creatorBundleName);
    }
    return true;
}

bool InnerBundleInfo::IsCliSandboxCreator(const int32_t userId, const int32_t appIndex,
    const std::string &creatorBundleName) const
{
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    auto it = innerBundleUserInfos_.find(key);
    if (it == innerBundleUserInfos_.end()) {
        return false;
    }
    const InnerBundleUserInfo &userInfo = it->second;
    std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    auto sandboxIt = userInfo.sandboxInfos.find(appIndexKey);
    if (sandboxIt == userInfo.sandboxInfos.end()) {
        return false;
    }
    const auto &names = sandboxIt->second.creatorBundleNames;
    return std::find(names.begin(), names.end(), creatorBundleName) != names.end();
}

ErrCode InnerBundleInfo::GetAvailableCloneAppIndex(const int32_t userId, int32_t &appIndex)
{
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        return ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;

    int32_t candidateAppIndex = 1;
    while (cloneInfos.find(InnerBundleUserInfo::AppIndexToKey(candidateAppIndex)) != cloneInfos.end()) {
        candidateAppIndex++;
    }
    appIndex = candidateAppIndex;
    return ERR_OK;
}

ErrCode InnerBundleInfo::IsCloneAppIndexExisted(const int32_t userId, const int32_t appIndex, bool &res)
{
    const std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    if (innerBundleUserInfos_.find(key) == innerBundleUserInfos_.end()) {
        return ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST;
    }
    InnerBundleUserInfo &userInfo = innerBundleUserInfos_.find(key)->second;
    std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;

    res = cloneInfos.find(InnerBundleUserInfo::AppIndexToKey(appIndex)) != cloneInfos.end();
    return ERR_OK;
}

bool InnerBundleInfo::GetApplicationInfoAdaptBundleClone(
    const InnerBundleUserInfo &innerBundleUserInfo,
    int32_t appIndex,
    ApplicationInfo &appInfo) const
{
    // dual-mode: reject non-clone app with appIndex=10000 (primary mode must not see clone data)
    if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX && !isDualModeCloneApp_) {
        APP_LOGE("appIndex %{public}d is only for dual-mode clone app", appIndex);
        return false;
    }
    int32_t appIndexByMode = appIndex % ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    if (appIndexByMode == 0 || appIndexByMode > Constants::INITIAL_SANDBOX_APP_INDEX) {
        if (appInfo.removable && !innerBundleUserInfo.isRemovable) {
            appInfo.removable = false;
        }

        appInfo.accessTokenId = innerBundleUserInfo.accessTokenId;
        appInfo.accessTokenIdEx = innerBundleUserInfo.accessTokenIdEx;
        appInfo.enabled = innerBundleUserInfo.bundleUserInfo.enabled;
        appInfo.isBundleFirstLaunched = innerBundleUserInfo.isBundleFirstLaunched;
        appInfo.uid = innerBundleUserInfo.uid;
        appInfo.appUid = innerBundleUserInfo.appUid;
        // dual-mode: clone app's appIndex is persisted as appIndex_ member (10000)
        if (isDualModeCloneApp_ &&
            (appIndex == Constants::MAIN_APP_INDEX || appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
            appInfo.appIndex = appIndex_;
        }
        return true;
    }
    APP_LOGD("start appIndex: %{public}d", appIndex);
    auto iter = innerBundleUserInfo.cloneInfos.find(std::to_string(appIndex));
    if (iter == innerBundleUserInfo.cloneInfos.end()) {
        APP_LOGE("appIndex %{public}d not exist", appIndex);
        return false;
    }
    appInfo.accessTokenId = iter->second.accessTokenId;
    appInfo.accessTokenIdEx = iter->second.accessTokenIdEx;
    appInfo.enabled = iter->second.enabled;
    appInfo.isBundleFirstLaunched = iter->second.isBundleFirstLaunched;
    appInfo.uid = iter->second.uid;
    appInfo.appUid = iter->second.appUid;
    appInfo.appIndex = iter->second.appIndex;
    return true;
}

bool InnerBundleInfo::GetBundleInfoAdaptBundleClone(
    const InnerBundleUserInfo &innerBundleUserInfo,
    int32_t appIndex,
    BundleInfo &bundleInfo) const
{
    bundleInfo.firstInstallTime = innerBundleUserInfo.firstInstallTime;
    // dual-mode: reject non-clone app with appIndex=10000 (primary mode must not see clone data)
    if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX && !isDualModeCloneApp_) {
        APP_LOGE("appIndex %{public}d is only for dual-mode clone app", appIndex);
        return false;
    }
    if (appIndex == 0 || appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        bundleInfo.uid = innerBundleUserInfo.uid;
        bundleInfo.appUid = innerBundleUserInfo.appUid;
        if (!innerBundleUserInfo.gids.empty()) {
            bundleInfo.gid = innerBundleUserInfo.gids[0];
        }
        bundleInfo.installTime = innerBundleUserInfo.installTime;
        bundleInfo.updateTime = innerBundleUserInfo.updateTime;
        bundleInfo.appIndex = appIndex_;
        return true;
    }
    APP_LOGD("start appIndex: %{public}d", appIndex);
    auto iter = innerBundleUserInfo.cloneInfos.find(std::to_string(appIndex));
    if (iter == innerBundleUserInfo.cloneInfos.end()) {
        APP_LOGE("appIndex %{public}d not exist", appIndex);
        return false;
    }
    bundleInfo.uid = iter->second.uid;
    bundleInfo.appUid = iter->second.appUid;
    bundleInfo.gid = iter->second.uid; // no gids, need add
    bundleInfo.installTime = iter->second.installTime;
    bundleInfo.updateTime = innerBundleUserInfo.updateTime;
    bundleInfo.appIndex = appIndex;
    return true;
}

bool InnerBundleInfo::GetApplicationInfoAdaptCliSandbox(
    const InnerBundleUserInfo &innerBundleUserInfo,
    int32_t appIndex,
    ApplicationInfo &appInfo) const
{
    APP_LOGD("cliSandbox appIndex: %{public}d", appIndex);
    auto iter = innerBundleUserInfo.sandboxInfos.find(
        InnerBundleUserInfo::AppIndexToKey(appIndex));
    if (iter == innerBundleUserInfo.sandboxInfos.end()) {
        APP_LOGE("cliSandbox appIndex %{public}d not exist", appIndex);
        return false;
    }
    appInfo.accessTokenId = iter->second.accessTokenId;
    appInfo.accessTokenIdEx = iter->second.accessTokenIdEx;
    appInfo.uid = iter->second.uid;
    appInfo.appUid = iter->second.appUid;
    appInfo.appIndex = appIndex;
    return true;
}

bool InnerBundleInfo::GetBundleInfoAdaptCliSandbox(
    const InnerBundleUserInfo &innerBundleUserInfo,
    int32_t appIndex,
    BundleInfo &bundleInfo) const
{
    APP_LOGD("cliSandbox appIndex: %{public}d", appIndex);
    bundleInfo.firstInstallTime = innerBundleUserInfo.firstInstallTime;
    auto iter = innerBundleUserInfo.sandboxInfos.find(
        InnerBundleUserInfo::AppIndexToKey(appIndex));
    if (iter == innerBundleUserInfo.sandboxInfos.end()) {
        APP_LOGE("cliSandbox appIndex %{public}d not exist", appIndex);
        return false;
    }
    bundleInfo.uid = iter->second.uid;
    bundleInfo.appUid = iter->second.appUid;
    if (!iter->second.gids.empty()) {
        bundleInfo.gid = iter->second.gids[0];
    }
    bundleInfo.installTime = iter->second.installTime;
    bundleInfo.updateTime = innerBundleUserInfo.updateTime;
    bundleInfo.appIndex = appIndex;
    if (!iter->second.creatorBundleNames.empty()) {
        bundleInfo.sandboxCreatorBundleName = iter->second.creatorBundleNames[0];
    }
    return true;
}

ErrCode InnerBundleInfo::VerifyAndAckCloneAppIndex(int32_t userId, int32_t &appIndex)
{
    auto multiAppModeData = this->baseApplicationInfo_->multiAppMode;
    if (multiAppModeData.multiAppModeType != MultiAppModeType::APP_CLONE) {
        APP_LOGE("bundleName:%{public}s is not clone app", GetBundleName().c_str());
        return ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE;
    }

    if (appIndex < 0) {
        APP_LOGE("appIndex:%{public}d not in valid range", appIndex);
        return ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX;
    }
    if (appIndex == 0) {
        ErrCode availableRes = GetAvailableCloneAppIndex(userId, appIndex);
        if (availableRes != ERR_OK) {
            APP_LOGE("Get Available Clone AppIndex Fail for, errCode: %{public}d", availableRes);
            return availableRes;
        }
    } else {
        bool found = false;
        ErrCode isExistedRes = IsCloneAppIndexExisted(userId, appIndex, found);
        if (isExistedRes != ERR_OK) {
            return isExistedRes;
        }
        if (found) {
            APP_LOGE("AppIndex %{public}d existed in userId %{public}d", appIndex, userId);
            return ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXISTED;
        }
    }
    int32_t maxCount = std::min(multiAppModeData.maxCount, BundleFileUtil::GetCloneMaxCount());
    if (appIndex > maxCount) {
        APP_LOGE("AppIndex %{public}d exceed max limit %{public}d in userId: %{public}d",
            appIndex, maxCount, userId);
        return ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXCEED_MAX_NUMBER;
    }
    return ERR_OK;
}

void InnerBundleInfo::UpdateMultiAppMode(const InnerBundleInfo &newInfo)
{
    std::string moduleType = newInfo.GetModuleTypeByPackage(newInfo.GetCurrentModulePackage());
    if (moduleType == Profile::MODULE_TYPE_ENTRY || moduleType == Profile::MODULE_TYPE_FEATURE) {
        baseApplicationInfo_->multiAppMode = newInfo.GetBaseApplicationInfo().multiAppMode;
    }
}

void InnerBundleInfo::UpdateReleaseType(const InnerBundleInfo &newInfo)
{
    if (baseBundleInfo_->releaseType.empty() ||
        baseApplicationInfo_->apiReleaseType.empty() ||
        !newInfo.IsHsp()) {
        baseBundleInfo_->releaseType = newInfo.GetBaseBundleInfo().releaseType;
        baseApplicationInfo_->apiReleaseType = newInfo.GetBaseApplicationInfo().apiReleaseType;
    }
}

void InnerBundleInfo::AdaptMainLauncherResourceInfo(ApplicationInfo &applicationInfo, bool getDesc) const
{
    if (ServiceConstants::ALLOW_MULTI_ICON_BUNDLE.find(GetBundleName()) !=
        ServiceConstants::ALLOW_MULTI_ICON_BUNDLE.end()) {
        return;
    }
    for (const auto& item : innerModuleInfos_) {
        const std::string& key = item.second.entryAbilityKey;
        if (!key.empty() && (baseAbilityInfos_.count(key) != 0)) {
            const InnerAbilityInfo &mainAbilityInfo = baseAbilityInfos_.at(key);
            if ((mainAbilityInfo.labelId != 0) && (mainAbilityInfo.iconId != 0)) {
                applicationInfo.labelId = mainAbilityInfo.labelId ;
                applicationInfo.labelResource.id = mainAbilityInfo.labelId;
                applicationInfo.labelResource.moduleName = mainAbilityInfo.moduleName;
                applicationInfo.labelResource.bundleName = mainAbilityInfo.bundleName;

                applicationInfo.iconId = mainAbilityInfo.iconId ;
                applicationInfo.iconResource.id = mainAbilityInfo.iconId;
                applicationInfo.iconResource.moduleName = mainAbilityInfo.moduleName;
                applicationInfo.iconResource.bundleName = mainAbilityInfo.bundleName;
            }
            if (getDesc && mainAbilityInfo.descriptionId != 0) {
                applicationInfo.descriptionId = mainAbilityInfo.descriptionId;
                applicationInfo.descriptionResource.id = mainAbilityInfo.descriptionId;
                applicationInfo.descriptionResource.moduleName = mainAbilityInfo.moduleName;
                applicationInfo.descriptionResource.bundleName = mainAbilityInfo.bundleName;
            }
            if (item.second.isEntry) {
                return;
            }
        }
    }
}

std::set<int32_t> InnerBundleInfo::GetCloneBundleAppIndexes() const
{
    std::set<int32_t> appIndexes;
    for (const auto &innerBundleUserInfo : innerBundleUserInfos_) {
        for (const auto &cloneInfo : innerBundleUserInfo.second.cloneInfos) {
            appIndexes.insert(cloneInfo.second.appIndex);
        }
    }
    return appIndexes;
}

uint8_t InnerBundleInfo::GetSanitizerFlag(GetInnerModuleInfoFlag flag)
{
    return 1 << (static_cast<uint8_t>(flag) - 1);
}

void InnerBundleInfo::PrintSetEnabledInfo(bool isEnabled, int32_t userId, int32_t appIndex,
    const std::string &bundleName, const std::string &caller) const
{
    if (!isEnabled) {
        APP_LOGW_NOFUNC("-n %{public}s -u %{public}d -i %{public}d disabled caller is %{public}s",
            bundleName.c_str(), userId, appIndex, caller.c_str());
    }
}

void InnerBundleInfo::SetDFXParamStatus()
{
    SetAsanEnabled(IsAsanEnabled());
    SetGwpAsanEnabled(IsGwpAsanEnabled());
    SetTsanEnabled(IsTsanEnabled());
    SetHwasanEnabled(IsHwasanEnabled());
    SetUbsanEnabled(IsUbsanEnabled());
}

std::string InnerBundleInfo::GetApplicationArkTSMode() const
{
    size_t dynamicCnt = 0;
    size_t staticCnt = 0;
    for (const auto& [moduleName, innerModuleInfo] : innerModuleInfos_) {
        if (innerModuleInfo.moduleArkTSMode == Constants::ARKTS_MODE_DYNAMIC) {
            dynamicCnt++;
        }
        if (innerModuleInfo.moduleArkTSMode == Constants::ARKTS_MODE_STATIC) {
            staticCnt++;
        }
    }

    size_t moduleSize = innerModuleInfos_.size();
    if (dynamicCnt == moduleSize) {
        return Constants::ARKTS_MODE_DYNAMIC;
    }
    if (staticCnt == moduleSize) {
        return Constants::ARKTS_MODE_STATIC;
    }
    return Constants::ARKTS_MODE_HYBRID;
}

std::string InnerBundleInfo::GetModuleArkTSMode(const std::string &moduleName) const
{
    auto item = innerModuleInfos_.find(moduleName);
    if (item == innerModuleInfos_.end()) {
        APP_LOGW_NOFUNC("moduleName %{public}s not exist", moduleName.c_str());
        return Constants::EMPTY_STRING;
    }
    return item->second.moduleArkTSMode;
}

bool InnerBundleInfo::ConvertPluginBundleInfo(const std::string &bundleName,
    PluginBundleInfo &pluginBundleInfo) const
{
    pluginBundleInfo.pluginBundleName = GetBundleName();
    pluginBundleInfo.versionCode = baseBundleInfo_->versionCode;
    pluginBundleInfo.versionName = baseBundleInfo_->versionName;
    pluginBundleInfo.label = baseApplicationInfo_->label;
    pluginBundleInfo.appIdentifier = GetAppIdentifier();
    pluginBundleInfo.appId = baseBundleInfo_->appId;
    pluginBundleInfo.icon = baseApplicationInfo_->icon;
    pluginBundleInfo.labelId = baseApplicationInfo_->labelId;
    pluginBundleInfo.iconId = baseApplicationInfo_->iconId;
    pluginBundleInfo.codePath = baseApplicationInfo_->codePath;
    pluginBundleInfo.nativeLibraryPath = bundleName + ServiceConstants::PATH_SEPARATOR +
        baseApplicationInfo_->nativeLibraryPath;
    for (const auto &item : baseAbilityInfos_) {
        pluginBundleInfo.abilityInfos.try_emplace(item.first, InnerAbilityInfo::ConvertToAbilityInfo(item.second));
    }
    for (const auto &item : baseExtensionInfos_) {
        pluginBundleInfo.extensionInfos.try_emplace(
            item.first, InnerExtensionInfo::ConvertToExtensionInfo(item.second));
    }
    pluginBundleInfo.appInfo = *baseApplicationInfo_;
    pluginBundleInfo.appInfo.arkTSMode = GetApplicationArkTSMode();
    for (const auto &info : innerModuleInfos_) {
        PluginModuleInfo pluginModuleInfo;
        pluginModuleInfo.moduleName = info.second.name;
        pluginModuleInfo.hapPath = info.second.hapPath;
        pluginModuleInfo.cpuAbi = info.second.cpuAbi;
        pluginModuleInfo.nativeLibraryPath = bundleName + ServiceConstants::PATH_SEPARATOR +
            info.second.nativeLibraryPath;
        pluginModuleInfo.nativeLibraryFileNames = info.second.nativeLibraryFileNames;
        pluginModuleInfo.descriptionId = info.second.descriptionId;
        pluginModuleInfo.description = info.second.description;
        pluginModuleInfo.compressNativeLibs = info.second.compressNativeLibs;
        pluginModuleInfo.isLibIsolated =  info.second.isLibIsolated;
        pluginModuleInfo.packageName = info.second.packageName;
        pluginModuleInfo.compileMode = info.second.compileMode;
        pluginModuleInfo.moduleArkTSMode = info.second.moduleArkTSMode;
        pluginBundleInfo.pluginModuleInfos.emplace_back(pluginModuleInfo);
        ModuleInfo moduleInfo;
        moduleInfo.moduleName = info.second.name;
        moduleInfo.preloads = info.second.preloads;
        if (info.second.hapPath.empty()) {
            moduleInfo.moduleSourceDir = info.second.modulePath;
            pluginBundleInfo.appInfo.moduleSourceDirs.emplace_back(info.second.modulePath);
        }
        pluginBundleInfo.appInfo.moduleInfos.emplace_back(moduleInfo);
    }
    return true;
}

bool InnerBundleInfo::AddPluginBundleInfo(const PluginBundleInfo &pluginBundleInfo, const int32_t userId)
{
    auto &key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("add pluginBundleInfo:%{public}s failed, userId: %{public}d not found in bundleName:%{public}s",
            pluginBundleInfo.pluginBundleName.c_str(), userId, GetBundleName().c_str());
        return false;
    }
    auto &pluginSet = infoItem->second.installedPluginSet;
    pluginSet.insert(pluginBundleInfo.pluginBundleName);
    pluginBundleInfos_[pluginBundleInfo.pluginBundleName] = pluginBundleInfo;
    APP_LOGD("bundleName: %{public}s add plugin info, userId: %{public}d, plugin:%{public}s",
        GetBundleName().c_str(), userId, pluginBundleInfo.pluginBundleName.c_str());
    return true;
}

bool InnerBundleInfo::RemovePluginBundleInfo(const std::string &pluginBundleName, const int32_t userId)
{
    auto &key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("remove pluginBundleInfo:%{public}s failed, userId: %{public}d not found in bundleName:%{public}s",
            pluginBundleName.c_str(), userId, GetBundleName().c_str());
        return false;
    }
    auto &pluginSet = infoItem->second.installedPluginSet;
    pluginSet.erase(pluginBundleName);
    pluginBundleInfos_.erase(pluginBundleName);
    APP_LOGD("bundleName: %{public}s remove plugin info, userId: %{public}d, plugin:%{public}s",
        GetBundleName().c_str(), userId, pluginBundleName.c_str());
    return true;
}

bool InnerBundleInfo::HasMultiUserPlugin(const std::string &pluginBundleName) const
{
    if (innerBundleUserInfos_.size() <= 1) {
        return false;
    }
    int32_t cnt = 0;
    for (auto &info : innerBundleUserInfos_) {
        if (info.second.IsPluginInstalled(pluginBundleName)) {
            cnt++;
        }
    }
    return cnt > 1;
}

bool InnerBundleInfo::UpdatePluginBundleInfo(const PluginBundleInfo &pluginBundleInfo)
{
    auto it = pluginBundleInfos_.find(pluginBundleInfo.pluginBundleName);
    if (it == pluginBundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s can not find plugin:%{public}s",
            GetBundleName().c_str(), pluginBundleInfo.pluginBundleName.c_str());
        return false;
    }
    it->second = pluginBundleInfo;
    return true;
}

bool InnerBundleInfo::RemovePluginFromUserInfo(const std::string &pluginBundleName, const int32_t userId)
{
    auto key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("remove plugin:%{public}s from userInfo failed, userId: %{public}d not found in bundleName:%{public}s",
            pluginBundleName.c_str(), userId, GetBundleName().c_str());
        return false;
    }
    auto &pluginSet = infoItem->second.installedPluginSet;
    pluginSet.erase(pluginBundleName);
    APP_LOGD("bundleName: %{public}s remove plugin from userInfo, userId: %{public}d, plugin:%{public}s",
        GetBundleName().c_str(), userId, pluginBundleName.c_str());
    return true;
}

bool InnerBundleInfo::GetPluginBundleInfos(const int32_t userId,
    std::unordered_map<std::string, PluginBundleInfo> &pluginBundleInfos) const
{
    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfo)) {
        APP_LOGD("can not find userId %{public}d when GetPluginBundleInfos", userId);
        return false;
    }
    for (const auto &pluginName : innerBundleUserInfo.installedPluginSet) {
        auto it = pluginBundleInfos_.find(pluginName);
        if (it != pluginBundleInfos_.end()) {
            pluginBundleInfos.emplace(it->first, it->second);
        }
    }
    return true;
}

const std::string InnerBundleInfo::GetCurDynamicIconModule() const
{
    return curDynamicIconModule_;
}

void InnerBundleInfo::SetCurDynamicIconModule(const std::string &curDynamicIconModule)
{
    curDynamicIconModule_ = curDynamicIconModule;
    for (auto &item : innerBundleUserInfos_) {
        item.second.curDynamicIconModule = curDynamicIconModule_;
        for (auto &cloneInfo : item.second.cloneInfos) {
            cloneInfo.second.curDynamicIconModule = curDynamicIconModule_;
        }
    }
}

const std::string InnerBundleInfo::GetCurDynamicIconModule(const int32_t userId, const int32_t appIndex) const
{
    if ((userId == Constants::UNSPECIFIED_USERID) && (appIndex == Constants::DEFAULT_APP_INDEX)) {
        return GetCurDynamicIconModule();
    }
    std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("can not find bundleUserInfo in userId: %{public}d", userId);
        return "";
    }
    // dual-mode: the clone identity is stored on the bundleInfo itself, not in cloneInfos
    if (appIndex == 0 || (isDualModeCloneApp_ &&
        appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        return infoItem->second.curDynamicIconModule;
    }

    std::string cloneInfoKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    auto cloneInfoItem = infoItem->second.cloneInfos.find(cloneInfoKey);
    if (cloneInfoItem == infoItem->second.cloneInfos.end()) {
        APP_LOGE("can not find cloneInfo in userId: %{public}d appIndex: %{public}d", userId, appIndex);
        return "";
    }
    return cloneInfoItem->second.curDynamicIconModule;
}

const std::string InnerBundleInfo::GetCurAlternateIcon(const int32_t userId) const
{
    if ((userId == Constants::UNSPECIFIED_USERID)) {
        for (auto &item : innerBundleUserInfos_) {
            if (!item.second.curAlternateIconName.empty()) {
                return item.second.curAlternateIconName;
            }
        }
        return "";
    }
    std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("can not find bundleUserInfo in userId: %{public}d", userId);
        return "";
    }
    return infoItem->second.curAlternateIconName;
}

void InnerBundleInfo::SetCurAlternateIcon(const std::string &alternateIconName, const int32_t userId)
{
    if ((userId == Constants::UNSPECIFIED_USERID)) {
        for (auto &item : innerBundleUserInfos_) {
            item.second.curAlternateIconName = alternateIconName;
        }
        return;
    }
    std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("can not find bundleUserInfo in userId: %{public}d", userId);
        return;
    }
    infoItem->second.curAlternateIconName = alternateIconName;
}

ErrCode InnerBundleInfo::FindAlternateIconInfoByName(const std::string &alternateIconName,
    ExtendResourceInfo &extendResourceInfo)
{
    for (const auto &icon : baseApplicationInfo_->alternateIcons) {
        if (icon.name == alternateIconName) {
            extendResourceInfo.iconId = icon.iconId;
            extendResourceInfo.filePath = GetModuleHapPath(baseApplicationInfo_->curAlternateIconModuleName);
            return ERR_OK;
        }
    }
    return ERR_EXT_RESOURCE_MANAGER_INVALID_ALTERNATE_ICON_NAME;
}

void InnerBundleInfo::GetAlternateIconInfoWhenUpdate(std::vector<AlternateIconInfo> &alternateIconInfos)
{
    for (auto &item : innerBundleUserInfos_) {
        if (!item.second.curAlternateIconName.empty()) {
            auto alternateIcon = std::find_if(baseApplicationInfo_->alternateIcons.begin(),
                baseApplicationInfo_->alternateIcons.end(),
                [&item](const auto &alternateIcon) {
                    return alternateIcon.name == item.second.curAlternateIconName;
                });
            AlternateIconInfo alternateIconInfo;
            if (alternateIcon != baseApplicationInfo_->alternateIcons.end()) {
                alternateIconInfo.iconId = alternateIcon->iconId;
            } else {
                item.second.curAlternateIconName = "";
            }
            alternateIconInfo.filePath = GetModuleHapPath(baseApplicationInfo_->curAlternateIconModuleName);
            alternateIconInfo.alternateIconName = item.second.curAlternateIconName;
            alternateIconInfo.userId = item.second.bundleUserInfo.userId;
            alternateIconInfos.emplace_back(alternateIconInfo);
        }
    }
}

bool InnerBundleInfo::SetCurDynamicIconModule(
    const std::string &curDynamicIconModule, const int32_t userId, const int32_t appIndex)
{
    if ((userId == Constants::UNSPECIFIED_USERID) && (appIndex == Constants::DEFAULT_APP_INDEX)) {
        SetCurDynamicIconModule(curDynamicIconModule);
        return true;
    }
    std::string key = NameAndUserIdToKey(GetBundleName(), userId);
    auto infoItem = innerBundleUserInfos_.find(key);
    if (infoItem == innerBundleUserInfos_.end()) {
        APP_LOGE("can not find bundleUserInfo in userId: %{public}d", userId);
        return false;
    }
    // dual-mode: the clone identity is stored on the bundleInfo itself, not in cloneInfos
    if (appIndex == 0 || (isDualModeCloneApp_ &&
        appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        infoItem->second.curDynamicIconModule = curDynamicIconModule;
        return true;
    }

    std::string cloneInfoKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
    auto cloneInfoItem = infoItem->second.cloneInfos.find(cloneInfoKey);
    if (cloneInfoItem == infoItem->second.cloneInfos.end()) {
        APP_LOGE("can not find cloneInfo in userId: %{public}d appIndex: %{public}d", userId, appIndex);
        return false;
    }
    cloneInfoItem->second.curDynamicIconModule = curDynamicIconModule;
    return true;
}

bool InnerBundleInfo::IsDynamicIconModuleExist() const
{
    for (const auto &item : innerBundleUserInfos_) {
        if (!item.second.curDynamicIconModule.empty()) {
            return true;
        }
        for (const auto &clone : item.second.cloneInfos) {
            if (!clone.second.curDynamicIconModule.empty()) {
                return true;
            }
        }
    }
    return false;
}

void InnerBundleInfo::GetAllDynamicIconInfo(const int32_t userId, std::vector<DynamicIconInfo> &dynamicIconInfos) const
{
    for (const auto &item : innerBundleUserInfos_) {
        if ((userId != Constants::UNSPECIFIED_USERID) && (userId != item.second.bundleUserInfo.userId)) {
            continue;
        }
        DynamicIconInfo dynamicIconInfo;
        dynamicIconInfo.bundleName = GetBundleName();
        if (!item.second.curDynamicIconModule.empty()) {
            dynamicIconInfo.moduleName = item.second.curDynamicIconModule;
            dynamicIconInfo.userId = item.second.bundleUserInfo.userId;
            dynamicIconInfo.appIndex = 0;
            dynamicIconInfos.emplace_back(dynamicIconInfo);
        }
        for (const auto &clone : item.second.cloneInfos) {
            if (!clone.second.curDynamicIconModule.empty()) {
                dynamicIconInfo.moduleName = clone.second.curDynamicIconModule;
                dynamicIconInfo.userId = clone.second.userId;
                dynamicIconInfo.appIndex = clone.second.appIndex;
                dynamicIconInfos.emplace_back(dynamicIconInfo);
            }
        }
    }
}

bool InnerBundleInfo::SetInnerModuleAtomicResizeable(const std::string &moduleName, bool resizeable)
{
    if (innerModuleInfos_.find(moduleName) == innerModuleInfos_.end()) {
        APP_LOGE("innerBundleInfo does not contain the module");
        return false;
    }
    innerModuleInfos_.at(moduleName).resizeable = resizeable;
    return true;
}

bool InnerBundleInfo::GetModuleDeduplicateHar() const
{
    bool hasDedupLicateHarInHsp = false;
    for (auto it : innerModuleInfos_) {
        if (it.second.distro.moduleType == Profile::MODULE_TYPE_SHARED) {
            if (BundleUtil::GetBitValue(it.second.boolSet, InnerModuleInfoBoolFlag::HAS_DEDUPLICATE_HAR)) {
                return true;
            }
        }
    }
    return hasDedupLicateHarInHsp;
}

std::vector<HapHashAndDeveloperCert> InnerBundleInfo::GetModuleHapHash()
{
    std::vector<std::string> noHashHaps;
    std::vector<HapHashAndDeveloperCert> hapHashAndDeveloperCerts;
    for (auto it = innerModuleInfos_.begin(); it != innerModuleInfos_.end(); it++) {
        if (!it->second.hapPath.empty()) {
            std::string hapHash = it->second.hashValue;
            // set hapsHash
            if (hapHash.empty()) {
                noHashHaps.push_back(it->second.hapPath);
                continue;
            }
            APP_LOGD("Sha256File: %{public}s hash: %{public}s", it->second.hapPath.c_str(), hapHash.c_str());
            HapHashAndDeveloperCert hap;
            hap.path = it->second.hapPath;
            hap.hash = hapHash;
            hapHashAndDeveloperCerts.emplace_back(hap);
        }
    }
    if (!noHashHaps.empty()) {
        std::vector<std::string> hapsHash;
        if (InstalldClient::GetInstance()->HashFiles(noHashHaps, hapsHash) == ERR_OK) {
            for (size_t i = 0; i < noHashHaps.size(); i++) {
                HapHashAndDeveloperCert hap;
                hap.path = noHashHaps[i];
                hap.hash = hapsHash[i];
                hapHashAndDeveloperCerts.emplace_back(hap);
            }
        }
    }
    return hapHashAndDeveloperCerts;
}

void InnerBundleInfo::UpdateHasCloudkitConfig()
{
    std::string entryModuleName = GetEntryModuleName();
    auto item = innerModuleInfos_.find(entryModuleName);
    if (item == innerModuleInfos_.end()) {
        APP_LOGE("entry module info is not found");
        return;
    }
    BundleExtractor bundleExtractor(item->second.hapPath);
    if (!bundleExtractor.Init()) {
        APP_LOGE("bundle extractor init failed");
        return;
    }
    bool hasConfig = bundleExtractor.HasEntry(ServiceConstants::CLOUD_PROFILE_PATH);
    APP_LOGD("cloudkit config exist: %{public}d", hasConfig);
    if (hasConfig) {
        BundleUtil::SetBit(InnerModuleInfoBoolFlag::HAS_CLOUD_KIT_CONFIG, item->second.boolSet);
    } else {
        BundleUtil::ResetBit(InnerModuleInfoBoolFlag::HAS_CLOUD_KIT_CONFIG, item->second.boolSet);
    }
}

std::optional<InnerModuleInfo> InnerBundleInfo::GetInnerModuleInfoForEntry() const
{
    for (const auto &innerModuleInfo : innerModuleInfos_) {
        if (innerModuleInfo.second.isEntry) {
            return innerModuleInfo.second;
        }
    }
    return std::nullopt;
}

bool InnerBundleInfo::isAbilityNameExist(const std::string &moduleName, const std::string &abilityName) const
{
    for (const auto &[key, innerAbilityInfo] : baseAbilityInfos_) {
        if (innerAbilityInfo.name == abilityName && innerAbilityInfo.moduleName == moduleName) {
            return true;
        }
    }
    APP_LOGE("bundleName: %{public}s not find moduleName:%{public}s, abilityName:%{public}s",
        GetBundleName().c_str(), moduleName.c_str(), abilityName.c_str());
    return false;
}

bool InnerBundleInfo::GetPluginBundleInfoByName(const int32_t userId, const std::string pluginBundleName,
    PluginBundleInfo &pluginBundleInfo) const
{
    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetInnerBundleUserInfo(userId, innerBundleUserInfo)) {
        APP_LOGD("can not find userId %{public}d when GetPluginBundleInfoByName", userId);
        return false;
    }
    auto item = innerBundleUserInfo.installedPluginSet.find(pluginBundleName);
    if (item != innerBundleUserInfo.installedPluginSet.end()) {
        auto it = pluginBundleInfos_.find(pluginBundleName);
        if (it != pluginBundleInfos_.end()) {
            pluginBundleInfo = it->second;
            return true;
        }
    }
    return false;
}

bool InnerBundleInfo::HasKeepTokenIdMetadata() const
{
    if (innerModuleInfos_.empty()) {
        return false;
    }
    for (const auto &item : innerModuleInfos_) {
        const auto &moduleInfo = item.second;
        
        if (!moduleInfo.isEntry || moduleInfo.metadata.empty()) {
            continue;
        }

        for (const auto &meta : moduleInfo.metadata) {
            if (meta.name == ServiceConstants::META_KEEP_TOKEN_ID_KEY) {
                APP_LOGI_NOFUNC("Found keepTokenId in module");
                return true;
            }
        }
    }
    return false;
}

bool InnerBundleInfo::HasInputMethodExtension() const
{
    for (const auto& [key, extensionInfo] : baseExtensionInfos_) {
        if (extensionInfo.type == ExtensionAbilityType::INPUTMETHOD) {
            return true;
        }
    }
    return false;
}

bool InnerBundleInfo::HasDriverExtension() const
{
    for (const auto& [key, extensionInfo] : baseExtensionInfos_) {
        if (extensionInfo.type == ExtensionAbilityType::DRIVER) {
            return true;
        }
    }
    return false;
}

void InnerBundleInfo::SetBundleCheckBySpm(bool checked)
{
    if (BundleSpmManager::IsEnabled()) {
        checkBySpm_ = checked;
    }
}
}  // namespace AppExecFwk
}  // namespace OHOS
